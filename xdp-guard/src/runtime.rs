//! Linux runtime: load the object, pin maps, seed the baseline, attach, serve.

use std::collections::HashMap;
use std::error::Error;
use std::ffi::CString;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aya::maps::RingBuf;
use aya::programs::links::{FdLink, PinnedLink};
use aya::programs::xdp::{Xdp, XdpLink, XdpMode};
use aya::EbpfLoader;
use corex_xdp::bpf::{obj_get, FdMap, PinnedSource};
use corex_xdp::types::*;
use corex_xdp::{NetSet, XdpMaps};

use crate::baseline::sync_baseline_allow;
use crate::config::{default_iface, Attach, Config};
use crate::http::{self, Response};
use crate::status::{render_metrics, render_status_json, write_status_file, IfaceStatus, Status};

static BPF_OBJ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/xdp_guard.bpf.o"));

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    SHUTDOWN.store(true, Ordering::SeqCst);
}

macro_rules! log {
    ($($arg:tt)*) => { eprintln!("{} xdp-guard: {}", now_unix(), format!($($arg)*)) };
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

const BPF_FS_MAGIC: i64 = 0xcafe_4a11;

/// Make sure `/sys/fs/bpf` is a bpffs (mounting it when we have the rights)
/// and create our pin directory.
fn ensure_bpffs(pin_dir: &Path) -> Result<(), Box<dyn Error>> {
    let root = pin_dir
        .ancestors()
        .find(|p| p.parent() == Some(Path::new("/sys/fs")))
        .unwrap_or(Path::new("/sys/fs/bpf"));
    let croot = CString::new(root.to_string_lossy().as_bytes())?;
    let is_bpffs = |c: &CString| {
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: `c` is a valid NUL-terminated path, `st` a valid out-pointer.
        unsafe { libc::statfs(c.as_ptr(), &mut st) == 0 && st.f_type as i64 == BPF_FS_MAGIC }
    };
    if !is_bpffs(&croot) {
        let src = CString::new("bpf")?;
        // SAFETY: valid NUL-terminated strings; null data pointer is allowed.
        let rc = unsafe {
            libc::mount(
                src.as_ptr(),
                croot.as_ptr(),
                src.as_ptr(),
                0,
                std::ptr::null(),
            )
        };
        if rc != 0 || !is_bpffs(&croot) {
            return Err(format!(
                "{} is not a bpffs and mounting it failed ({}); bind-mount the host's /sys/fs/bpf into the container",
                root.display(),
                std::io::Error::last_os_error()
            )
            .into());
        }
        log!("mounted bpffs at {}", root.display());
    }
    fs::create_dir_all(pin_dir.join("links"))?;
    Ok(())
}

/// A pinned map whose capacity differs from the configured one cannot be
/// resized: drop its pin so it is re-created (its entries are lost; the agent
/// reconciles them from shared state).
fn recreate_mismatched_maps(cfg: &Config) {
    let cidr6 = (cfg.max_cidrs / 4).max(1024);
    let wanted = [
        (MAP_BAN_V4, cfg.max_bans),
        (MAP_BAN_V6, cfg.max_bans),
        (MAP_CIDR_V4, cfg.max_cidrs),
        (MAP_CIDR_V6, cidr6),
        (MAP_JA4T_BAN, cfg.max_ja4t),
    ];
    for (name, want) in wanted {
        let path = cfg.pin_dir.join(name);
        if !path.exists() {
            continue;
        }
        let have = obj_get(&path)
            .and_then(FdMap::from_fd)
            .map(|m| m.info().max_entries);
        if let Ok(have) = have {
            if have != want {
                log!("map {name}: capacity {have} -> {want}, re-creating (entries will be reconciled by the agent)");
                let _ = fs::remove_file(&path);
            }
        }
    }
}

fn kernel_has_xdp_links() -> bool {
    let rel = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let mut it = rel.trim().split(|c: char| !c.is_ascii_digit());
    let (maj, min) = (
        it.next().and_then(|s| s.parse::<u32>().ok()),
        it.next().and_then(|s| s.parse::<u32>().ok()),
    );
    matches!((maj, min), (Some(a), Some(b)) if (a, b) >= (5, 9))
}

fn seed_maps(maps: &mut XdpMaps, cfg: &Config) -> Result<(), Box<dyn Error>> {
    let cur = maps.read_config()?;
    if cur.is_none_or(|c| !c.initialized) {
        maps.write_config(Config_to_map(cfg))?;
        let rep = maps.sync_ports(&cfg.ports)?;
        log!(
            "initial config written (modes ip/cidr/ja4t = {}/{}/{}), ports {:?} ({} added)",
            cfg.ip_mode,
            cfg.cidr_mode,
            cfg.ja4t_mode,
            cfg.ports,
            rep.added
        );
    } else {
        log!("config already initialised (by an earlier run or the agent); leaving modes and ports untouched");
    }
    let rep = sync_baseline_allow(maps, &cfg.baseline_allow())?;
    log!(
        "baseline allowlist: {} added, {} updated, {} removed",
        rep.added,
        rep.updated,
        rep.removed
    );
    Ok(())
}

#[allow(non_snake_case)]
fn Config_to_map(cfg: &Config) -> corex_xdp::types::Config {
    corex_xdp::types::Config {
        enabled: true,
        ip_mode: cfg.ip_mode,
        cidr_mode: cfg.cidr_mode,
        ja4t_mode: cfg.ja4t_mode,
        sample_rate: cfg.sample_rate,
        initialized: true,
    }
}

fn mode_file(pin: &Path, iface: &str) -> std::path::PathBuf {
    pin.join("links").join(format!("{iface}.mode"))
}

/// Swap the program behind an existing pinned link atomically
/// (`bpf_link_update`), so an upgrade never leaves a window without XDP.
fn replace_link(prog: &mut Xdp, link_path: &Path) -> Result<(), Box<dyn Error>> {
    let fd: FdLink = PinnedLink::from_pin(link_path)?.unpin()?;
    let link = XdpLink::try_from(fd)?;
    let id = prog.attach_to_link(link)?;
    let fd = FdLink::try_from(prog.take_link(id)?)?;
    fd.pin(link_path)?;
    Ok(())
}

fn attach_iface(prog: &mut Xdp, iface: &str, cfg: &Config) -> IfaceStatus {
    let mut st = IfaceStatus {
        name: iface.to_string(),
        mode: "unknown".into(),
        replaced: false,
        error: None,
    };
    let link_path = cfg.pin_dir.join("links").join(iface);
    let has_links = kernel_has_xdp_links();

    if has_links && link_path.exists() {
        match replace_link(prog, &link_path) {
            Ok(()) => {
                st.replaced = true;
                st.mode = fs::read_to_string(mode_file(&cfg.pin_dir, iface))
                    .map_or("unknown".into(), |s| s.trim().to_string());
                log!("{iface}: program replaced in place on the pinned link");
                return st;
            }
            Err(e) => {
                log!("{iface}: could not update the pinned link ({e}); attaching fresh");
                let _ = fs::remove_file(&link_path);
            }
        }
    }

    let cname = match CString::new(iface) {
        Ok(c) => c,
        Err(e) => {
            st.error = Some(e.to_string());
            return st;
        }
    };
    let attempts: &[(XdpMode, &str)] = match cfg.attach {
        Attach::Auto => &[(XdpMode::Driver, "native"), (XdpMode::Skb, "generic")],
        Attach::Native => &[(XdpMode::Driver, "native")],
        Attach::Generic => &[(XdpMode::Skb, "generic")],
    };
    let mut last = String::new();
    for (mode, label) in attempts {
        match prog.attach(&cname, *mode) {
            Ok(id) => {
                st.mode = (*label).to_string();
                log!("{iface}: attached in {label} mode");
                if has_links {
                    match prog.take_link(id).map_err(|e| e.to_string()).and_then(|l| FdLink::try_from(l).map_err(|e| e.to_string())) {
                        Ok(fd) => match fd.pin(&link_path) {
                            Ok(_) => {
                                let _ = fs::write(mode_file(&cfg.pin_dir, iface), label);
                            }
                            Err(e) => log!("{iface}: could not pin the link ({e}); XDP detaches when this process exits"),
                        },
                        Err(e) => log!("{iface}: could not take the link for pinning ({e})"),
                    }
                } else {
                    log!("{iface}: kernel < 5.9 has no XDP bpf_link; XDP detaches when this process exits");
                }
                return st;
            }
            Err(e) => {
                last = format!("{label}: {e}");
                log!("{iface}: {label} attach failed: {e}");
            }
        }
    }
    st.error = Some(last);
    st
}

fn drain_drops(mut rb: RingBuf<aya::maps::MapData>, status: Arc<Mutex<Status>>) {
    let mut window_start = std::time::Instant::now();
    let mut logged = 0u32;
    loop {
        if SHUTDOWN.load(Ordering::Relaxed) {
            return;
        }
        let mut seen = 0u64;
        while let Some(item) = rb.next() {
            seen += 1;
            if window_start.elapsed() > Duration::from_secs(1) {
                window_start = std::time::Instant::now();
                logged = 0;
            }
            if logged < 10 && item.len() >= 24 {
                logged += 1;
                let b: &[u8] = &item;
                let src = if b[16] == 4 {
                    std::net::IpAddr::from(<[u8; 4]>::try_from(&b[0..4]).unwrap())
                } else {
                    std::net::IpAddr::from(<[u8; 16]>::try_from(&b[0..16]).unwrap())
                };
                let reason = STAT_NAMES.get(b[17] as usize).copied().unwrap_or("?");
                let port = u16::from_ne_bytes([b[20], b[21]]);
                log!("sampled drop: src={src} dport={port} reason={reason}");
            }
        }
        if seen > 0 {
            if let Ok(mut s) = status.lock() {
                s.sampled_drops += seen;
            }
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

pub fn run(cfg: Config) -> Result<(), Box<dyn Error>> {
    if BPF_OBJ.is_empty() {
        return Err(
            "this binary was built without the BPF object (clang missing at build time)".into(),
        );
    }
    // SAFETY: installing async-signal-safe handlers that only set an atomic.
    unsafe {
        libc::signal(libc::SIGTERM, on_signal as *const () as usize);
        libc::signal(libc::SIGINT, on_signal as *const () as usize);
    }

    let mut ifaces = cfg.ifaces.clone();
    if ifaces.is_empty() {
        let table = fs::read_to_string("/proc/net/route")?;
        let d = default_iface(&table)
            .ok_or("XDP_GUARD_IFACES is unset and no default-route interface was found")?;
        log!("auto-detected default interface {d}");
        ifaces.push(d);
    }

    ensure_bpffs(&cfg.pin_dir)?;
    recreate_mismatched_maps(&cfg);

    let cidr6 = (cfg.max_cidrs / 4).max(1024);
    let mut loader = EbpfLoader::new();
    loader
        .default_map_pin_directory(&cfg.pin_dir)
        .map_max_entries(MAP_BAN_V4, cfg.max_bans)
        .map_max_entries(MAP_BAN_V6, cfg.max_bans)
        .map_max_entries(MAP_CIDR_V4, cfg.max_cidrs)
        .map_max_entries(MAP_CIDR_V6, cidr6)
        .map_max_entries(MAP_JA4T_BAN, cfg.max_ja4t);
    let mut ebpf = loader.load(BPF_OBJ)?;
    let prog: &mut Xdp = ebpf
        .program_mut("xdp_guard")
        .ok_or("xdp_guard program missing from the object")?
        .try_into()?;
    prog.load()?;

    let ttl_cap = Duration::from_secs(30 * 86_400);
    let mut seed = XdpMaps::new(Box::new(PinnedSource::new(&cfg.pin_dir)), ttl_cap);
    seed_maps(&mut seed, &cfg)?;

    let status = Arc::new(Mutex::new(Status {
        started_unix: now_unix(),
        pin_dir: cfg.pin_dir.display().to_string(),
        kernel: fs::read_to_string("/proc/sys/kernel/osrelease")
            .unwrap_or_default()
            .trim()
            .to_string(),
        ..Status::default()
    }));
    for iface in &ifaces {
        let s = attach_iface(prog, iface, &cfg);
        status.lock().unwrap().ifaces.push(s);
    }
    if !status.lock().unwrap().healthy() {
        let errs: Vec<String> = status
            .lock()
            .unwrap()
            .ifaces
            .iter()
            .filter_map(|i| i.error.clone())
            .collect();
        return Err(format!("could not attach to any interface: {}", errs.join("; ")).into());
    }

    if let Some(map) = ebpf.take_map(MAP_DROPS) {
        if cfg.sample_rate > 0 {
            if let Ok(rb) = RingBuf::try_from(map) {
                let st = status.clone();
                std::thread::Builder::new()
                    .name("drops".into())
                    .spawn(move || drain_drops(rb, st))?;
            }
        }
    }

    let reader = Arc::new(Mutex::new(XdpMaps::new(
        Box::new(PinnedSource::new(&cfg.pin_dir)),
        ttl_cap,
    )));
    let (hs, hr) = (status.clone(), reader.clone());
    let handler: http::Handler = Arc::new(move |path| {
        let st = hs.lock().unwrap().clone();
        let (stats, occ) = match hr.lock() {
            Ok(mut m) => (m.read_stats().ok(), m.occupancy().ok()),
            Err(_) => (None, None),
        };
        match path {
            "/healthz" => Response {
                code: if st.healthy() { 200 } else { 503 },
                content_type: "text/plain",
                body: if st.healthy() {
                    "ok\n".into()
                } else {
                    "no interface attached\n".into()
                },
            },
            "/metrics" => Response {
                code: 200,
                content_type: "text/plain; version=0.0.4",
                body: render_metrics(&st, stats.as_deref(), occ.as_deref()),
            },
            "/status" => Response {
                code: 200,
                content_type: "application/json",
                body: render_status_json(&st, stats.as_deref(), occ.as_deref()),
            },
            _ => Response {
                code: 404,
                content_type: "text/plain",
                body: "not found\n".into(),
            },
        }
    });
    let bound = http::spawn(cfg.listen, handler)?;
    log!(
        "serving /healthz /metrics /status on {bound}; guarding ports {:?} on {:?}",
        cfg.ports,
        ifaces
    );

    let mut last_sweep = std::time::Instant::now();
    let mut last_publish = std::time::Instant::now() - Duration::from_secs(60);
    while !SHUTDOWN.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(500));
        if let Some(path) = &cfg.status_file {
            if last_publish.elapsed() >= Duration::from_secs(5) {
                last_publish = std::time::Instant::now();
                let st = status.lock().unwrap().clone();
                let (stats, occ) = match reader.lock() {
                    Ok(mut m) => (m.read_stats().ok(), m.occupancy().ok()),
                    Err(_) => (None, None),
                };
                // `published_unix` lets the agent flag a stale file (sidecar down).
                let json = render_status_json(&st, stats.as_deref(), occ.as_deref());
                let json = format!("{{\"published_unix\":{},{}", now_unix(), &json[1..]);
                if let Err(e) = write_status_file(path, &json) {
                    log!("could not write {}: {e}", path.display());
                }
            }
        }
        if last_sweep.elapsed() >= Duration::from_secs(60) {
            last_sweep = std::time::Instant::now();
            // Safety net while the agent is down: free slots held by expired entries.
            match seed.prune_expired() {
                Ok(n) if n > 0 => log!("pruned {n} expired entries"),
                Ok(_) => {}
                Err(e) => {
                    seed.invalidate();
                    status.lock().unwrap().last_error = Some(e.to_string());
                }
            }
            status.lock().unwrap().last_sweep_unix = now_unix();
        }
    }
    log!("shutting down; the XDP program stays attached via its pinned link");
    Ok(())
}

/// `xdp-guard detach [--purge]`: remove the pinned links (detaching XDP) and
/// optionally the pinned maps.
pub fn detach(cfg: &Config, purge: bool) -> Result<(), Box<dyn Error>> {
    let links = cfg.pin_dir.join("links");
    let mut removed = 0;
    if let Ok(rd) = fs::read_dir(&links) {
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().is_some_and(|x| x == "mode") {
                let _ = fs::remove_file(&p);
                continue;
            }
            match PinnedLink::from_pin(&p).and_then(|l| {
                l.unpin().map_err(|e| {
                    aya::programs::links::LinkError::SyscallError(aya::sys::SyscallError {
                        call: "unlink",
                        io_error: e,
                    })
                })
            }) {
                Ok(_) => removed += 1,
                Err(_) => {
                    let _ = fs::remove_file(&p);
                }
            }
        }
    }
    log!("detached {removed} link(s)");
    if purge {
        let mut n = 0;
        let names = [
            MAP_BAN_V4,
            MAP_BAN_V6,
            MAP_CIDR_V4,
            MAP_CIDR_V6,
            MAP_ALLOW_V4,
            MAP_ALLOW_V6,
            MAP_JA4T_BAN,
            MAP_GUARD_PORTS,
            MAP_CONFIG,
            MAP_STATS,
            MAP_DROPS,
        ];
        for name in names {
            if fs::remove_file(cfg.pin_dir.join(name)).is_ok() {
                n += 1;
            }
        }
        log!("removed {n} pinned map(s)");
    }
    let _ = HashMap::<(), ()>::new();
    let _ = NetSet::Allow;
    Ok(())
}
