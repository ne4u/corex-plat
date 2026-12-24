//! Kernel-level tests: load the real object and run crafted packets through
//! it with `BPF_PROG_TEST_RUN`.
//!
//! Needs root (CAP_BPF/CAP_SYS_ADMIN) and a bpffs, so it is opt-in:
//!
//! ```text
//! XDP_GUARD_PRIVILEGED=1 cargo test --test prog_test_run
//! ```
//!
//! CI runs it in a privileged container (see `.github/workflows/ci.yml`).
#![cfg(target_os = "linux")]

use std::os::fd::{AsFd, AsRawFd};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use aya::programs::Xdp;
use aya::{Ebpf, EbpfLoader};
use corex_xdp::bpf::{prog_test_run, PinnedSource, XDP_DROP, XDP_PASS};
use corex_xdp::ja4t;
use corex_xdp::testpkt::{Frame, TCP_ACK, TCP_SYN};
use corex_xdp::types::*;
use corex_xdp::{NetSet, XdpMaps};

static BPF_OBJ: &[u8] = include_bytes!(env!("XDP_GUARD_BPF_OBJ"));

struct Fx {
    _ebpf: Ebpf,
    prog_fd: i32,
    maps: XdpMaps,
}

fn fixture() -> Option<&'static Mutex<Fx>> {
    static FX: OnceLock<Option<Mutex<Fx>>> = OnceLock::new();
    FX.get_or_init(|| {
        if std::env::var("XDP_GUARD_PRIVILEGED").ok().as_deref() != Some("1") {
            eprintln!("skipping kernel tests: set XDP_GUARD_PRIVILEGED=1 (needs root + bpffs)");
            return None;
        }
        assert!(
            !BPF_OBJ.is_empty(),
            "BPF object was not built (is clang installed?)"
        );
        let dir = format!("/sys/fs/bpf/corex-xdp-test-{}", std::process::id());
        std::fs::create_dir_all(&dir).expect("bpffs must be mounted at /sys/fs/bpf");
        let mut ebpf = EbpfLoader::new()
            .default_map_pin_directory(&dir)
            .load(BPF_OBJ)
            .expect("load object");
        let prog: &mut Xdp = ebpf.program_mut("xdp_guard").unwrap().try_into().unwrap();
        prog.load().expect("verifier accepts the program");
        let prog_fd = prog.fd().unwrap().as_fd().as_raw_fd();
        let maps = XdpMaps::new(Box::new(PinnedSource::new(&dir)), Duration::from_secs(3600));
        Some(Mutex::new(Fx {
            _ebpf: ebpf,
            prog_fd,
            maps,
        }))
    })
    .as_ref()
}

impl Fx {
    fn reset(&mut self, cfg: corex_xdp::types::Config) {
        self.maps.clear_dynamic().unwrap();
        for set in [NetSet::Allow] {
            for (n, _) in self.maps.list_nets(set).unwrap() {
                self.maps.del_net(set, n).unwrap();
            }
        }
        self.maps.write_config(cfg).unwrap();
        self.maps.sync_ports(&[80, 443, 8443]).unwrap();
    }

    fn run(&mut self, f: &Frame) -> u32 {
        prog_test_run(self.prog_fd, &f.build())
            .expect("BPF_PROG_TEST_RUN")
            .retval
    }

    fn stat(&mut self, idx: u32) -> u64 {
        self.maps.read_stats().unwrap()[idx as usize].packets
    }
}

fn enforce() -> corex_xdp::types::Config {
    corex_xdp::types::Config {
        ip_mode: MODE_ENFORCE,
        cidr_mode: MODE_ENFORCE,
        ja4t_mode: MODE_ENFORCE,
        ..Default::default()
    }
}

fn monitor() -> corex_xdp::types::Config {
    corex_xdp::types::Config {
        ip_mode: MODE_MONITOR,
        cidr_mode: MODE_MONITOR,
        ja4t_mode: MODE_MONITOR,
        ..Default::default()
    }
}

macro_rules! kernel_test {
    ($name:ident, |$fx:ident| $body:block) => {
        #[test]
        fn $name() {
            let Some(m) = fixture() else { return };
            let mut guard = m.lock().unwrap_or_else(|e| e.into_inner());
            let $fx: &mut Fx = &mut guard;
            $body
        }
    };
}

fn ip(s: &str) -> std::net::IpAddr {
    s.parse().unwrap()
}

kernel_test!(banned_ip_is_dropped_only_on_guarded_ports, |fx| {
    fx.reset(enforce());
    fx.maps
        .ban_ip(ip("203.0.113.9"), Duration::from_secs(60), REASON_BAN)
        .unwrap();
    assert_eq!(fx.run(&Frame::syn("203.0.113.9", 443, 1, &[])), XDP_DROP);
    assert_eq!(
        fx.run(&Frame::udp("203.0.113.9", 443)),
        XDP_DROP,
        "UDP/443 (QUIC) is guarded too"
    );
    assert_eq!(
        fx.run(&Frame::syn("203.0.113.9", 5432, 1, &[])),
        XDP_PASS,
        "unguarded port"
    );
    assert_eq!(
        fx.run(&Frame::syn("203.0.113.10", 443, 1, &[])),
        XDP_PASS,
        "other source"
    );
});

kernel_test!(ssh_is_never_dropped_even_if_the_port_is_guarded, |fx| {
    fx.reset(enforce());
    fx.maps
        .raw_map(MAP_GUARD_PORTS)
        .unwrap()
        .update(&port_key(22), &[1])
        .unwrap();
    fx.maps
        .ban_ip(ip("203.0.113.9"), Duration::from_secs(60), REASON_BAN)
        .unwrap();
    assert_eq!(fx.run(&Frame::syn("203.0.113.9", 22, 1, &[])), XDP_PASS);
    fx.maps
        .raw_map(MAP_GUARD_PORTS)
        .unwrap()
        .delete(&port_key(22))
        .unwrap();
});

kernel_test!(allowlist_wins_over_bans_and_cidrs, |fx| {
    fx.reset(enforce());
    fx.maps
        .ban_ip(ip("198.51.100.5"), Duration::from_secs(60), REASON_BAN)
        .unwrap();
    fx.maps
        .put_net(
            NetSet::Cidr,
            "198.51.100.0/24".parse().unwrap(),
            None,
            FLAG_DYNAMIC,
            REASON_FEED,
        )
        .unwrap();
    assert_eq!(fx.run(&Frame::syn("198.51.100.5", 443, 1, &[])), XDP_DROP);
    fx.maps
        .put_net(
            NetSet::Allow,
            "198.51.100.5/32".parse().unwrap(),
            None,
            0,
            REASON_ALLOW,
        )
        .unwrap();
    assert_eq!(fx.run(&Frame::syn("198.51.100.5", 443, 1, &[])), XDP_PASS);
    assert_eq!(
        fx.run(&Frame::syn("198.51.100.6", 443, 1, &[])),
        XDP_DROP,
        "rest of the CIDR still dropped"
    );
});

kernel_test!(expired_entries_pass_and_are_counted, |fx| {
    fx.reset(enforce());
    fx.maps
        .ban_ip(ip("203.0.113.20"), Duration::from_millis(1), REASON_BAN)
        .unwrap();
    std::thread::sleep(Duration::from_millis(30));
    let before = fx.stat(STAT_EXPIRED);
    assert_eq!(fx.run(&Frame::syn("203.0.113.20", 443, 1, &[])), XDP_PASS);
    assert_eq!(fx.stat(STAT_EXPIRED), before + 1);
    // The agent's prune frees the slot.
    assert!(fx.maps.prune_expired().unwrap() >= 1);
});

kernel_test!(ipv6_and_vlan_and_qinq_are_parsed, |fx| {
    fx.reset(enforce());
    fx.maps
        .ban_ip(ip("2001:db8::bad"), Duration::from_secs(60), REASON_BAN)
        .unwrap();
    fx.maps
        .ban_ip(ip("203.0.113.30"), Duration::from_secs(60), REASON_BAN)
        .unwrap();
    assert_eq!(fx.run(&Frame::syn("2001:db8::bad", 443, 1, &[])), XDP_DROP);
    assert_eq!(
        fx.run(&Frame::syn("2001:db8::bad", 443, 1, &[]).with_vlan(100)),
        XDP_DROP
    );
    assert_eq!(
        fx.run(&Frame::syn("203.0.113.30", 443, 1, &[]).with_vlan(7)),
        XDP_DROP
    );
    assert_eq!(
        fx.run(&Frame::syn("203.0.113.30", 443, 1, &[]).with_qinq(10, 20)),
        XDP_DROP
    );
    assert_eq!(
        fx.run(&Frame::syn("2001:db8:0:1::900d", 443, 1, &[])),
        XDP_PASS
    );
});

kernel_test!(monitor_mode_counts_but_passes, |fx| {
    fx.reset(monitor());
    fx.maps
        .ban_ip(ip("203.0.113.40"), Duration::from_secs(60), REASON_BAN)
        .unwrap();
    let before = fx.stat(STAT_MON_BAN);
    assert_eq!(fx.run(&Frame::syn("203.0.113.40", 443, 1, &[])), XDP_PASS);
    assert_eq!(fx.stat(STAT_MON_BAN), before + 1);
    fx.maps.write_config(enforce()).unwrap();
    let drops = fx.stat(STAT_DROP_BAN);
    assert_eq!(fx.run(&Frame::syn("203.0.113.40", 443, 1, &[])), XDP_DROP);
    assert_eq!(fx.stat(STAT_DROP_BAN), drops + 1);
});

kernel_test!(disabled_config_passes_everything, |fx| {
    fx.reset(corex_xdp::types::Config {
        enabled: false,
        ..enforce()
    });
    fx.maps
        .ban_ip(ip("203.0.113.50"), Duration::from_secs(60), REASON_BAN)
        .unwrap();
    assert_eq!(fx.run(&Frame::syn("203.0.113.50", 443, 1, &[])), XDP_PASS);
});

kernel_test!(other_protocols_and_malformed_frames_pass, |fx| {
    fx.reset(enforce());
    fx.maps
        .ban_ip(ip("203.0.113.60"), Duration::from_secs(60), REASON_BAN)
        .unwrap();
    let mut icmp = Frame::syn("203.0.113.60", 443, 1, &[]).build();
    icmp[23] = 1;
    assert_eq!(prog_test_run(fx.prog_fd, &icmp).unwrap().retval, XDP_PASS);
    // Truncated and non-IP frames are passed, never dropped.
    assert_eq!(
        prog_test_run(fx.prog_fd, &[0u8; 14]).unwrap().retval,
        XDP_PASS
    );
    let mut arp = Frame::syn("203.0.113.60", 443, 1, &[]).build();
    arp[12] = 0x08;
    arp[13] = 0x06;
    assert_eq!(prog_test_run(fx.prog_fd, &arp).unwrap().retval, XDP_PASS);
});

fn raw(fx: &Fx, frame: &[u8]) -> u32 {
    prog_test_run(fx.prog_fd, frame).unwrap().retval
}

/// `optlen` bytes of IP options and only `keep` bytes of the TCP header, with
/// the "more fragments" flag: what a banned client sends to hide the port.
fn first_fragment(src: &str, dport: u16, optlen: usize, keep: usize) -> Vec<u8> {
    let whole = Frame::syn(src, dport, 1, &[]).build();
    let mut f = whole[..34].to_vec();
    f[14] = 0x40 | (5 + optlen as u8 / 4);
    f[20] = 0x20;
    f.extend(std::iter::repeat_n(1u8, optlen));
    f.extend_from_slice(&whole[34..34 + keep]);
    f
}

kernel_test!(fragmenting_the_tcp_header_does_not_evade_a_ban, |fx| {
    fx.reset(enforce());
    fx.maps
        .ban_ip(ip("203.0.113.61"), Duration::from_secs(60), REASON_BAN)
        .unwrap();
    fx.maps
        .put_net(
            NetSet::Cidr,
            "198.51.100.0/24".parse().unwrap(),
            None,
            FLAG_DYNAMIC,
            REASON_FEED,
        )
        .unwrap();
    for src in ["203.0.113.61", "198.51.100.61"] {
        for optlen in [0, 40] {
            let f = first_fragment(src, 443, optlen, 8);
            assert_eq!(raw(fx, &f), XDP_DROP, "{src}, {optlen} option bytes");
            // The port is there, and it is not a guarded one.
            for port in [22, 5432] {
                let f = first_fragment(src, port, optlen, 8);
                assert_eq!(raw(fx, &f), XDP_PASS, "{src}, port {port}");
            }
        }
        // A later fragment has no port at all: the source decides.
        let mut later = Frame::syn(src, 443, 1, &[]).build();
        later[21] = 0x08;
        assert_eq!(raw(fx, &later), XDP_DROP, "{src}");
        later[23] = 1;
        assert_eq!(raw(fx, &later), XDP_PASS, "{src}: ICMP");
    }
    assert_eq!(
        raw(fx, &first_fragment("203.0.113.62", 443, 40, 8)),
        XDP_PASS
    );
    let mut later = Frame::syn("203.0.113.62", 443, 1, &[]).build();
    later[21] = 0x08;
    assert_eq!(raw(fx, &later), XDP_PASS, "not banned");

    // Monitor only counts, and the allowlist still wins.
    let f = first_fragment("203.0.113.61", 443, 40, 8);
    fx.maps.write_config(monitor()).unwrap();
    let before = fx.stat(STAT_MON_BAN);
    assert_eq!(raw(fx, &f), XDP_PASS);
    assert_eq!(fx.stat(STAT_MON_BAN), before + 1);
    fx.maps.write_config(enforce()).unwrap();
    fx.maps
        .put_net(
            NetSet::Allow,
            "203.0.113.61/32".parse().unwrap(),
            None,
            0,
            REASON_ALLOW,
        )
        .unwrap();
    assert_eq!(raw(fx, &f), XDP_PASS);
});

kernel_test!(ipv6_extension_headers_do_not_evade_a_ban, |fx| {
    const HOP: u8 = 0;
    const ROUTING: u8 = 43;
    const FRAGMENT: u8 = 44;
    const AH: u8 = 51;
    const DST: u8 = 60;
    let pad = [0u8, 0, 1, 4, 0, 0, 0, 0];
    let pad16 = [0u8, 1, 1, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let ah = [
        0u8, 4, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    let frag = |offset: u16| {
        let o = (offset << 3 | 1).to_be_bytes();
        [0u8, 0, o[0], o[1], 0, 0, 0, 9]
    };
    fx.reset(enforce());
    fx.maps
        .ban_ip(ip("2001:db8::bad"), Duration::from_secs(60), REASON_BAN)
        .unwrap();

    type Chain = Vec<(u8, Vec<u8>)>;
    let chains: Vec<(&str, Chain)> = vec![
        ("destination options", vec![(DST, pad.to_vec())]),
        (
            "longer options",
            vec![(HOP, pad.to_vec()), (DST, pad16.to_vec())],
        ),
        ("routing", vec![(ROUTING, pad.to_vec())]),
        ("first fragment", vec![(FRAGMENT, frag(0).to_vec())]),
        ("authentication", vec![(AH, ah.to_vec())]),
        ("as many as are followed", vec![(DST, pad.to_vec()); 6]),
    ];
    let build = |src: &str, port: u16, chain: &[(u8, Vec<u8>)]| {
        let mut f = Frame::syn(src, port, 1, &[]);
        f.ext = chain.to_vec();
        f.build()
    };
    for (name, chain) in &chains {
        assert_eq!(
            raw(fx, &build("2001:db8::bad", 443, chain)),
            XDP_DROP,
            "{name}"
        );
        assert_eq!(
            raw(fx, &build("2001:db8:0:1::1", 443, chain)),
            XDP_PASS,
            "{name}: not banned"
        );
        for port in [22, 5432] {
            assert_eq!(
                raw(fx, &build("2001:db8::bad", port, chain)),
                XDP_PASS,
                "{name}: port {port}"
            );
        }
    }
    // The port cannot be found: the source decides.
    for (name, chain) in [
        ("too many headers", vec![(DST, pad.to_vec()); 7]),
        ("very many headers", vec![(DST, pad.to_vec()); 100]),
        ("later fragment", vec![(FRAGMENT, frag(1).to_vec())]),
        (
            "options in a later fragment",
            vec![(FRAGMENT, frag(1).to_vec()), (DST, pad.to_vec())],
        ),
    ] {
        assert_eq!(
            raw(fx, &build("2001:db8::bad", 443, &chain)),
            XDP_DROP,
            "{name}"
        );
        assert_eq!(
            raw(fx, &build("2001:db8:0:1::1", 443, &chain)),
            XDP_PASS,
            "{name}: not banned"
        );
    }
    // Cut off inside the chain.
    let whole = build("2001:db8::bad", 443, &[(DST, pad.to_vec())]);
    assert_eq!(raw(fx, &whole[..55]), XDP_DROP);
    // ICMPv6 passes, also behind an extension header or in a later fragment.
    for chain in [
        vec![],
        vec![(HOP, pad.to_vec())],
        vec![(FRAGMENT, frag(1).to_vec())],
    ] {
        let mut f = build("2001:db8::bad", 443, &chain);
        f[if chain.is_empty() { 20 } else { 54 }] = 58;
        assert_eq!(raw(fx, &f), XDP_PASS);
    }

    // A fingerprint is found behind them too.
    let (_, s, window, opts) = golden().into_iter().find(|g| g.0 == "linux").unwrap();
    fx.maps
        .ban_ja4t(&ja4t::parse(&s).unwrap(), Duration::from_secs(60), false)
        .unwrap();
    let f = Frame::syn("2001:db8:0:1::1", 443, window, &opts).with_ext(DST, &pad);
    assert_eq!(fx.run(&f), XDP_DROP);
});

kernel_test!(an_ipv6_ban_covers_the_64, |fx| {
    fx.reset(enforce());
    fx.maps
        .ban_ip(ip("2001:db8:1:2::5"), Duration::from_secs(60), REASON_BAN)
        .unwrap();
    for (src, want) in [
        ("2001:db8:1:2::5", XDP_DROP),
        ("2001:db8:1:2:ffff:1:2:3", XDP_DROP),
        ("2001:db8:1:3::5", XDP_PASS),
    ] {
        assert_eq!(fx.run(&Frame::syn(src, 443, 1, &[])), want, "{src}");
    }
    // Behind NAT64 one /64 is all of IPv4: only the address itself.
    fx.maps
        .ban_ip(
            ip("64:ff9b::cb00:7105"),
            Duration::from_secs(60),
            REASON_BAN,
        )
        .unwrap();
    assert_eq!(
        fx.run(&Frame::syn("64:ff9b::cb00:7105", 443, 1, &[])),
        XDP_DROP
    );
    assert_eq!(
        fx.run(&Frame::syn("64:ff9b::cb00:7106", 443, 1, &[])),
        XDP_PASS
    );

    // A translator with its own prefix: allowed, so a ban does not drop all of
    // its clients.
    let one = ip("2001:db8:64::cb00:7105");
    fx.maps
        .ban_ip(one, Duration::from_secs(60), REASON_BAN)
        .unwrap();
    let other = Frame::syn("2001:db8:64::cb00:7106", 443, 1, &[]);
    assert_eq!(fx.run(&other), XDP_DROP);
    let prefix = "2001:db8:64::/96".parse().unwrap();
    fx.maps
        .put_net(NetSet::Allow, prefix, None, 0, REASON_ALLOW)
        .unwrap();
    assert_eq!(fx.run(&other), XDP_PASS);

    // An expired entry of the address does not hide the one of its /64.
    let old = Val {
        expires_ns: 1,
        flags: FLAG_DYNAMIC,
        reason: REASON_BAN,
    };
    fx.maps
        .raw_map(MAP_BAN_V6)
        .unwrap()
        .update(&ip_key(ip("2001:db8:1:2::5")), &old.to_bytes())
        .unwrap();
    assert_eq!(
        fx.run(&Frame::syn("2001:db8:1:2::5", 443, 1, &[])),
        XDP_DROP
    );
});

kernel_test!(reading_in_batches_finds_every_entry, |fx| {
    fx.reset(enforce());
    // None, some, exactly one batch and several of them, in both map types.
    let mut have = 0;
    for want in [0u32, 5, 4096, 10_000] {
        for n in have..want {
            let ip = std::net::Ipv4Addr::from(0x2000_0000 + n * 256);
            let ttl = Duration::from_secs(600);
            fx.maps.ban_ip(ip.into(), ttl, REASON_BAN).unwrap();
            let net = ipnet::Ipv4Net::new(ip, 24 + (n % 9) as u8).unwrap();
            fx.maps
                .put_net(NetSet::Cidr, net.into(), None, FLAG_DYNAMIC, n)
                .unwrap();
        }
        have = want;
        for name in [MAP_BAN_V4, MAP_CIDR_V4] {
            let map = fx.maps.raw_map(name).unwrap();
            let mut all = map.entries().unwrap();
            all.sort();
            let mut one_by_one: Vec<_> = map
                .keys()
                .unwrap()
                .into_iter()
                .map(|k| (k.clone(), map.lookup(&k).unwrap().unwrap()))
                .collect();
            one_by_one.sort();
            assert_eq!(all.len(), want as usize, "{name}");
            assert_eq!(map.count().unwrap(), all.len(), "{name}");
            assert!(all == one_by_one, "{name}: {want} entries");
        }
    }
    fx.maps.clear_dynamic().unwrap();
});

kernel_test!(scanning_a_large_map_takes_linear_time, |fx| {
    fx.reset(enforce());
    for n in 0..60_000u32 {
        let ip = std::net::Ipv4Addr::from(0x2000_0000 + n);
        fx.maps
            .ban_ip(ip.into(), Duration::from_secs(600), REASON_BAN)
            .unwrap();
    }
    let t = std::time::Instant::now();
    assert_eq!(fx.maps.list_ip_bans().unwrap().len(), 60_000);
    // About 0.1 s. It was 3.5 s when each key was looked up in a list.
    assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
    fx.maps.clear_dynamic().unwrap();
});

kernel_test!(per_entry_monitor_flag_overrides_enforce, |fx| {
    fx.reset(enforce());
    fx.maps
        .put_net(
            NetSet::Cidr,
            "192.0.2.0/24".parse().unwrap(),
            None,
            FLAG_DYNAMIC | FLAG_MONITOR,
            REASON_FEED,
        )
        .unwrap();
    let before = fx.stat(STAT_MON_CIDR);
    assert_eq!(fx.run(&Frame::syn("192.0.2.77", 443, 1, &[])), XDP_PASS);
    assert_eq!(fx.stat(STAT_MON_CIDR), before + 1);
});

kernel_test!(monitor_match_does_not_bypass_later_enforced_checks, |fx| {
    let key = ja4t::parse("64240_2-4-8-1-3_1460_7").unwrap();
    let opts = golden().into_iter().find(|g| g.0 == "linux").unwrap().3;

    // IP and CIDR in monitor mode, JA4T in enforce mode: a SYN matching all
    // three must record both monitor hits and still be dropped by JA4T.
    fx.reset(corex_xdp::types::Config {
        ip_mode: MODE_MONITOR,
        cidr_mode: MODE_MONITOR,
        ja4t_mode: MODE_ENFORCE,
        ..enforce()
    });
    fx.maps
        .ban_ip(ip("198.51.100.42"), Duration::from_secs(60), REASON_BAN)
        .unwrap();
    fx.maps
        .put_net(
            NetSet::Cidr,
            "198.51.100.0/24".parse().unwrap(),
            None,
            FLAG_DYNAMIC,
            REASON_FEED,
        )
        .unwrap();
    fx.maps
        .ban_ja4t(&key, Duration::from_secs(60), false)
        .unwrap();

    let mon_ban = fx.stat(STAT_MON_BAN);
    let mon_cidr = fx.stat(STAT_MON_CIDR);
    let drop_ja4t = fx.stat(STAT_DROP_JA4T);
    assert_eq!(
        fx.run(&Frame::syn("198.51.100.42", 443, 64240, &opts)),
        XDP_DROP,
        "monitored IP/CIDR match must not skip JA4T enforcement"
    );
    assert_eq!(fx.stat(STAT_MON_BAN), mon_ban + 1);
    assert_eq!(fx.stat(STAT_MON_CIDR), mon_cidr + 1);
    assert_eq!(fx.stat(STAT_DROP_JA4T), drop_ja4t + 1);

    // IP monitor + CIDR enforce: monitored IP ban still falls through to CIDR drop.
    fx.maps
        .write_config(corex_xdp::types::Config {
            ip_mode: MODE_MONITOR,
            cidr_mode: MODE_ENFORCE,
            ja4t_mode: MODE_OFF,
            ..enforce()
        })
        .unwrap();
    let mon_ban = fx.stat(STAT_MON_BAN);
    let drop_cidr = fx.stat(STAT_DROP_CIDR);
    assert_eq!(
        fx.run(&Frame::syn("198.51.100.42", 443, 64240, &opts)),
        XDP_DROP,
        "monitored IP ban must not skip enforced CIDR deny"
    );
    assert_eq!(fx.stat(STAT_MON_BAN), mon_ban + 1);
    assert_eq!(fx.stat(STAT_DROP_CIDR), drop_cidr + 1);

    // Per-entry FLAG_MONITOR on CIDR still falls through to enforced JA4T.
    fx.maps.unban_ip(ip("198.51.100.42")).unwrap();
    fx.maps
        .put_net(
            NetSet::Cidr,
            "198.51.100.0/24".parse().unwrap(),
            None,
            FLAG_DYNAMIC | FLAG_MONITOR,
            REASON_FEED,
        )
        .unwrap();
    fx.maps.write_config(enforce()).unwrap();
    let mon_cidr = fx.stat(STAT_MON_CIDR);
    let drop_ja4t = fx.stat(STAT_DROP_JA4T);
    assert_eq!(
        fx.run(&Frame::syn("198.51.100.42", 443, 64240, &opts)),
        XDP_DROP
    );
    assert_eq!(fx.stat(STAT_MON_CIDR), mon_cidr + 1);
    assert_eq!(fx.stat(STAT_DROP_JA4T), drop_ja4t + 1);
});

kernel_test!(ja4t_matches_every_golden_vector, |fx| {
    fx.reset(enforce());
    for (name, s, window, opts) in golden() {
        // The string -> key encoder and the kernel's SYN parser must agree.
        let key = ja4t::parse(&s).unwrap();
        fx.maps
            .ban_ja4t(&key, Duration::from_secs(60), false)
            .unwrap();
        let drop = fx.run(&Frame::syn("203.0.113.70", 443, window, &opts));
        assert_eq!(drop, XDP_DROP, "{name}: {s}");
        // A different window is a different fingerprint.
        let other = fx.run(&Frame::syn(
            "203.0.113.70",
            443,
            window.wrapping_add(1),
            &opts,
        ));
        assert_eq!(other, XDP_PASS, "{name}: window+1 must not match");
        fx.maps.unban_ja4t(&key).unwrap();
        assert_eq!(
            fx.run(&Frame::syn("203.0.113.70", 443, window, &opts)),
            XDP_PASS,
            "{name}: unbanned"
        );
    }
});

kernel_test!(
    ja4t_only_applies_to_syn_without_ack_and_respects_modes,
    |fx| {
        fx.reset(enforce());
        let key = ja4t::parse("64240_2-4-8-1-3_1460_7").unwrap();
        let opts = golden().into_iter().find(|g| g.0 == "linux").unwrap().3;
        fx.maps
            .ban_ja4t(&key, Duration::from_secs(60), false)
            .unwrap();
        assert_eq!(
            fx.run(&Frame::syn("203.0.113.80", 443, 64240, &opts)),
            XDP_DROP
        );
        let synack = Frame::tcp("203.0.113.80", 443, TCP_SYN | TCP_ACK, 64240, &opts);
        assert_eq!(fx.run(&synack), XDP_PASS, "SYN+ACK is not a client SYN");
        let ack = Frame::tcp("203.0.113.80", 443, TCP_ACK, 64240, &opts);
        assert_eq!(
            fx.run(&ack),
            XDP_PASS,
            "established traffic is never fingerprinted"
        );
        // Per-entry monitor.
        fx.maps
            .ban_ja4t(&key, Duration::from_secs(60), true)
            .unwrap();
        let before = fx.stat(STAT_MON_JA4T);
        assert_eq!(
            fx.run(&Frame::syn("203.0.113.80", 443, 64240, &opts)),
            XDP_PASS
        );
        assert_eq!(fx.stat(STAT_MON_JA4T), before + 1);
        // Global ja4t mode off.
        fx.maps
            .ban_ja4t(&key, Duration::from_secs(60), false)
            .unwrap();
        fx.maps
            .write_config(corex_xdp::types::Config {
                ja4t_mode: MODE_OFF,
                ..enforce()
            })
            .unwrap();
        assert_eq!(
            fx.run(&Frame::syn("203.0.113.80", 443, 64240, &opts)),
            XDP_PASS
        );
        // IPv6 SYNs are fingerprinted too.
        fx.maps.write_config(enforce()).unwrap();
        assert_eq!(
            fx.run(&Frame::syn("2001:db8::80", 443, 64240, &opts)),
            XDP_DROP
        );
        // An allowlisted source is never fingerprinted.
        fx.maps
            .put_net(
                NetSet::Allow,
                "203.0.113.80/32".parse().unwrap(),
                None,
                0,
                REASON_ALLOW,
            )
            .unwrap();
        assert_eq!(
            fx.run(&Frame::syn("203.0.113.80", 443, 64240, &opts)),
            XDP_PASS
        );
    }
);

fn golden() -> Vec<(String, String, u16, Vec<u8>)> {
    // Same file the Rust encoder tests use (shared/ja4t-golden.json), parsed
    // without serde to keep this test crate dependency-free.
    let text = include_str!("../../shared/ja4t-golden.json");
    let mut out = Vec::new();
    for obj in text.split('{').skip(1) {
        let field = |k: &str| -> String {
            let pat = format!("\"{k}\":");
            let i = obj.find(&pat).unwrap() + pat.len();
            let rest = obj[i..].trim_start();
            if let Some(r) = rest.strip_prefix('"') {
                r[..r.find('"').unwrap()].to_string()
            } else {
                rest[..rest.find([',', '}', '\n']).unwrap()]
                    .trim()
                    .to_string()
            }
        };
        let hex = field("options_hex");
        let opts = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        out.push((
            field("name"),
            field("ja4t"),
            field("window").parse().unwrap(),
            opts,
        ));
    }
    assert!(out.len() >= 6);
    out
}
