//! Raw `bpf(2)` access to bpffs-pinned maps (Linux only).
//!
//! Deliberately tiny and dependency-free (just `libc`): the policy agent only
//! needs OBJ_GET + element lookup/update/delete/iterate, and runs without
//! `CAP_BPF` beyond what opening a pinned map requires. The sidecar uses the
//! same layer for reading stats and for `BPF_PROG_TEST_RUN`.

use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::maps::{entries_by_key, MapSource, RawMap};

const BPF_MAP_LOOKUP_ELEM: libc::c_long = 1;
const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
const BPF_MAP_DELETE_ELEM: libc::c_long = 3;
const BPF_MAP_GET_NEXT_KEY: libc::c_long = 4;
const BPF_PROG_TEST_RUN: libc::c_long = 10;
const BPF_OBJ_GET: libc::c_long = 7;
const BPF_OBJ_GET_INFO_BY_FD: libc::c_long = 15;
const BPF_MAP_LOOKUP_BATCH: libc::c_long = 24;
const BPF_LINK_DETACH: libc::c_long = 34;

const BPF_MAP_TYPE_PERCPU_HASH: u32 = 5;
const BPF_MAP_TYPE_PERCPU_ARRAY: u32 = 6;

fn sys_bpf(cmd: libc::c_long, attr: &mut [u8; ATTR_LEN]) -> io::Result<i64> {
    // SAFETY: `attr` is a live, zero-initialised buffer at least as large as
    // the kernel's `union bpf_attr` prefix for every command used here.
    let r = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            cmd,
            attr.as_mut_ptr(),
            ATTR_LEN as libc::c_uint,
        )
    };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

const ATTR_LEN: usize = 128;

/// Entries read with one `BPF_MAP_LOOKUP_BATCH`.
const BATCH: usize = 4096;

fn put_u32(a: &mut [u8; ATTR_LEN], off: usize, v: u32) {
    a[off..off + 4].copy_from_slice(&v.to_ne_bytes());
}

fn put_u64(a: &mut [u8; ATTR_LEN], off: usize, v: u64) {
    a[off..off + 8].copy_from_slice(&v.to_ne_bytes());
}

fn get_u32(a: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes(a[off..off + 4].try_into().unwrap())
}

/// Open a pinned bpffs object, returning its fd.
pub fn obj_get(path: &Path) -> io::Result<OwnedFd> {
    let c = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut a = [0u8; ATTR_LEN];
    put_u64(&mut a, 0, c.as_ptr() as u64);
    let fd = sys_bpf(BPF_OBJ_GET, &mut a)?;
    // SAFETY: the kernel returned a fresh fd that we now own.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

/// Detach what a link attaches, at once. Closing or unpinning it does so too,
/// but some time later, and only if nobody else holds the link.
pub fn link_detach(link: &OwnedFd) -> io::Result<()> {
    let mut a = [0u8; ATTR_LEN];
    put_u32(&mut a, 0, link.as_raw_fd() as u32);
    sys_bpf(BPF_LINK_DETACH, &mut a).map(|_| ())
}

#[derive(Debug, Clone, Copy)]
pub struct MapInfo {
    pub map_type: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
}

pub fn map_info(fd: RawFd) -> io::Result<MapInfo> {
    let mut info = [0u8; 64]; // struct bpf_map_info prefix
    let mut a = [0u8; ATTR_LEN];
    put_u32(&mut a, 0, fd as u32);
    put_u32(&mut a, 4, info.len() as u32);
    put_u64(&mut a, 8, info.as_mut_ptr() as u64);
    sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &mut a)?;
    Ok(MapInfo {
        map_type: get_u32(&info, 0),
        key_size: get_u32(&info, 8),
        value_size: get_u32(&info, 12),
        max_entries: get_u32(&info, 16),
    })
}

fn num_possible_cpus() -> usize {
    // SAFETY: plain libc call.
    let n = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_CONF) };
    n.max(1) as usize
}

/// `CLOCK_BOOTTIME` in nanoseconds: the clock `bpf_ktime_get_boot_ns` reads.
pub fn boottime_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid out-pointer.
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

/// A map reached through an owned fd.
pub struct FdMap {
    fd: OwnedFd,
    info: MapInfo,
}

impl FdMap {
    pub fn from_fd(fd: OwnedFd) -> io::Result<Self> {
        let info = map_info(fd.as_raw_fd())?;
        Ok(Self { fd, info })
    }

    pub fn info(&self) -> MapInfo {
        self.info
    }

    fn percpu(&self) -> bool {
        matches!(
            self.info.map_type,
            BPF_MAP_TYPE_PERCPU_HASH | BPF_MAP_TYPE_PERCPU_ARRAY
        )
    }

    fn check_key(&self, key: &[u8]) -> io::Result<()> {
        if key.len() == self.info.key_size as usize {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "key size does not match the map",
            ))
        }
    }

    /// Read the whole map with a syscall per [`BATCH`] entries. Kernels before
    /// 5.6, and later ones for some map types, do not have this.
    fn entries_batched(&self) -> io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
        if self.percpu() {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let ks = self.info.key_size as usize;
        let vs = self.info.value_size as usize;
        let (mut keys, mut vals) = (vec![0u8; ks * BATCH], vec![0u8; vs * BATCH]);
        // The kernel's place in the map: a u32 or a key, depending on the type.
        let (mut at, mut next) = (vec![0u8; ks.max(4)], vec![0u8; ks.max(4)]);
        let mut out: HashMap<Vec<u8>, Vec<u8>> = HashMap::new();
        let mut first = true;
        // Bounded and without duplicates for the same reason as `keys`.
        let rounds = (self.info.max_entries as usize * 2).div_ceil(BATCH) + 1;
        for _ in 0..rounds {
            let mut a = [0u8; ATTR_LEN];
            put_u64(&mut a, 0, if first { 0 } else { at.as_ptr() as u64 });
            put_u64(&mut a, 8, next.as_mut_ptr() as u64);
            put_u64(&mut a, 16, keys.as_mut_ptr() as u64);
            put_u64(&mut a, 24, vals.as_mut_ptr() as u64);
            put_u32(&mut a, 32, BATCH as u32);
            put_u32(&mut a, 36, self.fd.as_raw_fd() as u32);
            let last = match sys_bpf(BPF_MAP_LOOKUP_BATCH, &mut a) {
                Ok(_) => false,
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => true,
                Err(e) => return Err(e),
            };
            let n = (get_u32(&a, 32) as usize).min(BATCH);
            for (k, v) in keys.chunks_exact(ks).zip(vals.chunks_exact(vs)).take(n) {
                out.insert(k.to_vec(), v.to_vec());
            }
            if last {
                return Ok(out.into_iter().collect());
            }
            first = false;
            std::mem::swap(&mut at, &mut next);
        }
        Err(io::Error::other("the map keeps changing"))
    }

    fn elem_attr(&self, key: &[u8], val: *const u8, flags: u64) -> [u8; ATTR_LEN] {
        let mut a = [0u8; ATTR_LEN];
        put_u32(&mut a, 0, self.fd.as_raw_fd() as u32);
        put_u64(&mut a, 8, key.as_ptr() as u64);
        put_u64(&mut a, 16, val as u64);
        put_u64(&mut a, 24, flags);
        a
    }
}

impl RawMap for FdMap {
    fn update(&mut self, key: &[u8], val: &[u8]) -> io::Result<()> {
        self.check_key(key)?;
        if val.len() != self.info.value_size as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "value size does not match the map",
            ));
        }
        let mut a = self.elem_attr(key, val.as_ptr(), 0); // BPF_ANY
        sys_bpf(BPF_MAP_UPDATE_ELEM, &mut a).map(|_| ())
    }

    fn delete(&mut self, key: &[u8]) -> io::Result<bool> {
        self.check_key(key)?;
        let mut a = self.elem_attr(key, std::ptr::null(), 0);
        match sys_bpf(BPF_MAP_DELETE_ELEM, &mut a) {
            Ok(_) => Ok(true),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn lookup(&mut self, key: &[u8]) -> io::Result<Option<Vec<u8>>> {
        Ok(self.lookup_all_cpus(key)?.and_then(|mut v| {
            if v.is_empty() {
                None
            } else {
                Some(v.remove(0))
            }
        }))
    }

    fn lookup_all_cpus(&mut self, key: &[u8]) -> io::Result<Option<Vec<Vec<u8>>>> {
        self.check_key(key)?;
        let vs = self.info.value_size as usize;
        let (slots, stride) = if self.percpu() {
            (num_possible_cpus(), vs.div_ceil(8) * 8)
        } else {
            (1, vs)
        };
        let mut buf = vec![0u8; slots * stride];
        let mut a = self.elem_attr(key, buf.as_mut_ptr(), 0);
        match sys_bpf(BPF_MAP_LOOKUP_ELEM, &mut a) {
            Ok(_) => Ok(Some(
                (0..slots)
                    .map(|i| buf[i * stride..i * stride + vs].to_vec())
                    .collect(),
            )),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn keys(&mut self) -> io::Result<Vec<Vec<u8>>> {
        let ks = self.info.key_size as usize;
        let mut out: HashSet<Vec<u8>> = HashSet::new();
        let mut cur: Option<Vec<u8>> = None;
        let mut next = vec![0u8; ks];
        // Bounded: a concurrently mutated hash can restart iteration, and a
        // restart must not loop forever.
        let cap = self.info.max_entries as usize * 2 + 8;
        for _ in 0..cap {
            let mut a = [0u8; ATTR_LEN];
            put_u32(&mut a, 0, self.fd.as_raw_fd() as u32);
            put_u64(&mut a, 8, cur.as_ref().map_or(0, |k| k.as_ptr() as u64));
            put_u64(&mut a, 16, next.as_mut_ptr() as u64);
            match sys_bpf(BPF_MAP_GET_NEXT_KEY, &mut a) {
                Ok(_) => {
                    out.insert(next.clone());
                    cur = Some(next.clone());
                }
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => break,
                Err(e) => return Err(e),
            }
        }
        Ok(out.into_iter().collect())
    }

    fn entries(&mut self) -> io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
        self.entries_batched().or_else(|_| entries_by_key(self))
    }

    fn count(&mut self) -> io::Result<usize> {
        match self.entries_batched() {
            Ok(all) => Ok(all.len()),
            Err(_) => Ok(self.keys()?.len()),
        }
    }

    fn max_entries(&self) -> u32 {
        self.info.max_entries
    }
}

/// Maps pinned under a bpffs directory (default [`crate::types::PIN_DIR`]).
pub struct PinnedSource {
    dir: PathBuf,
}

impl PinnedSource {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    pub fn default_dir() -> Self {
        Self::new(crate::types::PIN_DIR)
    }

    /// The agent is given our pin directory alone. A deployment set up before
    /// that mounts the host's whole bpffs there, with our directory inside.
    fn path(&self, name: &str) -> PathBuf {
        let path = self.dir.join(name);
        if !path.exists() {
            if let Some(ours) = Path::new(crate::types::PIN_DIR).file_name() {
                let nested = self.dir.join(ours).join(name);
                if nested.exists() {
                    return nested;
                }
            }
        }
        path
    }
}

impl MapSource for PinnedSource {
    fn open(&mut self, name: &str) -> io::Result<Box<dyn RawMap>> {
        let fd = obj_get(&self.path(name))?;
        Ok(Box::new(FdMap::from_fd(fd)?))
    }

    fn identity(&mut self, name: &str) -> Option<u64> {
        std::fs::metadata(self.path(name)).ok().map(|m| m.ino())
    }

    fn now_ns(&self) -> u64 {
        boottime_ns()
    }
}

/// Result of one `BPF_PROG_TEST_RUN`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestRun {
    pub retval: u32,
    pub data_out: Vec<u8>,
}

pub const XDP_ABORTED: u32 = 0;
pub const XDP_DROP: u32 = 1;
pub const XDP_PASS: u32 = 2;

/// Run `prog_fd` once against `packet` (kernel >= 4.12).
pub fn prog_test_run(prog_fd: RawFd, packet: &[u8]) -> io::Result<TestRun> {
    let mut out = vec![0u8; packet.len() + 256];
    let mut a = [0u8; ATTR_LEN];
    put_u32(&mut a, 0, prog_fd as u32);
    put_u32(&mut a, 8, packet.len() as u32);
    put_u32(&mut a, 12, out.len() as u32);
    put_u64(&mut a, 16, packet.as_ptr() as u64);
    put_u64(&mut a, 24, out.as_mut_ptr() as u64);
    put_u32(&mut a, 32, 1); // repeat
    sys_bpf(BPF_PROG_TEST_RUN, &mut a)?;
    let retval = get_u32(&a, 4);
    let size_out = get_u32(&a, 12) as usize;
    out.truncate(size_out.min(out.len()));
    Ok(TestRun {
        retval,
        data_out: out,
    })
}
