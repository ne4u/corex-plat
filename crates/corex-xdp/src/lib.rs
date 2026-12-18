//! Shared pieces of the XDP host-defense feature.
//!
//! * [`types`]  — map names and byte layouts mirrored in `xdp_guard.h`
//! * [`ja4t`]   — JA4T string <-> kernel key encoding (+ golden vectors)
//! * [`maps`]   — `XdpMaps`: ban/unban/expire/reconcile over any [`maps::MapSource`]
//! * [`mem`]    — in-memory source for tests
//! * [`bpf`]    — raw `bpf(2)` access to bpffs-pinned maps (Linux only)
//! * [`testpkt`] — crafted packets for `BPF_PROG_TEST_RUN`

pub mod ja4t;
pub mod maps;
pub mod mem;
pub mod testpkt;
pub mod types;

#[cfg(target_os = "linux")]
pub mod bpf;

pub use maps::{MapSource, NetSet, RawMap, SyncReport, XdpMaps};
pub use types::*;
