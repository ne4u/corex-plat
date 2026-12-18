//! Compile `bpf/xdp_guard.bpf.c` with clang and expose the object to the
//! loader (`include_bytes!(concat!(env!("OUT_DIR"), "/xdp_guard.bpf.o"))`).
//!
//! Without clang the build still succeeds (so `cargo test` of the pure parts
//! works on any machine) but embeds an empty object and the loader refuses to
//! start. Set `XDP_GUARD_REQUIRE_BPF=1` (CI, the Docker build) to make a
//! missing/failed BPF build a hard error.

use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=bpf/xdp_guard.bpf.c");
    println!("cargo:rerun-if-changed=bpf/xdp_guard.h");
    println!("cargo:rerun-if-env-changed=XDP_GUARD_REQUIRE_BPF");
    println!("cargo:rerun-if-env-changed=CLANG");

    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("xdp_guard.bpf.o");
    // Integration tests embed the same object.
    println!("cargo:rustc-env=XDP_GUARD_BPF_OBJ={}", out.display());
    let require = std::env::var("XDP_GUARD_REQUIRE_BPF").is_ok_and(|v| v == "1");
    let clang = std::env::var("CLANG").unwrap_or_else(|_| "clang".into());

    // asm/types.h lives in a multiarch directory on Debian-based images.
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let multiarch = match arch.as_str() {
        "x86_64" => "x86_64-linux-gnu",
        "aarch64" => "aarch64-linux-gnu",
        _ => "",
    };
    let mut cmd = Command::new(&clang);
    cmd.args([
        "-O2",
        "-g",
        "-target",
        "bpf",
        "-Wall",
        "-Werror",
        "-c",
        "bpf/xdp_guard.bpf.c",
        "-o",
    ])
    .arg(&out);
    if !multiarch.is_empty() {
        cmd.arg(format!("-I/usr/include/{multiarch}"));
    }
    match cmd.output() {
        Ok(o) if o.status.success() => {}
        Ok(o) => fail(
            require,
            &out,
            &format!("clang failed:\n{}", String::from_utf8_lossy(&o.stderr)),
        ),
        Err(e) => fail(require, &out, &format!("cannot run {clang}: {e}")),
    }
}

fn fail(require: bool, out: &PathBuf, msg: &str) {
    if require {
        panic!("{msg}");
    }
    println!("cargo:warning=BPF object not built ({msg}); the loader will refuse to start");
    std::fs::write(out, b"").unwrap();
}
