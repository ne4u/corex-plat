//! coreX plat XDP host-defense sidecar.
//!
//! Loads `xdp_guard.bpf.o`, pins its maps under `/sys/fs/bpf/corex-xdp/`,
//! attaches it to the configured interfaces and serves `/healthz`,
//! `/metrics` and `/status`. The policy agent (unprivileged) writes bans into
//! the pinned maps; this process owns the program lifecycle only.

#[cfg(any(test, target_os = "linux"))]
mod baseline;
mod config;
#[cfg(any(test, target_os = "linux"))]
mod http;
#[cfg(any(test, target_os = "linux"))]
mod netlink;
#[cfg(target_os = "linux")]
mod runtime;
#[cfg(any(test, target_os = "linux"))]
mod status;

fn main() {
    let cfg = match config::Config::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("xdp-guard: configuration error: {e}");
            std::process::exit(2);
        }
    };
    let args: Vec<String> = std::env::args().skip(1).collect();

    #[cfg(target_os = "linux")]
    {
        let result = match args.first().map(String::as_str) {
            Some("detach") => runtime::detach(&cfg, args.iter().any(|a| a == "--purge")),
            Some("check-config") => {
                println!("ok");
                Ok(())
            }
            Some("healthcheck") => http::check_health(cfg.listen).map_err(Into::into),
            None | Some("run") => runtime::run(cfg),
            Some(other) => Err(format!(
                "unknown command {other:?} (expected run | detach [--purge] | check-config | healthcheck)"
            )
            .into()),
        };
        if let Err(e) = result {
            eprintln!("xdp-guard: {e}");
            std::process::exit(1);
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (cfg, args);
        eprintln!("xdp-guard only runs on Linux");
        std::process::exit(1);
    }
}
