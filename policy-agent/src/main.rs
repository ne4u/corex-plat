//! policy-agent — coreX plat's unified traffic-decision agent.
//!
//!   policy-agent --listen unix:/run/xngin/policy.sock \
//!                --config /app/data/policy-agent.json \
//!                [--events /app/data/policy-agent.log] \
//!                [--tls-cert P --tls-key P [--tls-client-ca P]]
//!   policy-agent --check-config PATH   # compile a bundle, exit 0/1/2
//!
//! The control plane writes the bundle next to angie.conf on apply;
//! SIGHUP reloads it (content-hash skip when unchanged). SIGUSR1 reopens
//! the event log after rotation without rebuilding CRS engines. SIGTERM
//! stops the agent once the event log is written out.

use std::env;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::exit;
use std::sync::Arc;
use std::time::Duration;

use tracing::info;
use xngin_rs::Server;

use policy_agent::agent::{Answer, PolicyAgent, ReloadOutcome};
use policy_agent::config::PolicyBundle;
use policy_agent::modules;

fn usage() -> ! {
    eprintln!(
        "usage: policy-agent --listen ADDR --config PATH \\\n\
         \x20      [--events PATH] \\\n\
         \x20      [--tls-cert P --tls-key P [--tls-client-ca P]]\n\
         \x20      policy-agent --check-config PATH"
    );
    exit(2);
}

/// How long requests in progress, and then the event log, may hold up the
/// exit after a SIGTERM.
const STOP_TASKS: Duration = Duration::from_millis(500);
const STOP_EVENTS: Duration = Duration::from_secs(1);

fn main() -> anyhow::Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let agent = runtime.block_on(run())?;
    // Closes all connections, so that nothing adds to the event log any more.
    runtime.shutdown_timeout(STOP_TASKS);
    if let Some(agent) = agent {
        if !agent.flush_events(STOP_EVENTS) {
            tracing::warn!("the event log took too long: its last events are lost");
        }
    }
    info!("policy-agent stopped (SIGTERM)");
    exit(0);
}

/// Serves until a SIGTERM. Returns the agent, if it had started by then.
async fn run() -> anyhow::Result<Option<Arc<PolicyAgent>>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "policy_agent=info,xngin_rs=info".into()),
        )
        .init();
    xngin_rs::tls::ensure_aws_lc();

    let mut listen = "unix:/run/xngin/policy.sock".to_string();
    let mut config_path = "/app/data/policy-agent.json".to_string();
    let mut events_path: Option<String> = Some("/app/data/policy-agent.log".into());
    let mut cert = None;
    let mut key = None;
    let mut client_ca = None;

    // POLICY_AGENT_SOCKET sets the default listen addr (compose/swarm
    // wire it); an explicit --listen flag still wins.
    if let Ok(l) = env::var("POLICY_AGENT_SOCKET") {
        listen = l;
    }

    let args: Vec<String> = env::args().collect();
    let mut i = 1;
    let next_arg = |i: &mut usize| -> String {
        *i += 1;
        args.get(*i).cloned().unwrap_or_else(|| usage())
    };
    while i < args.len() {
        match args[i].as_str() {
            "--listen" => listen = next_arg(&mut i),
            "--config" => config_path = next_arg(&mut i),
            "--events" => events_path = Some(next_arg(&mut i)),
            "--no-events" => events_path = None,
            "--tls-cert" => cert = Some(next_arg(&mut i)),
            "--tls-key" => key = Some(next_arg(&mut i)),
            "--tls-client-ca" => client_ca = Some(next_arg(&mut i)),
            "--check-config" => check_config(&next_arg(&mut i)),
            _ => usage(),
        }
        i += 1;
    }

    // From here on, a signal waits for its task below. Without a handler it
    // would stop the agent, and an Apply can send one at any time.
    #[cfg(unix)]
    let (mut hangup, mut reopen, mut terminate) = {
        use tokio::signal::unix::{signal, SignalKind};
        (
            signal(SignalKind::hangup())?,
            signal(SignalKind::user_defined1())?,
            signal(SignalKind::terminate())?,
        )
    };

    // An absent bundle is not fatal at bootstrap — the control plane may
    // not have applied yet (same as coraza-spoa-init today). Start empty
    // and SIGHUP in the first real bundle.
    // The state of the file is from before it is read, so that the watcher
    // below also sees a bundle that is written while this one compiles. Files
    // that are written right after each other can have the same mtime, but a
    // file that replaces another one has its own inode.
    let file_state = |p: &Path| {
        let meta = std::fs::metadata(p).ok()?;
        Some((meta.modified().ok()?, meta.ino()))
    };
    let mut last = file_state(Path::new(&config_path));
    // Compiling can take seconds. On a thread of its own, so that a SIGTERM
    // does not have to wait for it.
    let path = PathBuf::from(&config_path);
    let start =
        tokio::task::spawn_blocking(move || PolicyAgent::from_path(&path, events_path.as_deref()));
    let agent = tokio::select! {
        agent = start => Arc::new(agent??),
        _ = terminate.recv() => return Ok(None),
    };

    // Bundle mtime watcher — remote pushes (receiver /bundle, swarm, k8s
    // configmap swaps) can't SIGHUP a container they don't share a
    // namespace with, so a changed file is itself the reload signal.
    {
        let agent = Arc::clone(&agent);
        let path = PathBuf::from(&config_path);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(2));
            loop {
                tick.tick().await;
                let now = file_state(&path);
                if now == last {
                    continue;
                }
                last = now;
                let a = Arc::clone(&agent);
                let p = path.clone();
                let res = tokio::task::spawn_blocking(move || a.reload_from_path(&p)).await;
                match res {
                    Ok(Ok(ReloadOutcome::Reloaded { version })) => {
                        info!("reloaded policy bundle v{version} (file change)")
                    }
                    Ok(Ok(ReloadOutcome::Unchanged)) => {
                        debug_reload_skip("file change");
                    }
                    Ok(Ok(ReloadOutcome::KnownBad)) => {
                        debug_reload_known_bad("file change");
                    }
                    Ok(Err(e)) => {
                        tracing::error!("bundle reload failed ({}): {e}", path.display())
                    }
                    Err(e) => tracing::error!("bundle reload task panicked: {e}"),
                }
            }
        });
    }

    // SIGHUP → reload bundle when content changed (also reopens events
    // inside reload). Hash-identical writes from Apply are skipped so the
    // mtime watcher cannot double-compile CRS engines.
    #[cfg(unix)]
    {
        let agent = Arc::clone(&agent);
        let path = PathBuf::from(&config_path);
        tokio::spawn(async move {
            while hangup.recv().await.is_some() {
                let a = Arc::clone(&agent);
                let p = path.clone();
                let res = tokio::task::spawn_blocking(move || a.reload_from_path(&p)).await;
                match res {
                    Ok(Ok(ReloadOutcome::Reloaded { version })) => {
                        info!("reloaded policy bundle v{version}")
                    }
                    Ok(Ok(ReloadOutcome::Unchanged)) => {
                        debug_reload_skip("SIGHUP");
                    }
                    Ok(Ok(ReloadOutcome::KnownBad)) => {
                        debug_reload_known_bad("SIGHUP");
                    }
                    Ok(Err(e)) => {
                        tracing::error!("bundle reload failed ({}): {e}", path.display())
                    }
                    Err(e) => tracing::error!("bundle reload task panicked: {e}"),
                }
            }
        });
    }

    // SIGUSR1 → reopen event log only (WAF log rotation).
    #[cfg(unix)]
    {
        let agent = Arc::clone(&agent);
        tokio::spawn(async move {
            while reopen.recv().await.is_some() {
                agent.reopen_events();
                info!("reopened policy-agent event log (SIGUSR1)");
            }
        });
    }

    // GeoIP databases are replaced without a change to the bundle, so a
    // reload does not load them.
    {
        let agent = Arc::clone(&agent);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(30));
            loop {
                tick.tick().await;
                let agent = Arc::clone(&agent);
                let _ = tokio::task::spawn_blocking(move || agent.refresh_geoip()).await;
            }
        });
    }

    // Periodic maintenance: expiry sweeps for bans/rate windows.
    {
        let agent = Arc::clone(&agent);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(30));
            loop {
                tick.tick().await;
                // Goes through every table: not on a thread that requests need.
                let agent = Arc::clone(&agent);
                let _ = tokio::task::spawn_blocking(move || agent.sweep()).await;
            }
        });
    }

    // Debug/state API — the control plane's Zones viewer reads bans,
    // rate-limit windows, beacon trust and health state over HTTP
    // (stick-table dump parity). POLICY_AGENT_DEBUG_LISTEN=off disables.
    {
        let listen = env::var("POLICY_AGENT_DEBUG_LISTEN")
            .unwrap_or_else(|_| "tcp:127.0.0.1:9200".into());
        if listen != "off" {
            let agent = Arc::clone(&agent);
            tokio::spawn(async move {
                if let Err(e) = modules::debug::serve(agent, &listen).await {
                    tracing::error!("debug API on {listen}: {e}");
                }
            });
        }
    }

    let mut srv = Server::new(AgentHandlerAdapter(Arc::clone(&agent)));
    srv.agent_id = "corex-plat-policy/0.1".into();
    // Hand the XNAP counters to the debug API before the accept loop
    // starts so /debug/stats can report them as soon as the first conn lands.
    agent.set_xnap_stats(srv.stats());
    if let Some(c) = cert {
        srv.tls = Some(xngin_rs::tls::server_config(
            Path::new(&c),
            Path::new(key.as_deref().expect("--tls-key")),
            client_ca.as_deref().map(Path::new),
        )?);
    }
    info!("policy-agent listening on {listen}");
    tokio::select! {
        ended = srv.listen(&listen) => ended?,
        _ = terminate.recv() => {}
    }
    Ok(Some(agent))
}

fn debug_reload_skip(reason: &str) {
    tracing::debug!("skipped policy bundle reload ({reason}): content unchanged");
}

fn debug_reload_known_bad(reason: &str) {
    tracing::debug!("skipped policy bundle reload ({reason}): same bytes already failed");
}

/// `--check-config PATH`: compile the bundle as a reload would, with no
/// side effects (no listener, state store, event log or XDP). Exit 0
/// valid, 1 unreadable or not JSON, 2 a section fails to compile.
fn check_config(path: &str) -> ! {
    let bundle = match PolicyBundle::load(Path::new(path)) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{path}: {e:#}");
            exit(1);
        }
    };
    match policy_agent::agent::check_bundle(&bundle) {
        Ok(c) => {
            println!(
                "{path}: ok v{} ({} security rules, {} rate limits, {} WAF profiles, {} leak-watch patterns, {} business-logic rules)",
                c.version,
                c.security_rules,
                c.rate_limits,
                c.waf_profiles,
                c.leak_watch_patterns,
                c.business_logic_rules
            );
            exit(0);
        }
        Err(e) => {
            eprintln!("{path}: invalid: {e:#}");
            exit(2);
        }
    }
}

/// The SDK takes `Server::new(handler)` by value; we keep the agent in an
/// Arc so SIGHUP + sweep tasks share it. The handler handle is a thin
/// forwarder — Request/Verdict are per-stream anyway.
struct AgentHandlerAdapter(Arc<PolicyAgent>);

// Hands on the agent's own futures: an `async fn` around them would be one
// more allocation for every request.
impl xngin_rs::AgentHandler for AgentHandlerAdapter {
    fn on_connect(&self, ctl: &xngin_rs::server::ControlSender) {
        self.0.on_connect(ctl);
    }
    fn early_verdict<'s, 'r, 'a>(&'s self, req: &'r xngin_rs::Request) -> Answer<'a, Option<xngin_rs::Verdict>>
    where
        's: 'a,
        'r: 'a,
    {
        self.0.early_verdict(req)
    }
    fn handle<'s, 'r, 'a>(&'s self, req: &'r xngin_rs::Request) -> Answer<'a, xngin_rs::Verdict>
    where
        's: 'a,
        'r: 'a,
    {
        AgentHandlerTrait::handle(&*self.0, req)
    }
    // Only async response taps get a sink (streamed decode + PII and
    // leak-watch scans). Requests and held responses stay buffered: sink
    // finish() is sync, but the policy pipeline is async (Valkey rate
    // limits, captcha, shared state).
    fn body_sink(&self, view: &xngin_rs::NotifyView) -> Option<Box<dyn xngin_rs::BodySink>> {
        modules::tap::sink(&self.0, view)
    }
}

use xngin_rs::AgentHandler as AgentHandlerTrait;
