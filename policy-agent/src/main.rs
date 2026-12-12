//! policy-agent — coreX plat's unified traffic-decision agent.
//!
//!   policy-agent --listen unix:/run/xngin/policy.sock \
//!                --config /app/data/policy-agent.json \
//!                [--events /app/data/policy-agent.log] \
//!                [--tls-cert P --tls-key P [--tls-client-ca P]]
//!
//! The control plane writes the bundle next to angie.conf on apply;
//! SIGHUP reloads it (and reopens the event log after rotation).

use std::env;
use std::path::{Path, PathBuf};
use std::process::exit;
use std::sync::Arc;

use tracing::info;
use xngin_rs::Server;

use policy_agent::agent::PolicyAgent;
use policy_agent::config::PolicyBundle;
use policy_agent::modules;

fn usage() -> ! {
    eprintln!(
        "usage: policy-agent --listen ADDR --config PATH \\\n\
         \x20      [--events PATH] \\\n\
         \x20      [--tls-cert P --tls-key P [--tls-client-ca P]]"
    );
    exit(2);
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "policy_agent=info,xngin_rs=info".into()),
        )
        .init();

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
            _ => usage(),
        }
        i += 1;
    }

    // An absent bundle is not fatal at bootstrap — the control plane may
    // not have applied yet (same as coraza-spoa-init today). Start empty
    // and SIGHUP in the first real bundle.
    let bundle = match PolicyBundle::load(Path::new(&config_path)) {
        Ok(b) => {
            info!("loaded policy bundle v{} from {config_path}", b.version);
            b
        }
        Err(e) => {
            info!("no usable bundle at {config_path} ({e}); starting empty");
            PolicyBundle::default()
        }
    };

    let agent = Arc::new(PolicyAgent::new(bundle, events_path.as_deref())?);

    // Bundle mtime watcher — remote pushes (receiver /bundle, swarm, k8s
    // configmap swaps) can't SIGHUP a container they don't share a
    // namespace with, so a changed file is itself the reload signal.
    {
        let agent = Arc::clone(&agent);
        let path = PathBuf::from(&config_path);
        tokio::spawn(async move {
            let mtime = |p: &PathBuf| {
                std::fs::metadata(p)
                    .and_then(|m| m.modified())
                    .ok()
            };
            let mut last = mtime(&path);
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(2));
            loop {
                tick.tick().await;
                let now = mtime(&path);
                if now == last {
                    continue;
                }
                last = now;
                let a = Arc::clone(&agent);
                let p = path.clone();
                let res = tokio::task::spawn_blocking(move || {
                    let b = PolicyBundle::load(&p)?;
                    let v = b.version;
                    a.reload(b)?;
                    anyhow::Ok(v)
                })
                .await;
                match res {
                    Ok(Ok(v)) => info!("reloaded policy bundle v{v} (file change)"),
                    Ok(Err(e)) => tracing::error!("bundle reload failed ({}): {e}", path.display()),
                    Err(e) => tracing::error!("bundle reload task panicked: {e}"),
                }
            }
        });
    }

    // SIGHUP → reload bundle + reopen event log (post-rotation).
    #[cfg(unix)]
    {
        let agent = Arc::clone(&agent);
        let path = PathBuf::from(&config_path);
        tokio::spawn(async move {
            let mut sig =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
                    .expect("signal handler");
            while sig.recv().await.is_some() {
                let a = Arc::clone(&agent);
                let p = path.clone();
                let res = tokio::task::spawn_blocking(move || {
                    let b = PolicyBundle::load(&p)?;
                    let v = b.version;
                    a.reload(b)?;
                    anyhow::Ok(v)
                })
                .await;
                match res {
                    Ok(Ok(v)) => info!("reloaded policy bundle v{v}"),
                    Ok(Err(e)) => tracing::error!("bundle reload failed ({}): {e}", path.display()),
                    Err(e) => tracing::error!("bundle reload task panicked: {e}"),
                }
            }
        });
    }

    // Periodic maintenance: expiry sweeps for bans/rate windows.
    {
        let agent = Arc::clone(&agent);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
            loop {
                tick.tick().await;
                agent.sweep();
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

    let mut srv = Server::new(AgentHandlerAdapter(agent));
    srv.agent_id = "corex-plat-policy/0.1".into();
    if let Some(c) = cert {
        srv.tls = Some(xngin_rs::tls::server_config(
            Path::new(&c),
            Path::new(key.as_deref().expect("--tls-key")),
            client_ca.as_deref().map(Path::new),
        )?);
    }
    info!("policy-agent listening on {listen}");
    srv.listen(&listen).await?;
    Ok(())
}

/// The SDK takes `Server::new(handler)` by value; we keep the agent in an
/// Arc so SIGHUP + sweep tasks share it. The handler handle is a thin
/// forwarder — Request/Verdict are per-stream anyway.
struct AgentHandlerAdapter(Arc<PolicyAgent>);

#[async_trait::async_trait]
impl xngin_rs::AgentHandler for AgentHandlerAdapter {
    fn on_connect(&self, ctl: &xngin_rs::server::ControlSender) {
        self.0.on_connect(ctl);
    }
    async fn early_verdict(&self, req: &xngin_rs::Request) -> Option<xngin_rs::Verdict> {
        self.0.early_verdict(req).await
    }
    async fn handle(&self, req: &xngin_rs::Request) -> xngin_rs::Verdict {
        AgentHandlerTrait::handle(&*self.0, req).await
    }
}

use xngin_rs::AgentHandler as AgentHandlerTrait;
