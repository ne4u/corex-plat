//! A bundle that is written while the agent starts must not get lost.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

struct Agent {
    dir: PathBuf,
    child: Child,
}

impl Agent {
    /// `written` replaces the bundle as soon as the agent has read the first
    /// one: it logs that before it compiles the rules.
    fn start(name: &str, first: Option<&str>, written: Option<&str>) -> Self {
        let dir = std::env::temp_dir().join(format!("cxpa-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (bundle, next) = (dir.join("bundle.json"), dir.join("next"));
        if let Some(text) = first {
            std::fs::write(&bundle, text).unwrap();
        }
        if let Some(text) = written {
            std::fs::write(&next, text).unwrap();
        }
        let mut child = Command::new(env!("CARGO_BIN_EXE_policy-agent"))
            .arg("--listen")
            .arg(format!("unix:{}", dir.join("agent").display()))
            .arg("--config")
            .arg(&bundle)
            .arg("--no-events")
            .env(
                "POLICY_AGENT_DEBUG_LISTEN",
                format!("unix:{}", dir.join("debug").display()),
            )
            .env("RUST_LOG", "policy_agent=info")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut log = BufReader::new(child.stdout.take().unwrap()).lines();
        log.find(|line| line.as_ref().unwrap().contains("bundle"));
        if written.is_some() {
            std::fs::rename(&next, &bundle).unwrap();
        }
        // Keep reading, or the agent blocks when the pipe is full.
        std::thread::spawn(move || log.for_each(drop));
        Self { dir, child }
    }

    /// `bundle_version` and `reloads` of `/debug/stats`. `None` while the agent
    /// starts, and without a bundle: it has the token.
    fn stats(&self) -> Option<(i64, serde_json::Value)> {
        let mut conn = UnixStream::connect(self.dir.join("debug")).ok()?;
        conn.write_all(
            b"GET /debug/stats HTTP/1.1\r\nhost: a\r\nauthorization: Bearer t\r\nconnection: close\r\n\r\n",
        )
        .ok()?;
        let mut answer = String::new();
        conn.read_to_string(&mut answer).ok()?;
        let stats: serde_json::Value =
            serde_json::from_str(answer.split_once("\r\n\r\n")?.1).ok()?;
        Some((stats["bundle_version"].as_i64()?, stats["reloads"].clone()))
    }

    fn wait_for_version(&self, version: i64) -> serde_json::Value {
        let end = Instant::now() + Duration::from_secs(15);
        loop {
            match self.stats() {
                Some((v, reloads)) if v == version => return reloads,
                other => assert!(Instant::now() < end, "not v{version}: {other:?}"),
            }
            sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

const V1: &str = r#"{"version":1,"debug_api":{"token":"t"}}"#;
const V2: &str = r#"{"version":2,"debug_api":{"token":"t"}}"#;

#[test]
fn a_bundle_replaced_during_startup_is_loaded() {
    let reloads = Agent::start("replaced", Some(V1), Some(V2)).wait_for_version(2);
    assert_eq!(reloads["reloads"], 1);
}

#[test]
fn a_bundle_created_during_startup_is_loaded() {
    Agent::start("created", None, Some(V2)).wait_for_version(2);
}

#[test]
fn an_unchanged_bundle_is_not_compiled_again() {
    let agent = Agent::start("same", Some(V1), None);
    agent.wait_for_version(1);
    let pid = agent.child.id().to_string();
    let hup = Command::new("kill").args(["-HUP", &pid]).status().unwrap();
    assert!(hup.success());
    sleep(Duration::from_millis(2500)); // one round of the watcher
    let reloads = agent.wait_for_version(1);
    assert_eq!(
        (&reloads["reloads"], &reloads["errors"]),
        (&0.into(), &0.into())
    );
}
