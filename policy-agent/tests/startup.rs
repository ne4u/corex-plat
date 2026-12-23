//! A bundle that is written while the agent starts must not get lost.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

struct Agent {
    dir: PathBuf,
    child: Child,
}

impl Agent {
    fn spawn(name: &str, make_bundle: impl FnOnce(&Path)) -> Self {
        let dir = std::env::temp_dir().join(format!("cxpa-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bundle = dir.join("bundle.json");
        make_bundle(&bundle);
        let child = Command::new(env!("CARGO_BIN_EXE_policy-agent"))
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
        Self { dir, child }
    }

    /// `written` replaces the bundle as soon as the agent has read the first
    /// one: it logs that before it compiles the rules. Both have the same
    /// mtime, as files can that are written right after each other.
    fn start(name: &str, first: Option<&str>, written: Option<&str>) -> Self {
        let mut agent = Self::spawn(name, |bundle| {
            if let Some(text) = first {
                std::fs::write(bundle, text).unwrap();
            }
        });
        let next = agent.dir.join("next");
        if let Some(text) = written {
            std::fs::write(&next, text).unwrap();
            if let Ok(first) = std::fs::metadata(agent.dir.join("bundle.json")) {
                let file = std::fs::File::options().write(true).open(&next).unwrap();
                file.set_modified(first.modified().unwrap()).unwrap();
            }
        }
        let mut log = BufReader::new(agent.child.stdout.take().unwrap()).lines();
        log.find(|line| line.as_ref().unwrap().contains("bundle"));
        if written.is_some() {
            std::fs::rename(&next, agent.dir.join("bundle.json")).unwrap();
        }
        // Keep reading, or the agent blocks when the pipe is full.
        std::thread::spawn(move || log.for_each(drop));
        agent
    }

    fn hup(&self) {
        self.signal("-HUP");
    }

    fn signal(&self, name: &str) {
        let pid = self.child.id().to_string();
        let sent = Command::new("kill").args([name, &pid]).status().unwrap();
        assert!(sent.success());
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
fn a_sighup_during_startup_does_not_stop_the_agent() {
    // The agent waits at the pipe until the bundle is written into it.
    let agent = Agent::spawn("hup", |bundle| {
        let made = Command::new("mkfifo").arg(bundle).status().unwrap();
        assert!(made.success());
    });
    let (bundle, next) = (agent.dir.join("bundle.json"), agent.dir.join("next"));
    let mut pipe = std::fs::File::options().write(true).open(&bundle).unwrap();
    std::fs::write(&next, V2).unwrap();
    std::fs::rename(&next, &bundle).unwrap();
    agent.hup();
    sleep(Duration::from_millis(200));
    let _ = pipe.write_all(V1.as_bytes()); // fails if the agent is gone
    drop(pipe);
    let reloads = agent.wait_for_version(2);
    assert_eq!(
        (&reloads["reloads"], &reloads["errors"]),
        (&1.into(), &0.into())
    );
}

#[test]
fn a_sigterm_does_not_wait_for_the_startup() {
    let mut agent = Agent::spawn("term-early", |bundle| {
        let made = Command::new("mkfifo").arg(bundle).status().unwrap();
        assert!(made.success());
    });
    // Opens once the agent reads, which then waits for a bundle.
    let bundle = agent.dir.join("bundle.json");
    let _pipe = std::fs::File::options().write(true).open(bundle).unwrap();
    agent.signal("-TERM");
    let end = Instant::now() + Duration::from_secs(2);
    let status = loop {
        if let Some(status) = agent.child.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < end, "still running");
        sleep(Duration::from_millis(10));
    };
    assert_eq!(status.code(), Some(0), "{status}");
}

#[test]
fn an_unchanged_bundle_is_not_compiled_again() {
    let agent = Agent::start("same", Some(V1), None);
    agent.wait_for_version(1);
    agent.hup();
    sleep(Duration::from_millis(2500)); // one round of the watcher
    let reloads = agent.wait_for_version(1);
    assert_eq!(
        (&reloads["reloads"], &reloads["errors"]),
        (&0.into(), &0.into())
    );
}
