//! Outcome of the last config reload, for `/status`: a refused bundle leaves
//! the previous one running, which nothing else shows.

use std::sync::Arc;

use parking_lot::RwLock;
use sha2::{Digest, Sha256};

/// Same fields as `reloads` of the policy agent's `/debug/stats`.
#[derive(Clone, Default, serde::Serialize)]
pub struct ReloadStats {
    /// Hash of the bundle file in use; `None` if the gateway is unconfigured.
    pub running_sha256: Option<String>,
    /// Hash of a refused bundle file (empty if it was not readable), until the
    /// next accepted one.
    pub pending_bad_sha256: Option<String>,
    pub last_error: Option<String>,
    pub last_error_at: Option<u64>,
}

#[derive(Clone, Default)]
pub struct Reloads(Arc<RwLock<ReloadStats>>);

impl Reloads {
    pub fn accepted(&self, sha256: String) {
        let mut stats = self.0.write();
        stats.running_sha256 = Some(sha256);
        stats.pending_bad_sha256 = None;
    }

    /// Returns the error as it may be shown and logged.
    pub fn refused(&self, sha256: String, error: &str) -> String {
        let error = without_strings(error);
        let mut stats = self.0.write();
        stats.pending_bad_sha256 = Some(sha256);
        stats.last_error = Some(error.clone());
        stats.last_error_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .map(|d| d.as_secs());
        error
    }

    pub fn snapshot(&self) -> ReloadStats {
        self.0.read().clone()
    }
}

pub fn sha256(raw: &[u8]) -> String {
    Sha256::digest(raw)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// serde quotes a string that it found in the wrong place. The bundle holds
/// credentials, so leave such strings out, and limit the length.
fn without_strings(error: &str) -> String {
    const START: &str = "string \"";
    let mut out = String::new();
    let mut rest = error;
    while let Some(at) = rest.find(START) {
        let (before, quoted) = rest.split_at(at + START.len());
        out.push_str(before);
        out.push_str("…\"");
        let mut escaped = false;
        let end = quoted.find(|c| {
            let closing = c == '"' && !escaped;
            escaped = c == '\\' && !escaped;
            closing
        });
        rest = end.map_or("", |end| &quoted[end + 1..]);
    }
    out.push_str(rest);
    out.chars().take(1000).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::test_gateway_state;
    use crate::{modified_at, reload_config, watch_config};
    use std::time::{Duration, SystemTime};

    struct Bundle(String);

    impl Bundle {
        fn new(name: &str) -> Self {
            let file = format!("cx-reload-{name}-{}.json", std::process::id());
            Self(std::env::temp_dir().join(file).display().to_string())
        }

        fn write(&self, text: &str) -> String {
            std::fs::write(&self.0, text).unwrap();
            sha256(text.as_bytes())
        }
    }

    impl Drop for Bundle {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[tokio::test]
    async fn a_refused_bundle_is_reported_until_the_next_accepted_one() {
        let state = test_gateway_state();
        let bundle = Bundle::new("refused");
        let origins = |state: &crate::protocol::GatewayState| {
            state.config().map(|c| c.allowed_origins.clone())
        };

        let good = bundle.write(r#"{"allowed_origins":["https://one.example"]}"#);
        reload_config(&bundle.0, "", &state).await;
        let stats = state.reloads.snapshot();
        assert_eq!(stats.running_sha256.as_ref(), Some(&good));
        assert!(stats.pending_bad_sha256.is_none() && stats.last_error.is_none());

        // One bundle that does not parse, one that does not compile.
        for (text, reason) in [
            (
                r#"{"identities":[{"id":1,"team_id":1,"name":"a","subject":null,"kind":"pat"}]}"#,
                "invalid type: null, expected a string",
            ),
            (
                r#"{"policies":[{"id":1,"team_id":1,"name":"p1","priority":1,"expression":"((","action":"allow"}]}"#,
                "policy p1: invalid expression",
            ),
        ] {
            let bad = bundle.write(text);
            reload_config(&bundle.0, "", &state).await;
            let stats = state.reloads.snapshot();
            assert_eq!(stats.running_sha256.as_ref(), Some(&good));
            assert_eq!(stats.pending_bad_sha256, Some(bad));
            assert!(stats.last_error_at.is_some());
            let error = stats.last_error.unwrap();
            assert!(error.contains(reason), "{error}");
            assert_eq!(origins(&state), Some(vec!["https://one.example".into()]));
        }

        let fixed = bundle.write(r#"{"allowed_origins":["https://two.example"]}"#);
        reload_config(&bundle.0, "", &state).await;
        let stats = state.reloads.snapshot();
        assert_eq!(stats.running_sha256, Some(fixed));
        assert!(stats.pending_bad_sha256.is_none());
        assert_eq!(origins(&state), Some(vec!["https://two.example".into()]));
    }

    #[tokio::test(start_paused = true)]
    async fn a_file_that_changes_during_startup_is_loaded() {
        for at_startup in [Some("{}"), None] {
            let state = test_gateway_state();
            let bundle = Bundle::new("startup");
            if let Some(text) = at_startup {
                bundle.write(text);
                let file = std::fs::File::options().write(true).open(&bundle.0);
                file.unwrap()
                    .set_modified(SystemTime::now() - Duration::from_secs(60))
                    .unwrap();
            }
            let modified = modified_at(&bundle.0);
            let changed = bundle.write(r#"{"allowed_origins":["https://two.example"]}"#);

            let (path, shutdown) = (bundle.0.clone(), Default::default());
            let watcher = watch_config(path, "".into(), state.clone(), shutdown, modified);
            let watcher = tokio::spawn(watcher);
            tokio::time::sleep(Duration::from_secs(6)).await;
            assert_eq!(state.reloads.snapshot().running_sha256, Some(changed));

            // It is not loaded again as long as it stays the same.
            state.reloads.refused("mark".into(), "");
            tokio::time::sleep(Duration::from_secs(60)).await;
            let stats = state.reloads.snapshot();
            assert_eq!(stats.pending_bad_sha256.as_deref(), Some("mark"));
            watcher.abort();
        }
    }

    #[tokio::test]
    async fn an_unreadable_bundle_is_reported_without_a_hash() {
        let state = test_gateway_state();
        // A directory: there, but not readable as a file.
        reload_config(&std::env::temp_dir().display().to_string(), "", &state).await;
        let stats = state.reloads.snapshot();
        assert_eq!(stats.pending_bad_sha256.as_deref(), Some(""));
        assert!(stats.last_error.unwrap().contains("read config"));
    }

    #[tokio::test]
    async fn the_error_has_no_values_from_the_bundle() {
        let state = test_gateway_state();
        let bundle = Bundle::new("secret");
        bundle.write(r#"{"servers":"s3cret \" s3cret"}"#);
        reload_config(&bundle.0, "", &state).await;
        let error = state.reloads.snapshot().last_error.unwrap();
        assert!(!error.contains("s3cret"), "{error}");
        assert!(error.contains("expected a sequence"), "{error}");
    }

    #[test]
    fn strings_are_left_out() {
        for (error, shown) in [
            ("plain", "plain"),
            (
                r#"type: string "a", expected u32"#,
                r#"type: string "…", expected u32"#,
            ),
            (
                r#"string "a\\", x string "b\"c" y"#,
                r#"string "…", x string "…" y"#,
            ),
            (r#"string "never closed"#, r#"string "…""#),
        ] {
            assert_eq!(without_strings(error), shown);
        }
        assert_eq!(without_strings(&"é".repeat(2000)).chars().count(), 1000);
    }
}
