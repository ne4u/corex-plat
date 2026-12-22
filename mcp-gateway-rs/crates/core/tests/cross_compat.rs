//! Cross-compatibility test: the Rust AES-GCM envelope + HMAC signature must be
//! readable by the Python backend (`mcp_secrets.py`) and vice versa.
//!
//! Invokes Python as a subprocess so it is self-contained for CI, provided the
//! backend source tree is present (it is, in this repo).

use corex_core::crypto;
use std::process::Command;

const SECRET: &str = "cross-test-secret";
const REPO_ROOT: &str = env!("CARGO_MANIFEST_DIR");
// CARGO_MANIFEST_DIR is .../mcp-gateway-rs/crates/core ; backend is 3 levels up.
fn backend_root() -> String {
    let manifest = std::path::Path::new(REPO_ROOT);
    let core = manifest.parent().unwrap(); // crates/
    let rs = core.parent().unwrap(); // mcp-gateway-rs/
    let repo = rs.parent().unwrap(); // corex_manager/
    repo.join("backend").to_str().unwrap().to_string()
}

/// Minimal env for the backend `Settings` to construct (SECRET_KEY is required).
fn python_env() -> Vec<(&'static str, &'static str)> {
    vec![
        ("MCP_SECRETS_KEY", SECRET),
        ("SECRET_KEY", "test-secret-key-at-least-32-bytes-long-xx"),
        ("DATABASE_URL", "sqlite:///tmp/corex_cross_test.db"),
    ]
}

#[test]
fn python_decrypts_rust_envelope() {
    let pt = br#"{"servers":[],"version":1}"#;
    let ct = crypto::encrypt_bundle(SECRET, pt).unwrap();
    let tmp = std::env::temp_dir().join("corex_rust_envelope.bin");
    std::fs::write(&tmp, &ct).unwrap();

    let script = format!(
        r#"
import sys
sys.path.insert(0, {backend:?})
from app.services.mcp_secrets import decrypt_bundle_aesgcm
data = open({tmp:?}, "rb").read()
pt = decrypt_bundle_aesgcm(data)
assert pt == b'{{"servers":[],"version":1}}', pt
print("OK")
"#,
        backend = backend_root(),
        tmp = tmp.display()
    );

    let out = Command::new("python")
        .arg("-c")
        .arg(&script)
        .envs(python_env())
        .output()
        .expect("python not available");
    assert!(
        out.status.success(),
        "python decrypt failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn python_verifies_rust_signature() {
    let canonical = b"{\"a\":1,\"b\":2}";
    let sig = crypto::sign_bundle(SECRET, canonical);

    let script = format!(
        r#"
import sys
sys.path.insert(0, {backend:?})
from app.services.mcp_secrets import verify_bundle_sig_aesgcm
assert verify_bundle_sig_aesgcm(b'{{"a":1,"b":2}}', {sig:?})
print("OK")
"#,
        backend = backend_root(),
        sig = sig
    );

    let out = Command::new("python")
        .arg("-c")
        .arg(&script)
        .envs(python_env())
        .output()
        .expect("python not available");
    assert!(
        out.status.success(),
        "python verify failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The Python evaluator agrees with the shared governance expression fixture
/// that `corex-scan` and the policy agent also run (and still emits the ASTs
/// the policy agent evaluates).
#[test]
fn python_matches_governance_expression_fixture() {
    let repo = std::path::Path::new(&backend_root())
        .parent()
        .unwrap()
        .to_path_buf();
    let fixture = repo.join("crates/corex-identity/tests/fixtures/expr_governance.json");
    let script = format!(
        r#"
import json, sys
sys.path.insert(0, {repo:?})
from shared.expression_core import evaluate, parse_expression
doc = json.load(open({fixture:?}))
bad = []
for c in doc["cases"]:
    ast = parse_expression(c["expression"], bool_fields=set(doc["bool_fields"]))
    if ast != c["ast"] or evaluate(ast, dict(doc["contexts"][c["context"]])) is not c["expect"]:
        bad.append(c["name"])
assert not bad, bad
print("OK")
"#,
        repo = repo.display().to_string(),
        fixture = fixture.display().to_string(),
    );
    let out = Command::new("python")
        .arg("-c")
        .arg(&script)
        .output()
        .expect("python not available");
    assert!(
        out.status.success(),
        "python expression parity failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn rust_decrypts_python_envelope() {
    let pt = br#"{"servers":[],"version":1}"#;
    let tmp = std::env::temp_dir().join("corex_py_envelope.bin");

    let script = format!(
        r#"
import sys
sys.path.insert(0, {backend:?})
from app.services.mcp_secrets import encrypt_bundle_aesgcm
ct = encrypt_bundle_aesgcm(b'{{"servers":[],"version":1}}')
open({tmp:?}, "wb").write(ct)
print("OK")
"#,
        backend = backend_root(),
        tmp = tmp.display()
    );

    let out = Command::new("python")
        .arg("-c")
        .arg(&script)
        .envs(python_env())
        .output()
        .expect("python not available");
    assert!(
        out.status.success(),
        "python encrypt failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let ct = std::fs::read(&tmp).unwrap();
    let (decrypted, was_enc) = crypto::decrypt_bundle(Some(SECRET), &ct).unwrap();
    assert!(was_enc);
    assert_eq!(decrypted, pt);
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn rust_verifies_python_signature_with_serde_float_spellings() {
    // Python's json float spelling is intentionally different from serde_json
    // at exponent cutoffs/padding. The backend canonical serializer must still
    // sign the exact bytes that Rust reconstructs after parsing the plaintext.
    let tmp = std::env::temp_dir().join(format!("corex_py_float_sig_{}.bin", std::process::id()));
    let script = format!(
        r#"
import json
import sys
sys.path.insert(0, {backend:?})
from app.services.mcp_secrets import canonical_bundle_json, encrypt_bundle_aesgcm, sign_bundle_aesgcm
bundle = {{
    "version": 1,
    "probe": [
        0.0, -0.0, 1.0, 1e15, 1e16, 1e20, 1.2e20,
        1e-4, 1e-5, 1.234e-5, 1e-6, 2.9802322387695312e-08,
        5e-324, 5.444310685350916e14, 3.439070283483335e35,
        1.2345678901234567,
    ],
}}
bundle["_sig"] = sign_bundle_aesgcm(canonical_bundle_json(bundle))
plaintext = json.dumps(bundle, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
open({tmp:?}, "wb").write(encrypt_bundle_aesgcm(plaintext))
print("OK")
"#,
        backend = backend_root(),
        tmp = tmp.display()
    );
    let out = Command::new("python")
        .arg("-c")
        .arg(&script)
        .envs(python_env())
        .output()
        .expect("python not available");
    assert!(
        out.status.success(),
        "python float-signature bundle generation failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let loaded = corex_core::config::load_config_bundle(&tmp, Some(SECRET), Some(SECRET));
    assert!(
        loaded.is_ok(),
        "Rust rejected Python float canonical signature: {:?}",
        loaded.err()
    );
    let _ = std::fs::remove_file(&tmp);
}
