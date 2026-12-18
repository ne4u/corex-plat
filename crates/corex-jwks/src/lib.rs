//! corex-jwks: JWKS fetching/caching plus asymmetric JWT verification.
//!
//! Shared by `mcp-gateway-rs` (OIDC resource-server auth) and `policy-agent`
//! (API Armor RS/PS/ES policies). Design rules, all enforced here so both
//! consumers get the same hardening:
//!
//! * JWKS fetches are SSRF-guarded, never follow redirects, are size-capped and
//!   bounded in time and in number of cached URLs.
//! * Key selection never falls back to "the first key": a token naming a `kid`
//!   must match it, and a token without `kid` is only accepted when the key set
//!   has exactly one key.
//! * The key type must match the algorithm family (RSA for RS*/PS*, EC for ES*,
//!   OKP for EdDSA); symmetric (`HS*`) and `none` tokens are never accepted on
//!   the JWKS path, which closes the classic public-key-as-HMAC-secret attack.
//! * Key rotation: an unknown `kid` triggers a cooldown-limited refresh, and a
//!   failed refresh keeps serving the last good key set for a bounded time.

mod cache;
mod jwk;
mod verify;

#[cfg(any(test, feature = "test-util"))]
pub mod testkeys;

pub use cache::{JwksCache, JwksConfig, JwksError, JwksStatus};
pub use jwk::{Jwk, JwkSet};
pub use verify::{verify, Alg, VerifyError, VerifyOpts};

/// Re-export so consumers can build a [`JwksCache`] with their own policy.
pub use corex_ssrf as ssrf;

#[cfg(test)]
mod tests;
