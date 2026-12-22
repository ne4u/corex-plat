//! corex-identity: one agent identity and one governance policy for both
//! CoreX data planes.
//!
//! The MCP gateway (`mcp-gateway-rs`) and the HTTP policy agent
//! (`policy-agent`) both link this crate so an agent authenticated with a
//! PAT, an OIDC JWT, a CoreX-issued delegation token or a Web Bot Auth
//! signature resolves to the same [`Principal`], and the same scope,
//! delegation, approval and budget rules apply on both planes.
//!
//! IO-free logic (identity resolution, scope matching, delegation checks,
//! approval argument binding, budget periods) is plain Rust so it can be
//! covered by the shared fixtures in `tests/fixtures`. The few Valkey
//! operations (approval submit/consume, budget reserve/settle, WBA nonce
//! replay, revocation markers) are Lua scripts plus thin async helpers that
//! take any `redis::aio::ConnectionLike`, so each engine keeps its own
//! connection management.

pub mod approval;
pub mod assertion;
pub mod authn;
pub mod budget;
pub mod delegation;
pub mod gate;
pub mod governance;
pub mod principal;
pub mod record;
pub mod revocation;
pub mod scope;
pub mod util;
pub mod wba;

pub use governance::GovernanceConfig;
pub use principal::{Actor, Principal};
pub use record::IdentityRecord;

/// Key prefix shared by both engines for governance state in Valkey.
pub const GOV_PREFIX: &str = "cx:gov:";
