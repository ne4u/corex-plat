//! Agent modules — one per decision concern, driven by the policy bundle.
//! Phase 2 fills these in dependency order; see docs/parity.md.
//!
//! Pipeline order per request (early_verdict handles fast denies):
//!   bans → api-armor(parse+deny) → security rules → rate limits → waf → risk → allow
//! (armor ran before rules in the old emit so rules read its fields)

pub mod armor;
pub mod bans;
pub mod captcha;
pub mod debug;
pub mod error_pages;
pub mod events;
pub mod geoip;
pub mod lists;
pub mod page_protect;
pub mod prober;
pub mod ratelimit;
pub mod risk;
pub mod rules;
pub mod transforms;
pub mod unique_id;
pub mod valkey;
pub mod waf;
