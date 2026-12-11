//! policy-agent — coreX plat's unified traffic-decision agent.
//!
//! The library root exists so tools (src/bin/policy_bench.rs) can drive
//! the pipeline in-process; the daemon entry point is src/main.rs.

pub mod agent;
pub mod config;
pub mod modules;
