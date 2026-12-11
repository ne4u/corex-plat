# policy-agent

coreX plat's unified XNAP decision agent. One process replaces:

- `coraza-spoa` (WAF — now `zentinel-modsec`, a pure-Rust SecLang engine running the stock OWASP CRS)
- corex_manager's `haproxy/req_fp` + `lua/ja4.lua` + `lua/risk_score.lua` (fingerprints arrive free in the NOTIFY)
- corex_manager's `haproxy/api-armor` crates (moved to `crates/` — retargeted from Lua-FFI to XNAP)
- `captcha_ctx.lua` (challenge verdicts + `_cv`/`cid` Valkey lookups)
- stick-table bans/rate windows (agent tables + `ban-ip`/`ban-ja4` CONTROL pushes)
- active upstream health checks (agent prober → managed config regen)

## Layout

```
src/main.rs      arg parsing, bundle load, SIGHUP reload, maintenance loop
src/agent.rs     AgentHandler pipeline: bans → rules → rate limits → armor → waf → risk
src/config.rs    PolicyBundle schema (written by backend services/policy_agent.py)
src/modules/     bans, lists, geoip, rules, ratelimit, waf, events
crates/          api-armor crates (Phase 2)
vendor/xngin-rs  XNAP Rust SDK (Dockerfile clones ne4u/nginx-xngin here)
```

## Local dev

```sh
git clone https://github.com/ne4u/nginx-xngin /tmp/xngin && \
  mkdir -p vendor && cp -r /tmp/xngin/agents/rust vendor/xngin-rs
cargo build
cargo run -- --listen unix:/tmp/policy.sock --config /dev/null
```

## Wire format

`policy-agent.json` schema lives in `src/config.rs` (`PolicyBundle`).
The backend writes it in the same apply pass as `angie.conf`; SIGHUP
reloads it atomically (in-flight requests finish on the old snapshot).
