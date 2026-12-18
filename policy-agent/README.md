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
vendor/xngin-rs  XNAP Rust SDK (vendored from ne4u/nginx-xngin agents/rust)
```

The image build `COPY`s `vendor/` as-is — it does not re-clone upstream.
`vendor/xngin-rs` carries a small coreX-local patch (`ControlSender` /
`on_connect` for ban pushes); see `vendor/xngin-rs/UPSTREAM.md` for the
pinned commit and how to refresh.

## Local dev

```sh
# vendor/xngin-rs is already committed; only refresh when bumping XNGIN_REF
cargo build
cargo run -- --listen unix:/tmp/policy.sock --config /dev/null
```

## Benchmarking

`src/bin/policy_bench.rs` measures the decision pipeline two ways:

```sh
# local — in-process PolicyAgent; times early_verdict+handle only.
#   Use for profiling/A-B of pipeline changes.
cargo run --release --bin policy_bench -- \
    local --config ../data/angie/policy-agent.json --scenario mixed

# wire — XNAP client against a live agent socket; includes
#   decode/socket/encode. Use for sustainable-throughput numbers.
cargo run --release --bin policy_bench -- \
    wire --addr unix:/run/xngin/policy.sock --conns 16 --inflight 64
```

Scenarios: `allow`, `post`, `sqli` (WAF deny under CRS), `response`,
`banned-ip` (local only), `mixed` (70/20/10 allow/post/sqli). Requests
rotate over a `--pool` of source IPs; `--var K=V` adds NOTIFY `vars`
entries (e.g. `--var waf_profile=default`). Output is verdicts/sec,
per-scenario latency percentiles, and the verdict-action mix (check
`deny` shows up where expected — e.g. `sqli` allows when no WAF profile
is loaded).

### Benchmarking with OWASP CRS

Drop a CRS release into `data/crs/<version>/` (the platform's CRS dir
layout — the backend downloads the "minimal" zip from
coreruleset/coreruleset releases), then give the bench bundle a
`waf_default_profile` whose directives mirror what the control plane
emits (note zentinel-modsec has no `@coraza.conf-recommended` /
`@owasp_crs` aliases — use real paths):

```json
"waf_profiles": {"default": {"directives":
  "SecAction \"id:900001,phase:1,nolog,pass,setvar:tx.paranoia_level=1\"\n\
   SecAction \"id:900002,phase:1,nolog,pass,setvar:tx.inbound_anomaly_score_threshold=5\"\n\
   SecAction \"id:900003,phase:1,nolog,pass,setvar:tx.outbound_anomaly_score_threshold=4\"\n\
   SecRequestBodyAccess On\nSecResponseBodyAccess On\n\
   Include \"/abs/path/data/crs/4.20.0/crs-setup.conf.example\"\n\
   Include \"/abs/path/data/crs/4.20.0/rules/*.conf\"\n\
   SecRuleEngine On"}}
```

A couple of stock CRS rules carry PCRE-only regexes (`{{.*?}}`) the
Rust engine rejects — they're logged as warnings and skipped; the rest
of the ruleset loads.

## Wire format

`policy-agent.json` schema lives in `src/config.rs` (`PolicyBundle`).
The backend writes it in the same apply pass as `angie.conf`; SIGHUP
reloads it atomically (in-flight requests finish on the old snapshot).
