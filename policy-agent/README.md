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
src/main.rs      arg parsing, bundle load, SIGHUP reload, SIGTERM, maintenance loop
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

## What a request waits for

A decision is made from memory: one snapshot of the compiled bundle, the
agent's own tables, and the request itself. What only a later request, a
report or a log needs is handed to a thread or task of its own through a
queue with a limit. When that queue is full, its work is dropped and
traffic goes on:

| Work | Done by | Limit | Beyond it |
|---|---|---|---|
| Event log | writer thread | 16,384 events, 64 MiB | dropped, `events.dropped` |
| API discovery, with its PII scan | worker thread | 32,768 records, 64 MiB | `dropped` / `scans_skipped` in the discovery stats |
| API Armor profiling log | writer thread | 4,096 samples, 64 MiB | dropped, warned about once |
| Response taps (leak-watch, PII) | 1 to 8 scan threads, a quarter of the cores | 4,096 taps, 64 MiB | given up, `response_taps.skipped` |
| CrowdSec CTI scores | background lookups, one per address | 32 at a time | asked for by a later request |
| CSP reports and asset beacons for the API, where it cannot read the proxy's log (Swarm) | background calls | 200 a second; Valkey keeps the latest 2,000 | dropped, `shared_events.dropped` in `/debug/page_protect` |
| Counts for `waf`, `response_code` and WAF-profile limits, shared between agents | background calls | 1,024 at a time | counted by this agent only |

On SIGTERM the agent closes its listener and its connections, writes out the
events that are queued for the log, and exits with 0. It waits at most half a
second for requests in progress and one second for the log. The other queues
are not written out.

CrowdSec polls, reloads and the 30-second sweep build their result on the
side as well, and a governed response is released before its budget is
settled.

The events of a response have the same `unique_id` as those of its request. The
generated proxy config sends two variables for this:

- `xngin_var unique_id "$xngin_unique_id";` is empty when a request comes in and
  brings its ID back with the response, however late that is. So the agent
  forgets the ID once the verdict is on its way.
- `xngin_var proxy "$hostname";` tells apart the requests of proxies that share
  an agent, as each proxy counts its request ids from its own start. Proxies on
  one agent need different hostnames; containers have them unless the same
  `hostname` is set for all.

Both belong in every location that has an `xngin_var` of its own, as that
replaces those of the server. With a config that does not send `unique_id`, the
agent remembers the IDs of at least the last 524,288 allowed requests that have
had no response yet, which is 5 seconds at 100,000 requests a second; a response
that comes later gets an ID of its own. Logins and requests with an agent budget
are remembered apart, so that other traffic does not push them out. That also
helps when the proxy went on without the verdict, as after `xngin_timeout`, and
so has no ID to bring back: the response to any other such request may get an ID
of its own.

These do hold up the request that needs them:

- The WAF, also with `SecRuleEngine DetectionOnly`: its matches go into the
  access log with the verdict, and what it would have denied into the event
  log, as do those of virtual patches that only detect. `SecRuleEngine Off`
  costs nothing.
- Strict `basic` and `advanced` rate limits: one Valkey call each, for at most
  25ms, also when the connection has to be opened first. Without an answer by
  then the agent's own count decides, and at once while Valkey is away.
- With shared state: logins and business-logic records that this agent does
  not have, for 10ms each (20ms for a login that has to be put back), and in
  the first moments after a start also beacon trust and tripped limits.
- Verified bots, for at most 15ms (see [Bot management](#bot-management)).
- Challenges, agent governance and mask tokens, which need Valkey or a key
  server for their answer.
- The `tarpit` action, on purpose. At most 1,024 requests are held at a time,
  as each takes up a stream of its engine connection; the rest are denied at
  once. Nothing is held if XDP drops the client (see
  [xdp-guard](../xdp-guard/README.md#rate-limits)).

Code on this path must not take a lock that is held over I/O, and must not
touch a `DashMap` while it still holds a reference into the same map: that
deadlocks the thread, and soon the agent.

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

Scenarios: `allow`, `browser` (`allow` with the headers and TLS/HTTP2 fields
of a real browser: use this one for throughput), `post`, `sqli` (WAF deny
under CRS), `response`, `banned-ip` (local only), `mixed` (70/20/10
allow/post/sqli). Requests rotate over a `--pool` of source IPs, and each has
a request ID of its own, as behind an engine; `--var K=V` adds NOTIFY `vars`
entries (e.g. `--var waf_profile=default`). `--follow tap|held` also sends the
response of each allowed request. Output is verdicts/sec,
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
   SecResponseBodyMimeType text/plain text/html text/xml\n\
   Include \"/abs/path/data/crs/4.20.0/crs-setup.conf.example\"\n\
   Include \"/abs/path/data/crs/4.20.0/rules/*.conf\"\n\
   SecRuleEngine On"}}
```

A couple of stock CRS rules carry PCRE-only regexes (`{{.*?}}`) the
Rust engine rejects — they're logged as warnings and skipped; the rest
of the ruleset loads. A profile that does not compile at all is skipped
too, and its listeners answer 500. If it compiled before, the reload is
refused instead, and the running rules stay.

WAF verdicts follow the `crs_waf` sample: CRS v4 reports
`TX:blocking_inbound_anomaly_score` / `TX:blocking_outbound_anomaly_score`
(phase 5 is not run, so `TX:anomaly_score` stays 0), `RESPONSE_STATUS`
comes from the response NOTIFY, and the agent's own fail-closed 403s
(truncated head/body, undecodable response body) apply only when
`SecRuleEngine` is `On`. A response body phase 4 does not inspect is
not decoded. The control plane has it inspect `text/plain`, `text/html` and
`text/xml`; `SecResponseBodyMimeType application/json` in the custom rules of a
WAF rule adds a type.

The rules only say what they would deny. The profile's `action`, from the WAF
rule in the UI, decides what becomes of it:

| `action` | Request | Held response |
|---|---|---|
| `block`, none or unknown | denied | denied |
| `allow` | gets through, logged as `pass` | the same |
| `log` | as `allow`, and counts towards `waf` and profile rate limits | as `allow` |
| `redirect` | 302 to `redirect_url`; without one, denied | the same |
| `challenge` | challenge page; once solved, as `allow` | denied |

The access log shows what the WAF said of the request, and of the response only
if it refused that. The verdict on such a response names its vars `res_waf_*`,
as Angie keeps the first of two vars with the same name.

The profile's `status` (400 to 599) replaces the 403 of what a rule denies. A
rule that names another status keeps its own.

With `allow` and `log` the WAF stops nothing, also when it fails, is too busy or
did not see all of a request. Other checks still do: the agent denies a request
whose head or body was cut short, and the proxy refuses bodies over 1 MB unless
the WAF rule allows large bodies.

## Bot management

**Request NOTIFY.** `host` is nginx `$host` (the name the request was
routed by: lower-cased, no port, no trailing dot). The raw Host header
stays in `headers`. A request whose head was trimmed to fit the agent
frame cap (`headers-truncated`, from `xngin_head_uninspectable trim`)
is denied 403, same as a truncated body.

**Fingerprint bans.** A banned JA4 or JA4T gets a 403, with or without a
request body. The proxy also denies JA4 bans by itself, and with XDP enforcement
the kernel drops JA4T bans; without it, they need `ja4t_enabled`, as the agent
only knows the JA4T that the proxy sends. Page Protect reports, beacons and the
hasher get through a fingerprint ban, but not through an IP ban.

**Beacon script.** A request for Page Protect's beacon script gets a risk score,
bot fields and `req_fp` in the access log, but no rule, rate limit or WAF check
applies to it, and Angie serves the script if the agent does not answer within
50 ms (asked twice). Reports and beacons are not scored: what the log keeps of
their body fills the verdict's frame.

**Fingerprint fields.** `http.request.ja4h`, `http.request.ja4t`,
`http.request.h2fp` and `http.request.h3fp` read the xngin NOTIFY keys
`ja4h` / `ja4t` / `h2-fp` / `h3-fp`. Each has a feature toggle
(`ja4h_enabled`, `ja4t_enabled`, `h2fp_enabled`) that gates both the
listener `xngin_*_inspect` directive and the log field; turning one off
auto-disables rules that reference it.

These three are off until enabled (Global Options > Client identification,
or `JA4H_ENABLED` / `JA4T_ENABLED` / `H2FP_ENABLED`), because each adds
per-connection or per-request parsing on every listener. Seeded rules that
read a disabled capture, such as the UA/pseudo-header mismatch rules,
start disabled and turn on with it. `ja4_enabled` keeps its existing
default of on, and it now also emits `xngin_tls_inspect` on TLS listeners.

**Upgrading.** Earlier configs emitted no `xngin_*_inspect` directive, so
after upgrading only TLS listeners change: they start parsing the
ClientHello for JA4. Set `ja4_enabled` to false before applying if you
don't use JA4. Enable the other captures one at a time and watch proxy
CPU and latency when you do.

**Bot risk.** The baseline seed adds UA vs pseudo-header-order mismatch
rules per browser family, "Verified bot" (-60),
"Claimed bot failed verification" (+30) and a disabled "Known automation
JA4H" rule. They are ordinary risk rules — tune or disable them per ruleset.

| Family | HTTP/2 | HTTP/3 |
|---|---|---|
| Chrome, Edge | `m,a,s,p` | `m,a,s,p` |
| Firefox | `m,p,a,s` | `m,s,a,p` |
| Safari, iOS Chrome | `m,s,p,a` (Safari 17), `m,s,a,p` (18 and later) | not checked |
| curl, nghttp | `m,p,s,a`, `m,s,a,p` (current curl) | not checked |

**Invisible PoW.** A `challenge` security rule with `challenge_mode: "pow"`
ships `mode=pow` in its action params; the agent stores `"m":"pow"` in the
`cap:cid:<token>` context and the backend's `/_cap/challenge` page runs the
Cap solver without a widget. The solve sets the same `_cv` cookie as a
CAPTCHA, so later requests are exempt the same way.

**Verified bots** (`src/modules/verified_bots.rs`). The bundle's
`verified_bots` section lists enabled bots only. A request is a candidate
when its User-Agent matches a bot's `ua_patterns` (a single `RegexSet`), or
— for UA-less agents — when its `Signature-Agent` origin is on the bot's
allowlist. Candidates are verified in cost order:

1. IP feed — the client IP is in one of the bot's network lists. If a list
   has no addresses (its first download failed), or `lists_missing` says
   that the bundle leaves one out (its feed is off or not subscribed), an
   address that is in no list proves nothing by itself, see below.
2. rDNS — PTR under an allowed suffix, forward-confirmed (A/AAAA contains
   the client IP); 200ms lookup timeout, cached 1h positive / 5min
   negative per client IP and suffix set (editing a bot's suffixes drops
   trust cached under the old ones). A timeout or resolver error proves
   nothing, so it counts as unverified for only 30s before it is retried.
3. Web Bot Auth — only with `Signature` + `Signature-Input` headers;
   strict `web-bot-auth` verification against
   `{origin}/.well-known/http-message-signatures-directory`, fetched only
   for allowlisted origins through the `corex-ssrf` policy (no redirects,
   64 KiB cap, 1h cache, 5min negative cache). When a refresh fails the
   last good keys keep verifying for at most 24h after they were fetched.

DNS and key-directory lookups run as shared background cache fills. A
request waits on them for at most 15ms in total (xngin's default verdict
deadline is 50ms). If a lookup is still running at that point, the request
is unverified with `bot.verification_pending` set, and a later request
picks up the filled cache. A request waits for DNS like this for at most
one lookup timeout per client IP, so a client cannot stay pending by making
its own DNS slow.

A request also stays pending while an IP list of the bot is missing or
empty and nothing else verifies it: one proof is enough, so the missing list
could have been it. For a bot with rDNS suffixes, a clear answer from DNS
settles it without the list, since its operator names its crawlers there: a
client without such a name is a spoofed one. No answer (timeout, resolver
error) settles nothing, and neither does a signature that does not verify.
So until the list is loaded, anyone who claims to be a bot without rDNS
suffixes is pending, and for the other bots a client whose DNS does not
answer. Such a request is not verified, and gets nothing that a rule gives to
`bot.verified`, but it does not count as a spoofed one either.

Spoof rules should exclude pending requests, as the seeded "Claimed bot
failed verification" rule does:
`bot.matched and not bot.verified and not bot.verification_pending`.

Every failure path means "unverified", never an error, and verification
never allows on its own. Results surface as `bot.matched`, `bot.verified`,
`bot.verification_pending`, `bot.slug`, `bot.name`, `bot.category` and
`bot.verification_method` (`ip_feed` / `rdns` / `web_bot_auth`), and as
the `bot_verified` / `bot_slug` / `bot_method` access-log fields
(`bot_method` is `pending` while pending). Response-phase rules see the
same fields: the agent rebuilds the request from the response NOTIFY's
`req-headers` and reads the caches without waiting, and only when an
in-scope response rule references `bot.*`.

## Wire format

`policy-agent.json` schema lives in `src/config.rs` (`PolicyBundle`).
The backend writes it in the same apply pass as `angie.conf`; SIGHUP
reloads it atomically (in-flight requests finish on the old snapshot).

A bundle that fails to compile leaves the running one in place; its
hash is remembered so the mtime watcher and SIGHUP do not recompile
the same bad bytes. `/debug/stats` `reloads` reports `errors`,
`last_error`, `running_sha256` and `pending_bad_sha256`. Apply reads
them before it reloads Angie: after a refusal it fails with
`last_error` and puts the previous files back, because an agent that
starts on a refused bundle exits, or runs without rules if the file
cannot be parsed. Then only its log has the reason: the debug token is
part of the bundle, so the debug API answers 401 until one loads. The
agents of remote nodes (swarm mode) are not checked. To check a bundle
offline (CI, before a push):

```sh
policy-agent --check-config policy-agent.json   # exit 0 ok, 1 unreadable, 2 invalid
```

A verdict has to fit into one frame of 16,384 bytes. So a CSP report or an
asset beacon goes into the access log (`csp_report`, `asset_beacon`) with at
most its first 16,128 bytes. A longer one is still answered as usual, and a
beacon still earns trust, but what is cut is no longer valid JSON: the backend
skips it. The beacon script sends at most 16,000 characters, and the generated
proxy config refuses bodies over `PAGE_PROTECT_REPORT_BODY_MAX_BYTES` (16,384):
raising that does not get longer reports stored.

## Response leak-watch

`leak_watch` scans decoded response bodies (gzip, deflate, br, zstd) for
a phrase list (Aho-Corasick: stack traces, SQL errors, internal
hostnames) and for the API discovery detectors (`aws_key`, `jwt`,
`private_key`, …). Listeners in scope get an async tap
(`xngin_response async`) unless another consumer holds their responses.
Taps stream through an SDK body sink to a few scan threads, which decode as
frames arrive, stop the copy at the first hit, and log a `leak_watch` event.
When these threads cannot keep up, taps are given up and counted as
`skipped`; they never slow traffic down. Held
responses are scanned inline and can be denied (`action: deny`).
Events name the entry (`rule_id` `leak:phrase:N` / `leak:detector:CLASS`),
never the value, unless `context_bytes` > 0. The same sink feeds API
discovery's response PII scan, so compressed JSON is now sampled too.
Counters: `/debug/stats` `response_taps`.

The event log never blocks the decision path: a thread of its own formats
and writes the lines, in batches. A full queue drops the event and counts it
(`/debug/stats` `events.dropped`, `write_errors`).
