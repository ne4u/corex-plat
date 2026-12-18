# coreX threat intelligence

Everything in this directory ships inside the backend image and changes only
with coreX releases. Nothing here is enforced until an admin opts in.

- `lists/` holds curated lists that the threat-feed catalog serves through
  `builtin:<name>` sources (see `app/services/threat_feed_catalog.py`).
- `vpatch/` holds CVE virtual-patch packs (see below).

## Virtual-patch packs

A virtual patch is a small set of SecLang rules that blocks exploitation of a
specific CVE. Packs are injected into every WAF profile whose engine is not
`Off` (minus listeners an admin excluded), after the conditional exceptions and
before the CRS `Include`, so they fire before CRS anomaly scoring.

### Layout

```
vpatch/<pack-id>/
  pack.yaml    # manifest
  rules.conf   # SecLang rules
  tests.json   # requests replayed against the real engine
```

Test cases are JSON rather than YAML so the Rust test suite can read them
with `serde_json`, which the agent already depends on.

`<pack-id>` is lower-case kebab case (`^[a-z0-9][a-z0-9-]{2,63}$`) and must
equal the manifest `id`.

### Manifest (`pack.yaml`)

| Field | Notes |
| --- | --- |
| `id` | Same as the directory name. |
| `title` | Short human title. |
| `summary` | One or two sentences on what the rules detect. |
| `cves` | List of `CVE-YYYY-NNNN` ids. Every CVE needs at least one rule tagged with it. |
| `products` | Affected products and versions. |
| `severity` | `critical`, `high`, `medium` or `low`. |
| `published` | Disclosure date, `YYYY-MM-DD`. |
| `revision` | Positive integer. Bump it whenever `rules.conf` changes; the UI flags packs whose revision the admin hasn't seen. |
| `references` | Advisory / write-up URLs. |
| `rule_ids` | Every rule id defined in `rules.conf`, and nothing else. |
| `false_positive_notes` | When legitimate traffic could match. |

### Tests (`tests.json`)

A JSON list of objects with `name`, `expect` (`block` or `pass`), `method`
(default `GET`), `uri` (path plus query, exactly as sent on the wire), optional
`headers` (name to value) and optional `body`. Every pack needs at least one
`block` and one `pass` test; aim for a realistic exploit request and a
realistic legitimate request to the same product.

### Rule conventions

- Rule ids come from the reserved coreX range **9,800,000 to 9,849,999**. Each
  pack takes the next free block of ten ids (`9800000`, `9800010`, ...).
- Only `SecRule` directives. Chained rules are fine; the chain starter carries
  all metadata and the disruptive action.
- The chain starter must include `phase:1` or `phase:2`, `deny`, `status:403`,
  `log`, `msg:'...'`, `severity:CRITICAL`, `tag:'corex-vpatch'`, a
  `tag:'CVE-...'` for the CVE it covers, and `ver:'corex-vpatch/<revision>'`.
- Start transformation lists with `t:none`.
- Patterns run on the Rust `regex` engine in byte mode with ModSecurity's
  DOTALL/MULTILINE flags: no look-around and no back-references.
- Not allowed (they either need files/network or the engine parses them but
  never matches): `@rbl`, `@geoLookup`, `@gsbLookup`, `@inspectFile`,
  `@fuzzyHash`, `@pmFromFile`, `@ipMatchFromFile`, `@validateDTD`,
  `@validateSchema`, persistent collections (`initcol`, `setvar:ip.*` and
  friends), `ctl:` and `exec`.

### Detect mode

Admins can run a pack in detect mode. coreX then emits
`SecRuleUpdateActionById <id> "pass"` for each of the pack's rules, which
replaces `deny` with `pass` while keeping the rule's logging, so matches show
up in WAF logs and the 24-hour hit counts without blocking.

### Validating

- `backend/tests/services/test_vpatch.py` validates every manifest (id range,
  uniqueness, CVE format, rule ids, tags, tests).
- For a quick check from `backend/`:
  `python -c "from app.services import vpatch; print(len(vpatch.load_packs()))"`.
- `policy-agent/tests/vpatch_packs.rs` compiles each pack with the real engine
  and replays its tests in block and detect mode:

```
cd policy-agent && cargo test --locked --test vpatch_packs
```
