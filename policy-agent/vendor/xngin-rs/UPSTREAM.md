# xngin-rs upstream pin

Vendored from [`ne4u/nginx-xngin`](https://github.com/ne4u/nginx-xngin) `agents/rust`.

| Field | Value |
|---|---|
| Commit | `4a1f7090f0a558d029f4f5d3dcc55da3dac9a432` |
| Date | 2026-12-17 |
| Subject | Merge pull request #162 from ne4u/devin/ssl-fingerprint-parity-fixes |

## coreX local patch

Upstream's Rust SDK ships `control_frame` but not a live push channel.
coreX keeps a small local addition on top of this tree:

- `AgentHandler::on_connect(&ControlSender)` — fired after AGENT_HELLO is queued
- `ControlSender` — `send` / `ban_ip` / `ban_ja4` / `is_closed`

policy-agent uses these to replay and push engine bans. Do not drop them
when refreshing from upstream (Go's equivalent is `Server.PushControl`).

Refresh:

```sh
git clone https://github.com/ne4u/nginx-xngin /tmp/xngin
rsync -a --delete /tmp/xngin/agents/rust/ policy-agent/vendor/xngin-rs/
# then re-apply the ControlSender / on_connect patch (see git history)
```

Keep `XNGIN_REF` for the Angie module build on the same commit.
