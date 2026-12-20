# xngin-rs upstream pin

Vendored from [`ne4u/nginx-xngin`](https://github.com/ne4u/nginx-xngin) `agents/rust`.

| Field | Value |
|---|---|
| Commit | `8a0a9e41f05fe0c2efed780ae930f8ab6ac487d7` |
| Date | 2026-12-20 |
| Subject | Merge pull request #185 from ne4u/akauffman/agent-peer-down-control |

## coreX local patch

Upstream's Rust SDK ships `control_frame` but not a live push channel.
coreX keeps a small local addition on top of this tree:

- `AgentHandler::on_connect(&ControlSender)` — fired after AGENT_HELLO is queued
- `ControlSender` — `send` / `ban_ip` / `ban_ja4` / `peer_down` / `peer_up` / `is_closed`
- unix listen socket mode `0777` so Angie workers (UID 101) can connect
- writer shutdown when the read loop ends, even if a `ControlSender` clone
  still holds the marshal queue
- rustls configs built with the explicit aws-lc-rs provider (needed when
  the policy-agent dependency tree also pulls another rustls provider)

policy-agent uses these to replay and push engine bans. Do not drop them
when refreshing from upstream (Go's equivalent is `Server.PushControl`).

Refresh:

```sh
git clone https://github.com/ne4u/nginx-xngin /tmp/xngin
rsync -a --delete /tmp/xngin/agents/rust/ policy-agent/vendor/xngin-rs/
# then re-apply the coreX local patch (see git history)
```

Keep `XNGIN_REF` for the Angie module build on the same commit.
