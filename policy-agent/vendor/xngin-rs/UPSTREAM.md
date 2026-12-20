# xngin-rs upstream pin

Vendored from [`ne4u/nginx-xngin`](https://github.com/ne4u/nginx-xngin) `agents/rust`.

| Field | Value |
|---|---|
| Commit | `a9af594e52b27d9dfc871325b4a054ba6720ac63` |
| Date | 2026-12-19 |
| Subject | Merge pull request #182 from hsw/pr/test-flakes-events-deny-page |

## coreX local patch

Upstream's Rust SDK ships `control_frame` but not a live push channel.
coreX keeps a small local addition on top of this tree:

- `AgentHandler::on_connect(&ControlSender)` — fired after AGENT_HELLO is queued
- `ControlSender` — `send` / `ban_ip` / `ban_ja4` / `is_closed`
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
