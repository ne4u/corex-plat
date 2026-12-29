# xngin-rs upstream pin

Vendored from [`ne4u/nginx-xngin`](https://github.com/ne4u/nginx-xngin) `agents/rust`.

| Field | Value |
|---|---|
| Commit | `9e6cd11d76b33d99219458b73eb241a9562cc373` |
| Date | 2026-12-28 |
| Subject | Merge pull request #217 from hsw/pr/sdk-reserved-types |

## coreX local patch

Upstream's Rust SDK ships `control_frame` but not a live push channel.
coreX keeps a small local addition on top of this tree:

- `AgentHandler::on_connect(&ControlSender)` — fired after AGENT_HELLO is queued
- `ControlSender` — `send` / `ban_ip` / `ban_ja4` / `peer_down` / `peer_up` / `is_closed`
- unix listen socket mode `0777` so Angie workers (UID 101) can connect
- a `ControlSender` holds the marshal queue weakly, so that a kept one does
  not keep the writer of an ended conn alive
- rustls configs built with the explicit aws-lc-rs provider (needed when
  the policy-agent dependency tree also pulls another rustls provider)

policy-agent uses these to replay and push engine bans. Do not drop them
when refreshing from upstream (Go's equivalent is `Server.PushControl`).

Changes for throughput:

- `src/text.rs` (with `text_tests.rs`): `Text`, `Map` and `Values` replace
  `String`, `HashMap` and `Vec<String>` in `Request`, `Verdict`, `Value` and
  the KV readers. All text of a NOTIFY shares one allocation, known names are
  constants, and a map of up to 48 names is scanned instead of hashed. Tests
  and examples are adapted to these types.
- `NotifyKvs` in `proto.rs` reads a NOTIFY for the server: it checks the whole
  payload first, as `parse_notify` does, then cuts it into `Text`s.
  `server.rs` boxes the `Request` it makes (`read_request`).
  Upstream does not have this decoder, so a merge does not touch it: a change
  to how `Reader` walks a KV list has to be made in `read_text` and `cut_kv`
  too. `text_tests.rs` compares the two decoders.
- `Verdict::encode` writes a verdict straight into the connection's batch
  (`Put`, `Count`, `put_*` in `proto.rs`), with no copy of its values. The
  bytes are the same as before.
- `Io::halves`: plain unix and TCP sockets are split without the lock of
  `tokio::io::split`, so that reads and writes do not wait for each other.

Refresh:

```sh
git clone https://github.com/ne4u/nginx-xngin /tmp/xngin
rsync -a --delete /tmp/xngin/agents/rust/ policy-agent/vendor/xngin-rs/
# then re-apply the coreX local patch (see git history)
```

Keep `XNGIN_REF` for the Angie module build on the same commit.
