# xdp-guard — kernel-level host defense

`xdp-guard` is an **opt-in** sidecar that loads an XDP program on the host NIC
so floods from banned IPs, blocked CIDRs and bad TCP SYN fingerprints (JA4T)
are dropped *before* the packet reaches Angie. `policy-agent` keeps the
kernel maps in sync with its own state; you manage everything from
**System → Host Defense**.

```
policy-agent ──(CAP_BPF, writes)──▶ /sys/fs/bpf/corex-xdp/{ban_v4,ban_v6,cidr_*,ja4t,allow,config,ports}
xdp-guard    ──(loads, attaches, pins, owns the program lifecycle)
```

## Requirements

- Linux host kernel **>= 5.10** (BPF-capable), with bpffs mounted at
  `/sys/fs/bpf`. systemd does that at boot. Without it `policy-agent` cannot
  start once `XDP_BPFFS_HOST_DIR` is set.
- Docker Compose (Swarm: see `docker-swarm.xdp.yml`; host-network + `cap_add`
  support depends on your Docker version).
- **Not supported:** Docker Desktop / macOS / Windows.
- Direct peers only: the program sees the packet source address. If a CDN or
  load balancer sits in front (any Backend with *restore client IP* enabled),
  IP bans, also those of CrowdSec, are **not** mirrored (the backend turns
  `mirror_ip_bans` off and the UI shows a warning). JA4T and CIDR entries still
  apply.

## Enable

With the installer: `sudo ./corex-install.sh update --enable-xdp` (or `install` on
a new host). It checks the requirements and writes these settings. By hand:

```bash
# .env
COMPOSE_PROFILES=xdp
XDP_BPFFS_HOST_DIR=/sys/fs/bpf/corex-xdp
POLICY_AGENT_XDP_CAP=BPF

docker compose up -d xdp-guard policy-agent
```

`policy-agent` gets that one directory, read-only: it can change map entries but
not the pins. (`XDP_BPFFS_HOST_DIR=/sys/fs/bpf` from an older setup still works,
but shows the agent every BPF object on the host.)

Then open **System → Host Defense**, check the preflight list is green and
tick **Enable XDP host defense**. Everything starts in **monitor** mode: the
program counts what it *would* drop. Watch the *Packets by decision* table,
then switch the IP/CIDR and JA4T modes to **enforce**. The UI refuses to enter
enforce while preflight is not ready.

## What gets dropped

Decision order: allow → ban → CIDR → JA4T. Always passed: port 22, ports that
are not in the guarded list (default 80, 443), non-TCP/UDP, and (by default)
private ranges plus `XDP_GUARD_ALLOW_CIDRS` and the networks under *Never drop
these addresses* in **System → Host Defense**.

An IPv6 ban covers the /64 of the address, because one host owns a whole /64.
NAT64 addresses (`64:ff9b::/32`) are banned one by one.

If clients reach you through a NAT64 or SIIT translator with its **own** prefix
(RFC 6052, for example with 464XLAT), all of its IPv4 clients share one /64, and
a ban of one drops them all. Add that prefix to `XDP_GUARD_ALLOW_CIDRS`: the
kernel then passes them, and `policy-agent` still answers each banned client.

A TCP/UDP packet whose port cannot be read (a later IP fragment, a truncated
header, more than 6 IPv6 extension headers) is checked by source address alone:
from a banned source it is dropped **whatever its port**, from any other it
passes. Add addresses you manage the host from under *Never drop these
addresses*. `policy-agent` writes them, and they lapse some time after it is gone
for good; those in `XDP_GUARD_ALLOW_CIDRS` do not depend on it. An address taken
out of `XDP_GUARD_ALLOW_CIDRS` stays allowed for up to two minutes after the
restart.

| Source | Kernel map | Notes |
| --- | --- | --- |
| policy-agent IP bans, JA4T bans | `ban_*`, `ja4t` | TTL clamped to *Max entry TTL* |
| Rate-limit trips with a `block` or `tarpit` action | `ban_*` (edge-only) | Only src-IP keyed limits with a block duration; header-keyed trips are never mirrored. See [Rate limits](#rate-limits) |
| Network lists (CIDR) | `cidr_*` | Prefixes shorter than /8 (v4) or /16 (v6) are skipped |
| CrowdSec decisions of type `ban` | `cidr_*` | Only with *Drop addresses that CrowdSec bans*; see [CrowdSec](#crowdsec) |
| JA4T lists | `ja4t` | Monitor-flagged unless JA4T mode is *enforce* |

### Rate limits

With *Mirror rate-limit blocks* on, a client that a rate limit blocks for some
time is dropped here until that block ends:

- `block` still answers the requests that were on their way, with its status.
- `tarpit` (*Delay and block*) leaves the client to the kernel: no request is
  held for 5 seconds any more, and none is answered. Those that were on their way
  see their connection closed (status 444 in the request log); with HTTP/2 and
  HTTP/3, their stream is reset.

Limits can also count what the WAF and security rules stop. The block starts with
the request that is one too many: a client that sends nothing but attacks never
gets a request as far as the check of the limits. Requests that the WAF answers
with a challenge or a redirect count too, but the block then waits for the next
request that gets through: who can solve the challenge has to get to see it.

`tarpit` goes on to hold and answer requests where the kernel does not drop them:
while the IP / CIDR mode is not *enforce* or the maps are out of reach, on ports
that are not guarded, for addresses that are never dropped, for limits that count
by anything but the source IP, and for limits without a block duration.

`policy-agent` goes by the port that Angie listens on, the kernel by the one that
the client connects to. If the host publishes a listener under another number
(such as `8444:443`), guard both. With only the listener's port guarded, clients
over a `tarpit` limit get no answer there, but are not dropped either.

An agent that meets a client which another agent blocked with `tarpit` puts the
block into the kernel of its own node, too.

### CrowdSec

CrowdSec bans are off by default. Turn them on under **CrowdSec → Overview** or
**System → Host Defense**; both change the same setting. They follow the IP /
CIDR mode, and:

- They share the room of the Network lists (50,000 networks) and come after them.
  Those that your own CrowdSec found come before those of shared lists. What does
  not fit, or is too broad, is counted as `skipped_crowdsec` in `/debug/xdp`.
- A decision that is deleted in CrowdSec leaves the kernel with the next update,
  within about 10 seconds. One that runs out leaves within the next 30 seconds,
  also while CrowdSec cannot be reached.
- After a change of the LAPI address, key or kinds of decisions, none are dropped
  until the first update with the new settings has succeeded.
- Captcha and other decisions are never dropped. Use a security rule for them.
- A dropped address reaches no rule and no log, so *Allow* in a security rule does
  not help it. Put exceptions under *Never drop these addresses*.

Loopback, unspecified, multicast, link-local and broadcast addresses are never
mirrored. JA4T entries use the format `window_options_mss_wscale`
(e.g. `64240_2-4-8-1-3_1460_7`); a FoxIO scanner feed is in the threat-feed
catalog (`foxio_ja4t_scanners`).

## Configuration

Loader environment (`docker-compose.yml`): `XDP_GUARD_IFACES` (default: the
default-route NIC), `XDP_GUARD_MODE`, `XDP_GUARD_CIDR_MODE`,
`XDP_GUARD_JA4T_MODE`, `XDP_GUARD_PORTS`, `XDP_GUARD_ALLOW_CIDRS`,
`XDP_GUARD_ALLOW_PRIVATE`, `XDP_GUARD_ATTACH` (`auto|native|generic`),
`XDP_GUARD_SAMPLE_RATE`, `XDP_GUARD_MAX_BANS|CIDRS|JA4T`, `XDP_GUARD_LISTEN`
(`/healthz`, `/metrics`, `/status`). After the first start, `policy-agent`
owns the runtime config (mode, ports) from the settings page.

Agent environment: `POLICY_AGENT_XDP_PIN_DIR` (default `/sys/fs/bpf/corex-xdp`,
`off` disables), `POLICY_AGENT_XDP_STATUS_FILE`, `POLICY_AGENT_XDP_INSTANCE`
(default 1). Agents that share a host's maps need different instance numbers:
each removes only the entries it wrote. The HA compose file sets this. An entry
that both agents want belongs to the one that wants it for longer. If that agent
restarts, clears its bans or lifts the ban, the entry is missing until the other
agent's next reconcile (30 seconds by default).

## Failure behaviour

Everything fails **open**. If the sidecar is down, the maps are missing, or a
write fails, `policy-agent` only reports it (`GET /debug/xdp`, the UI card)
and L7 enforcement is unchanged. Turning the feature off stops the program from
dropping anything and removes every entry the agents mirrored; this is retried
until it succeeds, also after an agent restart. The loader's baseline allowlist
is left alone. Restarting `xdp-guard` is safe: the agent notices the new map
identity and does a full reconcile.

The program and its maps stay in the kernel when the containers stop. Entries
then run out: bans after their TTL, list entries after an hour at most.

The loader checks its interfaces every 5 seconds. It attaches again to one that
was deleted and re-created, and reports one from which the program was detached.
The container is *unhealthy* when no interface has the program. An interface
taken out of `XDP_GUARD_IFACES` is detached at the next start.

## Remove

Stopping the containers does not detach the program. To remove it from the host:

```bash
docker compose stop xdp-guard
docker compose run --rm xdp-guard detach --purge
```

With Podman, run this while the container is running:

```bash
podman exec xdp-guard xdp-guard detach --purge
```

On a bare host (`install.sh --target bare`), `uninstall` does it for you. To
remove only the program:

```bash
/opt/corex_manager/corex-host exec xdp-guard -- xdp-guard detach --purge
```

Without `--purge` the maps and their entries are kept. A reboot also removes
everything. Then take the settings out of `.env`, so that it is not started
again.

## Known limits

- JA4T is not applied to a SYN whose TCP header is split across fragments, or
  that has more than 6 IPv6 extension headers. Bans and CIDR lists are.
- In Swarm the agent sees the node's whole bpffs, read-only (see
  `docker-swarm.xdp.yml`).
- JA4T fingerprints collide across stacks: keep new entries in monitor first.
- Rate-limit ban mirroring is per node; only agent bans and JA4T entries are
  shared across an HA pair via Valkey. With `tarpit`, the other node follows with
  the next request of that client.
- Sampled-drop ring buffer draining only runs when `XDP_GUARD_SAMPLE_RATE > 0`.

## Tests

- `cargo test` in `crates/` and `xdp-guard/` (unit tests, JA4T golden vectors in
  `shared/ja4t-golden.json`).
- `scripts/xdp-guard-kernel-test.sh` runs the program under `BPF_PROG_TEST_RUN`
  (privileged Docker, any Linux >= 5.10).
- `scripts/xdp-guard-smoke.sh` loads, attaches and pins on `lo` end to end, and
  follows interfaces that come and go.
