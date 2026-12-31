# coreX Platform

![coreX Platform](corex.png)

**Website: [www.corex.app](https://www.corex.app)**

A full-featured control plane, data plane, and modern web GUI for Angie or
HAProxy — load balancing, TLS, WAF, caching, bot protection, and API security,
managed from one place.

The operator chooses the data-plane proxy at install (`install.sh --proxy angie|haproxy`).
The default is Angie. One install runs exactly one of those proxies. The coreX
Platform generates and hot-reloads that proxy's configuration from a friendly
UI/REST API, and orchestrates the surrounding data-plane services (Rust policy
agent for WAF/rate limiting/bans, Valkey, CAPTCHA) via Docker Compose.

## Features

### Load balancing & TLS
- **Listeners** with HTTP/2, QUIC, TLS, Proxy Protocol, and per-listener policies
- **Backends** with load-balancing algorithms (roundrobin, leastconn, source, uri, static-rr), sticky sessions, health checks, and server-side mTLS
- **Certificate management** — Let's Encrypt (HTTP-01 and DNS challenges for common providers), custom uploads, custom CA bundles, automatic renewal. DNS-01 reuses saved DNS accounts instead of retyping provider secrets.
- **DNS management** (off by default, switch it on under Global Options → Features) — saved provider accounts list zones and edit live records (A, AAAA, CNAME, MX, TXT, and other types the provider supports). Add domain opens a domain that already exists at the provider, including one the zone list did not return. Account secrets are encrypted with `DNS_SECRETS_KEY`, or with `SECRET_KEY` when that is unset. Rotating the key that encrypted them makes the accounts unreadable until the credentials are entered again.
- **Cipher suite baselines** (FIPS, FedRAMP, PCI, Modern, Custom)
- **Request and response headers** — set, add, or remove headers for all or some backends, with a condition builder. HSTS is part of the same list, with one entry for each policy, and is sent only over HTTPS

### Security
- **WAF** — OWASP CRS-compatible rule engine in the policy agent: rule management, exceptions, per-path/method/content-type rules, snapshots and restore
- **Security Lists** — named IP/CIDR, ASN, GeoIP country, and JA4 TLS-fingerprint lists with dynamic feed ingestion and auto-apply
- **Security Rules** — ordered, first-match-wins rules with a full expression language (allow/block/skip actions, custom error pages)
- **Pattern Lists** for regex matching
- **Rate limiting** — basic, advanced (with the expressions of security rules), response-code based, and triggered by WAF hits and security rule blocks, with tarpit/block durations (in the kernel with XDP Host Defense)
- **CAPTCHA challenges** — built-in Cap (native), Google reCAPTCHA, or Cloudflare Turnstile, with client binding, plus an invisible proof-of-work challenge mode
- **Verified bots** — search engines and AI crawlers verified by published IP ranges, forward-confirmed reverse DNS, or Web Bot Auth signatures, exposed as `bot.*` rule fields (each bot opt-in)
- **API Armor** — GraphQL protection, JSON schema validation, auth enforcement, and endpoint profiling
- **Business logic** — stops signed-in users from opening other users' records (BOLA/IDOR) by comparing IDs in the URL, form, JSON body or cookies with verified JWT claims or the name they logged in with, limits how many different records a user may open or be refused, with limits suggested from normal use, lets users open only records that a page has shown them, and requires steps such as a recent login before sensitive pages; finds pages that take an ID and have no rule yet; works for APIs and classic session-based web apps such as PHP (see the [guide](docs/business-logic.md))
- **Page Protect** — client-side security: CSP monitoring, script inventory, and code-change detection via a lightweight beacon
- **Fingerprinting** — JA4 TLS, JA4H HTTP, JA4T TCP, and HTTP/2 / HTTP/3 fingerprints plus HTTP request fingerprints, each with its own toggle

### Performance
- **Caching** — Angie `proxy_cache` zones per backend (shared-memory keys, optional disk storage) driven by ordered cacheability rules, with on-demand purge
- **Response compression** — Brotli and Zstandard via a native Rust module, and Gzip; Metrics shows the bytes that each saves
- **Image-to-WebP conversion** of JPEG, PNG and GIF on the fly, with transparency and animation, negotiated from the `Accept` header
- **Response transforms** — hide personal data (stars, or tokens that turn back into the value), replace or insert text, with a live preview

### Operations
- **Dashboards** — Angie metrics, WAF events, cache performance, with time-range selection
- **Live log viewer** with GeoIP enrichment and expandable request details
- **Audit log** of configuration changes with pending/applied tracking
- **Config lifecycle** — diff viewer, validate, apply, revert, and rollback to snapshots
- **GeoIP** — automatic MaxMind GeoLite2 downloads (bring your own license key)
- **Users & auth** — JWT sessions, TOTP two-factor, per-user preferences
- **Theming & i18n** — built-in and custom themes; English, Arabic, German, Spanish, and French translations
- **MCP** — a built-in MCP server for managing coreX with AI agents, plus an optional multi-tenant MCP gateway with team-based access control, DLP/guardrails, and skill versioning
- **Agent governance** — one agent identity (PAT, OIDC JWT, or Web Bot Auth) and one policy across both HTTP APIs and MCP tools: per-endpoint and per-tool scopes, delegation chains via RFC 8693 token exchange, human approval for destructive calls, token/cost budgets, and a unified audit trail linked by `traceparent` (see the [agent developer guide](docs/agent-governance.md))

## Quick Start (Docker Compose)

Requirements: a Linux Docker host with Docker and the Compose plugin.

Download the installer, inspect it, and then run it. The installer creates the
initial `.env` automatically, generates strong secrets, pulls the prebuilt
multi-arch container images published by CI for the exact commit (building
locally only when no prebuilt image exists), and starts the stack:

```bash
curl -fsSL https://raw.githubusercontent.com/ne4u/corex-plat/main/install.sh -o corex-install.sh
chmod +x corex-install.sh
sudo ./corex-install.sh install --target compose
```

To update an existing installation later, download the current installer again
and run:

```bash
sudo ./corex-install.sh update
```

The installer warns you if it differs from the one in the version it installs.
Each install and update also puts the matching installer at
`/opt/corex_manager/corex-install.sh`.

`upgrade` is an alias for `update`. If you omit the command entirely, the
installer detects whether `/opt/corex_manager` already contains an installation
and chooses install or update automatically:

```bash
sudo ./corex-install.sh
```

To remove an installation, run `uninstall` against the same installation root.
This is destructive: after confirmation it removes the deployment, named volumes,
`.env`, secrets, backups, certificates, persistent data, and the installation
root. Docker images and operating-system packages are left intact.

```bash
sudo ./corex-install.sh uninstall
```

The default installation root is `/opt/corex_manager`. See [deploy.md](deploy.md)
for Swarm installation, uninstall details, installer options, backups, and update behavior.

- Web UI: [https://localhost:3443](https://localhost:3443)
- API: [https://localhost:8000](https://localhost:8000)
- CAPTCHA: [http://localhost:3001](http://localhost:3001)
- Managed Angie: ports 80/443

Log in with username `admin`. If you did not provide `ADMIN_PASSWORD` before
the first install, the installer writes a generated password to the root-only
`/opt/corex_manager/initial-admin-password` file. Change it after first login
and remove that file.

### Without Docker

The installer also supports Podman, and Linux hosts without a container engine
(Ubuntu, Debian, Fedora, Oracle Linux, SUSE and Alpine):

```bash
sudo ./corex-install.sh install --target podman
sudo ./corex-install.sh install --target bare
```

See [Podman](deploy.md#podman-behavior) and [bare host](deploy.md#bare-host-behavior)
for what each one needs.

## Development Setup

Requirements: Python 3.15+ and Node.js 20+.

```bash
# 1. Backend
python3.15 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cd backend
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000

# 2. Frontend (separate terminal)
cd frontend
npm install
npm run dev
```

Open [http://localhost:5173](http://localhost:5173).

Run tests:

```bash
pytest backend/tests/          # backend
cd frontend && npm test        # frontend
```

## Architecture

| Service | Role |
|---------|------|
| `api` | FastAPI control plane: config generation, cert manager, metrics samplers, task queue |
| `angie` | Angie data plane (nginx fork): TLS, HTTP/2+3, GeoIP, compression, WebP, caching |
| `frontend` | React + Vite + TailwindCSS management GUI served by Angie |
| `policy-agent` | XNAP policy agent (Rust): security rules, WAF (OWASP CRS), rate limits, Page Protect |
| `valkey` | Cache, rate limiting, sessions, task queue |
| `postgres` | Primary database (SQLite also supported for development) |
| `cap` | Built-in CAPTCHA service (optional) |
| `mcp-server` / `mcp-gateway-rs` | AI agent integration (optional) |

## Project Structure

```
.
├── backend/app/        # FastAPI control plane
│   ├── api/            # routers and schemas
│   ├── core/           # config, database, valkey client
│   ├── db/             # Alembic migrations
│   ├── models/         # SQLAlchemy models
│   └── services/       # Angie config generation, policy bundle, certs, metrics, WAF, tasks
├── frontend/           # React management GUI
├── angie/              # Angie dataplane image (Dockerfile, entrypoint, receiver, keepalived)
├── policy-agent/       # XNAP policy agent (Rust — rules, WAF, rate limits, Page Protect)
├── mcp-server/         # MCP server for AI-driven management
├── mcp-gateway-rs/     # multi-tenant MCP gateway (Rust)
├── shared/             # code shared between backend and gateway
├── bare-host/          # runs the images as host services (install.sh --target bare)
├── deploy.py           # selective-rebuild deploy script (see deploy.md)
├── docker-compose.yml
├── docker-compose.podman.yml  # additions for Podman
└── k8s/                # Helm chart for Kubernetes deployment (see k8s/README.md)
```

## Deployment

**Docker Compose** (default): See [deploy.md](deploy.md) for deploying to a
remote Docker host with selective service rebuilds, and
[SECURITY.md](SECURITY.md) for the production hardening checklist.

**Kubernetes**: See [k8s/README.md](k8s/README.md) for deploying via the Helm
chart with in-cluster or external PostgreSQL/Valkey. The `deploy.py` script
supports `--target k8s-cluster` (local cluster) and `--target k8s-remote`
(remote cluster via SSH) with the same selective-rebuild change detection as
the Docker Compose flow.

## License

Licensed under the [Apache License 2.0 with the Commons Clause condition](LICENSE).
You may use, modify, and self-host coreX Manager freely, but you may not sell
it (including offering it as a paid hosted service) without a separate
license. Vendored third-party components retain their original licenses — see
[NOTICE](NOTICE).
