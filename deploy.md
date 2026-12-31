# coreX Manager Deploy

`deploy.py` deploys the project to a remote Linux Docker host, Docker Swarm cluster, or Kubernetes cluster using `rsync`, `docker compose`, `docker stack`, and `helm`. It uses **selective rebuilds** — only rebuilding and redeploying services whose files changed since the last deploy.

For installing or updating directly on a Linux host, use the on-host
`install.sh` installer described below. Use `deploy.py` when deploying from a
workstation to a remote machine or when deploying to Kubernetes.

## On-host install/update script

`install.sh` is an idempotent Bash installer/updater for these targets:

| `--target` | What it uses |
|------------|--------------|
| `compose` (default) | Docker with the Compose plugin |
| `swarm` | Docker Swarm |
| [`podman`](#podman-behavior) | Podman as root, with the same Compose files |
| [`bare`](#bare-host-behavior) | No container engine: systemd or OpenRC services |

It tracks the `main` branch by default, resolves that branch to
an immutable commit, downloads the source archive for that commit, pulls the
prebuilt multi-arch container images that CI published for that exact commit
(or builds them locally when no prebuilt image exists), and starts the
selected target.

The curl command only downloads the script. Inspect it before running it; do
not pipe it directly into a shell:

```bash
curl -fsSL https://raw.githubusercontent.com/ne4u/corex-plat/main/install.sh -o corex-install.sh
chmod +x corex-install.sh
sudo ./corex-install.sh install --target compose
# HAProxy instead of Angie, for a new install only:
# sudo ./corex-install.sh install --target compose --proxy haproxy
```

To update later, preferably download the current installer again and run:

```bash
sudo ./corex-install.sh update
```

After downloading the source, and before changing anything, the installer
compares itself with the one in that source. If they differ, it warns that it may
be out of date, shows how to download the matching one, and continues. Each
install and update also puts the matching installer at
`/opt/corex_manager/corex-install.sh` (or the custom `--path`).

If no command is supplied, the script auto-detects `install` vs `update` from
the installation root. Installer state, a host-owned `.env`, a `current`
symlink, or an existing release tree all count as a previous installation; in
that case the script prints that it found an existing installation and runs an
update automatically. `upgrade` is accepted as an alias for `update`. When a
custom `--path` was used for the original installation, pass the same `--path`
again so the installer can find that state. `status` shows the saved commit,
target, release path, and basic service status:

```bash
sudo ./corex-install.sh status
```

`uninstall` removes the deployment and installation data after an explicit
confirmation; see [Uninstalling](#uninstalling) before running it.

### Initial `.env` creation

On a fresh install the installer creates `/opt/corex_manager/.env` (or the
equivalent path when `--path` is used) before any container starts. Operators
do not need to copy `.env.example` manually. The generated file is mode `0600`
and includes strong random values for empty security-sensitive settings such
as `SECRET_KEY`, `POSTGRES_PASSWORD`, `VALKEY_PASSWORD`,
`REMOTE_NODE_API_PASSWORD`, `CAP_ADMIN_KEY`, and the MCP secrets/tokens.

If `ADMIN_PASSWORD` was not supplied in the environment, the installer writes
a generated admin password to `<install-root>/initial-admin-password`, also
mode `0600`. Retrieve it after installation, change the password in the UI,
and remove the file:

```bash
sudo cat /opt/corex_manager/initial-admin-password
```

Existing `.env` files are never overwritten. Updates preserve existing values
and append newly introduced active keys from the new `.env.example` with their
example defaults. Existing secrets are not rotated automatically. In
particular, the installer never changes an existing `POSTGRES_PASSWORD`
because PostgreSQL ignores that variable after database initialization and a
mismatch would break the API connection.

### Installation layout

The installer uses immutable release directories and a `current` symlink:

```text
/opt/corex_manager/
  .env                         # persistent host-owned configuration
  data/                        # persistent runtime data
  backups/                     # pre-update backups
  releases/<timestamp>-<sha>/  # immutable source trees
  current -> releases/...      # active source tree
  .corex-install-state         # target/ref/commit/release state
  corex-install.sh             # canonical installer copy
```

Fresh installs write an absolute `DATA_DIR` such as
`/opt/corex_manager/data`, so runtime state does not move when the active
source release changes. Existing legacy installations that used a relative
`DATA_DIR=./data` are migrated in place by rewriting only that path to the
existing absolute data directory; data itself is not moved.

To keep the data somewhere else, such as a separate disk, pass `--data-dir` on
the first install:

```bash
sudo ./corex-install.sh install --target compose --data-dir /srv/corex-data
```

The path must be absolute and free of symlinks, and the directory must be empty
or not exist yet.
Use a directory only coreX uses, because `uninstall` deletes it (a mount point is
emptied and left in place). The path is
saved as `DATA_DIR` in `.env`, so later updates use it without the flag. On an
existing installation `--data-dir` is an error and nothing is changed. If a
first install fails after `.env` was created, rerun it without the flag.

A local disk is the safest place for the data, because it holds a live database.
A folder on NFS works if:

- the export lets root on this host act as root (`no_root_squash`, or "Squash no
  users" on a NAS) and writes synchronously (`sync`);
- new folders stay readable for other users, so the folder has no inherited ACL
  that removes this;
- the share is mounted before Docker, Podman or the coreX services start, or coreX
  comes up with an empty database on the local disk;
- only one coreX installation uses the folder.

The installer checks root access and folder permissions before it changes
anything. A fresh install stops if they do not work; an update only warns.

### XDP host defense

`--enable-xdp` turns on the optional [XDP sidecar](xdp-guard/README.md), on a new
or an existing installation (not with Swarm):

```bash
sudo ./corex-install.sh install --target compose --enable-xdp
sudo ./corex-install.sh update --enable-xdp
```

The host needs Linux 5.10 or newer with bpffs mounted at `/sys/fs/bpf`. Docker
Desktop, rootless Docker, and Swarm are refused, before anything is changed. The
settings are saved in `.env`, so later updates keep XDP on without the flag. Then
open **System → Host Defense** to tick **Enable XDP host defense** and, once the
counters look right, to switch from monitor to enforce.

With Docker and Podman, `uninstall` does not detach the program from the network
card. Follow [Remove](xdp-guard/README.md#remove) first, or reboot the host
afterwards. With `--target bare`, `uninstall` detaches it.

### Missing operating-system prerequisites

Before downloading or deploying, the installer checks for required commands
such as `curl`, `tar`, `sed`, `awk`, `gzip` when backups are needed, and what the
target needs: `docker` and its Compose plugin, `podman` and Docker Compose, or
`python3`. If anything is missing, it
detects the operating system from `/etc/os-release` (or macOS) and prints the
package-manager command to install the missing prerequisites, for example:

```text
Detected OS: Ubuntu 24.04 LTS (ubuntu)
Install missing OS packages with:
  sudo apt-get update
  sudo apt-get install -y curl gawk docker.io docker-compose-v2
```

Supported package-manager families include apt, dnf/yum, apk, pacman, zypper,
and Homebrew. The installer prints the commands but does not install packages
or modify OS configuration itself. Docker package names and repository
availability vary by distribution; for production Linux hosts, prefer Docker
CE with the official Compose plugin when the distribution packages are old or
unavailable.

### Docker Compose behavior

For `--target compose` the installer:

1. checks whether CI published prebuilt images for the resolved commit
   (`ghcr.io/ne4u/corex-*` at the commit's 12-character short SHA, multi-arch
   amd64+arm64),
2. validates the compose configuration,
3. when prebuilt images exist: pulls all images (prebuilt coreX images plus
   external `postgres`, `valkey`, `vector`, `cap`,
   and `busybox`) and skips the local build entirely,
4. when no prebuilt image exists for the commit (for example a pull request
   or feature-branch `--ref`): falls back to pulling external images and
   building the API, angie, policy-agent, frontend, MCP gateway, and MCP
   server images locally with `--pull`,
5. runs `docker compose up -d --remove-orphans`, and
6. waits for `https://127.0.0.1:8000/api/v1/health` and checks for unexpectedly
   exited services.

Because the compose services carry both `image:` and `build:` in
`docker-compose.yml`, locally built images are tagged with the same
registry-style names the prebuilt path uses, so both paths deploy uniformly.
Override `COREX_IMAGE_REGISTRY` when mirroring the prebuilt images into your
own registry.

When `HA_ENABLED=true` in `.env`, the installer automatically uses both
`docker-compose.yml` and `docker-compose.ha.yml`.

### Podman behavior

```bash
sudo ./corex-install.sh install --target podman
```

This target needs:

- Podman 4 or newer, running as root. Rootless Podman lacks the ports below 1024
  and the network capabilities.
- systemd. Podman runs its health checks with systemd timers.
- Docker Compose 2 or newer, as `docker-compose` or as a Docker CLI plugin. Docker
  itself is not needed. `podman-compose` does not support all of our files. If your
  distribution has no package for it, install `docker-compose-plugin` from Docker's
  repository, or put the
  [released program](https://github.com/docker/compose/releases) at
  `/usr/local/bin/docker-compose`.

The steps are the same as for Docker Compose, with `docker-compose.podman.yml`
added. Images that CI has not published are built with `podman build`. The
installer also:

- turns on `podman.socket`. Compose uses it, and so does the API, to reload Angie
  and to restart services.
- installs `corex-podman.service`, which starts the containers when the host boots
  and stops them when it shuts down.

To run Compose by hand, for example to see the logs:

```bash
cd /opt/corex_manager/current
sudo env DOCKER_HOST=unix:///run/podman/podman.sock \
  docker-compose -f docker-compose.yml -f docker-compose.podman.yml logs -f api
```

`HA_ENABLED=true` is not supported.

### Bare host behavior

```bash
sudo ./corex-install.sh install --target bare
```

This target runs coreX without a container engine. The installer downloads the
images that CI published, unpacks each into its own directory below
`/opt/corex_manager/images`, and installs a service for each: `corex-api`,
`corex-angie`, `corex-postgres`, and so on. Each service has its own file system
and sees only its own processes, but shares the network with the host.

It needs root, Python 3.6 or newer, and systemd or OpenRC. It was tested on:

| System | Versions |
|--------|----------|
| Ubuntu | 24.04, 26.04 |
| Debian | 12, 13 |
| Fedora | 45 |
| Oracle Linux | 9, 10 |
| openSUSE | Leap 16.0, Tumbleweed |
| Alpine (OpenRC) | 3.25 |

Other systems get a warning, not an error.

Know before you install:

- It cannot build images, so it needs a commit from `main` for which CI has
  published them.
- The ports of all services must be free on the host. The installer checks this
  before it changes anything. Reachable from the network, as with Compose, are 80,
  443, 3000, 3001, 3443, 8000 and 8089. A firewall on the host still blocks them:
  with firewalld or ufw, the installer prints the commands for 80, 443 and 3443.
  Open the others only to networks you trust. PostgreSQL, Valkey and the other internal
  services listen on loopback only.
- Your listeners cannot use the ports of coreX. The UI refuses them.
- The services are less isolated than containers. See
  [SECURITY.md](SECURITY.md#bare-host-installations).
- `HA_ENABLED=true` is not supported.

Manage the services with `corex-host`, or with `systemctl` and `rc-service`:

```bash
sudo /opt/corex_manager/corex-host status
sudo /opt/corex_manager/corex-host logs -f api
sudo /opt/corex_manager/corex-host restart angie
sudo /opt/corex_manager/corex-host exec postgres -- psql -U haproxy haproxy_manager
```

After a change in `.env`, run `sudo /opt/corex_manager/corex-host up`. It restarts
only the services that the change affects. Logs are in `/var/log/corex`.

Settings for this target only:

| Setting | Where | Meaning |
|---------|-------|---------|
| `ANGIE_EXTRA_CAPS` | `.env` | More capabilities for Angie, for example `NET_ADMIN,PERFMON,BPF` for QUIC connection steering. `NET_ADMIN` covers the network of the whole host. |
| `COREX_REGISTRY_USER`, `COREX_REGISTRY_PASSWORD` | environment of the installer | Login for a private `COREX_IMAGE_REGISTRY` |
| `COREX_DOCKERHUB_MIRROR` | environment of the installer | Registry host to use in place of Docker Hub |

### Docker Swarm behavior

For `--target swarm`, run the installer on a Swarm manager. Swarm must already
be initialized. When prebuilt images exist for the resolved commit, the
installer deploys the registry-hosted images directly — no local build at
all — and passes the matching `SWARM_*_IMAGE` values to
`docker stack deploy`. Because every Swarm node can pull from GHCR, this
works on multi-node Swarms without any additional registry:

```bash
sudo ./corex-install.sh install --target swarm --stack-name corex
```

When no prebuilt image exists for the commit, the installer builds
commit-tagged images locally instead. Local images only exist on the node
that built them, so a multi-node Swarm then requires a registry workers can
pull from:

```bash
sudo ./corex-install.sh install \
  --target swarm \
  --registry registry.example.com \
  --stack-name corex
```

Passing `--registry` always builds and pushes to your own registry (for
example when mirroring is policy), even when prebuilt images are available.
The installer refuses local-only images on multi-node Swarms unless
`--allow-local-multi-node` is explicitly supplied. Registry credentials must
already be available through `docker login`.

### Updates, backups, and rollback cautions

Every update creates a new release directory. If the build or pull fails
before deployment, the previous `current` release remains active. Re-running
the same update is safe. Prebuilt images are pinned to the exact commit SHA,
so base-image security updates flow in through new commits on `main` (CI
republishes on every push). When running a local build — the fallback path or
`--build-local` — external images are pulled and local images built with
`--pull` so mutable base-image security updates are picked up. Use
`--no-cache` for a slower, more thorough rebuild of OS packages in image
layers.

Before an update, the installer copies `.env` and installer state to
`backups/<timestamp>/`. When a local PostgreSQL container is present it also
attempts a gzipped logical `pg_dump`. If the dump fails, the update aborts;
use `--skip-backup` only when you have another current backup. Full `data/`
backup remains an operator responsibility.

Database migrations are forward-only. Retained release directories make source
inspection and manual recovery easier, but they do not provide automatic
rollback after a database migration has run. Restore the database backup as
well if you need to return to an earlier version.

After a successful update, the installer removes unused coreX service images
from earlier versions (`corex-plat-*` tags other than the one just deployed).
Images a container still uses are kept, and so are third-party images such as
PostgreSQL and Valkey. A first install does not remove images. On Swarm, only
the manager node is cleaned; remove leftover images on workers yourself. The
bare target already deletes unpacked images that the current release does not
use.

### Uninstalling

`uninstall` is destructive and irreversible. It removes the deployment, its
services or containers, named volumes, `.env`, generated secrets, backups, certificates, persistent
data, release trees, installer state, and the installation root. Take a backup
first if any database content, certificates, or configuration must be preserved:

```bash
sudo ./corex-install.sh uninstall
```

The command prompts for the exact word `uninstall` before removing anything.
For automation, `--yes` bypasses that prompt:

```bash
sudo ./corex-install.sh uninstall --yes
```

When a custom `--path` was used for installation, pass the same `--path` to
uninstall. The command uses the saved target and Swarm stack name when
available. It runs entirely from local state and release files; it does not
resolve a Git ref, download a source archive, or probe prebuilt image manifests.
If no installation is detected at the selected path, it exits as a no-op and
never deletes an unrecognized directory.

For Compose installations, uninstall runs `docker compose down -v --remove-orphans`
using the active release (including `docker-compose.ha.yml`
when HA is enabled). This removes Compose containers, networks, and named
volumes. For Swarm installations, it runs `docker stack rm`, waits for
stack-labeled resources to disappear, and removes local Docker volumes labeled
with the stack namespace. For Podman, uninstall also removes
`corex-podman.service`; `podman.socket` stays on. For a bare host, it stops and
removes the services, their logs, and the unpacked images.

After this cleanup succeeds, uninstall deletes the configured `DATA_DIR` when
it is outside the installation root, then deletes the installation root itself.
The configured paths are shown before confirmation. Safety checks reject empty,
root, newline-containing, and well-known system paths. Symlinked installation
roots and data directories are refused rather than partially removed. Service,
container or volume removal failures abort the uninstall before host files are
deleted.

Docker and Podman images and operating-system packages are not removed. Images may be
shared with other containers or installations, and OS packages are host-level
dependencies. Remove them manually if desired.

Multi-node Swarm caveat: Docker volumes and host-path data are local to each
Swarm node. Running uninstall on a manager removes the stack and cleans the
local node's volumes and installation root, but it cannot delete files or
volumes from remote worker nodes; clean those nodes separately if tasks were
scheduled there.

### Installer options

| Option | Description | Default |
|--------|-------------|---------|
| `--target compose\|swarm\|podman\|bare` | Deployment target. An installation cannot change to or from `podman` or `bare` | `compose` for new installs; saved target for updates |
| `--proxy angie\|haproxy` | Data-plane proxy for a new install. An existing install keeps the engine already in `.env` | `angie` |
| `--path DIR` | Installation root | `/opt/corex_manager` |
| `--data-dir DIR` | Persistent data directory (absolute path); fresh installs only | `<install-root>/data` |
| `--enable-xdp` | Turn on the XDP sidecar (not with Swarm; Linux 5.10+ with bpffs) | disabled |
| `--ref REF` | Branch, tag, or commit to install | `main` |
| `--stack-name NAME` | Swarm stack name | `corex` |
| `--registry REGISTRY` | Registry prefix for Swarm images; forces build + push to your registry | prebuilt GHCR images |
| `--image-tag TAG` | Override the image tag | 12-char short commit SHA |
| `--keep-releases N` | Prior release trees to retain | `5` |
| `--build-local` | Always build images locally, even when prebuilt images exist (not with `bare`) | disabled |
| `--skip-build` | Redeploy staged source without rebuilding | disabled |
| `--no-cache` | Disable Docker build cache | disabled |
| `--skip-backup` | Skip pre-update backup | disabled |
| `--skip-health-check` | Do not wait for API health | disabled |
| `--no-deploy` | Stage files/env only; primarily for tests | disabled |
| `--yes` | Skip the uninstall confirmation prompt | disabled |

`COREX_REF` and `COREX_INSTALL_DIR` can be used instead of `--ref` and
`--path`. `COREX_COMMIT` and `COREX_ARCHIVE_URL` are advanced testing or
air-gapped overrides and are not needed for normal installations.
`COREX_IMAGE_REGISTRY` overrides the prebuilt image registry namespace
(default `ghcr.io/ne4u`) for mirrored or air-gapped environments.

### CI image publishing

`.github/workflows/publish-images.yml` builds all five coreX service images
for `linux/amd64` and `linux/arm64` on every push to `main` and pushes them to
GHCR with two tags: the commit's 12-character short SHA (immutable — this is
what the installer pins) and the moving `main` tag. Images carry SLSA build
provenance attestations. A retention job prunes SHA-tagged versions beyond
the newest 20 per package; `main` is never pruned.

The packages are auto-created on first push and inherit the public
visibility of the repository (verified 2026-12-08: anonymous
`docker manifest inspect` works with no manual step). If a package ever ends
up private — for example after a visibility change or a manual push — open
its settings page on GitHub and flip it back to public, or installers will
silently use the local-build fallback.

## Dependency update automation

The repository uses self-hosted Renovate (`.github/workflows/renovate.yml` and
`renovate.json`) to open dependency update pull requests. Coverage includes
Python requirements, npm, Cargo, Dockerfiles, Docker Compose/Swarm image
references, Helm image references, GitHub Actions, and repository-specific
pins such as acme.sh and Cap widget CDN versions.
Updates are grouped by ecosystem, delayed by a minimum release age, and never
auto-merged.

Updates Renovate classifies as breaking (major bumps, and `0.x` minor bumps in
ecosystems such as Cargo) are held in the Dependency Dashboard issue until a
maintainer approves them there, and their PRs carry a note explaining the
classification. This classification is only a review heuristic — it is not
proof of breakage. The authoritative project-specific breakage signal is CI.

CI in `.github/workflows/ci.yml` runs backend/frontend/Rust tests and checks,
installer structural tests, compose validation, and Docker image builds. On
Renovate PRs, main pushes, and manual runs it additionally runs a **Compose
runtime smoke test** (`compose-smoke` job, orchestrated by
`scripts/ci_compose_smoke.py`): the full stack is built as single-arch
`linux/amd64` images, started in isolation with throwaway CI-only secrets, and
verified end to end — service startup and healthchecks, API/frontend/Angie
`/status/` stats/policy-agent debug/MCP endpoints, authenticated system and WAF
health, a real generated-config apply (migrations, `angie -t` validation,
SIGHUP reload, policy-agent bundle + Vector config generation), and live
traffic proxied through Angie. All of these are aggregated into
the single `CI complete` check, which is the only status branch protection
needs to
require before dependency PRs are merged.

Known smoke-test coverage limits: GeoIP database loading requires a MaxMind
license key and is not exercised; CAPTCHA widget CDN URLs are not fetched;
`mcp-gateway-rs` starts unconfigured (`configured=false` is expected).

For CI to start automatically on Renovate-created PRs, create a PAT or GitHub
App token with contents and pull-request write access and store it as the
`RENOVATE_TOKEN` Actions secret. The workflow falls back to `GITHUB_TOKEN`,
but PR checks then require manual approval. Also enable "Allow GitHub Actions
to create and approve pull requests" in the repository or organization Actions
settings. The workflow runs weekly and can also be started manually with
`workflow_dispatch`.

## Deployment Targets

| Target | Description |
|--------|-------------|
| `docker` (default) | rsync + `docker compose build/up` on a remote host |
| `swarm` | rsync + build images + `docker stack deploy` on a Swarm cluster |
| `k8s-remote` | rsync + build images on remote + load into k8s + `helm upgrade` on remote |
| `k8s-cluster` | build images locally + load into local cluster + `helm upgrade` locally |

All targets share the same selective-rebuild change detection via the deploy manifest.

## What it does

1. **Collects credentials** for the remote host.
2. **Creates the remote path** if it does not exist.
3. **Detects Docker access** on the remote host (direct, passwordless `sudo`, or `sudo` with a password).
4. **Computes local file hashes** (SHA-256) for all project files.
5. **Downloads the deploy manifest** (`.deploy-manifest.json`) from the remote host to compare against local hashes.
6. **Detects changed files** by comparing local hashes against the manifest.
7. **Maps changed files to services** using a hardcoded service→path mapping (see below).
8. **Rsyncs the project** to the remote path, excluding local artifacts (see below).
9. **Ensures `.env` exists** on the remote by copying from `.env.example` if missing.
10. **Builds and/or restarts only the affected services** (see behavior below).
11. **Uploads the updated manifest** to the remote for the next deploy's change detection.

## Selective rebuild behavior

The script only rebuilds/restarts services whose files changed. The mapping is:

| Service | Rebuild (image) when these change | Restart only when these change |
|---------|----------------------------------|-------------------------------|
| `api` | `backend/Dockerfile`, `requirements.txt`, `backend/entrypoint.sh` | `backend/app/` (bind-mounted at runtime) |
| `angie` | `angie/` (Dockerfile, entrypoint, receiver, keepalived) | — |
| `policy-agent` | `policy-agent/` (Dockerfile, Rust src, vendored xngin-rs) | — |
| `frontend` | `frontend/` (Dockerfile, src, angie.conf, entrypoint) | — |
| `valkey`, `vector` | — (prebuilt images, no project files) | — |

### Special cases

- **`docker-compose.yml` or `.env` changes** → full redeploy (all services, `docker compose up -d --remove-orphans`).
- **`backend/app/` changes** → `docker compose restart api` only (~5s). No image rebuild needed because `backend/app/` is bind-mounted into the container.
- **No changes** → `docker compose up -d --remove-orphans` (ensures all containers are running, no rebuilds).
- **No manifest** (first deploy or manifest deleted) → full deploy (rebuild all buildable services).

### Build cache

The script uses Docker's layer cache (no `--no-cache`). Unchanged layers (e.g., `pip install`, `npm ci`, `cargo build`) are reused, making incremental builds fast. Use `--force-rebuild` to force a rebuild when needed.

## Deploy manifest

A `.deploy-manifest.json` file is stored on the remote host after each successful deploy. It contains SHA-256 hashes of all synced files and the deploy timestamp. On the next deploy, local hashes are compared against the manifest to detect changes.

If the manifest is missing (first deploy, manual cleanup), the script falls back to a full deploy.

## Rsync excludes

The following are excluded from rsync:
- `.git`, `.env`, `.venv`, `node_modules`
- `frontend/dist`
- Test files (`__tests__`, `*.test.*`, `*.spec.*`, `backend/tests`, `frontend/vitest.config.ts`, etc.)
- `data/`, `certs/` (runtime-managed)
- `.deploy-manifest.json` (managed by the deploy script)
- Dev-only files (`AGENTS.md`, `deploy.py`, `deploy.md`, `TODO.md`, `docs/`, `.devin/`)

## Requirements

**Local:**
- `python3`
- `ssh`
- `rsync`
- `sshpass`

**Remote:**
- Docker with the Compose plugin
- User can run `docker` directly, with passwordless `sudo`, or with `sudo` that accepts a password

## Usage

```bash
# Interactive deploy (prompts for host, user, passwords)
python3 deploy.py

# Non-interactive with flags
python3 deploy.py --host 1.2.3.4 --user admin --remote-path /opt/corex_manager -y

# Preview what would be rebuilt/restarted (no changes made)
python3 deploy.py --dry-run

# Force rebuild of a specific service (ignoring change detection)
python3 deploy.py --force-rebuild corex

# Force rebuild of all buildable services
python3 deploy.py --force-rebuild all

# Force rebuild multiple services
python3 deploy.py --force-rebuild corex --force-rebuild frontend
```

## Options

| Option | Description | Default |
|--------|-------------|---------|
| `--host` | Remote host IP or hostname | Prompt |
| `--user` | Remote SSH user | Prompt |
| `--password` | SSH password | Prompt |
| `--sudo-password` | Sudo password (defaults to SSH password) | Prompt (defaults to SSH password) |
| `--remote-path` | Directory on the remote host to deploy into | `/opt/corex_manager` |
| `--yes`, `-y` | Skip confirmation prompts | `False` |
| `--dry-run` | Show what would be rebuilt/restarted without making changes | `False` |
| `--force-rebuild` | Force rebuild of a service (e.g., `--force-rebuild corex`). Use `all` for all buildable services. Can be specified multiple times. | — |

## Docker Swarm deployment

The `--target swarm` mode deploys via `docker stack deploy` using the `docker-swarm.yml` stack file. This is the recommended HA deployment for Docker environments — Swarm's ingress routing mesh provides VIP load balancing and automatic failover without keepalived.

### Prerequisites

1. Docker Swarm must be initialized on the remote host:
   ```bash
   docker swarm init  # on the manager node
   docker swarm join --token <token> <manager-ip>:2377  # on worker nodes
   ```
2. Images must be available on all Swarm nodes. Either:
   - Use a container registry (`--registry registry.example.com`), or
   - Manually `docker save`/`docker load` images on each node

### Swarm deploy (single-node Swarm)

```bash
python3 deploy.py --target swarm \
  --host 1.2.3.4 --user admin
```

### Swarm deploy with HA (multi-node Swarm + registry)

```bash
# Set HA_ENABLED=true in .env first, then:
python3 deploy.py --target swarm \
  --host 1.2.3.4 --user admin \
  --stack-name corex \
  --registry registry.example.com \
  --image-tag v1.0
```

### Swarm HA behavior

When `HA_ENABLED=true` + `SWARM_MODE=true`:
- **Angie**: 2 replicas, Swarm ingress mesh provides the VIP (no keepalived)
- **Policy-agent**: 2 replicas behind one service address, reached over TCP XNAP `policy-agent:9000`
- **Valkey**: primary + replica + 3 Sentinels for quorum failover
- **Policy state**: strict rate-limit counters, post-trip bans, and Page-Protect trust/cxid state replicate through Valkey when HA is enabled or multiple policy-agent replicas are configured; `local` rate rules remain per-agent, and `POLICY_STATE_SHARED=never` restores the legacy memory-only behavior
- **Config sync**: the API pushes `angie.conf` + the policy bundle to every
  replica's receiver API (`tasks.angie` resolves to all of them)
- **File sync**: see below
- **No keepalived**: Swarm's routing mesh handles failover

#### Files on the other nodes

In Swarm mode and with the Compose HA override, the API also sends each node
what the config and the bundle refer to: WAF rule sets, custom rules, security
lists, the GeoIP databases and the Page Protect script. This happens on every
Apply and, for nodes that were down or files that change without an Apply,
within about 30 seconds from a background job. A node that uses the same data
folder as the API is left alone. An Apply that a node could not take says so in
its result, and the API log names the node and the reason.

- All nodes need the Angie image from the same release as the API. An older one
  cannot receive files, or refuses a config that needs a module it does not have
  and keeps the one before.
- Set `REMOTE_NODE_API_USER` and `REMOTE_NODE_API_PASSWORD`. Without them the
  receiver on port 9100 accepts a config from anyone who can reach it.
  `install.sh` generates them on a fresh install, and on a Swarm update when the
  password is empty, and `deploy.py` generates a missing password for Swarm. With
  a user but no password, the receiver refuses all requests, and an Apply says
  so. `docker-swarm.yml` sets the user `admin` by default, so set the password
  before you update a stack with `docker stack deploy` alone. Hosts that were
  installed separately need the same values.
- Certificates and keys are not sent. Nodes on different hosts need the
  certificate folder on shared storage.
- The GeoIP databases must be directly in the data folder, as they are by
  default; from a subfolder they are not sent.
- A node refuses a file that would leave less than 256 MB free on its disk.
- The security events of a node with its own data folder stay in its own
  `policy-agent.log`; the dashboard does not show them. The agent rotates that
  log at 100 MB and keeps one older file.

#### Shared policy-state semantics

Shared Valkey state is emitted only when HA is enabled or the configured
policy-agent replica count is greater than one. A single-agent deployment
keeps the legacy memory-only tables even if Sentinel is enabled for other
services. Set `POLICY_STATE_SHARED=never` to force the rollback behavior.

Rate rules have two independent controls:

- `strict` uses one atomic Valkey counter in HA mode and falls back to a
  local counter during a Valkey outage, or when Valkey does not answer
  within 25 ms; `local` intentionally remains per-agent for maximum
  throughput. Post-trip bans replicate in HA mode for both settings.
- `sliding` preserves the exact trailing-window event-count semantics;
  `gcra` stores one timestamp-like value per key for better cardinality
  and memory behavior, but is a leaky-bucket-style approximation rather
  than an exact trailing-window count. Both algorithms are honored for
  `strict` and `local` rules — in memory-only deployments and during
  outage fallback the local limiter applies the same algorithm with
  per-agent scope. Switching an active rule's algorithm starts a fresh
  counter because the two state representations are incompatible.

Bans and Page-Protect trusted IPs remain local-memory lookups on the
request path. Valkey plus pub/sub/reconciliation replicates them between
agents; cxids use atomic central one-time consumption when Valkey is
available. During an outage, already replicated bans/trust remain enforced
and cxid validation falls back to the generating agent's local table. New
ban/trust writes are held in a bounded agent outbox and retried with their
remaining TTL when Valkey recovers.

Trusted-IP expiry is a sliding inactivity window: every trusted request
refreshes the local deadline, and the central record is renewed at most
once per minute (or half the TTL, whichever is smaller) per active IP so
the shared deadline keeps tracking the latest cluster-wide activity
without a Valkey write per request. Hydration never shortens a newer
local deadline; in the worst case a replica that missed the traffic can
expire trust up to one coalesce window earlier than the full TTL.

The agent debug API requires a bearer token. The control plane generates
`policy_agent_debug_token` into the bundle on first boot (override with
the `POLICY_AGENT_DEBUG_TOKEN` environment variable) and attaches it to
every control-plane call; seeding or clearing trust/bans/rate state
replicates cluster-wide in HA mode, so the endpoints are no longer
unauthenticated. Configuration preview and diff surfaces mask the token
and the Valkey/Sentinel credentials embedded in the bundle.

Operational caveats:

- Valkey replication is asynchronous. Sentinel failover can lose recently
  acknowledged ban/trust/counter writes; the design is availability-oriented,
  not zero-loss strong consistency.
- Strict rules are evaluated sequentially and each strict decision can cost
  one Valkey round trip. Page-Protect cxid generation also performs one
  write-before-response in shared mode so a beacon can validly echo the
  cxid on another agent. Use `local` for coarse high-volume counters or
  `gcra` where leaky-bucket-style semantics are acceptable.
- Strict response-code and WAF limits cost no round trip. Their events are
  counted in the background, and agents tell each other when a limit is
  reached, so a few more requests can pass before all agents apply it.
  Agents from before December 2026 do not send these notices, so do not
  leave them running next to newer ones.
- Keep Valkey memory sized for strict sliding windows and use `noeviction`
  for the policy-state dataset. Evicted counters or bans cannot be enforced.
  `VALKEY_MAXMEMORY` (default `1gb`) caps the data. At the cap Valkey refuses
  writes; the dashboard and the API log warn from 80%. Before an upgrade from
  a version without the cap, check used memory on System → Diagnostics →
  Valkey and set a higher value if it is close to 1 GB.
- Valkey writes an append-only file and flushes it every second, so a crash
  loses about one second of changes. The first start after an upgrade copies
  the existing snapshot (`dump.rdb`) into it. If you go back to an older
  version and later upgrade again, remove `data/valkey/appendonlydir` while
  Valkey is stopped; otherwise it starts from the older append-only file.
- Clearing agent bans clears local and central state, but already-pushed
  xngin CONTROL fast-path bans cannot be retracted because the engine
  protocol exposes ban operations but no unban operation; they age out at
  their pushed TTL. New ban-ip pushes also send `cache-drop` for the
  client's `$binary_remote_addr` so a cached allow cannot outlive the ban.
- The API, the policy agents, the MCP gateway and Cap all ask Sentinel for the
  primary. The gateway and Cap read this from the environment
  (`VALKEY_SENTINEL_*`), not from System → High Availability. If `CAP_VALKEY_URL` points to a
  separate Valkey, set `CAP_VALKEY_SENTINELS=` (empty), or Cap switches to the
  HA one.
- One API worker at a time runs migrations and background jobs. It holds a
  PostgreSQL advisory lock for this; Valkey is not involved. Another worker
  takes over about 20 seconds after the leader is lost. If a pooler such as
  PgBouncer sits in front of PostgreSQL, it must use session mode.
- The single-host Compose HA override uses one Sentinel/quorum 1 for local
  bring-up. Production Sentinel deployments should use three independent
  Sentinel instances and quorum 2.

#### Number of replicas

With `HA_ENABLED=true`, `install.sh` takes `SWARM_ANGIE_REPLICAS` (2),
`SWARM_AGENT_REPLICAS` (2), `SWARM_VALKEY_REPLICA_REPLICAS` (1) and
`SWARM_SENTINEL_REPLICAS` (3) from its environment, or else from `.env`. Without
HA there is one Angie and one policy agent, whatever `.env` says.

#### Data folders on other nodes

Swarm does not create a missing folder for a service. `install.sh` and `deploy.py`
create them on the manager. On every other node, create `angie`, `certs` and
`valkey-replica` below the same `DATA_DIR` yourself. Without them, Swarm rejects
tasks there with "bind source path does not exist" and may go back to the settings
from before the update; `install.sh` then names the service. Create the folders and
run the update again.

Do not create `postgresql` and `valkey` there: PostgreSQL and the Valkey primary
could then start on that node with an empty folder instead of your data.

#### Visitor addresses in Swarm

Swarm's routing mesh replaces the address of every visitor with an internal one,
like `10.0.0.2`. IP rules, bans, GeoIP and rate limits per address then see all
visitors as one, so a ban or a limit that one of them trips applies to everybody.
As in Kubernetes (see below), every visitor is also believed about
`X-Forwarded-Proto` and the PROXY protocol. There are two ways around this:

- A load balancer in front that sends the address in a header. Turn on **Restore
  Client IP** for the backend, and let nobody but the load balancer reach the nodes:
  anyone else could send any address in that header.
- Ports in host mode. Then each node only takes traffic for its own Angie, so run
  at most one per node and put a load balancer or DNS in front of several nodes:

  ```bash
  docker service update --update-order stop-first \
    --publish-rm 80 --publish-rm 443 \
    --publish-add mode=host,published=80,target=80 \
    --publish-add mode=host,published=443,target=443 \
    corex_angie
  ```

  An update of coreX puts the ports of `docker-swarm.yml` back, so repeat this
  after each one.

### Swarm-specific options

| Option | Description | Default |
|--------|-------------|---------|
| `--target swarm` | Use Docker Swarm deploy flow | — |
| `--stack-name` | Swarm stack name | `corex` |
| `--registry` | Container registry URL for multi-node image distribution | — |
| `--image-tag` | Docker image tag for rebuilt images | `latest` |

### Managing the Swarm stack

```bash
docker stack services corex       # list services
docker stack ps corex             # list tasks
docker service logs corex_api     # view logs
docker stack rm corex             # remove the stack
```

## Kubernetes deployment

The `--target k8s-cluster` and `--target k8s-remote` modes deploy via the Helm chart in `k8s/charts/corex-manager/`. See `k8s/README.md` for full architecture details.

### k8s-cluster (local cluster — kind/minikube/docker-desktop)

```bash
# Build images, load into local cluster, helm upgrade
python3 deploy.py --target k8s-cluster \
  --release-name corex \
  --namespace corex \
  --values-file my-values.yaml
```

### k8s-remote (remote cluster via SSH)

```bash
# rsync to remote, build on remote, load into remote cluster, helm upgrade on remote
python3 deploy.py --target k8s-remote \
  --host 1.2.3.4 --user admin \
  --release-name corex \
  --namespace corex \
  --values-file my-values.yaml
```

### Kubernetes-specific options

| Option | Description | Default |
|--------|-------------|---------|
| `--target` | Deployment target: `docker`, `swarm`, `k8s-remote`, `k8s-cluster` | `docker` |
| `--release-name` | Helm release name | `corex` |
| `--namespace` | Kubernetes namespace | `corex` |
| `--values-file` | Path to Helm values.yaml override | — |
| `--image-tag` | Docker image tag for rebuilt images | `latest` |

### Visitor addresses in Kubernetes

By default, Kubernetes replaces the address of a visitor with that of a node. Bans,
rate limits and logs then see only nodes. Every visitor is also believed about
`X-Forwarded-Proto` and the PROXY protocol, because coreX believes private networks
as long as there are no lists under **Restore Client IP — Trusted Proxy/CDN Sources**.
This in your values file keeps the addresses:

```yaml
corexService:
  externalTrafficPolicy: Local
```

If your load balancer is a proxy itself, put only its addresses on such a list.

## Access after deploy

After a successful deployment the services are available at:

- **Frontend:** `http://<host>:3000`
- **API:** `http://<host>:8000`
- **Angie:** `http://<host>:80` / `https://<host>:443`
- **Angie status page and metrics:** `http://127.0.0.1:8404/status/` and `/prometheus`,
  on the host itself. `ANGIE_STATS_BIND=0.0.0.0` in `.env` lets other machines in. Set
  `ANGIE_STATS_USER` and `ANGIE_STATS_PASS` then, and Apply once. Swarm does not publish
  the port.
- **Captcha:** `http://<host>:3001`

## MCP Gateway + coreX Manager MCP Server

The stack includes an optional MCP gateway (policy/DLP/guardrails proxy) and the coreX Manager MCP server (exposes the control plane as MCP tools).

`MCP_SECRETS_KEY`, `MCP_ADMIN_TOKEN`, `COREX_MCP_TOKEN`, and `MCP_SERVICE_TOKEN`
are required by `docker-compose.yml` and `docker-swarm.yml` even while the
gateway is disabled: `mcp-gateway-rs` always runs, and an empty admin token
makes its `/status` endpoint reject the control plane with HTTP 403.
`install.sh` and `deploy.py` generate any missing values. If you upgrade by
running `docker compose up` by hand and compose stops with
`MCP_ADMIN_TOKEN is required`, generate each missing value with
`python -c "import secrets; print(secrets.token_urlsafe(32))"`, add it to `.env`,
and re-run `docker compose up -d --remove-orphans`. Keep that option: the proxy
service used to be called `angie`, and its old container would keep ports 80
and 443.

### Enabling

1. Set in `.env`:
   ```
   MCP_GATEWAY_ENABLED=true
   MCP_SECRETS_KEY=<python -c "import secrets; print(secrets.token_urlsafe(32))">
   MCP_ADMIN_TOKEN=<python -c "import secrets; print(secrets.token_urlsafe(32))">
   MCP_SELF_REGISTER=true
   COREX_MCP_TOKEN=<python -c "import secrets; print(secrets.token_urlsafe(32))">
   MCP_SERVICE_TOKEN=<python -c "import secrets; print(secrets.token_urlsafe(32))">
   ```
2. Rebuild: `python scripts/deploy.py --force-rebuild mcp-gateway-rs,mcp-server`
3. The backend auto-registers the mcp-server into the gateway on startup.

### Gateway hardening knobs

The secure defaults require no additional configuration. Optional controls
available through `.env` include:

- `MCP_SSRF_BLOCK_PRIVATE=true` — also block RFC1918/ULA upstreams. The
  default allows private upstreams because many MCP servers are internal, but
  loopback, link-local/cloud-metadata, multicast, reserved, and IPv4-in-IPv6
  transition addresses are always blocked unless a concrete IP is explicitly
  present in `MCP_UPSTREAM_ALLOWLIST`.
- `MCP_UPSTREAM_ALLOWLIST=host.example,10.0.0.1` — administrator exceptions
  for otherwise blocked upstream destinations. Prefer concrete IPs; hostname
  exceptions still receive connect-time IP filtering.
- `MCP_REVOCATION_FAIL_CLOSED=true` or `MCP_RATELIMIT_FAIL_CLOSED=true` —
  deny requests when the corresponding Valkey-backed control cannot be
  evaluated. The availability-preserving default is fail-open; internet-facing
  or high-security deployments should prefer fail-closed revocation.
- `MCP_MAX_SESSIONS_PER_IDENTITY=100` — bound concurrent gateway sessions per
  identity.
- `MCP_TRUSTED_PROXY_CIDRS=` — proxies that the gateway believes about the
  address of a client (`X-Forwarded-For`): addresses, networks and complete host
  names, separated by commas. Rate limits, lockouts and `ip.src` in policies use
  that address. Empty means coreX's own Angie and nobody else, `none` means no
  proxy at all. A value of your own replaces the default, so name Angie too if
  agents also come through it: `angie` in Compose (`angie,angie2` with HA),
  `tasks.angie` on Swarm, `127.0.0.1/32,::1/128` on bare hosts and Kubernetes.
  On Kubernetes the setting is `mcpGateway.trustedProxyCidrs` in the values file.
  On Swarm, click **Apply** once after the update that brings this: only then
  does Angie connect to the gateway in a way that shows which container it is.
- `MCP_XFF_TRUSTED_HOPS=0` — number of right-most X-Forwarded-For entries
  supplied by trusted proxies to discard when deriving the client IP.

### Access after deploy

- **MCP Gateway:** `http://<host>:8089/mcp` (tools appear as `corex-manager--*`)
- **MCP Server (direct):** `http://<host>:8082/mcp` (bare tool names; requires `Authorization: Bearer <COREX_MCP_TOKEN>`)

### Connecting AI CLI agents

See `docs/mcp-skill.md` for install snippets for Devin CLI, Claude Code, Cursor, Windsurf, and Continue.

## Migration from the HAProxy-based stack

If you have an existing deployment from the HAProxy + coraza-spoa + Varnish
version of this project:

1. **Stop the stack**: `docker compose down` (named volumes are preserved —
   the Postgres/Valkey data, certs, lists, and settings DB all survive).
2. **Pull the new `.env` keys**: compare against `.env.example` — dataplane
   settings are `ANGIE_*`/`REMOTE_NODE_API_*`/`POLICY_AGENT_*`; the old
   `HAPROXY_*`/`DATAPLANE_API_URL`/`CORAZA_SPOA_*`/`VARNISH_*` keys are dead.
   Settings that are still read keep their legacy names (`haproxy_options`,
   `haproxy_instances`, the `/haproxy/*` API routes) for compat.
3. **Rebuild and start**: `docker compose up -d --build`. The `angie`
   container keeps the `haproxy` network alias so any external scripts
   resolving `haproxy` still connect; prefer `angie` for new config.
4. **Generated config moves** from `data/haproxy/` to `data/angie/` —
   first apply regenerates `angie.conf` + `policy-agent.json`; the old
   `haproxy.cfg` can be removed once the new stack is verified.
5. **Update external scripts**: `docker logs angie`,
   `deploy.py --force-rebuild angie` (or `policy-agent`).

> **Fresh deployments** need no migration.
