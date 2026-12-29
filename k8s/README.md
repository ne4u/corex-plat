# coreX Manager — Kubernetes Deployment

This directory contains the Helm chart and documentation for deploying coreX
Manager to Kubernetes. The Helm chart supports both self-contained
(in-cluster PostgreSQL/Valkey) and external database deployments.

## Architecture

### Sidecar Pod (StatefulSet)

The tightly-coupled services — `api` (backend), `angie` (edge dataplane),
`policy-agent` (XNAP policy: WAF, rules, rate limits, captcha), and
optionally `vector` (log pipeline) — run as containers in a **single Pod**.
This is required because:

1. **Shared volume**: All containers share the `angie-data` volume
   (config files, certificates, agent bundle, logs).
2. **XNAP socket**: Angie and the API communicate with the policy agent via
   `/run/xngin/policy.sock`, which requires co-location.
3. **localhost networking**: Angie reaches the agent debug API, the Vector
   syslog input, and its remote-node receiver over `127.0.0.1`, avoiding
   network hops.

The API reloads and restarts the other containers by running `kill` in them, which
signals process 1. Leave `corexPod.shareProcessNamespace` off: with it, process 1
is the pause process of the pod, so a reload does nothing and a restart takes down
the whole pod.

### Permissions

The chart creates a ServiceAccount, Role and RoleBinding (`serviceAccount.create`).
The API may only read, exec into, read the logs of and delete the coreX pods
themselves, by name. No other container gets the token. Change the number of pods
with `corexPod.replicas`, not with `kubectl scale`: the names in the Role are made
from it.

### Runtime Backend Selection

The backend uses a runtime abstraction (`backend/app/services/runtime/`) that
auto-detects the deployment environment:

- **Docker Compose** (default): Uses the Docker SDK (`docker.from_env()`) for
  container exec, log retrieval, and restarts.
- **Kubernetes**: Uses the Kubernetes API (in-cluster config) for exec, log
  retrieval, and restarts. Targets the pod's own containers via the downward
  API (`COREX_POD_NAME`, `COREX_POD_NAMESPACE`).
- **None**: Graceful degradation — falls back to local binaries where available.

The chart sets `COREX_RUNTIME=kubernetes`. With `auto`, the backend detects the
service account token.

### Angie DNS Resolver

The Angie config's runtime-DNS `resolver` directive is deployment-global and
unnamed (Angie does not have HAProxy-style named resolver sections). The chart
leaves `env.HAPROXY_RESOLVER_NAMESERVER` empty, which means the DNS server that
Kubernetes gives the pod. Set it (`"10.96.0.10:53"`) only to use another one.
`HAPROXY_RESOLVER_NAME` is legacy/unused.

Angie does not use the search domains of the pod. Give backends in the cluster
their full name, like `shop.default.svc.cluster.local`. If the domain of your
cluster is not `cluster.local`, set `clusterDomain`.

### Storage

`angie-data` (the running config, WAF rules, GeoIP databases) and `certs` are on
persistent volumes by default. Without `angieData.persistence.enabled`, a new pod
answers every request with 503 until the next Apply.

### More Than One Pod

```yaml
corexPod:
  replicas: 2
valkey:
  replicas: 2
ha:
  enabled: true
  sentinel:
    enabled: true
secrets:
  remoteNodeApiPassword: "strong-password"
angieData:
  persistence:
    storageClass: "your-shared-storage"
    accessMode: ReadWriteMany
certs:
  persistence:
    storageClass: "your-shared-storage"
    accessMode: ReadWriteMany
```

Every pod has an API that can apply a config, and all pods use the same two
volumes. With `ReadWriteOnce` they can only run on one node. After an Apply, the
API tells the Angie of the other pods to reload.

### Database and Cache

Both PostgreSQL and Valkey support **in-cluster** (StatefulSet) and
**external** deployment modes:

```yaml
# In-cluster (default)
postgres:
  enabled: true
  password: "strong-password"

# External
postgres:
  enabled: false
  external:
    host: "db.internal.example.com"
    port: 5432
    database: "haproxy_manager"
    user: "haproxy"
    password: "strong-password"
```

The same pattern applies to `valkey`.

When `ha.enabled=true` and `ha.sentinel.enabled=true`, the chart deploys a
Valkey primary/replica StatefulSet plus Sentinel. The API emits a Sentinel-
aware `state_store` in the policy bundle; strict rate counters, post-trip
bans, and Page-Protect trust/cxid state replicate through Valkey across
policy agents. The chart defaults to three Sentinel pods when Sentinel is
enabled; keep `ha.sentinel.quorum` at 2 for production (the chart value
remains 1 for small/local clusters). `env.POLICY_STATE_SHARED` defaults to `auto`; set it to
`never` to restore memory-only policy state. Rules marked `local` remain
per-agent by design. Valkey replication is asynchronous, so Sentinel
failover can lose very recent writes; this state is short-lived enforcement
state rather than a zero-loss store. Size Valkey memory for strict sliding
counters and keep the policy dataset `noeviction`. `valkey.maxmemory` caps the
data (by default three quarters of `valkey.resources.limits.memory`); at the
cap Valkey refuses writes, and the dashboard warns from 80%. If replicas are enabled
without Sentinel, the direct endpoint is pinned to the initial primary pod's
stable headless-service DNS name so writes are not load-balanced onto
read-only replicas; that mode does not provide automatic Valkey failover.

**Upgrade note:** the Valkey StatefulSet now uses the dedicated
`valkey-headless` governing service, which is required for stable pod DNS.
`spec.serviceName` is immutable in Kubernetes, so existing releases with an
in-chart Valkey StatefulSet must recreate that StatefulSet during upgrade
(its PVCs can be retained). Plan a maintenance window and treat in-memory
CAPTCHA/token/policy state as disposable or export it before recreation.

The same goes for the coreX StatefulSet, whose governing service is now
`<release>-corex-headless`. Before the upgrade:

```bash
kubectl delete statefulset corex-corex -n corex
```

If `angieData.persistence` was off until now, Apply once after the upgrade.

## Quick Start

### Prerequisites

- A running Kubernetes cluster (kind, minikube, k3s, EKS, GKE, AKS, etc.)
- `helm` 3.x installed
- `kubectl` installed
- Docker images built and available to the cluster

### 1. Build Images

Or use the published ones: set each `image.*.repository` to
`ghcr.io/ne4u/<name below>` and its `tag` to the first 12 characters of a commit
on `main`.

```bash
# Build all images
docker build -t corex-plat-api:latest -f backend/Dockerfile .
docker build -t corex-plat-angie:latest -f angie/Dockerfile .
docker build -t corex-plat-policy-agent:latest -f policy-agent/Dockerfile .
docker build -t corex-plat-frontend:latest -f frontend/Dockerfile ./frontend

# Load into kind
kind load docker-image corex-plat-api:latest corex-plat-angie:latest corex-plat-policy-agent:latest corex-plat-frontend:latest

# Or load into minikube
minikube image load corex-plat-api:latest corex-plat-angie:latest corex-plat-policy-agent:latest corex-plat-frontend:latest
```

### 2. Create a Values File

```bash
cp k8s/charts/corex-manager/values.yaml my-values.yaml
# Edit my-values.yaml — at minimum set:
#   secrets.secretKey (generate: python -c "import secrets; print(secrets.token_urlsafe(32))")
#   secrets.adminPassword
#   secrets.remoteNodeApiPassword
#   postgres.password
#   cap.adminKey (at least 12 characters)
```

### 3. Install the Chart

```bash
helm install corex k8s/charts/corex-manager \
  -n corex \
  --create-namespace \
  -f my-values.yaml
```

### 4. Access the UI

```bash
# Port-forward the frontend
kubectl port-forward svc/corex-frontend -n corex 3443:443
# Open https://localhost:3443
```

### 5. Expose Angie

```bash
# For LoadBalancer type (cloud clusters):
kubectl get svc corex-corex -n corex

# For local clusters, use port-forward:
kubectl port-forward svc/corex-corex -n corex 8080:80 8443:443
```

Kubernetes may replace the address of visitors with that of a node, which IP rules,
rate limits and GeoIP then see. `corexService.externalTrafficPolicy: Local` keeps
it; only nodes with a coreX pod take traffic then.

## Deploy Script

The `deploy.py` script supports three targets:

### Docker (default — unchanged)

```bash
python3 deploy.py --host 1.2.3.4 --user admin
```

### k8s-cluster (local cluster)

Builds images locally, loads them into the local cluster (kind/minikube),
and runs `helm upgrade`:

```bash
python3 deploy.py --target k8s-cluster \
  --release-name corex \
  --namespace corex \
  --values-file my-values.yaml
```

### k8s-remote (remote cluster via SSH)

Rsyncs the project to a remote host, builds images on the remote, loads them
into the remote cluster, and runs `helm upgrade` on the remote:

```bash
python3 deploy.py --target k8s-remote \
  --host 1.2.3.4 --user admin \
  --release-name corex \
  --namespace corex \
  --values-file my-values.yaml
```

All targets share the same selective-rebuild change detection: a manifest of
file hashes is compared against the last deploy, and only services whose files
changed are rebuilt.

## Configuration Reference

See `k8s/charts/corex-manager/values.yaml` for all configurable options. Key
sections:

| Section | Description |
|---------|-------------|
| `image.*` | Container image repos/tags/pull policies |
| `corexPod.*` | Sidecar pod config (resources, capabilities, sysctls) |
| `serviceAccount.*` | Account and rights of the api container |
| `clusterDomain` | DNS domain of the cluster |
| `angieData.persistence` | PVC for the config, WAF rules and GeoIP databases |
| `certs.persistence` | PVC for certificates |
| `ha.*` | More than one pod, Valkey Sentinel |
| `postgres.enabled` | In-cluster PostgreSQL (StatefulSet) vs external |
| `valkey.enabled` | In-cluster Valkey (StatefulSet) vs external |
| `cap.enabled` | CAPTCHA service |
| `frontend.service` | Frontend Service type and ports |
| `corexService` | Angie Service (LoadBalancer/NodePort/ClusterIP) |
| `mcpGateway.enabled` | MCP Gateway sidecar |
| `mcpServer.enabled` | MCP Server sidecar |
| `ingress.enabled` | Ingress resource |
| `env.*` | Non-secret env vars for the api container |
| `secrets.*` | Secret env vars (or use `existingSecret`) |

## Backward Compatibility

The Docker Compose deployment is fully preserved:

- `docker-compose.yml` is unchanged.
- `deploy.py --target docker` (the default) uses the exact same rsync +
  `docker compose build/up` flow as before.
- The backend's `DockerRuntime` is a verbatim extraction of the original
  Docker SDK calls — same arguments, same timeout handling, same behavior.
- When `COREX_RUNTIME=auto` (default) and no K8s service account token is
  present, the Docker SDK path is used exactly as before.
- Parity tests (`backend/tests/test_runtime_docker_parity.py`) verify that
  `DockerRuntime` produces identical behavior to the original inline code.
