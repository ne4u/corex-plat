# Security Policy

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately — do **not** open a
public GitHub issue.

- Use GitHub's [private vulnerability reporting](https://github.com/ne4u/corex-plat/security/advisories/new), or
- Email **akauffman@ne4u.com**

Include a description of the issue, steps to reproduce, and the affected
component (backend API, frontend, HAProxy config generation, WAF/Coraza
integration, MCP gateway, etc.). You will receive an acknowledgement as soon
as possible, and a fix or mitigation will be prioritized based on severity.

## Supported Versions

coreX Manager is under active development. Only the latest release on the
`main` branch receives security fixes.

## Installer secret handling

The curl-distributed `install.sh` installer is intended to be downloaded,
inspected, and then executed — not piped directly into a shell. On a fresh
install it creates the initial `.env` with restrictive permissions and fills
empty security-sensitive values with random secrets. If it generates the
initial admin password, that password is written once to a root-only
`initial-admin-password` file in the installation root. Change the password
after first login and remove that file.

## Production Hardening Checklist

The Docker Compose defaults are tuned for local development. Before exposing
a deployment to untrusted networks, make sure you:

- **Set a strong `SECRET_KEY`** (required; signs auth tokens). Generate one with
  `python -c "import secrets; print(secrets.token_urlsafe(32))"`.
- **Set `ADMIN_PASSWORD` before first boot.** If unset, a random admin password
  is generated and printed once in the API container logs.
- **Set `POSTGRES_PASSWORD`.** The compose file falls back to the weak default
  `haproxy` when unset.
- **Set `VALKEY_PASSWORD`.** Valkey runs without authentication when this is
  empty.
- **Set `CAP_ADMIN_KEY`** if the built-in Cap CAPTCHA service is enabled.
- **Set `MCP_SECRETS_KEY`** if you use the MCP gateway (encrypts stored
  upstream secrets).
- **Do not publish internal ports.** The API (`8000`), frontend (`3000`), and
  Angie's status port (`8404`) should not be reachable from the public internet;
  front them with the managed listeners or a trusted network. Compose publishes
  the status port on `127.0.0.1` only. If you change that with
  `ANGIE_STATS_BIND`, set `ANGIE_STATS_USER` and `ANGIE_STATS_PASS`.
  PostgreSQL (`5432`) is also on `127.0.0.1` only (`POSTGRES_BIND`), and Swarm
  does not publish it.
- **Use TLS** for the management UI/API in production.
- **Protect the control socket.** With Docker and Podman, the API container has the
  engine's socket, which is as powerful as root on the host.
- **Keep `.env` out of version control** (it is gitignored) and restrict its
  file permissions on the host.

## Bare host installations

`install.sh --target bare` runs the services without a container engine. Compared
with Docker or Podman:

- **The network is the host's.** There is no internal network. PostgreSQL, Valkey,
  the MCP server, the policy agent's debug port, and Angie's status page listen on
  loopback, where every local user and program can connect. The installer sets
  passwords for PostgreSQL and Valkey; keep them set. Don't use this target on a
  host with users you don't trust.
- **There is no seccomp filter and no user namespace.** Each service has its own
  mount, PID and IPC namespace and only the capabilities it needs, but root in a
  service is root on the host.
- **The API cannot control the host.** It has no engine socket. It talks to
  `corex-hostd`, which only runs commands in the Angie and Vector services, reloads
  Angie and the policy agent, reads Angie's log, and restarts coreX services.
- **The host firewall is yours.** The installer does not change it.
