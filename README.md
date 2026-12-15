# S5M Server + Agent

This repository is the unified source of truth for the **S5M platform Server controller and Agent node runtime**. Server and Agent are maintained together here; they are not split into separate source repositories.

## Architecture and documentation

The current architecture, device-scoped proxy ownership, Mihomo DNS / SmartDNS boundaries, and administration UI are documented in [the current architecture baseline](docs/CURRENT-ARCHITECTURE-BASELINE_CN.md). Browse the [documentation index](docs/README.md) before relying on historical design or audit documents.

## Components

- **S5M-Server controller:** Go service, web administration UI, PostgreSQL schema/migrations, Agent registration and WebSocket control plane, proxy configuration, backup/restore, and health endpoints under `server/`.
- **Agent with SmartDNS:** node runtime and SmartDNS/Mihomo integration under `s5m-agent/`; image `ghcr.io/tony855/s5m-agent-smartdns`.
- **Agent without SmartDNS:** independent no-SmartDNS build from the same Agent source; image `ghcr.io/tony855/s5m-agent-no-smartdns`.
- **RouterOS Agent:** RouterOS-oriented image and deployment assets in the same repository.
- **Deployment tooling:** controller installation in `scripts/install-server.sh`; Agent deployment and upgrade tooling in `scripts/deploy-agent.sh` and `scripts/deploy-s5m-agent.sh`.

The Master application remains a separate control-plane project and integrates with this repository through versioned API/protocol contracts. That does not change the fact that Server and Agent source code are maintained together here.

## Install the Server controller

Run on the controller host:

```sh
sudo install -d -o root -g root -m 0755 /usr/local/src
sudo git clone https://github.com/Tony855/S5M-Server.git /usr/local/src/S5M-Server
cd /usr/local/src/S5M-Server
sudo install -d -o root -g root -m 0750 /etc/s5m-server
sudo install -o root -g root -m 0600 server/.env.example /etc/s5m-server/config.env
# The installer generates and securely persists missing JWT, Agent API and PostgreSQL secrets.
sudo bash scripts/install-server.sh
```

The initial administrator username is `admin`. The installer generates a unique random 64-hex-character initial password and stores it in `/etc/s5m-server/config.env` (mode 0600); retrieve it with `sudo grep '^S5M_ADMIN_PASSWORD=' /etc/s5m-server/config.env`. The first successful login is restricted to changing this password before management APIs become available; after changing it, log in again. JWT, Agent API, PostgreSQL application, maintenance and bootstrap secrets are also generated independently and preserved across upgrades. Do not commit or publish this file. Existing installations that still use the former published default password must change it immediately in the management UI; upgrades intentionally preserve existing credentials. The native installer supports Debian 13 (Trixie) and Ubuntu 22.04 (Jammy), 24.04 (Noble), and 26.04 (Resolute); it configures the PostgreSQL PGDG repository and installs PostgreSQL 18 by default for new native installations (to select 17 on a new install, run `sudo env S5M_POSTGRES_VERSION=17 bash scripts/install-server.sh`); existing native upgrades retain their current major version unless explicitly requested, and major-version migration is not automatic. It also selects a Go toolchain of at least 1.23 when the distribution default is older. The installer defaults to native deployment: source is under `/usr/local/src/S5M-Server`, configuration under `/etc/s5m-server`, the executable under `/opt/S5M-Server/bin`, runtime state under `/var/lib/s5m-server`, and backups under `/var/backups/s5m-server`. It installs the selected PostgreSQL version and Go, builds the Server binary, and manages it with systemd. Docker Compose remains available explicitly with `sudo bash scripts/install-server.sh --mode docker`. Deployment modes are recorded and direct mode switching is refused; existing Compose volumes are never adopted by the native installer. Native upgrades keep a PostgreSQL backup and attempt to restore the previous binary and systemd unit if the health check fails; database migrations are not automatically rolled back. The Server controller does not install or run Mihomo; the proxy kernel runs independently on Agent nodes. See the [installation runbook](docs/INSTALL_DEPLOY_RUNBOOK_CN.md).

## Build Agent images

```sh
docker build --platform linux/amd64 \
  --build-arg SMARTDNS_COMMIT=21c940edc65520849ba03544c5cf8d9cf326e680 \
  -f s5m-agent/Dockerfile.smartdns -t s5m-agent-smartdns:local .
```

See [Agent deployment guide](docs/AGENT-DEPLOYMENT.md), [SmartDNS guide](s5m-agent/smartdns/README.md), [documentation index](docs/README.md), and [Agent API contract](docs/AGENT_API_CONTRACT.md).

## Compose image references

Agent Compose examples accept `S5M_AGENT_IMAGE` and `SMARTDNS_IMAGE`; the optional Server Compose deployment accepts `S5M_SERVER_IMAGE`. There is no controller-side Mihomo image. For production, pin each selected multi-architecture image to an index digest, verify platforms with `docker buildx imagetools inspect`, and retain the previous reference for rollback. Do not reuse the Server PostgreSQL volume for Agent node data.
