# S5M-Server controller Docker deployment

## Files and persistence

- `postgres-data` stores the PostgreSQL 17 database.
- `s5m-data` stores Server application backups and persistent control-plane data. Per-Agent policy/configuration records are stored in PostgreSQL.
- The Compose project contains only the Server management service and PostgreSQL. It does not install or run Mihomo or SmartDNS; those runtimes belong to Agent nodes.
- The management service runs as an unprivileged user, drops Linux capabilities, and uses a read-only root filesystem.
- The management UI is exposed on host port `18086` by default. This is separate from the legacy S5M service.

## Image selection

The Server service defaults to `s5m-agent-smartdns-server:local`. Set `S5M_SERVER_IMAGE` in `/etc/s5m-server/config.env` to pin an approved Server release tag or digest; this variable selects only the Server image and never a proxy-core image.

## Start

The Docker installer generates independent JWT, Agent API, PostgreSQL application, maintenance and bootstrap secrets once, saves them in `/etc/s5m-server/config.env` with mode 0600, and preserves them during upgrades. Compose uses the bootstrap credential only for PostgreSQL first-time initialization; the management server receives only the non-superuser maintenance credential and its application credential. The Master application is a separate control-plane project. Agent node data is stored independently and must never share this PostgreSQL volume.

```sh
sudo install -d -o root -g root -m 0750 /etc/s5m-server
sudo install -o root -g root -m 0600 .env.example /etc/s5m-server/config.env
sudo bash scripts/install-server.sh --mode docker
# The initial administrator username is `admin`; new installs use the shared bootstrap password `Hcd@1008610086`. The backend forces a password change before enabling management APIs. JWT and PostgreSQL secrets are generated independently and stored in the mode-0600 config.env. Existing installations preserve their configured credentials; change the bootstrap password manually on any legacy instance that does not enforce first-login change.
docker compose --env-file /etc/s5m-server/config.env -p s5m-agent-smartdns ps
curl -fsS http://127.0.0.1:18086/api/v1/health
```

## Logs / stop / update

```sh
docker compose --env-file /etc/s5m-server/config.env -p s5m-agent-smartdns logs --tail=200 -f s5m-server
# When S5M_SERVER_IMAGE points to a remote pinned image:
docker compose --env-file /etc/s5m-server/config.env -p s5m-agent-smartdns pull s5m-server
# When using the default local image:
docker compose --env-file /etc/s5m-server/config.env -p s5m-agent-smartdns up -d --build
docker compose --env-file /etc/s5m-server/config.env -p s5m-agent-smartdns down
```

`docker compose --env-file /etc/s5m-server/config.env -p s5m-agent-smartdns down -v` deletes persistent data volumes and must not be used for routine updates.

## Important limitations

This Compose file provides only the Server control plane and PostgreSQL. Mihomo, SmartDNS, TUN, DNS interception, and transparent proxying are Agent-node responsibilities; do not mount Agent runtime data or expose Agent proxy ports on the Server host. On a low-memory production host, build the Server image elsewhere and deploy the resulting image to avoid exhausting disk/RAM.
