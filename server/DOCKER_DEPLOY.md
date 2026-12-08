# S5M-Server controller Docker deployment

## Files and persistence

- `postgres-data` stores the PostgreSQL 17 database.
- `s5m-data` stores Server application backups and persistent control-plane data. Per-Agent policy/configuration records are stored in PostgreSQL.
- The Compose project contains only the Server management service and PostgreSQL. It does not install or run Mihomo or SmartDNS; those runtimes belong to Agent nodes.
- The management service runs as an unprivileged user, drops Linux capabilities, and uses a read-only root filesystem.
- The management UI is exposed on host port `18082` by default. This is separate from the legacy S5M service.

## Image selection

The Server service defaults to `s5m-agent-smartdns-server:local`. Set `S5M_SERVER_IMAGE` in `.env` to pin an approved Server release tag or digest; this variable selects only the Server image and never a proxy-core image.

## Start

Set `S5M_DATABASE_PASSWORD`, `S5M_DATABASE_ADMIN_PASSWORD`, and `S5M_DATABASE_BOOTSTRAP_PASSWORD` in `.env` to three independent 64-character hexadecimal secrets (generate each with `openssl rand -hex 32`). Compose uses the bootstrap credential only for PostgreSQL first-time initialization; the management server receives only the non-superuser maintenance credential and its application credential. The Master application is a separate control-plane project. Agent node data is stored independently and must never share this PostgreSQL volume.

```sh
cp .env.example .env
# Edit .env and replace all placeholder secrets. Do not commit .env.
docker compose config
docker compose -p s5m-agent-smartdns up -d --build
docker compose -p s5m-agent-smartdns ps
curl -fsS http://127.0.0.1:18082/api/v1/health
```

## Logs / stop / update

```sh
docker compose -p s5m-agent-smartdns logs --tail=200 -f s5m-server
# When S5M_SERVER_IMAGE points to a remote pinned image:
docker compose -p s5m-agent-smartdns pull s5m-server
# When using the default local image:
docker compose -p s5m-agent-smartdns up -d --build
docker compose -p s5m-agent-smartdns down
```

`docker compose -p s5m-agent-smartdns down -v` deletes persistent data volumes and must not be used for routine updates.

## Important limitations

This Compose file provides only the Server control plane and PostgreSQL. Mihomo, SmartDNS, TUN, DNS interception, and transparent proxying are Agent-node responsibilities; do not mount Agent runtime data or expose Agent proxy ports on the Server host. On a low-memory production host, build the Server image elsewhere and deploy the resulting image to avoid exhausting disk/RAM.
