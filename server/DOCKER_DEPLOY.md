# S5M-Server controller Docker deployment

## Files and persistence

- `postgres-data` stores the PostgreSQL 17 database. `s5m-data` stores generated Mihomo config and application backup files under `/data/s5m-agent-smartdns-server`.
- `mihomo-config` is reserved for Mihomo's runtime config.
- The management service runs as an unprivileged user, drops Linux capabilities, uses a read-only root filesystem and does not publish the Mihomo controller port.
- The management UI is exposed on host port `18082` by default. This is separate from the legacy S5M service.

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
docker compose -p s5m-agent-smartdns pull mihomo
docker compose -p s5m-agent-smartdns up -d --build
docker compose -p s5m-agent-smartdns down
```

`docker compose -p s5m-agent-smartdns down -v` deletes persistent data volumes and must not be used for routine updates.

## Important limitations

This Compose file provides an isolated management container and Mihomo container, but does not automatically enable TUN or transparent proxying. Configure host routing and add only the required `NET_ADMIN` capability and `/dev/net/tun` device after validating the intended traffic path. The Go service and Compose file are maintained in this unified repository. Validate any custom Mihomo runtime mount changes against the application configuration before enabling config publishing. On a low-memory production host, build the image elsewhere and deploy the resulting image to avoid exhausting disk/RAM.
