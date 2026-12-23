# S5M Agent API contract (current implementation)

This document records the currently implemented controller/Agent contract and distinguishes reported status from verified health.

## Authentication and registration

- Controller UI API uses `Authorization: Bearer <user JWT>`.
- `POST /api/v1/agent/register` is the Agent registration endpoint.
- `GET /api/v1/agents` is an authenticated controller endpoint. It returns a map keyed by machine code. Each value contains `authorized` (boolean) and `last_seen` (Unix seconds). It must not return raw Agent credentials.

## Agent control-plane transport

- Initial registration remains HTTP: `POST /api/v1/agent/register`.
- After registration, the Agent performs a lightweight HTTP GET to `/api/v1/health` only to verify controller reachability. The HTTP response body is not used for Agent status, configuration, or commands; a reachable 4xx/5xx response still proves network connectivity.
- All Agent runtime traffic uses one Agent-initiated, authenticated persistent WebSocket at `GET /api/v1/agent/ws`: status/heartbeat telemetry, configuration hash checks and YAML delivery, command delivery, and command acknowledgements.
- The Agent must not fall back to HTTP heartbeat, configuration polling, command polling, or HTTP command ACK when WebSocket fails. It reconnects with exponential backoff capped at 60 seconds.
- The server validates the Agent bearer token at handshake and revalidates authorization for each message. A newer connection supersedes an older connection for the same machine code.
- Application messages are versioned JSON envelopes with request/command IDs. The server stores command results before clearing pending work; duplicate ACKs for the same completed command are idempotent.
- Mihomo API requests to `127.0.0.1:8088` are local core operations on the Agent device, not Agent-to-controller transport. Never expose that local API beyond loopback.


## Runtime platform capabilities

- Authenticated Agent heartbeats report `runtime_platform` and `tun_supported` alongside the existing OS and architecture fields.
- The RouterOS image reports `runtime_platform=routeros_container` and `tun_supported=false`; a normal Linux Agent container reports `linux_container` and `tun_supported=true`.
- The controller uses the authenticated, persisted capability report to create a per-node runtime YAML projection. For RouterOS, it forces `tun.enable=false` and removes TUN host-routing/DNS interception options without rewriting the operator's saved node YAML.
- The Agent independently enforces the same RouterOS policy before validation, persistence, and Mihomo reload. This defense-in-depth means a controller regression cannot enable TUN in the RouterOS container.
- When either runtime capability field is present, the Master accepts only a fresh server-stamped heartbeat snapshot with canonical, duplicate-free JSON member names and a consistent `runtime_platform` / `tun_supported` pair; partial, stale, ambiguous, unknown, or contradictory reports fail closed. Legacy Linux heartbeats that predate both fields remain compatible; the RouterOS Agent's local transaction guard remains authoritative and independently forces TUN off.
- The exact controller-delivered YAML bytes remain the source for the WebSocket configuration SHA-256 acknowledgement. The runtime policy must be idempotent so the Agent's local guard does not cause an endless config-sync loop.
- Missing or inconsistent RouterOS capability fields fail closed at delivery; the controller must not silently send a TUN-enabled configuration to a node that identifies itself as RouterOS.

## Current limitations

- `last_seen` records successful authenticated Agent communication. A recent timestamp alone does not prove the Agent process or Mihomo is healthy.
- The Agent downloads and applies the complete node-specific Mihomo YAML, including TUN, DNS, ports, proxies and rules. The controller stores a desired-config SHA-256; the Agent reports the hash of its local config so the UI can show whether the desired configuration has been applied.
- A node without a saved custom YAML receives a generated full configuration when its editor is first opened.
- During a config change, the Agent authenticates the reload request with the currently running Mihomo secret from the previous config when available. This permits the new YAML to rotate the secret without locking out the reload request.
- Controller overview and traffic metrics are derived from authenticated Agent heartbeat telemetry. The Server does not install, start, query, or update a local Mihomo runtime. Per-Agent kernel upgrades use the authenticated command/acknowledgement workflow described below.
- Template validation on Server checks YAML structure and policy only. The target Agent runs the actual local Mihomo parser check before applying its node-specific configuration. Agent status combines authenticated heartbeats with reported local Mihomo API probes; a heartbeat alone does not prove all subsystems are healthy. The reported `mihomo_healthy` field means the Agent's local API probe succeeded, not that every proxy route or upstream is reachable.

## Unified data/config directory

- Agent uses `MIHOMO_HOME` as the single Mihomo data directory; it defaults to `/data`, and the main config is always `${MIHOMO_HOME}/config.yaml`.
- Controller stores application backups under `S5M_BACKUP`; PostgreSQL stores per-Agent policy YAML and immutable Apply history through `S5M_DATABASE_URL` and `S5M_DATABASE_ADMIN_URL`. The controller no longer owns a global Mihomo `config.yaml` and no longer uses `S5M_CONFIG` or `MIHOMO_CONFIG_PATH`. Each Agent manages its own Mihomo configuration under `MIHOMO_HOME`. The retired `S5M_DB` SQLite path is unsupported.
- `/data/s5m-next/config.yaml` is not an active default path. The Agent entrypoint only checks it for a one-time migration when the new `/data/config.yaml` does not exist.

## UI behavior

The machine-code page uses the existing `s5m_next_token` browser storage key and sends the Bearer token to the authenticated endpoint. Agent online status must be based on the controller's persisted timestamp of the latest authenticated WebSocket heartbeat, not on configuration requests or the last config pull. Configuration retrieval is a separate operation and must never refresh the Agent heartbeat timestamp.

The Mihomo-only Agent healthcheck verifies the Agent HTTP API, Mihomo process/API, active runtime configuration generation and digest, and real DNS A/AAAA probes. SmartDNS is not installed, started, queried, or reported by this runtime. A running Mihomo process alone does not imply DNS health.


## Complete per-Agent Mihomo configuration and kernel update workflow

- `GET/PUT /api/v1/nodes/{code}/config` stores and retrieves a complete node-specific Mihomo YAML. The editor exposes the full YAML plus quick controls for `tun.enable`, `dns.enable`, and `dns.nameserver`.
- Agent pulls the full YAML and replaces its local configuration only after size limits, YAML parsing, non-empty secret, correctly shaped `tun`/`dns` blocks, and local Mihomo `-t` validation. It retains the previous file and attempts rollback if reload fails.
- Routine proxy edits update the `proxies` and `rules` sections of existing node YAML while preserving other custom settings and the node secret.
- An administrator can queue a per-Agent Mihomo update with a version tag and SHA-256 of the matching official GitHub release `.gz` asset. Agent downloads only from the official MetaCubeX/Mihomo release URL, verifies the supplied digest, tests the binary and current config, replaces the binary, requests Mihomo restart, and polls the local `/version` API for up to 30 seconds. Because Mihomo can replace its own process with `exec` and close the HTTP connection before a response reaches Agent, a restart-request transport error is not treated as proof of failure: Agent always checks the live version first. It removes the old kernel backup only after the running API reports the requested version; failed health checks trigger restoration of the old binary and a restart attempt. The command result reports success/failure. If the container restarts while an upgrade is incomplete, `entrypoint.sh` detects the leftover `.previous` backup and restores the old kernel before launching Mihomo.
- The SHA-256 is for the compressed release asset and must match the Agent architecture: amd64 uses `mihomo-linux-amd64-compatible-<version>.gz`; arm64 uses `mihomo-linux-arm64-<version>.gz`. Never use a checksum for another architecture or asset.
- Kernel update commands require a dedicated Agent JWT and an authenticated controller administrator. Pending commands are acknowledged and retained as the latest result in the controller's Agent list.


## Per-device Agent control-plane Bootstrap DoH

- `GET/PUT /api/v1/nodes/{code}/bootstrap-dns` reads or saves the control-plane Bootstrap DoH endpoint for one authorized device. Settings are device-scoped and are not exposed through generic settings.
- The endpoint must be a literal IP address. The TLS server name is separately configured and is used for SNI and certificate hostname verification. Only HTTPS/443 is accepted; the path defaults to `/dns-query`.
- Saving a Bootstrap DNS endpoint invalidates the prior one-shot Apply authorization. It does not create a generation or push configuration by itself. The administrator must explicitly run the existing “校验并应用配置” action.
- When present, the immutable `config.sync` envelope includes `bootstrap_dns` with `schema_version`, `generation`, `endpoint_ip`, `tls_server_name`, `port`, `path`, and `sha256`. Its generation must equal `config_generation`; its digest is the SHA-256 of the canonical object with the `sha256` field empty.
- Agent stages the candidate separately from the active Bootstrap DNS Last-Known-Good file. It does not use the candidate for control-plane lookups before Mihomo Apply succeeds and the Master acknowledges the Activated receipt.
- Agent includes `bootstrap_dns_sha256` in both `config.ack` and `config.activated`. Master verifies each receipt against the exact immutable transaction snapshot and echoes the digest in the acknowledgement.
- A failed Apply removes only the matching pending candidate after the failure receipt is durably recorded; the previous active Bootstrap DNS LKG remains unchanged. Promotion is replay-safe across reconnects.
- This Bootstrap resolver is only for Agent-to-Master control-plane hostname resolution. Mihomo client DNS continues to use Mihomo's own DNS engine and configured proxy-egress policy; the two paths must not be merged.

## Device-scoped proxy ownership and UI state semantics

- A proxy resource is bound to at most one node device. An empty `machine_code` is an unbound staging record and is excluded from every device's generated Mihomo configuration.
- The retired `__GLOBAL__` owner is not a valid device or global proxy pool. Historical rows are normalized by migration `00005_retire_global_proxy_ownership.sql` to the unbound state; new input using the sentinel is rejected.
- The S5M business routing modes remain `global`, `rule`, `split`, `return`, and `game`. Business mode `global` is not the retired `__GLOBAL__` resource owner and is not Mihomo's native `mode: rule`.
- Mihomo's built-in DNS is the sole client/dataplane DNS runtime. Agent control-plane Bootstrap DoH is a separate, optional resolver path and must not be confused with Mihomo client DNS upstreams.
- Device Agent/Mihomo health is not an independent per-proxy health probe. Do not present it as such unless a dedicated per-proxy probe/API is implemented.
