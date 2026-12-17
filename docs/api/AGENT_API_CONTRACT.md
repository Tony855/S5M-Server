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

- Both published image variants are generic Linux containers: Agent + Mihomo, with or without SmartDNS. RouterOS, OpenWrt, iKuai and standard Linux Docker use the same image artifacts; no RouterOS-specific container image is built.
- Authenticated Agent heartbeats report `runtime_platform=linux_container` and the actual `tun_supported` result alongside OS and architecture. TUN support is detected inside the container from the effective `CAP_NET_ADMIN` capability and usable `/dev/net/tun` character device.
- The Master TUN switch remains authoritative and is not removed. The Master-generated YAML remains the original policy source. When the container supports TUN, the Agent applies the Master setting. When unsupported, the Agent disables TUN and removes TUN-only routing options only in the runtime configuration copy; it does not rewrite the saved Master YAML or its SHA-256 acknowledgement.
- First-boot image defaults keep TUN disabled until the Agent receives the node policy. This prevents an unbound or restricted container from failing before capability reporting and configuration synchronization.
- If TUN was previously unavailable and later becomes available, the Agent detects the mismatch between the original controller snapshot and its runtime copy and requests the controller configuration again. This restores the Master TUN setting without changing the controller-side source payload.
- The exact controller-delivered YAML bytes remain the source for the WebSocket configuration SHA-256 acknowledgement. A capability-specific runtime projection must not cause an endless configuration-sync loop.
- Legacy RouterOS runtime compatibility code may remain for already deployed older containers, but new builds do not set the RouterOS platform marker or produce a separate RouterOS image.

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

The combined Agent + SmartDNS image healthcheck verifies the Agent HTTP API, Mihomo process, and SmartDNS process. The Agent heartbeat reports SmartDNS binary availability, process state, version, config SHA-256, and a real local DNS probe. A missing/non-executable SmartDNS binary and config/version/process/probe failures must produce an actionable `smartdns_last_error`; a running process alone does not imply DNS health.


## Complete per-Agent Mihomo configuration and kernel update workflow

- `GET/PUT /api/v1/nodes/{code}/config` stores and retrieves a complete node-specific Mihomo YAML. The editor exposes the full YAML plus quick controls for `tun.enable`, `dns.enable`, and `dns.nameserver`.
- Agent pulls the full YAML and replaces its local configuration only after size limits, YAML parsing, non-empty secret, correctly shaped `tun`/`dns` blocks, and local Mihomo `-t` validation. It retains the previous file and attempts rollback if reload fails.
- Routine proxy edits update the `proxies` and `rules` sections of existing node YAML while preserving other custom settings and the node secret.
- An administrator can queue a per-Agent Mihomo update with a version tag and SHA-256 of the matching official GitHub release `.gz` asset. Agent downloads only from the official MetaCubeX/Mihomo release URL, verifies the supplied digest, tests the binary and current config, replaces the binary, requests Mihomo restart, and polls the local `/version` API for up to 30 seconds. Because Mihomo can replace its own process with `exec` and close the HTTP connection before a response reaches Agent, a restart-request transport error is not treated as proof of failure: Agent always checks the live version first. It removes the old kernel backup only after the running API reports the requested version; failed health checks trigger restoration of the old binary and a restart attempt. The command result reports success/failure. If the container restarts while an upgrade is incomplete, `entrypoint.sh` detects the leftover `.previous` backup and restores the old kernel before launching Mihomo.
- The SHA-256 is for the compressed release asset and must match the Agent architecture: amd64 uses `mihomo-linux-amd64-compatible-<version>.gz`; arm64 uses `mihomo-linux-arm64-<version>.gz`. Never use a checksum for another architecture or asset.
- Kernel update commands require a dedicated Agent JWT and an authenticated controller administrator. Pending commands are acknowledged and retained as the latest result in the controller's Agent list.


## Device-scoped proxy ownership and UI state semantics

- A proxy resource is bound to at most one node device. An empty `machine_code` is an unbound staging record and is excluded from every device's generated Mihomo and SmartDNS configuration.
- The retired `__GLOBAL__` owner is not a valid device or global proxy pool. Historical rows are normalized by migration `00005_retire_global_proxy_ownership.sql` to the unbound state; new input using the sentinel is rejected.
- The S5M business routing modes remain `global`, `rule`, `split`, `return`, and `game`. Business mode `global` is not the retired `__GLOBAL__` resource owner and is not Mihomo's native `mode: rule`.
- Mihomo DNS and SmartDNS are separate configuration and status domains. UI/API consumers must not collapse desired configuration, capability, device enablement, process state, synchronization state, and DNS probe health into one boolean.
- Device Agent/Mihomo health is not an independent per-proxy health probe. Do not present it as such unless a dedicated per-proxy probe/API is implemented.
