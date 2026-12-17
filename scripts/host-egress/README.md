# S5M Agent host DNS egress guard

This is an **opt-in, narrow first enforcement layer** for a bridge-networked
Agent container. It is separate from `scripts/host-ingress`, which controls
client-to-Agent DNS ingress.

## What it enforces

For the live IP addresses discovered from the named, running, unprivileged
Docker container, the controller installs one owned nftables table in the
host `inet` family with separate `input` and `forward` base chains:

- Drop direct UDP/53 and TCP/53 from the Agent container.
- Drop UDP/853 (including direct DoQ) from the Agent container.
- Drop TCP/853 except to the literal IPv4/IPv6 bootstrap resolver addresses
  explicitly listed in the root-owned configuration.
- Apply/remove operations are serialized by a root-owned, symlink-resistant flock lock under `/run/s5m-agent-egress`.
- It does not change Docker networks, routes, NAT, or any other nftables table.

The rules are scoped to the Agent container's current bridge IP addresses.
When the optional systemd event and timer units are not installed, re-run
`apply` after container recreation or network-address changes. When those
units are installed, they reconcile on lifecycle events and every 15 seconds,
but this is eventual reconciliation rather than a readiness guarantee.

### Host-only Ed25519 trust anchor provisioning

Before enabling signed Host Egress Attestation, provision a per-install Ed25519
keypair on the Docker host:

```sh
sudo python3 scripts/host-egress/provision_attestation_keys.py
sudo stat -c '%U:%G %a %n' /etc/s5m-agent-egress/attestation-keys/*
sudo cat /etc/s5m-agent-egress/attestation-keys/ed25519-public-fingerprint.sha256
```

The command creates the dedicated `attestation-keys` directory atomically and
is idempotent: an existing valid keypair is verified and retained; malformed,
partial, symlinked, or permission-weakened material is rejected. The private
key is root-owned mode 0600 and remains on the host. A separate root-owned 0755 `attestation-public` directory exports only the
public PEM and SHA-256 fingerprint; the host controller writes the signed
attestation there. That public-only directory may later be mounted read-only
into the Agent. The private-key directory is never mounted. Never mount or copy the private key
into the Agent container. This step provisions a trust anchor only; it does
not yet issue attestations, configure a Docker mount, or establish readiness.

### Optional systemd reconciliation

The opt-in host controller can be installed with `install-host-controller.sh`
after creating and validating `/etc/s5m-agent-egress/config.json`. The
installer checks the live Docker container before installing the units, then
enables two independent reconciliation paths:

- `s5m-agent-egress-events.service` watches container and network lifecycle
  events. Container events are matched to the configured container name;
  network topology events trigger a full inspect/reconcile.
- `s5m-agent-egress.timer` starts shortly after boot and reconciles every
  15 seconds as a fallback for missed events, stream interruptions and Docker
  daemon restarts.

Both paths call the same `controller.apply` operation and therefore share
the root-owned flock and nftables ownership/preflight checks. The event
listener reconnects with bounded exponential backoff. Failed reconciliation
is logged; a stopped/missing container does not terminate the watcher, so a
later start event can recover. Docker combines distinct event filter keys
with AND semantics, so the listener subscribes to both container and network
event types without a container-name filter; it matches container events in
the event payload and reconciles on network topology changes.

This improves eventual reaction to lifecycle changes but is not a signed
egress attestation or readiness proof. It does not bind evidence to immutable
container/network IDs, invalidate readiness on each event, or close the
startup gap before the first successful apply. Do not treat it as zero-leak
enforcement.

Install only on a disposable/staging Docker host after reviewing the config:

```sh
sudo bash scripts/host-egress/install-host-controller.sh
systemctl status s5m-agent-egress.timer s5m-agent-egress-events.service
journalctl -u s5m-agent-egress.service -u s5m-agent-egress-events.service
```

The installer does not create/edit the config, deploy/restart the Agent,
publish an image, or modify production automatically. Removing the services
does not remove the firewall table; table removal remains an explicit,
separate `controller.py remove` operation after verifying ownership.

### Docker embedded DNS is not yet proven covered

Docker may expose its embedded resolver as `127.0.0.11` inside a container.
A query sent to that loopback resolver is not itself a packet traversing the
host's `input` or `forward` hooks. The embedded resolver's subsequent
upstream packet path and source address depend on Docker's network driver and
must be observed on the actual host. Do not infer coverage merely because the
container's bridge IP appears in the nftables rules.

A repeatable diagnostic harness is available at
`scripts/host-egress/docker-dns-capture-lab.sh`. It creates a uniquely named
temporary bridge network and container, installs only this controller's owned
nftables table, captures the container network-namespace loopback, Docker bridge and external interface, and records
Docker inspect/resolver/rule evidence under `/var/tmp`. It refuses to run
unless `S5M_EGRESS_LAB_CONFIRM=DISPOSABLE_HOST` is set and refuses to replace
an existing per-run lab table or config. It never replaces the production default egress table. It removes only resources it
created. Run it only on a disposable Linux Docker host with `tcpdump`,
`tshark`, `nft`, `iproute2`, Python 3 and Docker installed:

```sh
sudo env S5M_EGRESS_LAB_CONFIRM=DISPOSABLE_HOST \
  S5M_EGRESS_LAB_IMAGE='registry.example/netshoot@sha256:<replace-with-reviewed-64-hex-digest>' \
  bash scripts/host-egress/docker-dns-capture-lab.sh
```

The harness refuses mutable image tags and requires `S5M_EGRESS_LAB_IMAGE` to
be an approved image reference pinned by a full SHA-256 digest. Resolve and
review that digest from the trusted image registry before running the lab;
the placeholder above is not a runnable digest. The harness exercises IPv4 embedded resolver, direct UDP/TCP DNS, real DNS-over-TLS
and DNS-over-QUIC queries using `kdig`, and real DNS-over-HTTPS-over-HTTP/3
wire-format queries using `curl --http3-only`. The pinned lab image must include
`kdig` with DoQ support and a curl build advertising HTTP3. Each DNS path issues
both A and AAAA queries
and reports bridge-side versus external-interface frame counts by record type.
In dual-stack mode, the IPv6-specific probe QNAMEs are also correlated across
bridge and IPv6 external captures, separately for A and AAAA. Set `S5M_EGRESS_LAB_IPV6=1` to request a
dual-stack Docker network and test IPv6 DNS; the host must have a working IPv6
route. The harness resolves the bridge interface from Docker network options
(or Docker's documented default bridge naming convention) and refuses to start
capture if that interface is absent. When the IPv6 egress interface differs
from IPv4, it requires a non-empty dedicated IPv6 capture; when they are the
same, it counts IPv6 DNS/DoT/DoQ/DoH3 frames in the shared capture. The dual-stack
protocol probes use IPv6-specific literal resolver pins and report bridge-side
and external-interface counts separately. After the first capture, the harness
starts the actual Docker event watcher, removes and recreates the same
temporary container with a different IPv4 address, waits for the watcher to
observe the container create/start events and reconcile the nft table, verifies
only the new container address remains, then captures a unique DNS query on the
bridge and external interface. This exercises the live event-driven reconcile
path; the periodic systemd timer remains a separate fallback and is not
time-accelerated or claimed as executed by this harness. The harness also executes the existing certificate-validated IPv4 DoH lookup with curl, pins the DoH endpoint bootstrap to 8.8.8.8, and records its bridge/external TCP/443 frame counts. Separate DoH3 probes use Cloudflare DNS over HTTP/3 with a literal resolver pin and validate the DNS wire response. In dual-stack mode it also executes a certificate-validated IPv6 DoH lookup pinned to `2606:4700:4700::1111`, with separate bridge and external-interface counters. Because the current narrow guard does not block arbitrary TCP/443, direct DoH visibility on the external interface is expected to fail acceptance and demonstrates the remaining policy gap. A separate permitted IPv4 and (in dual-stack mode) IPv6 TCP/443 control probe proves that the external capture interface is live. The harness now runs `capture_acceptance.py` against those counters and writes
`capture-acceptance.json`. The report fails closed when a required container-loopback or bridge-side
positive-control query is absent, when a matching DNS query or TCP/UDP 853
probe appears on the external interface, or when a required counter is missing.
The report treats protocol-level query evidence separately from port counters.
DoT and DoQ are real DNS application queries; after the guard is applied, their
attempts must appear on the bridge, fail to complete, and remain absent from
the external interface. DoH3 is a real DNS wire-format query over HTTP/3. The
current narrow guard does not block arbitrary UDP/443, so direct DoH3 external
visibility is an expected policy-gap finding and must fail acceptance. This
remains a staging-host capture test, not proof of every production route.

Before enabling this guard in production, use a disposable Docker host to:

1. Record `docker inspect` network mode, network driver, container PID and
   assigned IPv4/IPv6 addresses.
2. Inspect the container's `/etc/resolv.conf` and record whether
   `127.0.0.11` is configured.
3. Capture traffic on both the Docker bridge and the host's external
   interface while issuing unique test queries through the container's
   configured resolver and directly to external DNS/DoT endpoints.
4. Verify that blocked packets are dropped and no corresponding query reaches
   the external interface; repeat for IPv4 and IPv6, UDP and TCP.
5. Recreate the container with a changed IP and repeat the capture after
   reconciliation.

A host-side source-IP rule is not accepted as proof for Docker embedded DNS
until these packet captures demonstrate the forwarding path. The controller
does not perform this packet-capture audit automatically. Optional systemd
event and timer units do provide eventual rule reconciliation, but they do not
prove the embedded-DNS forwarding path or provide a signed readiness result.

## Linux container pre-s6 quarantine startup gate (opt-in)

Both Linux Agent images (with and without SmartDNS) now include
`/etc/cont-init.d/19-host-quarantine-gate`. It runs after local config
recovery and image-pinned GeoIP/GeoSite preparation but before s6 starts any
Agent, Mihomo or SmartDNS service. When
`S5M_HOST_QUARANTINE_REQUIRED=1`, the gate repeatedly invokes
`/app/s5m-agent --verify-host-quarantine-proof` and does not release s6 until
the signature, 60-second freshness, host boot ID, current network namespace
inode, and exact interface indexes/address sets all validate. It waits
indefinitely rather than exiting/restarting, so the host can inspect the
running-but-not-ready container and publish a fresh proof. The verifier reads
the proof, Ed25519 public key and host boot ID from
`/run/s5m-agent-quarantine/{proof.json,ed25519-public.pem,host-boot-id}`.

The image default remains `S5M_HOST_QUARANTINE_REQUIRED=0`; deployment scripts
do not yet set the flag or mount the host runtime directory. Do not enable the
flag until the next deployment-integration layer mounts the host directory
read-only and invokes the host reconciler before health/readiness checks.
RouterOS images are intentionally unchanged and do not use the Linux Docker
host proof gate.

## Runtime publication of the signed quarantine proof

The runtime reconciler now invalidates any previous public proof before it
reads config or Docker identity, installs the identity-bound nft policy,
performs an additional kernel table readback, signs a 60-second proof to a
staging file, then rechecks both Docker identity and the exact kernel listing.
Only after those checks and durable state persistence does it atomically
publish `/run/s5m-agent-quarantine/proof.json`. If signing, identity
revalidation, kernel readback or publication fails, the public proof remains
absent. A post-sign kernel drift installs the deny-only policy and keeps
readiness blocked. The reconciler records `proof_issue_failed` separately so
a same-generation retry can recover without accepting a lower generation.

The existing `install-host-controller.sh` now installs the quarantine
publisher modules and provisions the host-only Ed25519 keypair. After
creating a root-owned mode-0600 `/etc/s5m-agent-quarantine/config.json` with
the exact Agent container name, monotonically increasing generation, literal
Master TCP endpoint tuples and Bootstrap DoT IPs, the host operator can invoke:

```sh
sudo /usr/local/libexec/s5m-agent-egress/quarantine_runtime_controller.py apply \
  --config /etc/s5m-agent-quarantine/config.json
```

The private signing key remains at
`/etc/s5m-agent-egress/attestation-keys/ed25519-private.pem`; the public proof
is written to the ephemeral `/run/s5m-agent-quarantine/proof.json` path.
Never mount the private key into the container. This publisher is still an
opt-in host operation: deployment scripts do not yet invoke it, the proof,
public key and host boot ID are not yet mounted into the container, and no
s6 startup gate consumes the proof. Do not treat the proof file as readiness
until the following integration layer is merged and packet-level acceptance
passes.

## Signed host quarantine proof contract (verification primitive)

The next integration layer uses a separate domain-separated Ed25519 proof:
`s5m.agent-quarantine.attestation.v1`. Its canonical payload binds the
quarantine generation, full Docker container ID, Docker/network identity
digest, policy digest, kernel nftables readback digest, host boot ID, network
namespace inode, and each Docker-attached container interface's exact name,
ifindex, and IPv4/IPv6 address set. The proof lifetime is capped at 60 seconds.
The host issuer uses the existing host-only Ed25519 private-key trust anchor;
the private key is never copied into the Agent container. The container-side
Go verifier receives only the public PEM, proof document, and read-only host
boot-ID file, then checks the signature, freshness, boot ID, its own network
namespace inode, and its live interface indexes/address sets.

The issuer and verifier are intentionally delivered as contract primitives
first. This commit does **not** publish the proof from the runtime reconciler,
mount proof/key/boot-ID files, or gate s6 services. It also does not establish
packet-level isolation for Docker embedded DNS, Mihomo TUN or direct bypass.
Until the subsequent lifecycle integration and packet-capture acceptance are
merged, no component may treat the existence of a proof file as readiness and
Staging remains blocked.

## Identity-bound full-protocol quarantine compiler (in progress)

The separate `quarantine_policy.py` compiler now binds the drop policy to the
exact host-side veth peer interfaces discovered from the running container's
network namespace. `container_identity.py` correlates Docker-assigned network
addresses with container interface indexes and the host's veth peer indexes,
and includes the network-namespace inode and veth ifindex/iflink pair in the
identity digest. The compiler places exact Master endpoint and TCP/853
Bootstrap exceptions before an unconditional `iifname "<host-veth>" drop`
in both host `input` and `forward` hooks. It no longer relies on source-IP
matching for the primary drop decision, so changing or spoofing packet source
addresses does not bypass the interface-bound rule. The deny-only emergency
fallback also drops on the old and newly observed veth interfaces.

This is a stronger enforcement primitive for packets that actually enter the
host through the inspected Docker bridge veth. It is not yet a complete
runtime quarantine: the reconciler still inspects an already-running
container, there is no pre-network-attachment gate, no signed container-side
quarantine proof, no authorization-lifecycle wiring, and no packet-capture
acceptance of TCP/UDP across both families or the Mihomo TUN/direct-bypass
paths. Docker embedded DNS may also create host-originated upstream traffic
that does not enter through the Agent veth; that path remains separately
unproven. Keep readiness and Staging blocked until those dependencies are
implemented and packet-level acceptance passes.

## What it does not enforce

This guard does **not** block arbitrary DoH or other HTTPS over TCP/443.
It does not prove that SmartDNS traffic uses a particular proxy, does not
attest the Mihomo TUN path, does not cover host-network containers, and does
not implement RouterOS firewall rules. A resolver listed as a TCP/853
bootstrap exception can see queries sent directly to that resolver; TLS
protects the transport, not the resolver from seeing query contents.

Therefore this guard is not a complete zero-leak guarantee and is not yet
wired into deployment or readiness. Do not mark DNS ready based only on
successful application of this table. Full egress allowlisting (including
proxy/controller destinations and DoH threat model), packet-capture negative
tests, RouterOS parity, and a signed/fresh runtime attestation remain required.

## Configuration

Create `/etc/s5m-agent-egress/config.json` as root:root mode 0600, with
root-owned, non-group/world-writable parent directories:

```json
{
  "version": 1,
  "container": "s5m-agent",
  "bootstrap_ipv4": ["223.5.5.5", "223.6.6.6"],
  "bootstrap_ipv6": []
}
```

Only literal, canonical, global unicast IP addresses are accepted. Hostnames,
duplicate addresses, unknown keys, and unsupported schema versions are
rejected. The allowlist must exactly match the bootstrap IP exceptions used by
the active Mihomo configuration; do not add SmartDNS's ordinary upstream
resolvers here.

The optional `table` field is reserved for isolated disposable tests. Production
configuration should omit it and use the default `s5m_agent_dns_egress` table.

Signed Host Egress Attestation is opt-in. Set `"attestation_enabled": true` only
after the host keypair has been provisioned and the Agent-side public-key mount
and verifier rollout is ready. When enabled, the controller invalidates any
previous proof before a policy mutation, then signs only after nft apply and
kernel readback plus a post-readback Docker identity check and active Agent
lifecycle/config binding. A still-valid proof is reused only after the
controller re-reads Docker identity, active config/lifecycle and kernel nft
state, verifies the Ed25519 signature, and enforces the 120-second freshness
window. The 15-second reconciliation timer therefore does not increment host
generation when nothing has changed. Expired, malformed, mismatched, or
unverifiable evidence is revoked before a fresh transaction. If signing fails, the successfully applied nft policy
is retained while readiness remains blocked. The controller does not mount
attestation files into the Agent or send Server ACKs in this stage. The default
is false, preserving existing deployments.
The controller rejects arbitrary table names and permits only the production
name or the dedicated `s5m_agent_dns_egress_lab_*` test namespace.

## Typed DNS extractor CLI

The Go Mihomo DNS extractor can emit the exact JSON array consumed by
`generate_plan.py --dns-extractor-json`. Run it against the fully merged,
active Mihomo config (not a template or source fragment):

```sh
(cd server && go run ./cmd/dns-plan-extractor \\
  --config-file /run/s5m-agent/active-merged-config.yaml) \\
  > /run/s5m-agent/dns-extractor.json
```

The command writes only the typed JSON array to stdout and diagnostics to
stderr. It opens the config without following symlinks, requires a regular
file, enforces a 16 MiB bound, and when run as root requires a root-owned file
that is not group/world-writable. The output preserves DNS endpoint role,
protocol, routing intent, proxy-group identity and stable source path. The
extractor does not resolve DNS or sign evidence; provide the separate
root-owned source-path-to-evidence map to the Python generator. Its output
must be stored as a protected root-owned regular file before being passed to
`generate_plan.py`.

## Commands

Run on the Docker host as root, after installing Python 3 and nftables:

```sh
python3 scripts/host-egress/controller.py check
python3 scripts/host-egress/controller.py render
python3 scripts/host-egress/controller.py apply
python3 scripts/host-egress/controller.py remove
```

- `check` validates the protected config and live container identity without
  changing host state.
- `render` prints the proposed rules without changing host state.
- `apply` syntax-checks the complete nft transaction before applying it.
- `remove` removes only the table carrying this controller's exact ownership
  comment. It refuses to delete a table with a different owner.

This controller is not auto-installed or auto-applied by Agent deployment.
Its separate host installer is opt-in. Test it on a disposable staging host
and capture both IPv4 and IPv6 traffic before production consideration.


## Egress plan validation and active-config binding

The side-effect-free plan validator can additionally bind a plan to the exact
active, fully merged Mihomo config artifact. Supply that artifact explicitly;
the CLI hashes its bytes with SHA-256 and rejects a plan whose
`config_sha256` differs:

```sh
python3 scripts/host-egress/plan.py /etc/s5m-agent-egress/plan.json \
  --config-file /run/s5m-agent/active-merged-config.yaml
```

The path above is an example and must be replaced with the actual active
merged-config artifact supplied by the Agent runtime. The plan and config
artifacts are opened as regular files without following symlinks and are
size-bounded. Do not substitute a
template, source fragment, or an unmerged provider file. The plan validator
does not discover the active file, resolve DNS, authenticate the plan issuer,
or prove that the artifact is the one currently loaded by Mihomo. Those
runtime identity and provenance checks remain separate integration work.
## Read-only Plan v2 Controller preflight

`preflight_plan_v2.py` is the first Controller-side integration boundary. It
reopens the exact active merged-config artifact, Plan, trust store, Evidence
map, signed Evidence files and Go extractor JSON as bounded protected files.
It independently verifies every signed DNS Evidence document and requires an
exact one-to-one match between the Go extractor's typed DNS endpoints and the
Plan v2 `dns_upstreams` entries, including source path, host, port, endpoint
role, protocol, routing intent and proxy-group identity.

Generate the typed extractor output from the same active config bytes:

```sh
(cd server && go run ./cmd/dns-plan-extractor \
  --config-file /run/s5m-agent/active-merged-config.yaml) \
  > /run/s5m-agent/dns-extractor.json
```

Then run the read-only preflight:

```sh
sudo python3 scripts/host-egress/preflight_plan_v2.py \
  /etc/s5m-agent-egress/plan.json \
  --config-file /run/s5m-agent/active-merged-config.yaml \
  --trust-store /etc/s5m-agent-egress/dns-trust.json \
  --evidence-map /etc/s5m-agent-egress/dns-evidence-map.json \
  --extractor-json /run/s5m-agent/dns-extractor.json
```

The command is deliberately not called by `controller.py apply`. It never
invokes nftables, Docker mutation, systemd, or policy installation. Its
`apply_authorized=false` result is validation only: it does not prove that
the config artifact is the one currently loaded by Mihomo, bind immutable
container/network identity, attest proxy routing, or authorize firewall
changes. The existing v1 controller behavior remains unchanged until those
independent gates and the atomic transaction/read-back/rollback implementation
are complete.

## Plan v2 trusted apply boundary

The future Controller integration contract is documented in
[`docs/HOST-EGRESS-PLAN-V2-CONTROLLER-APPLY-CONTRACT.md`](../../docs/HOST-EGRESS-PLAN-V2-CONTROLLER-APPLY-CONTRACT.md).
It requires independent Plan/Evidence verification before any mutation,
typed extractor parity, immutable container/config identity checks, routing-
aware policy compilation, atomic nftables replacement, read-back and rollback.
These are requirements, not current capabilities. The existing controller
continues to use its narrow v1 configuration; Plan v2 is not accepted by
`apply`, and no Plan v2 firewall policy is currently enforced.

## Trusted DNS Evidence signer requirements

The normative production trust boundary and signer/key lifecycle contract is
documented in
[`docs/HOST-EGRESS-DNS-EVIDENCE-SIGNER-CONTRACT.md`](../../docs/HOST-EGRESS-DNS-EVIDENCE-SIGNER-CONTRACT.md).
It is a design contract, not a signer implementation. Do not create production
Evidence by signing caller-supplied DNS answers or by keeping an unrestricted
private key on the Agent host. The signer must resolve independently through
an administratively provisioned resolver, authenticate its caller, enforce
generation/replay controls, and protect its private key outside the Agent host.

## Independent schema-v2 DNS evidence verification (staging tool)

`verify_plan_evidence.py` independently reopens every signed DNS evidence
document referenced by a schema-v2 plan. It verifies the Ed25519 signature,
resolver trust binding, active config digest, generation, query name/type,
answer addresses, TTL and expiry, then recomputes the exact evidence-set
digest and compares the result with the plan. Literal-IP endpoints remain
evidence-free and must be exactly pinned by the plan.

The plan, active config, trust store, evidence map and each evidence document must be root-owned bounded regular files (mode 0600 or stricter), with root-owned non-writable parent directories. The evidence map is a root-owned JSON file (mode 0600 or stricter). Its keys
must exactly match hostname DNS endpoint `source_path` values; values are one
or two relative evidence paths (A and/or AAAA) resolved relative to the map
file. The trust store and each evidence document are also root-owned bounded
regular files. Example map:

```json
{
  "dns.nameserver[0]": ["evidence/resolver-a.json", "evidence/resolver-aaaa.json"]
}
```

Run the independent verifier on a disposable/staging host:

```sh
sudo python3 scripts/host-egress/verify_plan_evidence.py /etc/s5m-agent-egress/plan.json \
  --config-file /etc/s5m-agent-egress/active.yaml \
  --trust-store /etc/s5m-agent-egress/dns-trust.json \
  --evidence-map /etc/s5m-agent-egress/dns-evidence-map.json
```

This is an independent validation primitive only. The current nftables
controller still consumes its legacy narrow v1 config and does not consume
schema-v2 plans or this verifier's result. A successful verifier invocation
does not authorize firewall changes, prove proxy/TUN routing, or constitute
readiness attestation. Controller integration must preserve these checks
inside the trusted apply path before any policy compilation or mutation.


## Experimental Plan v2 controller transaction path

scripts/host-egress/plan_v2_controller.py is an explicit, opt-in path for
validating and applying the Plan v2 compiler output. It is intentionally not
wired into the legacy v1 controller, systemd timer/event units, Agent deploy,
or readiness ACK.

The Plan v2 artifact must be root-owned, mode 0600 or stricter, and no larger
than 1 MiB. Its bootstrap IPv4/IPv6 lists must exactly match the existing
controller configuration. The command reuses the controller lock, checks the
candidate with `nft -c`, revalidates immutable Docker container identity
immediately before mutation, applies one nft transaction, and requires exact
kernel readback. If apply/readback fails, it restores and verifies the exact
previous owned table; a newly created table is removed and absence verified.

Run only on a disposable/staging host after reviewing the plan and disabling
the legacy v1 reconciler. The command refuses to apply while the v1 timer or
event service is active or enabled:

```sh
sudo systemctl disable --now s5m-agent-egress.timer s5m-agent-egress-events.service
sudo python3 scripts/host-egress/plan_v2_controller.py check --plan /etc/s5m-agent-egress/plan-v2.json
sudo python3 scripts/host-egress/plan_v2_controller.py render --plan /etc/s5m-agent-egress/plan-v2.json
sudo python3 scripts/host-egress/plan_v2_controller.py apply --plan /etc/s5m-agent-egress/plan-v2.json
```

Applying Plan v2 invalidates any existing v1 host attestation. This path does
not issue a Plan v2 attestation, enable readiness, or prove zero DNS leakage.
Readiness must remain blocked until the separate v2 attestation/deployment
integration and real-protocol packet-capture acceptance are complete. The
Plan v2 compiler now binds rules to the exact host veth interfaces and applies
an explicit direct-egress allowlist: only the Plan's Master control-plane,
proxy-node, data-source and Bootstrap DoT sockets are accepted. All other
direct egress from those interfaces is dropped, including unlisted TCP/443
DoH and UDP/443 DoH3 attempts. Routed DNS upstream sockets are never added to
the direct allowlist. This is a compiler-level policy result, not packet-level
proof: Docker embedded-DNS upstream forwarding, daemon restart/startup races
and real Master/proxy connectivity still require disposable-host capture
acceptance. The Plan v2 path remains opt-in and is not wired into production
deployment or readiness.
