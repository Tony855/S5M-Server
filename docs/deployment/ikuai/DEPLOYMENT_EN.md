# S5M Agent on iKuai Enterprise Routers — Deployment Guide

> **Status: experimental compatibility assessment; iKuai is not officially supported yet.** The repository has no iKuai-specific image, bootstrap script, network adapter or physical iKuai acceptance record. This guide defines prerequisites, isolated lab steps and mandatory stop conditions. A container in the running state does not prove transparent proxy functionality.

## 1. Support status and boundaries

The project maintains exactly two generic Linux image variants: Agent + Mihomo without SmartDNS, and Agent + Mihomo + SmartDNS. Both are shared by RouterOS, OpenWrt, iKuai and standard Linux Docker; there are no platform-specific container images.

Availability of the iKuai Docker plugin does not prove that containers can access TUN, NET_ADMIN, route management, DNS interception or persistent mounts. Until platform-specific validation is complete:

- Do not describe iKuai as officially supported.
- Do not run the RouterOS .rsc installer on iKuai.
- Do not use privileged containers or modify the router OS to bypass permission restrictions.
- Do not enable unvalidated TUN, transparent proxy or DNS interception on a production network.

## 2. Collect platform information

Sign in to the iKuai web administration interface and record:

1. Exact device model and full firmware version.
2. CPU architecture and bitness as reported by the device.
3. Docker plugin version, status and available features.
4. Storage device, filesystem, free capacity and mount path after reboot.
5. Container network modes, fixed IP, port mapping and outbound NAT behavior.
6. Whether persistent bind mounts are supported.
7. Whether /dev/net/tun can be passed into a container.
8. Whether the NET_ADMIN capability can be granted.
9. Whether container route changes, DNS listeners and restart recovery are supported.
10. Existing LAN/VLAN/VPN/static-route networks, to avoid subnet conflicts.

The UI and field names may vary by firmware. Use the target device's actual interface; do not assume one firmware's navigation applies to every release.

## 3. Verify Docker and persistent storage

Confirm that the Docker plugin is installed and running and that storage is mounted correctly. Refer to iKuai's official material:

- [iKuai Docker plugin management](https://www.ikuai8.com/index.php?id=679&itemid=522&option=com_content&view=article)
- [iKuai plugin management](https://m.ikuai8.com/support/ymgn/lyym/2019-12-13-06-35-05/2021-03-08-07-27-41.html)

Create a dedicated Agent data directory on persistent storage. Verify that it survives container recreation and router reboot, can be mounted at /data, is writable by the Agent and is not shared as a writable identity directory with unrelated containers.

**Stop if the plugin cannot provide a verifiable persistent mount.** Do not store Agent identity in the disposable container layer.

## 4. Verify architecture and select an image

Use the architecture reported by the device:

| Reported architecture | Docker platform | Decision |
|---|---|---|
| x86_64 | linux/amd64 | Evaluate only after device/plugin compatibility is confirmed |
| aarch64 | linux/arm64 | Evaluate only after device/plugin compatibility is confirmed |
| armv7 / arm32 | Not in current target matrix | Stop |
| Unknown/unverified | Unknown | Stop |

Do not use the RouterOS Release routeros-*.tar.gz archive. It is a MikroTik-specific image.

If the iKuai Docker plugin supports local archive import, download the matching **generic Linux** Docker archive and SHA256SUMS from the same formal release. Verify on a computer:

~~~bash
sha256sum -c SHA256SUMS
~~~

Import only after checksum and architecture both match. For production, record the formal version and image digest; do not rely on a floating latest tag.

## 5. Evaluate container networking

Inventory existing LAN, VLAN, VPN, static routes and Docker networks before planning a dedicated container network. Verify in an isolated lab that:

- the container can reach the S5M-Server HTTPS endpoint;
- required bootstrap DNS endpoints are reachable;
- proxy upstream endpoints are reachable;
- return routing and NAT work;
- the management page is restricted to trusted administration networks;
- no management port is published to WAN;
- iKuai DNS, DHCP and existing forwarding policies are not disrupted.

Do not copy the RouterOS 172.31.255.0/30, VETH, NAT or firewall commands. They are RouterOS-specific, not iKuai Docker configuration.

If the plugin offers only limited host/bridge network modes, validate isolation and port exposure in a lab first.

## 6. Mandatory TUN and transparent-proxy capability gate

This is the most important compatibility check. The Master TUN switch remains available, while the Agent detects `/dev/net/tun` and effective `CAP_NET_ADMIN` inside the container. If unsupported, only the runtime config copy disables TUN; the original Master payload and hash remain unchanged. A container showing running is not sufficient evidence.

| Capability | Pass condition | If it fails |
|---|---|---|
| TUN device | Container can see and open /dev/net/tun | Stop transparent-proxy deployment |
| NET_ADMIN | Required capability can be granted | Stop |
| Route management | Routes can be configured as designed and recover after restart | Stop |
| DNS interception | DNS path is controlled without breaking iKuai DNS/DHCP | Stop |
| Firewall/NAT | Management is restricted and return traffic works | Stop |
| Persistence | Identity, configuration and state survive container recreation | Stop |

Do not manufacture a passing result by disabling health checks, opening the firewall broadly or enabling unrestricted privileged mode.

The project has no iKuai-validated configuration overlay. Even if a generic Linux Agent container can be created, limit initial testing to isolated Agent startup and registration. Do not use it for production transparent proxying until TUN, routing, DNS and traffic acceptance all pass.

## 7. Limited isolated lab procedure

Perform these steps only on a non-production test router or isolated lab network, after architecture, image integrity, persistent storage and port restrictions are verified:

1. Download the matching **generic Linux** Agent image archive from a formal GitHub Release.
2. Download SHA256SUMS from the same release and verify the archive on a computer.
3. Import the image through the iKuai Docker plugin.
4. Create a container with a dedicated persistent directory mounted at /data.
5. Publish only management TCP/80 to a restricted management network. Do not publish Mihomo API 8088, proxy port 7890 or DNS ports.
6. From the isolated management network, open the registration page and bind a test Agent.
7. Check Agent heartbeat, Mihomo process and data persistence.
8. Restart the container and verify identity and binding remain intact.
9. Keep production LAN DNS interception, TUN and transparent proxy disabled until platform-specific implementation and physical acceptance are complete.

If the plugin cannot configure the required capability or device mapping, stop before creating the container. Do not work around the limitation by modifying undocumented system files.

## 8. Acceptance required before official support

- [ ] Verified matrix of iKuai models, firmware versions and CPU architectures.
- [ ] Docker plugin version and reproducible image import/runtime procedure.
- [ ] Persistent mount validation.
- [ ] TUN device mapping validation.
- [ ] NET_ADMIN capability validation.
- [ ] Container routing and restart recovery validation.
- [ ] IPv4/IPv6 DNS path and failure-degradation validation.
- [ ] Management-plane and WAN exposure security validation.
- [ ] Real proxy egress IP and DNS leak validation.
- [ ] Image upgrade, rollback and data-retention validation.
- [ ] CI regression tests and acceptance on at least one physical iKuai router.

**Conclusion:** Until every required check passes, iKuai remains under compatibility assessment. This guide intentionally does not invent unverified iKuai UI fields, shell commands, Docker arguments or a one-click installer.
