# S5M Agent for MikroTik RouterOS — Deployment Guide

> Image scope: the RouterOS container uses the same generic Linux **Agent + Mihomo (no-SmartDNS)** image as OpenWrt, iKuai and standard Linux Docker. There is no RouterOS-specific image. RouterOS itself is not a general-purpose Linux host: do not run the Linux Bash/Docker installer on RouterOS.

- Audience: administrators familiar with RouterOS, Container, VETH, firewall and storage.
- Supported image architectures: arm64 and x86_64 (x86_64 maps to the project's amd64 archive).
- Unsupported: arm, arm32 and other architectures.
- Default safety posture: TUN disabled; management UI restricted to the configured LAN management CIDR; Mihomo API 8088 and proxy port 7890 are not published.
- CI/QEMU success is not proof of physical RouterOS hardware/network acceptance.

## 1. Verify platform prerequisites

Run in the RouterOS terminal:

~~~routeros
/system/resource/print
/system/package/print
/system/device-mode/print
/container/print
/file/print
~~~

Before making changes, verify:

1. RouterOS is in the supported 7.x family; check MikroTik's current Container documentation for release-specific requirements.
2. The reported architecture-name is exactly arm64 or x86_64.
3. The container package is installed and enabled.
4. An external SSD/USB disk is mounted and has adequate free space. Prefer external storage for image root-dir, temporary files and persistent Agent data.
5. A current RouterOS export and physical/local recovery access are available.
6. LAN/WAN interface-list names, router LAN address and management CIDR are known.
7. The planned container subnet does not overlap LAN, WAN, VLAN, VPN, static-route or other container networks.

Do not infer architecture from the model name or CPU vendor. Read the actual architecture-name reported by the router.

### Enable Container device mode

Export the current configuration and ensure physical access before requesting the mode change:

~~~routeros
/system/device-mode/update container=yes
~~~

Complete MikroTik's required physical confirmation procedure (Reset/Mode button or the device-specific power-cycle procedure shown by RouterOS). A normal software reboot may not satisfy physical confirmation. Re-run /system/device-mode/print and verify Container is enabled. The project installer does not enable device mode or bypass this requirement.

Official reference: [MikroTik Container documentation](https://manual.mikrotik.com/docs/containers/).

## 2. Download and verify the image on a computer

1. Open [S5M-Server GitHub Releases](https://github.com/Tony855/S5M-Server/releases).
2. Select a formal release and download the matching archive:
   - s5m-agent-VERSION-no-smartdns-linux-arm64.docker.tar.gz
   - s5m-agent-VERSION-no-smartdns-linux-amd64.docker.tar.gz
3. Download SHA256SUMS from the same release.
4. On the computer, run:

~~~bash
sha256sum -c SHA256SUMS
~~~

The selected archive must report OK. If only one archive was downloaded, compare its sha256sum output with the exact matching line in that release's SHA256SUMS.

5. Decompress the verified archive on the computer:

~~~bash
gzip -dk s5m-agent-VERSION-no-smartdns-linux-arm64.docker.tar.gz
~~~

Use the amd64 filename for an x86_64 router. The release archive decompresses to a versioned filename; rename the extracted tar because the installer expects an architecture-specific filename:

~~~bash
# ARM64
gzip -dk s5m-agent-VERSION-no-smartdns-linux-arm64.docker.tar.gz
mv s5m-agent-VERSION-no-smartdns-linux-arm64.docker.tar s5m-agent-no-smartdns-linux-arm64.docker.tar

# x86_64 (the release asset is named amd64)
gzip -dk s5m-agent-VERSION-no-smartdns-linux-amd64.docker.tar.gz
mv s5m-agent-VERSION-no-smartdns-linux-amd64.docker.tar s5m-agent-no-smartdns-linux-amd64.docker.tar
~~~

Use only the block for the router's actual architecture. Create disk1/s5m-agent/ in WinBox Files (replace disk1 with the actual mounted disk name) and upload the renamed tar into that directory.

Important: the RouterOS script does not calculate or verify SHA-256. Its imageSHA256Verified variable is a manual confirmation gate only. Set it to yes only after the computer-side checksum comparison succeeds. The archive contains the same generic no-SmartDNS Linux image used by the other supported container platforms. The equivalent multi-architecture GHCR image is ghcr.io/tony855/s5m-agent-no-smartdns.

Successful GitHub Actions artifacts are for development/testing and are not formal production release assets.

## 3. Prepare persistent storage

Adjust the disk name as required:

~~~routeros
/file/make-directory disk1/s5m-agent
/file/make-directory disk1/s5m-agent/root
/file/make-directory disk1/s5m-agent/data
/file/make-directory disk1/tmp
~~~

Expected layout:

~~~text
disk1/
├── s5m-agent/
│   ├── s5m-agent-no-smartdns-linux-arm64.docker.tar
│   ├── s5m-agent-routeros-install.rsc
│   ├── root/
│   └── data/
└── tmp/
~~~

- root/ is the container image root directory.
- data/ is mounted as persistent container /data.
- tmp/ is the RouterOS Container temporary directory.

The installer creates or validates the dedicated /data mount. Keep it pointing to the same RouterOS directory during ordinary upgrades. It stores Agent identity/binding and runtime configuration. Removing or replacing it can make the node appear to be a new Agent.

Reserve adequate free space for image extraction, GeoIP data and runtime updates. Monitor free space after first boot.

## 4. Configure the RouterOS installer

Download the installer from this repository revision:

[RouterOS installer script](../../../scripts/routeros/s5m-agent-routeros-install.rsc)

Upload it to disk1/s5m-agent/. Review the site-specific variables at the top:

| Variable | Meaning | Required action |
|---|---|---|
| diskName | External disk name | Set the actual mounted disk |
| routerLanIP | RouterOS LAN address for management | Set the actual router address |
| managementCIDR | Source subnet allowed to open Agent UI | Restrict to trusted administrators |
| lanInterfaceList | Existing LAN interface-list | Match the router configuration |
| wanInterfaceList | Existing WAN interface-list | Match the router configuration |
| imageSHA256Verified | Manual checksum confirmation | Set yes only after successful verification |

Do not copy the example 192.168.88.1 or 192.168.88.0/24 values without checking your network. Review the entire script before import. Conflict guards intentionally stop rather than deleting existing resources.

## 5. Import and start the container

Run once:

~~~routeros
/import file-name=disk1/s5m-agent/s5m-agent-routeros-install.rsc
~~~

The script performs preflight checks, exports the current RouterOS configuration to a uniquely numbered file under disk1/s5m-agent/, validates the dedicated data mount, sets the Container temporary directory, creates the dedicated VETH topology and scoped firewall/NAT rules, imports the architecture-matched image and starts the container.

Current script defaults:

| Item | Default |
|---|---|
| Container name | s5m-agent |
| Container address | 172.31.255.2/30 |
| RouterOS VETH gateway | 172.31.255.1/30 |
| Management port | TCP 18080 on RouterOS LAN address |
| Container web port | TCP 80 |
| Persistent mount | RouterOS data/ to container /data |
| TUN | Disabled |
| Mihomo API 8088 / proxy 7890 | Not published |

The installer changes the RouterOS global Container tmpdir to the configured external-storage directory. This can affect other RouterOS containers. Record the previous value and assess other containers before proceeding.

### Failure and recovery boundary

The script exports the configuration before network/container changes and checks for resource conflicts. However, the export is a recovery aid, not an automatic transactional rollback. A failure after resources have been created can leave partial resources behind. Do not repeatedly import the script or delete objects by name without inspecting ownership.

If import or startup fails, collect:

~~~routeros
/container/print detail
/container/mounts/print detail
/interface/veth/print detail
/ip/address/print detail
/ip/firewall/nat/print detail
/ip/firewall/filter/print detail
/container/config/print
/log/print where topics~"container"
~~~

Compare the result with the pre-install export. Use local/WinBox access and a reviewed recovery plan. Restore the previous global tmpdir if appropriate. Do not blindly restore a complete router export on a live production router; review the delta first.

## 6. Open the registration page and bind the Agent

From a device inside the configured management CIDR, open:

~~~text
http://ROUTER_LAN_IP:18080/
~~~

Replace ROUTER_LAN_IP with the configured address. The installer maps this restricted RouterOS LAN management port to container TCP/80. It does not create a WAN management entry and does not publish ports 8088 or 7890.

Enter the complete S5M-Server HTTPS base URL and the registration token generated for this specific node. Complete binding, then verify that the node appears in the Server device list and recurring heartbeat/state updates continue. Do not expose the registration page to untrusted networks.

## 7. Configure proxy resources and validate Mihomo

The selected generic image includes Agent and Mihomo, but no SmartDNS. RouterOS, OpenWrt and iKuai use the same image artifact; only the platform container configuration differs. Registration alone does not provide proxy egress.

The generic Agent detects TUN capability from inside the container. The RouterOS installer does not map /dev/net/tun or grant NET_ADMIN, so the expected report is tun_supported=false and the runtime copy keeps TUN disabled. The Master TUN switch remains authoritative: when the container has no TUN capability, only the runtime copy is adjusted; the original Master configuration and its hash are preserved. The Mihomo controller remains on container loopback and ports 8088/7890 are not published.

Configure a valid proxy resource and node configuration in S5M-Server. Then check:

~~~routeros
/container/print detail
/log/print where topics~"container"
~~~

If supported by the installed RouterOS release, open a container shell:

~~~routeros
/container/shell s5m-agent
~~~

Inside the container:

~~~sh
pidof mihomo
test -s /data/config.yaml
wget -q -T 3 -O - http://127.0.0.1:80/api/config
~~~

Verify the Agent API, Mihomo process, persistent data mount, Server heartbeat, applied configuration and real proxy egress. A running container alone is not proof of working proxy traffic.

## 8. Upgrade, backup and rollback

Before upgrading:

1. Export the RouterOS configuration.
2. Back up disk1/s5m-agent/data/ to separate storage.
3. Record the current image archive/version and container parameters.
4. Download the new version and matching SHA256SUMS.
5. Verify the checksum on a computer.
6. Keep the previous image archive until the new version passes validation.

For an ordinary replacement, preserve the same /data mount and Agent identity. Do not delete the data directory. Recreate the container with the new image only after checking the RouterOS container/mount documentation and current installer behavior. If the new image fails, recreate the prior image with its original mount and network parameters.

A full data reset is not an upgrade. It can remove binding and node identity and must be treated as a separately authorized destructive operation.

## 9. Acceptance checklist

- [ ] RouterOS version and actual architecture verified.
- [ ] Container package and device-mode verified.
- [ ] External storage mounted with adequate free space.
- [ ] Release archive checksum verified on a computer.
- [ ] Installer variables match live LAN/WAN and management subnet.
- [ ] RouterOS export saved outside the router as well.
- [ ] Dedicated VETH subnet does not conflict with existing routes.
- [ ] Management UI reachable only from the allowed management subnet.
- [ ] No WAN management entry; ports 8088 and 7890 are not published.
- [ ] Agent binding and recurring heartbeat confirmed.
- [ ] Mihomo process and applied configuration confirmed.
- [ ] Proxy egress and required DNS behavior tested from a real client.
- [ ] Reboot persistence tested during a maintenance window.

This is an operator checklist. Passing project CI or QEMU tests does not mark a specific MikroTik model/RouterOS release as physically accepted.
