# S5M Agent for MikroTik RouterOS Container 部署手册

> 本手册在 RouterOS Container 中部署通用 Linux **S5M Agent + Mihomo（无 SmartDNS）**镜像。它与 OpenWrt、爱快及标准 Linux Docker 使用同一个镜像，不存在 RouterOS 专用镜像。RouterOS 本身不是 Linux 主机，不能直接运行普通 Linux 安装脚本。

- 适用对象：熟悉 RouterOS、容器、VETH 与防火墙配置的管理员
- RouterOS：以设备实际安装版本和 MikroTik 当前 Container 手册为准；项目 CI 不等于真实硬件认证
- 推荐方式：使用外接 SSD / USB 存储保存镜像 root-dir 与持久化数据
- 默认安全策略：TUN 关闭；只通过受限管理网访问 Agent TCP/80；不发布 Mihomo API 8088

## 快速一键部署（推荐）

仓库提供 RouterOS 原生脚本：[`scripts/routeros/s5m-agent-routeros-install.rsc`](../scripts/routeros/s5m-agent-routeros-install.rsc)。脚本适用于 ARM64 / AMD64，会按设备 `architecture-name` 自动选择镜像文件。它不会在 RouterOS 上运行 Bash、Docker 或下载 GHCR 镜像。

### A. 在电脑上准备镜像

1. 打开本仓库 [Releases](https://github.com/Tony855/S5M-Server/releases)，选择目标正式版本。
2. 下载 `s5m-agent-VERSION-no-smartdns-linux-arm64.docker.tar.gz`（RB5009 应以设备报告的 `arm64` 为准）或 `s5m-agent-VERSION-no-smartdns-linux-amd64.docker.tar.gz`，并同时下载 `SHA256SUMS`。
3. 如需使用未正式发布的 CI 构建产物，才从 [Actions](https://github.com/Tony855/S5M-Server/actions) 下载对应 workflow run 的 RouterOS artifact。
4. 在电脑上校验镜像：

```bash
sha256sum -c SHA256SUMS
```

如果只下载单个归档，可用 `sha256sum s5m-agent-VERSION-no-smartdns-linux-arm64.docker.tar.gz` 与 Release 页面提供的 SHA256SUMS 对应行人工核对。

必须显示 `OK`。在电脑上执行 `gzip -dk s5m-agent-VERSION-no-smartdns-linux-arm64.docker.tar.gz`（AMD64 则替换文件名），然后将解压文件重命名为 `s5m-agent-no-smartdns-linux-arm64.docker.tar` 或 `s5m-agent-no-smartdns-linux-amd64.docker.tar`，再上传到 RouterOS 外接磁盘的 `disk1/s5m-agent/` 目录。该目录需先在 WinBox Files 中建立。

### B. 上传并编辑安装脚本

将 `s5m-agent-routeros-install.rsc` 上传到同一目录。用文本编辑器修改脚本顶部的「现场参数」：

- `diskName`：外接磁盘名称，默认 `disk1`；
- `routerLanIP`：RouterOS 实际 LAN 地址，默认示例 `192.168.88.1`；
- `managementCIDR`：允许打开 Agent 管理页面的管理网段，默认示例 `192.168.88.0/24`；
- `lanInterfaceList` / `wanInterfaceList`：必须与设备现有 interface-list 名称一致；
- 确认电脑端 SHA-256 校验成功后，将 `imageSHA256Verified` 从 `no` 改为 `yes`。

**不要照搬默认 LAN 地址和管理网段**；如果现场网络不是默认配置，必须修改后再运行。脚本会预检 RouterOS 7.x、CPU 架构、Container package、device-mode、LAN/WAN interface-list、管理 IP 和网段冲突。

### C. 在 RouterOS 执行一次导入

```routeros
/import file-name=disk1/s5m-agent/s5m-agent-routeros-install.rsc
```

脚本会先把当前 RouterOS 配置导出到外接磁盘的 `disk1/s5m-agent/pre-s5m-agent-1.rsc`（若文件已存在会自动递增编号），然后创建独立 VETH 网络（默认容器 `172.31.255.2/30`）、出站 NAT、受限管理端口转发、独立 `/data` 持久化挂载，并导入和启动匹配架构的镜像。建议把该配置导出文件下载到电脑另行保存。管理页面默认地址：

```text
http://192.168.88.1:18080/
```

请将上面的 IP 替换为你实际配置的 `routerLanIP`。

### 安全边界与重复执行

- 脚本不会自动开启 Container device-mode，也不会尝试绕过 MikroTik 的实体确认流程。
- 脚本要求你先在电脑端完成 SHA-256 校验；RouterOS 脚本自身不验证 SHA-256。
- 脚本发现同名容器、VETH、冲突 IP 或已有但指向不同目录的持久化 mount 时会停止，不会删除旧资源。
- 管理入口只允许指定管理网段访问 RouterOS LAN IP 的 TCP/18080；不会创建 WAN 入口，也不会转发 8088 / 7890。
- 不启用 TUN，不修改现有 bridge，不清空防火墙，不删除容器。
- 脚本使用 MikroTik 官方 VETH 网关地址直接配置在 VETH 接口上的 NAT 拓扑，不要求创建额外 bridge。
- 若中途失败，先检查 `/container/print detail`、`/interface/veth/print detail`、`/ip/firewall/nat/print` 和 `/log/print where topics~"container"`，不要直接反复运行或手工删除未知资源。

**限制：** CI 静态安全检查与 AMD64/ARM64 容器测试不等于 RouterOS 真实设备语法和网络验收。首次部署前应备份 RouterOS 配置，并确保可通过本地控制台/WinBox 回退。

## 1. 镜像和支持范围

| RouterOS \`architecture-name\` | 项目镜像 | 支持 |
|---|---|---|
| \`x86_64\` | \`s5m-agent-routeros-amd64\` | 是 |
| \`arm64\` | \`s5m-agent-routeros-arm64\` | 是 |
| \`arm\` / \`arm32\` | 无 | 否 |
| 其他架构 | 无 | 否 |

先在 RouterOS 执行：

\`\`\`routeros
/system/resource/print
/system/package/print
/system/device-mode/print
/container/print
\`\`\`

确认设备架构、RouterOS 版本、已安装 \`container\` package、存储挂载情况。不要根据 CPU 品牌或型号名称猜架构。MikroTik 部分采用 EN7562CT 的设备只支持 arm32v5 容器，不能运行本项目的 arm64 镜像。

容器功能有物理安全确认步骤。启用前备份配置并确保有设备现场访问能力：

\`\`\`routeros
/system/device-mode/update container=yes
\`\`\`

按设备提示在规定时间内按 Reset/Mode 按钮或执行断电重启确认；普通软件 reboot 可能不会完成确认。完成后重新检查：

\`\`\`routeros
/system/device-mode/print
/container/print
\`\`\`

Container 是高权限攻击面。只运行可信镜像，限制管理入口，避免把容器端口直接暴露到互联网。MikroTik 强烈建议使用外接磁盘；不建议把镜像层和持续写入的数据放在容量有限的内部闪存。

## 2. 获取并校验镜像

### 从 GHCR 或 GitHub Release 获取通用 Linux 镜像

1. 打开本仓库 [Releases](https://github.com/Tony855/S5M-Server/releases)。
2. 下载与设备架构匹配的 `s5m-agent-VERSION-no-smartdns-linux-amd64.docker.tar.gz` 或 `s5m-agent-VERSION-no-smartdns-linux-arm64.docker.tar.gz`，以及同一 Release 的 `SHA256SUMS`。
3. 在电脑上执行 `sha256sum -c SHA256SUMS`，确认全部归档校验通过。
4. 使用 `gzip -dk <no-smartdns-archive>.docker.tar.gz` 解压，并将文件重命名为 `s5m-agent-no-smartdns-linux-amd64.docker.tar` 或 `s5m-agent-no-smartdns-linux-arm64.docker.tar`，上传到 RouterOS 外接磁盘的 `disk1/s5m-agent/`。

该归档是通用 Linux no-SmartDNS 镜像，不是 RouterOS 专用构建。相同镜像也发布到 GHCR：`ghcr.io/tony855/s5m-agent-no-smartdns`。

### 镜像变体

本手册的安装脚本使用无 SmartDNS 变体。需要 SmartDNS 时，可改用同一通用 Linux SmartDNS 镜像；不要再寻找或下载 RouterOS 专用镜像。两个变体均支持 AMD64 / ARM64。

## 3. 准备持久化目录

以下示例假设 RouterOS 已挂载外接磁盘 \`disk1\`。如果设备上的磁盘名称不同，先用 \`/file/print\` 确认并替换所有路径。

在 RouterOS Files 中创建目录，或通过终端执行：

\`\`\`routeros
/file/make-directory disk1/s5m-agent
/file/make-directory disk1/s5m-agent/root
/file/make-directory disk1/s5m-agent/data
/file/make-directory disk1/tmp
\`\`\`

创建专属持久化挂载：

\`\`\`routeros
/container/mounts/add list=MOUNT_S5M_DATA src=disk1/s5m-agent/data dst=/data
\`\`\`

\`/data\` 必须长期指向同一个 RouterOS 目录。它保存 Agent 主控地址和注册凭据、稳定机器码、节点 Mihomo YAML、Mihomo 内核及更新回滚文件。重建容器时必须复用该挂载；不要清空或换用新目录，否则节点身份和配置可能丢失。

容器的 \`root-dir\` 是镜像根文件系统，不等于持久化 \`/data\`。两者应使用不同目录。 请为镜像层和持久化数据预留充足空间：建议外接存储至少预留 1 GB 可用空间，并在升级及 GeoIP、GeoSite 数据首次下载期间监控剩余空间。Mihomo 首次加载可能下载 GeoIP MMDB 和规则数据库；空间不足会导致内核反复启动失败并出现 `no space left on device`。

## 4. 手工部署的隔离网络和管理入口（可选）

本节是**手工创建 RouterOS 容器网络**时使用的替代步骤，不是上方一键安装脚本的执行步骤。一键脚本使用 VETH 自带的 `gateway` 参数，并将网关地址直接配置在 VETH 接口上，不创建或修改 bridge；手工部署可按本节使用独立 bridge 拓扑。两种方式二选一，不要在同一容器网络上混合执行，也不要在一键脚本成功后再重复添加本节资源。

以下手工示例使用独立的容器网段，避免把容器直接桥接到 LAN 后暴露所有容器端口：

- RouterOS 容器网关：\`172.31.255.1/30\`
- Agent 容器地址：\`172.31.255.2/30\`
- 管理入口：RouterOS LAN 地址的 TCP/18080，转发到容器 TCP/80
- 仅允许指定管理网段访问；请把示例中的 LAN 网段、RouterOS LAN 地址替换成现场实际值

先确认 \`172.31.255.0/30\` 未被现有网络使用，再执行：

\`\`\`routeros
/interface/bridge/add name=br-s5m-agent
/interface/veth/add name=veth-s5m-agent address=172.31.255.2/30 gateway=172.31.255.1
/ip/address/add address=172.31.255.1/30 interface=br-s5m-agent
/interface/bridge/port/add bridge=br-s5m-agent interface=veth-s5m-agent
\`\`\`

确保容器出站流量可访问主控 HTTPS、DNS 和 Mihomo 所需上游。若现有 WAN masquerade 规则未覆盖该容器网段，可添加：

\`\`\`routeros
/ip/firewall/nat/add chain=srcnat action=masquerade src-address=172.31.255.0/30 out-interface-list=WAN comment="S5M Agent container outbound"
\`\`\`

创建管理端口转发。下面的 \`192.168.88.1\` 是示例 RouterOS LAN 地址，\`192.168.88.0/24\` 是示例管理网段，必须替换：

\`\`\`routeros
/ip/firewall/nat/add chain=dstnat in-interface-list=LAN src-address=192.168.88.0/24 dst-address=192.168.88.1 protocol=tcp dst-port=18080 action=dst-nat to-addresses=172.31.255.2 to-ports=80 comment="S5M Agent management only"
/ip/firewall/filter/add chain=forward in-interface-list=LAN src-address=192.168.88.0/24 dst-address=172.31.255.2 protocol=tcp dst-port=80 connection-nat-state=dstnat action=accept comment="Allow S5M Agent from management LAN"
\`\`\`

检查现有防火墙规则顺序，确保上述受限允许规则位于会丢弃该转发流量的规则之前。不要添加面向 WAN 的 18080 转发；不要转发容器的 8088、7890 或其他端口。若你的 LAN interface-list 或默认防火墙结构不同，应按现有策略调整，而不是直接粘贴示例。

## 5. 导入并启动容器

先把已校验的镜像 tar 上传到 \`disk1/s5m-agent/\`。以下以 AMD64 为例；ARM64 请替换 tar 文件名：

\`\`\`routeros
/container/add file=disk1/s5m-agent/s5m-agent-no-smartdns-linux-amd64.docker.tar interface=veth-s5m-agent root-dir=disk1/s5m-agent/root mountlists=MOUNT_S5M_DATA name=s5m-agent start-on-boot=yes logging=yes
\`\`\`

等待镜像导入完成。首次导入时容器通常先显示为 stopped；确认导入结束后启动：

\`\`\`routeros
/container/print detail
/container/start [find where name="s5m-agent"]
\`\`\`

查看运行状态和日志：

\`\`\`routeros
/container/print detail
/log/print where topics~"container"
\`\`\`

容器应保持 running。不要通过把容器设置为 \`user=0:0\` 或随意映射设备节点来“解决”启动问题；本镜像按其入口和服务定义运行，不需要为了普通注册/心跳而开启 TUN 权限。

## 6. 注册 Agent 并验证主控通信

从允许访问的管理终端打开：

\`\`\`text
http://<RouterOS-LAN-IP>:18080/
\`\`\`

输入主控 HTTPS 地址和该节点专属注册 Token。完成注册后，在主控节点列表确认：

- 节点成功出现，状态持续在线；
- CPU 架构与设备一致（Linux 容器报告 amd64 或 arm64）；
- Agent 心跳、Mihomo 版本和状态字段持续更新；
- 主控能够向该节点下发节点独立 Mihomo YAML；
- 配置同步后 \`config_sha256\` 更新，\`last_error\` 无持续错误。

容器内可通过 RouterOS shell 辅助检查：

\`\`\`routeros
/container/shell s5m-agent
\`\`\`

在容器 shell 中检查 API 和进程：

\`\`\`sh
wget -q -T 3 -O /dev/null http://127.0.0.1:80/api/config
pidof mihomo
test -s /data/config.yaml
\`\`\`

退出容器 shell 后回到 RouterOS 终端。若 Agent 无法注册，优先检查容器 DNS、默认路由、出站 NAT、主控 HTTPS 证书与时间同步；不要先开启 TUN。

## 7. 节点 YAML、DNS 与 TUN 设置

当前部署脚本不包含 SmartDNS，使用通用 Linux Agent + Mihomo 镜像。节点独立配置仍由主控下发。Agent 在容器内部检测 `/dev/net/tun` 和有效的 `CAP_NET_ADMIN`；RouterOS 安装脚本默认不映射 TUN 设备或授予 NET_ADMIN，因此通常会报告 `tun_supported=false`，并仅在运行配置副本中关闭 TUN。

首次上线建议：
- 当容器不具备 TUN 能力时，Agent 在配置事务入口会关闭运行副本中的 TUN，并清除 `inet4-address`、`inet6-address`、`auto-route`、`auto-redirect`、`auto-detect-interface`、`strict-route`、`dns-hijack` 和路由排除项；DNS 同时强制为 `redir-host` 并移除 Fake-IP 地址池。即使主控下发的 YAML 含 `tun.enable: true`，主控原始配置和 SHA-256 不变，运行配置副本会按容器能力处理；
- Agent 保留主控原始 YAML 的 SHA-256 协议载荷，运行时安全副本单独处理；

- \`tun.enable: false\`；
- 不将 \`external-controller: 127.0.0.1:8088\` 改成公网或 LAN 监听；
- 保留非空 Mihomo API \`secret\`；
- 先验证 DNS bootstrap、主控域名解析、Agent 心跳和 Mihomo 配置加载；
- 不把容器 TCP/80 误认为 HTTP/SOCKS 代理端口。

### RouterOS 控制面 DNS 引导

RouterOS Agent 不依赖容器继承的系统 DNS 来解析主控域名。Agent 的 Go DNS 解析器固定查询 Mihomo 本地监听 `127.0.0.1:5353`；每次主控配置同步时，运行时安全规范化都会重新确保：

- Mihomo DNS 已启用，且只在容器 loopback 的 `127.0.0.1:5353` 监听，使用 `redir-host` 返回真实 A/AAAA；
- `+.v2net.cc` 使用 `tls://223.5.5.5` 和 `tls://223.6.6.6`；
- v2net.cc 域名不走 fake-ip，DoT 上游 IP 使用 DIRECT 规则；
- Agent 的 WebSocket、主控 HTTP 和主控地址排除路由解析都使用这条本地 DNS 路径。

在容器 shell 中可分别检查 Mihomo DNS 与 Agent 自身 Go resolver：

```sh
dig +short +time=4 +tries=1 @127.0.0.1 -p 5353 bind.v2net.cc A
/app/s5m-agent --check-controller-dns bind.v2net.cc
```

两条命令都应返回真实 IP 地址。若失败，检查 RouterOS 出站 NAT/防火墙是否允许容器访问 DoT 上游的 TCP/853，以及是否允许 Agent 访问主控 HTTPS 的 TCP/443。该检查只证明域名解析成功；注册 Token、证书和 WebSocket 连通性仍需单独验收。

**TUN/透明代理不属于本手册已验证功能。** RouterOS 的容器设备节点、capability、策略路由和防火墙行为与普通 Docker Linux 主机不同。只有在具体型号和 RouterOS 版本上完成 \`/dev/net/tun\`、权限、路由回程、DNS 接管和重启验收后，才可考虑单独启用；不要在生产路由器上直接打开开关试验。

## 8. 升级和回滚

### 升级前

1. 记录当前镜像标签、镜像架构、容器配置和 root-dir 路径。
2. 备份 \`disk1/s5m-agent/data/\`，尤其是 \`agent.json\`、\`machine-id\`、\`config.yaml\`、\`bin/mihomo\`。
3. 下载新镜像 tar 并在 PC 上验证 SHA-256。
4. 确认旧镜像 tar 或可重新获取的旧版本仍在手边。

### 升级

远程仓库镜像可在确认新标签已发布后按 RouterOS 当前版本支持的 \`/container/update\` 或 \`repull\` 流程升级。使用离线 tar 时，按镜像导入流程重新创建容器。无论采用哪种方式，都必须保持同一个 \`MOUNT_S5M_DATA\` 持久化目录，并先确认 RouterOS 对 root-dir 的保留/删除行为；不要在没有备份时删除旧容器目录。

### 回滚

如果新镜像不能启动，停止新容器，使用之前保存的旧镜像 tar 或旧标签重新创建容器，复用原来的 \`/data\` 挂载。不要删除 \`/data/bin/mihomo.previous\`，也不要手工覆盖内核文件；Agent 初始化逻辑会在启动前检查并恢复中断的内核更新备份。

## 9. 故障排查

| 现象 | 优先检查 |
|---|---|
| 找不到 Container 菜单 | container package 是否安装、device-mode 是否启用并完成物理确认 |
| 镜像架构不匹配 | \`/system/resource/print\` 的 \`architecture-name\` 与 artifact 是否一致 |
| 导入卡住或空间不足 | 外接盘挂载、剩余空间、\`tmpdir\` 与 \`root-dir\` 是否位于可写磁盘 |
| 容器启动后退出 | \`/container/print detail\`、\`/log/print where topics~"container"\`；确认持久化目录可写 |
| Agent 注册失败 | 容器 DNS、默认路由、WAN masquerade、主控 HTTPS 与注册 Token |
| 主控显示离线 | Agent API/进程、出站连通性、时间同步和主控 URL |
| Mihomo 未运行 | \`/data/config.yaml\` 是否有效、\`/data/bin/mihomo\` 是否可执行、容器架构是否匹配 |
| 重建后机器码变化 | 是否误用了新的 \`/data\` 源目录或丢失原始持久化挂载 |
| 启用 TUN 后断网 | 立即恢复 \`tun.enable: false\`，先排查 RouterOS TUN 与策略路由支持，不要扩大端口暴露 |

## 10. 上线验收清单

- [ ] 设备架构为 x86_64 或 arm64，且与镜像一致。
- [ ] container package、device-mode 和物理确认完成。
- [ ] 镜像 SHA-256 校验通过，导入无错误。
- [ ] 镜像 root-dir 与持久化 /data 位于合适的可写磁盘。
- [ ] 容器开机自启，重启后 Agent 身份和配置不变。
- [ ] 只有管理网可访问 TCP/80；8088、7890 未对 LAN/WAN 发布。
- [ ] Agent 注册成功，主控心跳持续在线。
- [ ] 节点 YAML 同步成功，配置 SHA-256 更新。
- [ ] Mihomo 内核升级和回滚在目标设备完成实测。
- [ ] TUN 保持关闭，除非该型号和 RouterOS 版本已单独完成验收。

## 参考资料

- [MikroTik RouterOS Container 官方手册](https://manual.mikrotik.com/docs/containers/)
- [MikroTik RouterOS VETH 官方手册](https://manual.mikrotik.com/docs/containers/veth/)
- [S5M Agent + SmartDNS GitHub Actions](https://github.com/Tony855/S5M-Server/actions)
- [通用 Linux Agent Dockerfile（无 SmartDNS）](../../s5m-agent/Dockerfile)
- [通用 Linux Agent Dockerfile（带 SmartDNS）](../../s5m-agent/Dockerfile.smartdns)
