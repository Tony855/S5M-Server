# SmartDNS 缓存接入说明（S5M / Mihomo）

本方案把 SmartDNS 作为可选的本地缓存上游；Mihomo 仍然是客户端 DNS 入口和 Fake-IP/TUN 路由控制器。主控默认配置同时启用顶层 `ipv6: true`、`dns.ipv6: true`，使用独立 ULA Fake-IP IPv6 `/64`，并为 TUN 设备配置独立的 `inet6-address` `/126`。容器没有任何系统接口 IPv6 地址时，服务启动脚本按 Mihomo 官方要求设置 `SKIP_SYSTEM_IPV6_CHECK=1`，使 TUN IPv6 不因启动检查被关闭。只在 SmartDNS 上启用 AAAA 不代表客户端链路支持 IPv6。

## 推荐拓扑

## S5M 自动配置策略

- SmartDNS 健康检查分别执行本机 UDP 和 TCP DNS A、AAAA 查询；四项查询都成功且进程、配置策略正常时，主控才将 Agent 的普通 `dns.nameserver` 切换到 `127.0.0.1:6053`。
- SmartDNS 不健康时，下一次 Agent WebSocket 配置同步自动恢复节点原有 `dns.nameserver`；运行时切换不写回节点持久配置。
- SmartDNS 默认上游使用 Cloudflare/Google 的 IPv4 与 IPv6 字面地址 DoT；国内 `china-dot` 组包含阿里 DNS 的 IPv4/IPv6 DoT，以及 DNSPod 的 IPv4 DoT。所有上游均保留 TLS SNI 与证书主机名校验。对于 SOCKS5 入口可经 IPv4 连接、但代理出口仅支持 IPv6 的节点，IPv4 DoT 端点不可达，解析应依靠 IPv6 上游；国内组中的 DNSPod IPv4 端点也不可达，不能把它们视为已验证可用。Bootstrap DNS 与 SmartDNS 的代理 DoT 上游是不同链路。
- Agent 默认生成独立的 `SMARTDNS-PROXY` fallback 组，成员仅为当前机器绑定节点和全局节点中已启用的代理；通过 `PROCESS-NAME,smartdns,SMARTDNS-PROXY` 路由 SmartDNS 的全部上游连接。组内每 30 秒主动探测 HTTPS 204 健康地址，优先使用列表中第一个健康节点；节点失效时自动切换到下一个健康节点。组不包含 `DIRECT`，全部代理不可用时 SmartDNS 上游连接失败关闭，不会直连泄漏。普通 `PROXY` 手动选择组不受影响。按客户端独立出口仍需 SmartDNS 的客户端 IP 分组与隔离运行时，当前不自动启用。SmartDNS 上游出口策略按 Agent 机器码独立保存；旧版全局 `smartdns_routing_config` 仅在首次升级时迁移到当时已授权的节点，节点已有策略优先保留，迁移完成后新节点不会继承旧全局值。节点级显式空策略表示保持该节点旧版路由行为。
- TUN 同时劫持 UDP/TCP 53；默认只排除本地/私有网段和代理节点出口地址，不再把公共 bootstrap DNS 地址自动加入 `route-exclude-address`，避免强制它们绕过 TUN。
- SmartDNS 不健康时，自动回退的普通 DNS 上游改为 Cloudflare/Google DoH，而不是自动降级到明文 UDP DNS。
- Agent 拒绝明文 SmartDNS 上游 `server` / `server-tcp`，并在下发配置前做语法预检；配置替换失败会恢复旧文件、重启旧服务并重新验证 UDP/TCP。


默认共享故障切换模式：客户端 → Mihomo DNS（Fake-IP / TUN 劫持）→ SmartDNS（127.0.0.1:6053）→ SMARTDNS-PROXY fallback → 当前机器可用的已启用代理节点。该组与普通 PROXY 选择组相互独立。无可用代理时，SmartDNS 进程规则指向 REJECT。

## per-client 模式的 DNS 分流边界（当前限制）

当前 per-client 生成配置会为每个客户端 CIDR 建立独立的 6055 UDP/TCP ingress、SmartDNS group 和 Mihomo SOCKS Listener。每个客户端 group 当前只生成 Cloudflare/Google DoT 上游，并通过该客户端专属 SOCKS Listener 出口。配置中另外存在的 6054 `china-dot` listener 及 AliDNS/DNSPod 上游，是供 Mihomo 共享模式 `geosite:cn` → `127.0.0.1:6054` 使用的独立路径。

**不要假定 6055 per-client 请求会自动继承 6054 的 `china-dot` 分流。** 直接发往 6055 的客户端请求会按来源 CIDR 命中 per-client group；当前生成器没有为该入口生成 `geosite:cn` / 域名规则，也没有把国内 DoT 上游绑定到每个客户端 group。因此，现阶段不能宣称 per-client 入口同时具备国内/国际域名分流。若客户端需要 per-client 出口隔离，应直接查询已验收的 6055 ingress；若需要国内域名分流，必须先设计并验证同时保留客户端身份与专属代理出口的域名级路由，不能简单改指向共享 6054，否则会失去 per-client 身份边界。

这是当前生成配置的能力边界，不代表 6055 的客户端隔离已经在真实 LAN 上完成验收。还必须验证原始来源 IP、UDP/TCP、每个 group 的实际上游连接和公网出口，并补充国内/国际域名的端到端用例后，才能开放该组合能力。

SmartDNS 示例配置见 `smartdns-cache.conf.example`。请按安装包版本核对指令兼容性。

## Mihomo 配置片段

在完整配置的 `dns` 部分，将需要缓存的上游配置为：

```yaml
ipv6: true

dns:
  enable: true
  ipv6: true
  listen: 127.0.0.1:5353
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-range6: fd42:6b7c:8d9e::1/64
  respect-rules: true
  proxy-server-nameserver:
    - https://dns.alidns.com/dns-query
  nameserver:
    - 127.0.0.1:6053

tun:
  enable: true
  stack: system
  inet6-address:
    - "fd42:6b7c:8d9e:1::1/126"
  auto-route: true
  auto-detect-interface: true
  dns-hijack:
    - "any:53"
    - "tcp://any:53"
```

这是集成示例，不应不经验证直接覆盖现有生产配置。保留当前 `tun.dns-hijack`、`inet6-address`、`auto-route`、`strict-route` 设置，并确认节点域名解析在代理启动前可用，避免 DNS/代理互相依赖。

## 防泄露必须满足的条件

1. SmartDNS 只监听 loopback（示例为 `127.0.0.1:6053`），不直接暴露到公网或不可信 LAN。
2. SmartDNS 只配置可信的 DoH/DoT 上游；不要加入普通明文 DNS `server x.x.x.x` 项。
3. **加密不等于经过代理。** SmartDNS 进程自行建立 DoT 上游连接；Mihomo 的 `respect-rules` 只约束 Mihomo 自己发起的 DNS 上游连接，不会自动代理 SmartDNS 进程。在 S5M 共享出口模式中，主控显式生成 `PROCESS-NAME,smartdns,SMARTDNS-PROXY` 规则，并启用 `find-process-mode: strict`，将 SmartDNS 上游连接交给独立代理组。自定义配置或非 S5M 部署必须另行配置并验证进程路由/策略路由；不能仅凭 `respect-rules: true` 判断已代理。
4. 禁止客户端绕过 Mihomo 直接访问外部 TCP/UDP 53；按实际平台测试 TCP DNS、IPv6 DNS 和应用内置 DoH 的绕过情况。
5. 不要把 `MATCH,DIRECT` 误认为全局代理。S5M 生成的共享出口组只包含当前节点已启用的代理，不包含 `DIRECT`；没有可用代理时，生成 `PROCESS-NAME,smartdns,REJECT`，避免把 SmartDNS 上游连接降级为直连。该规则证明的是 Mihomo 配置层的 fail-closed 设计，不等于已经通过真实网卡抓包证明没有其他 DNS/DoH 绕行。按客户端独立出口不能使用单一进程规则，必须依靠 SmartDNS 的客户端 IP 分组与各组命名代理，并在运行时验证。
6. `default-nameserver` / `proxy-server-nameserver` 是 Mihomo 启动和解析代理节点域名所需的 Bootstrap DNS。当前默认配置使用 IPv4 字面地址的 `tls://` DoT 端点；它们必须从 Agent 容器的基础网络可达，不能依赖尚未启动的 SOCKS5 代理或 SmartDNS。
7. SmartDNS 的 DoT 上游则由 Mihomo 进程规则交给选定 SOCKS5 节点；当该节点出口仅支持 IPv6 时，应由 IPv6 DoT 端点完成查询，IPv4 DoT 端点会失败。两条链路不要混为一谈，也不要把 Bootstrap DNS 指向 SmartDNS，否则可能形成启动循环。
8. 先在测试节点运行 DNS 泄漏测试、抓包并检查上游连接出口，再逐步推广。仅靠 YAML 无法保证零泄露。

## SmartDNS 故障回退与 Bootstrap 边界

当 SmartDNS 健康检查失败，主控运行时配置会把普通 `dns.nameserver` 切换到 Cloudflare/Google DoH；这能避免自动回退到普通 UDP DNS，但 DoH 域名的初始解析仍依赖 bootstrap resolver。bootstrap resolver 现在使用 DoT 字面 IP 端点，不再发送普通明文 DNS 查询；但仍会暴露与 DoT 服务端的连接元数据，且是否成功连接取决于网络可达性和 TLS 验证。不要将此描述成绝对零泄露。

## 为什么 SmartDNS 不是防泄露的唯一措施？

SmartDNS 的缓存可以减少重复查询，但它不会自动接管客户端流量，也不会自动遵循 Mihomo 规则。DoH/DoT 能加密客户端到 DNS 服务商之间的查询内容，却不隐藏 DNS 服务商看到的查询，也不自动隐藏连接的公网源 IP。若不能可靠地把 SmartDNS 上游连接经代理路由，建议暂时使用 Mihomo 原生 DoH + Fake-IP + TUN 严格路由，而不要把 SmartDNS 设为默认上游。
