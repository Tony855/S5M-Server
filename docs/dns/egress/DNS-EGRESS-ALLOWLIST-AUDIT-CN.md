# DNS 全出口白名单审计与实现状态（PR #371）

> 状态：审计基线，不是已启用的防火墙策略。本文只记录当前代码/配置可确认的出站类别和实施约束；不代表已经实现全出口隔离，也不构成零泄漏证明。
>
> 2026-12-05 状态更新：PR #371 已于 2026-12-04 合并到 main；其精确 head 的 Agent、Server、AMD64/ARM64 构建、运行冒烟、安装器、Host egress plan/evidence/controller、DNS ingress 和 SmartDNS routed-group 检查均通过。相关章节中的“CI pending”已更新为合并后验证状态。**这不代表全出口防火墙策略已启用，也不构成真实主机零泄漏证明。**

## 1. 已确认的出站类别

| 类别 | 目的地来源 | 协议/端口 | 当前路径与约束 | 全出口策略要求 |
|---|---|---|---|---|
| Agent 控制面 | 绑定配置中的 central_url（当前默认入口为 bind.v2net.cc，允许管理员配置） | HTTPS / WSS，通常 TCP 443；端口由 URL 决定 | Agent 使用控制面专用 Dialer；域名由独立平台 Bootstrap resolver 解析（默认读取容器 `/etc/resolv.conf`，可用 `S5M_CONTROL_DNS` 指定；旧 RouterOS 变量仅兼容）；控制面主机 IP 被动态写入 Mihomo TUN route-exclude | 必须从实际 central_url 解析主机、端口和 A/AAAA；IP 变化需原子刷新；禁止把整个域名后缀或整个 CDN 网段作为 DIRECT 例外 |
| Agent Bootstrap DNS | 容器平台 resolver（`/etc/resolv.conf`）或显式 `S5M_CONTROL_DNS` | 通常 UDP/TCP 53；由现场 resolver 决定 | 仅供 Agent 控制面域名解析；不经过 Mihomo DNS `127.0.0.1:5353`，也不经过 SmartDNS；DNS 请求由 Docker/RouterOS/宿主平台的 DNS 转发与防火墙策略承载 | 必须确认 resolver 地址、协议和端口，并在对应平台限制 DNS 出口；不得把 DNS 失败解释为允许全部出口；若平台无法提供独立 resolver，应显式配置专用 DNS 服务 |
| Mihomo bootstrap DNS | default-nameserver / proxy-server-nameserver | DoT TCP 853 | 默认使用字面 IP 223.5.5.5、223.6.6.6；用于解析代理节点域名及启动阶段 DNS | 仅允许当前配置中经过验证的字面 IP；必须与 Mihomo 运行配置及宿主机 guard 配置一致；不得放行 UDP 853 |
| Mihomo / SmartDNS 普通 DNS 上游 | 控制面下发的 DNS 配置、SmartDNS 配置 | DoH TCP 443、DoT TCP 853；具体取决于运行模式 | Mihomo DNS 应 respect-rules；SmartDNS 共享模式通过 PROCESS-NAME 路由至选定代理，无可用代理时 REJECT。bootstrap DNS 与普通 DNS 不是同一条链路 | 不能仅按端口放行。普通上游必须经选定代理；DoH 目标地址必须纳入代理/策略模型，不得因 TCP 443 一律放行而旁路 |
| 代理节点连接 | 控制面下发的 proxies / proxy-providers | 节点自定义协议和端口 | 节点可能是 IP，也可能是域名；可能存在 provider 更新、节点切换及地址变化 | 需要从已验证的有效配置提取 endpoint、端口、传输类型；域名解析、DNS bootstrap、IP 轮换必须有版本化快照和失效策略 |
| Mihomo 内核更新 | Agent 固定构造的 MetaCubeX GitHub Release URL | HTTPS TCP 443，可能涉及重定向/CDN | 下载后校验 SHA-256；不能假定只连接 github.com 单一 IP | 必须明确 GitHub Release/CDN 重定向的可信域名/目的地模型；若无法安全限定，更新应走受控代理而不是放宽任意 443 |
| Mihomo GeoIP / GeoSite 数据 | Mihomo 内核及其配置引用的数据源 | 通常 HTTPS TCP 443，源地址取决于内核版本/配置 | 当前 MMDB 初始化失败会使候选配置失败并保留活动配置；可信来源、完整性校验、原子安装和回滚仍未完成 | 在完成来源盘点、固定/验证哈希或签名、下载器审计前，不得把未知数据源加入永久直连白名单 |
| 本机 Agent ↔ Mihomo API | 127.0.0.1 | HTTP loopback | 8088 API 仅绑定 loopback，容器端口不得发布；健康检查与配置重载走本机回环 | 保持 loopback-only，不应进入外部出口白名单 |
| SmartDNS ↔ 本地 Mihomo / 本地服务 | 127.0.0.1 | DNS UDP/TCP 6053、6054；Mihomo DNS listener | SmartDNS 进程上游连接应被 Mihomo 规则接管；CI fixture 中的 loopback DIRECT 仅用于隔离测试 | 不能将 CI 的 PROCESS-NAME,smartdns,DIRECT 复制到生产；必须分别证明进程路由和物理出口 |
| Docker embedded DNS | 容器内通常为 127.0.0.11 | 容器内 UDP/TCP 53，之后由 Docker 代发 | 容器发往 loopback 的首包不一定经过宿主机 input/forward；Docker 可能以 bridge gateway 地址转发上游请求 | 必须以 bridge + 外网接口双点抓包确认真实路径；仅按容器源 IP 的 nft 规则不能预先宣称覆盖 |
| 安装/首次引导 | 安装脚本、镜像构建和初始化依赖 | HTTPS TCP 443 等 | 主要发生在宿主机/构建阶段，不应与运行中 Agent 容器的持续出站需求混为一谈 | 分开定义 host、build runner、Agent container 三个信任域；运行容器不应继承宿主机安装阶段的宽泛访问权限 |

## 2. 不能直接采用的简化方案

1. **不能“允许 TCP 443”**：这会同时放行任意 DoH、任意 HTTPS 隧道和未知数据出口，不能解决 DNS 泄漏。
2. **不能只允许 GitHub 域名**：Release 下载可能跳转到 CDN；必须观察并约束完整重定向链，且校验资产哈希。
3. **不能只允许控制面域名后缀**：这会扩大 DIRECT 范围；控制面例外应按精确 hostname 和动态解析得到的 /32、/128 管理。
4. **不能把所有代理节点地址写成永久静态白名单**：节点更新、域名轮换和 provider 刷新会导致过期或错误放行。
5. **不能把 DoT bootstrap 与 SmartDNS 普通上游混为一谈**：前者是 Mihomo 启动/代理域名解析依赖，后者必须服从选定代理出口。
6. **不能以容器源 IP 规则替代 Docker DNS 抓包**：127.0.0.11 后续转发路径必须通过双接口捕获确认。
7. **不能用 CI 成功或 respect-rules=true 作为零泄漏证明**：需要独立网络命名空间/隔离主机上的负向抓包证据。

## 3. 实施全出口策略前必须补齐的数据契约

- 从活动 Mihomo 配置生成版本化 Egress Plan：控制面精确主机/端口、bootstrap literal IP、代理节点 endpoint/端口/协议、允许的更新/数据源类别。
- 每条规则记录来源字段、配置哈希、解析时间、TTL、地址族、端口、用途和过期时间；拒绝未知字段、宽网段、默认路由和空 allowlist。
- 动态地址变更必须先验证候选计划，再原子替换 nftables；失败时保留上一份仍有效的计划，且不能把 DNS 解析失败解释为“允许全部”。
- 容器重建、IP 改变、控制面 DNS 更新、节点/provider 更新后必须触发 reconcile；旧规则清理必须严格限制在本组件拥有的 table/set。
- 运行态 attestation 必须包含计划版本/哈希、容器 ID 与 IP、nftables read-back 哈希、最后成功 reconcile 时间；状态缺失或过期时 DNS readiness 必须 fail-closed。
- Linux nftables 与 RouterOS firewall 分别实现，不能共享平台特定规则渲染逻辑。

## 4. Egress Plan v1 校验器已实现

已新增 `scripts/host-egress/plan.py` 和 `scripts/host-egress/test_egress_plan.py`，并接入既有 `.github/workflows/dns-bootstrap-templates.yml`。

当前 v1 数据契约要求：
- 固定 `schema_version=1`、单调递增的正整数 generation、配置 SHA-256、UTC 生成/过期时间；有效期最长 24 小时。
- 控制面必须是单一精确主机名或 IP 字面量，只允许 HTTPS/WSS 和明确端口 443/8443。
- Bootstrap DoT 只能使用 canonical global IPv4/IPv6 字面地址；禁止主机名、重复项和地址族混用。
- 代理端点必须逐条列出精确主机/IP、端口、传输类型、用途和来源字段；禁止 wildcard、后缀匹配、URL、CIDR 和重复 endpoint。
- Mihomo Release / GeoIP MMDB / GeoSite 数据源必须逐条标记用途、来源及 SHA-256；未知数据源用途和未固定哈希拒绝。
- 严格拒绝重复 JSON key、未知字段、超限列表和非预期类型。
- 所有 endpoint 的 literal host 和 resolved_addresses 都必须是 canonical public global-unicast IP；拒绝 RFC1918、CGNAT、loopback、link-local、文档、基准测试、ULA 和其他非公网地址。

测试由 `scripts/host-egress/test_egress_plan.py` 维护；CI 状态必须以当前 PR HEAD 对应的 Actions 结果为准，不能用旧提交的通过记录代替最新提交验证。

**重要限制：** 当前校验器只验证输入计划及其声明的 DNS 解析证据，不会自行执行 DNS 解析或验证该解析结果确实来自受信任 resolver；不会生成 nftables 规则，不会应用任何防火墙状态，也没有对计划签名。不能把“计划有效”当成“网络已隔离”。

新增 Go 端点盘点器 `server/internal/app/mihomo_egress_extract.go`，从完整合并后的 Mihomo YAML 提取代理节点、远程 provider URL 和 DNS 上游候选。它只做配置盘点，不做 DNS 解析、HTTP 重定向追踪或防火墙应用。代理节点候选标记为可进入后续审批流程；provider 下载和普通 DNS 上游明确标记为不可直接加入 allowlist。普通 DNS 上游必须继续走 Mihomo 路由策略。provider 下载必须单独完成来源、重定向/CDN 与完整性约束后才能纳入独立的数据源策略。

## 5. 下一批实施顺序

1. 完成代理节点、provider、控制面、GeoIP/GeoSite 下载源的代码级 endpoint 清单，并为每类增加可测试的提取器。
2. 定义 Egress Plan schema 和严格校验器；先做纯单元测试，不应用真实防火墙。
3. 实现候选计划 dry-run、nft transaction check、read-back 和原子替换测试。
4. 在一次性 Linux Docker 主机上完成 IPv4/IPv6 双接口抓包，覆盖 UDP/TCP 53、UDP/TCP 853、DoH/任意 TCP 443、代理允许路径及容器重建。
5. 再接入 systemd 生命周期 reconcile 和签名/新鲜度 attestation；Readiness 在证据不完整时保持未就绪。
6. 单独完成 RouterOS 对等策略和物理抓包验收。

## 5. 当前明确状态

- 已有 host DNS guard 仅拦截容器 UDP/TCP 53、UDP 853，并将 TCP 853 限制到显式 bootstrap literal IP。
- 当前 guard **不限制任意 TCP 443**，不自动处理容器重建，不接入 DNS readiness，也没有完整的运行态 attestation。
- 当前 CI 的 SmartDNS/Mihomo AMD64、ARM64 运行冒烟测试通过，但不等于完成宿主机物理出口抓包。
- 本审计不修改生产配置、不应用防火墙、不部署、不发布镜像、不合并 PR。


## Mihomo endpoint inventory coverage

The Go inventory extractor is exercised against the repository's four shipped
Mihomo templates (standard Agent, no-SmartDNS Agent, RouterOS, and SmartDNS
Agent). The inventory keeps literal-IP DoT bootstrap entries separate from
ordinary DNS upstreams and local SmartDNS listeners. Proxy-node candidates are
classified by their declared Mihomo protocol: Hysteria, Hysteria2, TUIC and
WireGuard use UDP; the explicitly supported stream protocols use TCP. Unknown
or missing proxy types are rejected rather than guessed as TCP, because a
wrong transport would create an incomplete firewall inventory.

DoT bootstrap candidates are also checked against private, loopback, link-local,
multicast, unspecified and selected special-purpose/reserved address ranges
(including documentation, benchmarking, shared-address and reserved ranges).
This is stricter than a generic global-unicast predicate. The extractor still
does not resolve endpoint hostnames or verify resolver provenance, and these
tests do not constitute a firewall or packet-capture acceptance test.


## 6. 可信 DNS 解析证据接口（下一阶段契约）

Egress Plan 中的 `resolved_addresses` 和 `resolution_ttl_seconds` 目前只是输入声明；
校验器尚未证明这些值来自可信解析器。后续生成器不得直接把
`socket.getaddrinfo()`、宿主机默认 DNS 或任意 Mihomo DNS 日志当成可信证据。

可信解析证据至少应绑定以下字段：

- `schema_version`：独立的证据格式版本。
- `resolver_id`：受信任解析器的稳定身份，不接受调用方任意自报字符串。
- `qname`、`qtype`：规范化的精确查询名及 A/AAAA 查询类型。
- `answers`：带地址族、规范化 IP、记录 TTL 的实际答案；拒绝 CNAME 链未展开、重复、非公网及超出上限的答案。
- `observed_at`、`expires_at`：UTC 观察时间与证据到期时间；不得晚于最短 RR TTL。
- `config_sha256`、`generation`：绑定活动合并配置摘要和单调递增计划代次。
- `signature`、`key_id`：对规范化证据载荷的 Ed25519 签名和密钥标识。

验证顺序必须是：解析严格 JSON → 拒绝重复/未知字段 → 校验时间与 TTL →
校验查询名/地址族/答案 → 根据 root-owned 信任库选择密钥 →
验证签名 → 比对活动配置摘要和 generation → 才允许计划生成器消费证据。
密钥轮换必须支持明确的有效期与撤销状态；签名缺失、未知 key、过期、
配置摘要不符、代次回退或解析答案不完整时一律 fail-closed。

该契约是下一阶段实现要求，不代表当前代码已经具备签名验证或可信 resolver。
在证据验证器、计划生成器和运行态加载身份尚未接通前，Egress Plan 仍只能
作为静态结构校验结果，不能授权防火墙变更。


## 7. Ed25519 DNS evidence verifier (implemented; PR #371 CI passed)

`scripts/host-egress/evidence.py` now validates the v1 signed evidence envelope
and verifies Ed25519 signatures through the system OpenSSL `pkeyutl` verifier.
The trust store and evidence files are opened without following symlinks, are
size-bounded, and in the production CLI must be root-owned mode 0600 or stricter;
their parent directories must also be root-owned and not group/world writable.

The verifier rejects duplicate/unknown JSON members, unknown or revoked keys,
resolver/key identity mismatches, invalid key validity windows, non-canonical
QNAMEs, A/AAAA family mismatches, duplicate/private/special answers, stale or
future evidence, TTL-expiry overruns, signature tampering, config digest
mismatches, and generation mismatches. The caller must supply the expected
QNAME, QTYPE, active config SHA-256, and exact generation; the verifier does
not resolve DNS or choose these values itself.

CI now runs the verifier's generated-key/signature tests with the existing
host-egress suite. This is evidence-envelope authentication only: it does not
establish that the resolver itself queried the network honestly, provision
resolver keys, persist a monotonic generation counter, generate an Egress
Plan, or attest that Mihomo loaded the hashed config. Those integrations remain
separate acceptance requirements. OpenSSL availability and the exact Ed25519
verification behavior are checked by CI; no production trust store or keys
have been installed.


## 8. Egress Plan generation from signed evidence (implemented; PR #371 CI passed)

`scripts/host-egress/generate_plan.py` consumes a strict, root-owned manifest,
the root-owned Ed25519 trust store, the exact active merged Mihomo config
artifact, and one or two signed DNS evidence files per hostname endpoint (A
and/or AAAA). It performs no DNS lookups and never substitutes the host's
default resolver. Each evidence document is checked for resolver/key identity,
signature, time window, TTL, query name/type, config digest, and generation
before its addresses can enter the generated plan.

The generator supports explicit controller, proxy-node and HTTPS data-source
entries, literal DoT bootstrap IPs, and pinned data-source SHA-256 values. Plan
expiry is bounded by the signed evidence expiry, the shortest observed DNS TTL,
and the 24-hour schema maximum. The completed object is passed through the
existing strict Plan validator before it is atomically written with restrictive
file permissions.

The manifest's endpoint evidence paths are relative to the manifest directory;
absolute paths and parent traversal are rejected. The caller supplies a
monotonically increasing generation, while the CLI requires an explicit
root-owned `--generation-state` file and enforces replay/rollback rejection.
The state lock remains held while the plan is atomically replaced, preventing
an older concurrent invocation from overwriting a newer plan. The generator
does not parse arbitrary Mihomo YAML to discover endpoints and does not prove
that the supplied config artifact is the configuration currently loaded by
Mihomo. CI tests use generated Ed25519 keys and synthetic signed evidence; no
production trust keys, evidence or plans have been provisioned.


## 9. Mihomo release download redirect boundary

The Mihomo release downloader now uses a restricted HTTPS redirect handler.
After the initial release metadata URL is validated as the exact official
GitHub repository asset URL, redirects are accepted only when they remain
HTTPS and target `github.com`, `release-assets.githubusercontent.com`, or
`objects.githubusercontent.com`, without credentials or non-standard ports.
Downgrade redirects and arbitrary third-party redirect hosts are rejected.
The downloaded archive must still match the SHA-256 digest supplied by the
GitHub Release asset metadata before gzip extraction and atomic replacement.
This does not replace independent provenance/signature verification of the
upstream release metadata itself.


## 10. Monotonic generation state (implemented; PR #371 CI passed)

`scripts/host-egress/generation.py` now persists the last accepted generation
under an exclusive advisory lock. It rejects replay and rollback, rejects
symlinked state/lock files, requires bounded regular state and a strict v1
schema, writes a mode-0600 temporary file, fsyncs it, atomically replaces the
state, and fsyncs the parent directory. The plan generator requires an explicit
`--generation-state` path. It advances the state and holds the lock until the
corresponding plan file has been atomically replaced and its parent directory
synced, preventing concurrent older plans from overwriting newer output. A
failed output write can consume a generation; operators must issue a higher
generation on retry rather than reusing a prior number.

In production the state path, lock and parent directories must be root-owned
and not group/world writable. The state is local to one host: multi-host
coordination, backup/restore rollback protection, and trust-store key rotation
remain separate operational requirements. CI tests cover increasing values,
replay/rollback, transaction lock serialization, corrupt JSON and symlink rejection. No production state file
has been created or modified.


## 11. Agent runtime Mihomo updater redirect boundary

The runtime updater in `s5m-agent/main.go` is a separate download path from the
server installer helper. It now sets a Mihomo-update-specific Go HTTP redirect
policy and accepts only HTTPS redirects to `github.com`,
`release-assets.githubusercontent.com`, or
`objects.githubusercontent.com`, with no URL credentials, fragments, or
non-standard ports, and with a bounded redirect chain. The shared Agent HTTP
client remains unchanged for unrelated control-plane traffic. Go unit tests
cover allowed and rejected redirect destinations. The updater still verifies
the command-provided SHA-256 before installing the binary; that digest's
provenance is a separate control-plane trust requirement.


## 11. s6-overlay 镜像依赖下载边界

标准 Agent、SmartDNS Agent 和 RouterOS 三种 Dockerfile 的 s6-overlay 下载现已统一经过
`scripts/lib/https-allowlist-download.py`：初始 URL 与每次重定向都必须保持 HTTPS，
主机必须属于 GitHub Release allowlist，下载大小受限，内容必须匹配 Dockerfile 中固定的
SHA-256，校验通过后才以原子替换方式发布临时文件。noarch 与架构专用归档分别校验。
构建阶段的静态回归测试检查三种 Dockerfile 均使用同一下载器；实际多架构构建仍需 CI
完成验证。SmartDNS 源码仍通过固定 commit SHA 获取；这与 Release 归档下载是不同的
供应链路径，后续还需补充源码来源/提交身份验证策略。

## 12. SmartDNS 源码固定版本的来源证明边界

本轮核对了 Agent + SmartDNS 镜像构建使用的上游提交：

- 仓库：`https://github.com/pymumu/smartdns`
- 固定提交：`21c940edc65520849ba03544c5cf8d9cf326e680`
- GitHub 返回的 tree：`b19c62bfd76c814f5706562a7cbb1a9b2049f63c`
- GitHub Commit Verification：`verified=false`，原因为 `unsigned`，没有提交签名。

Dockerfile 通过 HTTPS Git fetch 固定提交 SHA，并在 checkout 后比较 `HEAD` 与预期 SHA；镜像内同时保存 `SOURCE_COMMIT`、`SOURCE_URL` 和许可证。这能避免分支/tag 漂移，并验证取回的 Git commit 对象与预期标识一致，但**不等于上游作者签名认证，也不能单独证明仓库账号/发布过程未被攻陷**。由于该上游提交未签名，不得在发布说明中将其描述为“已验证签名”或“可信签名来源”。

后续供应链验收应优先推动上游提供可验证签名或官方发布校验材料；若上游持续不提供签名，则保留固定 commit、审查 diff、记录源码 tree、构建 provenance/SBOM，并明确标注 unsigned upstream commit 的剩余风险。不得自行生成或伪造上游签名。

## 13. GeoIP / GeoSite 与远程 Proxy Provider 的运行时下载缺口

对当前 PR HEAD 的三份默认 Mihomo YAML（标准、no-SmartDNS、RouterOS）及控制面基础模板进行了交叉检查：

- 三份默认配置使用 `geosite:private`、`geosite:cn` 和 GeoIP fallback，但没有显式配置 `geox-url` 数据源，也没有在模板中绑定 GeoIP/GeoSite 数据文件 SHA-256。
- Mihomo 运行时可能自行初始化/下载其地理数据库；Agent 之前遇到的 MMDB EOF 已改为候选配置失败并保留活动配置，但这只是 fail-closed，不等于数据下载源已纳入可信来源策略。
- 配置端点提取器会盘点远程 `proxy-providers.*.url`，并将其标记为不可直接放入普通代理节点 allowlist；它尚未实现 provider URL 的 HTTPS-only、重定向主机约束、内容完整性校验、刷新时的原子替换和回滚。
- 普通 DNS upstream 继续标记为 routed-only；不能把其域名/IP误纳入数据下载直连白名单。

因此，工作包 8 仍为**部分完成**。在 GeoIP/GeoSite 与 Proxy Provider 下载链完成来源固定、重定向/代理路由边界、摘要验证和故障回滚之前，不应声称运行时所有外部下载源已治理，也不能把未知下载目的地写入 nftables allowlist。下一步需分别为 GeoIP/GeoSite 和远程 Provider 设计可审计的下载/缓存事务；若 Mihomo 内核下载器无法提供足够的可验证性，应由受控下载层预取并校验，再以本地文件路径交给内核。

## 14. 远程 Proxy Provider 的传输层前置约束

在端点提取阶段增加了 fail-closed 约束：所有非 file 类型的远程 `proxy-providers.*.url` 必须使用 HTTPS，且仅接受端口 443 或 8443；HTTP、其他明文协议和未批准端口在配置进入后续 Plan 编译前即被拒绝。回归测试覆盖 HTTP 拒绝、HTTPS 9443 拒绝，以及 HTTPS 8443 保留为 routed-only 候选。

此修复仅收紧 URL 的传输层边界，不等于 Provider 下载链已经完成治理。当前仍未由受控下载器接管其请求，也未实现 Provider 内容摘要来源认证、受限重定向、缓存原子替换、刷新失败回滚及运行态下载目的地证明；因此 Provider 下载目的地不得加入普通直连 allowlist，工作包 8 仍为部分完成。

## 15. GeoX 与远程 Rule Provider 端点盘点

端点提取器继续扩展，现会显式盘点 Mihomo `geox-url` 中的 `geoip`、`geosite`、`mmdb`、`asn` 四类来源，以及 `rule-providers` 中远程 `type: http` 的 URL。远程 GeoX / Rule Provider URL 必须使用 HTTPS，端口限制为 443 或 8443；未知 GeoX 数据源键、未知 Rule Provider 类型和缺少 URL 的远程 Provider 均 fail-closed。file / inline Proxy Provider 和 Rule Provider 不产生外部下载候选。

所有这些候选均为 **routed-only / inventory-only**，`direct_allowlist=false`。当前只识别并分类实际声明的下载目的地，不代表已接管 Mihomo 的下载请求，不代表 URL 内容具备摘要或签名验证，也不代表已完成下载失败回滚。Plan 的受控数据源清单与运行时内核下载仍未打通；在受控预取和完整性校验落地前，不得将 GeoX 或 Rule Provider 主机加入直连出口白名单。

## 16. 默认 GeoSite 数据固定与启动引导

所有随镜像发布的默认模板继续使用 `geosite:private`、`geosite:cn` 和 GeoIP fallback；现已显式设置 `geodata-mode: false` 与 `geo-auto-update: false)，且不配置运行时远程 `geox-url`。

GeoIP 继续使用镜像内固定 SHA-256 的 `Country.mmdb`。GeoSite 固定到 MetaCubeX/meta-rules-dat commit `58e9d88210c19388870c70ec83ca00980492761e`，SHA-256 为 `346e6ea9fe56ad1d72d5b1b9a91cd849fdfae705c09c4c2619e283d53e7fbf4d`；三种 Agent 镜像构建时下载并校验，启动前原子安装到 Mihomo 数据目录，运行时不再下载 GeoSite。该上游 commit 未签名，摘要只固定字节内容，不认证发布者身份。

自定义配置中显式声明的远程 GeoX、Proxy Provider 和 Rule Provider 下载链仍未完全治理；相关端点继续保持 routed-only / inventory-only，不得加入普通直连出口 allowlist。此工作仅解决默认 GeoSite 数据的固定和启动引导，不代表所有运行时外部下载源已受控。
