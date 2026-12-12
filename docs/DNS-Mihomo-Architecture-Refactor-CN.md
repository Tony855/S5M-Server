# Mihomo 与 DNS 安全架构重构方案

状态：Draft / implementation contract  
目标仓库：`Tony855/S5M-Agent-SmartDNS`

> 2026-12-05 更新：默认/生成/runtime DNS 配置审计的代码阶段已随 PR #371 于 2026-12-04 合并，精确 head 的 Server/Agent、AMD64/ARM64 构建与运行检查通过。本文件仍是架构合同，不表示全出口策略已应用或完成真实主机抓包验收。

## 1. 目标与安全边界

本重构不以“DNS 查询有响应”作为唯一成功条件。每条解析链必须同时证明：

- 查询路径唯一、明确，不能因某个组件失效而隐式切换到系统 resolver、运营商 DNS 或明文 UDP/53。
- SmartDNS 国际/国内上游均按策略经授权的代理出口；代理不可用时失败关闭。
- Mihomo 自身的 bootstrap、代理节点域名解析、GeoIP/MMDB 下载不能依赖尚未启动的 SmartDNS/代理形成循环。
- IPv4、IPv6、UDP、TCP 的解析行为一致且有可观测的健康状态。
- Agent 只在配置校验、运行态 DNS 探测和出口策略验证全部成功后才报告 DNS ready。
- Docker healthy、进程存在、端口监听都不能单独代表 DNS ready。

“零泄露”是网络策略属性，不能只靠 YAML 声明。部署层必须阻断 Agent 未授权的直接 DNS egress，并对允许的 bootstrap 例外进行固定目标、加密协议和审计约束。DoH 运行在 HTTPS/443，无法仅靠端口规则识别所有应用内置 DoH；对受管客户端需要通过 TUN/防火墙强制流量路径，并明确威胁模型。

## 2. 目标数据平面

### SmartDNS 启用时

```text
Managed clients
  -> Mihomo DNS listener (loopback:5353)
  -> Fake-IP / DNS policy
  -> SmartDNS local listener (loopback:6053 international, 6054 China)
  -> explicit SmartDNS egress policy
  -> selected Mihomo proxy group / isolated per-client egress
  -> encrypted DoT upstream
```

- 6053 只承载默认/国际解析策略；6054 只承载国内解析策略。
- 两个监听器均只绑定 loopback，不发布到宿主机公网或不可信 LAN。
- 6053/6054 的上游必须是经 TLS 主机名验证的 DoT/DoH，不允许明文 `server` / `server-tcp`。
- shared 模式使用独立的 `SMARTDNS-PROXY` 代理组；该组不得包含 `DIRECT`。
- per-client 模式必须使用客户端 CIDR 到独立 listener/代理出口的一对一映射；禁止退化为共享进程规则。
- 出口策略缺失、代理组为空、目标节点不存在、配置 ACK 不成功时，SmartDNS 上游保持 REJECT，不能放行 DIRECT。

### SmartDNS 未启用时

```text
Managed clients -> Mihomo DNS -> encrypted DoH/DoT -> explicitly authorized proxy route
```

- 不得保留 6053/6054 的失效 loopback 引用。
- 不得将普通公网 UDP/53 作为自动 fallback。
- fallback 只有在路由策略明确授权时才可使用，且其 DNS transport 必须加密。

## 3. 控制平面单一事实源

需要将以下信息合并为一份有版本号、机器码绑定和内容哈希的 DNS Runtime Plan：

- desired state：SmartDNS 是否启用；
- capability：镜像是否含 SmartDNS、Agent 是否支持所需 listener/ingress；
- routing mode：`shared` 或 `per-client`；
- strategy：`fallback`、`url-test` 或 `select`；
- enabled proxy members；
- DNS listener map、上游组和允许的 bootstrap endpoint；
- ingress proof generation / expiry；
- config revision、ACK 状态和最近一次验证结果。

配置必须按事务顺序执行：

1. 主控生成完整 plan；
2. Agent 校验 plan schema、机器码、版本、引用节点、DNS 上游与路由策略；
3. Agent 生成 Mihomo 与 SmartDNS 候选配置；
4. 两个配置均通过语法和策略校验；
5. 运行时应用 Mihomo 候选配置；
6. 验证实际 DNS 响应与代理出口；
7. 原子提交配置并回传带 revision/hash 的 ACK；
8. 主控只在 ACK 与健康遥测一致时标记 ready。

任何阶段失败都保留上一个已验证配置；新配置不得以“容器 healthy”或“端口存在”作为成功依据。

## 4. 出口隔离与防泄露

当前单纯依赖 `PROCESS-NAME,smartdns,...` 存在进程识别和规则顺序风险。重构必须验证真实连接的出口，而不是只检查 YAML 中是否出现规则。

实施顺序：

1. 保留 Mihomo 规则最终兜底 `MATCH,REJECT`。
2. 为 SmartDNS 上游建立独立、可观测的出口身份；优先评估基于 UID/cgroup/网络命名空间的隔离和防火墙约束，避免只依赖 TUN 进程名匹配。
3. 如果当前容器/内核组合无法可靠识别该身份，Agent 必须拒绝启用 SmartDNS 代理上游，不得降级 DIRECT。
4. 阻断未授权 UDP/TCP 53 和 TCP/UDP 853 直连；只允许策略明确列出的加密 bootstrap 例外。
5. 对固定 IP bootstrap 进行目标白名单、TLS SNI/证书验证、超时、重试、审计；bootstrap 不得指向 SmartDNS loopback，也不得形成代理自举环。
6. 对 IPv6 实施与 IPv4 等价的 TUN、路由和防火墙约束；IPv6 不可用时明确报告能力，不得静默绕过。
7. 对应用内置 DoH 的限制需要单独威胁模型：端口封锁不能区分普通 HTTPS 与 DoH；受管客户端必须通过全流量代理/出口 ACL 限制未经授权的直连 HTTPS。

## 5. Bootstrap 与 GeoIP/MMDB

- bootstrap resolver 与用户 DNS 上游是两条不同链路。
- bootstrap 使用字面 IP 的加密 resolver，不能使用域名 bootstrap，也不能指向 SmartDNS。
- Mihomo 节点域名解析不得依赖尚未建立的代理节点。
- GeoIP/MMDB 下载不得依赖正在等待 GeoIP 初始化的 DNS fallback，也不得通过关闭 GeoIP 校验绕过错误。
- MMDB 下载器需要：固定可信来源、HTTPS 证书校验、大小上限、SHA256/签名验证（若上游可提供）、临时文件、fsync、原子 rename、失败保留旧数据库。
- 缺少或损坏 MMDB 时，配置校验应明确返回可诊断状态；不能产生模糊的 EOF，也不能自动切换 DIRECT。

## 6. 生命周期与健康模型

SmartDNS 的 service run loop 必须区分：

- disabled：明确禁用；
- waiting-for-binding：Agent 尚未绑定；
- waiting-for-ingress：host proof 缺失/过期；
- waiting-for-egress-policy：代理出口策略未 ACK；
- starting / probing；
- ready；
- degraded：特定 family/transport/region 不可用；
- failed。

健康探测至少覆盖：
- 6053 与 6054（若启用）；
- UDP 与 TCP；
- A 与 AAAA；
- 国内与国际代表域名；
- Mihomo DNS listener；
- 上游代理出口与实际连接目标；
- 直接 DNS egress 负向测试。

探测结果必须带时间戳、配置 revision、错误分类和持续时间。短暂 probe 失败不应无原因地反复 SIGTERM；但一旦出口隔离证明失效，必须立即关闭相关 listener 并记录确切失败项。

## 7. 必须加入的 CI / 验收矩阵

| 场景 | 期望 |
|---|---|
| shared + 有可用代理 | SmartDNS 6053/6054 UDP/TCP A/AAAA 成功；出口属于授权代理 |
| shared + 无可用代理 | 上游失败关闭；无 DIRECT |
| per-client + 两个客户端 | 各自只使用映射出口；不存在共享 fallback |
| 主控未 ACK | 不报告 ready；不应用未经授权的出口 |
| Agent 配置缺少 SmartDNS 路由 | 策略校验拒绝提交 |
| SmartDNS 进程名无法识别 | 防火墙/隔离层仍阻止直连；测试必须失败而非泄露 |
| IPv4 可用、IPv6 不可用 | 明确 degraded；IPv6 不允许绕过 TUN |
| UDP DNS 被阻断 | TCP DNS 按相同策略工作；不得转明文 fallback |
| 6053 故障、6054 正常 | 分组健康状态准确，不得把整体 DNS 标为 healthy |
| MMDB 下载 EOF/损坏/超大文件 | 不覆盖旧数据库，不绕过配置校验 |
| Ingress proof 过期/抖动 | lifecycle 状态可解释，不产生无界重启风暴 |
| 无 SmartDNS 镜像 | 配置中无 6053/6054 引用，普通 DNS 仍加密且 fail-closed |

## 8. 分阶段实施

- Phase 0：冻结当前生产行为基线；补充配置/运行态采集，不改生产。
- Phase 1：引入统一 DNS Runtime Plan 和策略校验，修复主控 desired state / ACK / routing mode 不一致。
- Phase 2：重构 SmartDNS 上游出口隔离；证明实际 socket 出口，消除对未验证进程规则的单点依赖。
- Phase 3：重构 Mihomo DNS、bootstrap 与 MMDB 独立引导。
- Phase 4：重构 SmartDNS 生命周期和分层健康状态。
- Phase 5：加入集成/故障注入/IPv6/泄露验收，完成灰度部署文档。

每个阶段单独提交、CI 通过后再进入下一阶段。生产部署必须另行确认版本和维护窗口；不得自动触发破坏性数据重置。


## 9. 默认配置与代理配置：独立审计范围（新增强制要求）

本重构必须覆盖四类配置源，不能只检查最终写入 `/data/config.yaml` 的结果：

1. **镜像默认配置**：`s5m-agent/default-config-no-smartdns.yaml`、`s5m-agent/smartdns/default-config-smartdns.yaml`、`s5m-agent/default-config-routeros.yaml`。
2. **Agent 初始化与迁移**：`cont-init.d/10-mihomo-config`、`15-no-smartdns-migrate`、SmartDNS 初始化脚本、已有 `/data/config.yaml` 保留/升级策略。
3. **主控生成配置**：`server/internal/app/configgen.go` 的 `baseTemplate`、`normalizeAgentProxyConfig`、SmartDNS DNS 注入/回退、TUN route exclusion、节点和代理组生成。
4. **管理员模板与合并**：`server/internal/app/template.go`、模板校验、模板发布/应用/回滚，以及 `mergeManagedProxySections` 等自定义配置合并逻辑。

四类配置必须通过同一套机器可执行的安全策略校验器。每个镜像 flavor、每个 SmartDNS 状态、每个 routing mode 都必须有 fixture，不能只对某一份 YAML 做字符串断言。

### 9.1 第一轮历史审计记录与当前代码状态

下表保留基线 `c902594` 的历史观察，并按当前 `main` 源码复核更新。历史风险不能继续当作当前代码事实；网络层隔离仍需独立验收。

| 文件/位置 | 当前源码状态 | 剩余风险/后续动作 |
|---|---|---|
| `server/internal/app/template.go` 的 `defaultMihomoTemplate` | 当前默认模板已使用 `MATCH,REJECT`，普通 DNS 使用加密 DoH 上游，不再依赖 SmartDNS 的 6053/6054 listener；控制端和字面 IP DoT bootstrap 是明确的 DIRECT 例外 | 继续验证生成配置与实际出口策略；不能把加密 bootstrap 例外描述为 DNS 零披露 |
| `server/internal/app/template.go` 的 `validateMihomoTemplate` | 当前已执行重复 YAML key、loopback controller/DNS listener、加密 DNS 上游、`respect-rules`、catch-all 路由和代理图结构校验 | 仍需与运行时 Mihomo 版本、主控生成配置和宿主机 packet-level egress policy 做端到端一致性验证 |
| `server/internal/app/configgen.go` 的 `baseTemplate` | 当前基准生成模板仍含 SmartDNS 6053/6054 引用、DoH fallback 和 GeoIP fallback；后续生成逻辑需按 SmartDNS desired state 与 ACK/路由模式处理 | 必须持续覆盖 SmartDNS disabled、未 ACK、per-client、shared 等分支，确认不会残留无效 listener 或不安全 DNS 路由；MMDB 独立 bootstrap 仍未完成 |
| `s5m-agent/default-config.yaml` 与 `s5m-agent/default-config-no-smartdns.yaml` | 当前两份文件内容相同；测试明确要求保持一致，标准镜像实际从 `default-config-no-smartdns.yaml` 构建，前者作为兼容/验证别名保留 | 不要未经引用审计删除别名；若将来收敛为单一文件，需同步修改 Server egress inventory、CI path filters 和一致性测试 |
| `s5m-agent/smartdns/default-config-smartdns.yaml` | 当前 SmartDNS flavor 使用 loopback 6053/6054 上游、`respect-rules: true` 和 `MATCH,REJECT`，并有受限的 controller/bootstrap DIRECT 例外 | 继续验证 bootstrap 例外的 host egress ACL、IPv4/IPv6、TCP/UDP 和抓包证据 |
| `s5m-agent/default-config-routeros.yaml` | 当前 RouterOS 默认模板显式关闭 TUN，保留独立 DNS bootstrap 与 fail-closed 规则 | 必须独立验证 RouterOS Container 能力、宿主路由/防火墙约束和 IPv6，不得套用 Linux TUN 验收结果 |

### 9.2 默认配置必须按生命周期建模

必须覆盖：
- clean volume、首次启动、未绑定 Agent；
- 已绑定但尚未收到首份主控配置；
- SmartDNS 镜像启用/禁用；
- SmartDNS desired state 与 ACK 不一致；
- shared / per-client；
- 升级时保留旧配置、旧配置迁移失败、回滚；
- RouterOS 与普通 Linux 容器；
- 代理节点为空、节点域名不可解析、代理组成员全部禁用。

每个场景都必须定义允许的 resolver、允许的 egress、预期 readiness 状态。配置未就绪时必须是明确的 `waiting` / `degraded` / `failed`，不能静默沿用 DIRECT 或宣称 ready。

### 9.3 生成代理配置的完整结构审计

生成配置不能只审计 DNS 段，还必须审计：
- proxies：节点类型、server hostname/IP、端口、TLS、Reality、WS/gRPC 等传输参数、UDP 能力、凭据保密；
- proxy-groups：成员引用完整性、环引用、空组、策略组类型、fallback/url-test 的探测 URL 与 bootstrap 路径；
- rules：规则优先级、重复/冲突规则、SmartDNS 规则必须位于 catch-all 前，最终规则必须 fail-closed；
- DNS：nameserver、fallback、nameserver-policy、default-nameserver、proxy-server-nameserver、respect-rules、fake-ip、IPv6；
- TUN：auto-route、strict-route、dns-hijack、route-exclude-address、IPv4/IPv6 对称性，代理 endpoint 排除项不得变成 DNS 绕行白名单；
- listeners：per-client listener 只能 loopback 绑定，端口不冲突，出站代理引用必须存在；
- external-controller、mixed-port 与其他监听器：默认 loopback，不意外暴露；
- config merge：用户自定义规则不得覆盖强制 DNS 安全策略；合并后必须重新运行完整 validator。

### 9.4 配置安全策略校验器

新增统一的结构化 validator（建议基于 YAML AST，而非字符串 grep），至少拒绝：
- `MATCH,DIRECT`、SmartDNS process rule 指向 DIRECT、SmartDNS proxy group 包含 DIRECT；
- 未授权 `nameserver` / fallback 明文 UDP/TCP DNS；
- SmartDNS disabled 时引用 6053/6054，或启用时缺少对应 listener / routing plan；
- 任何未声明的 DIRECT DNS egress、任意公网 DNS IP 的 DIRECT 规则；
- proxy group 引用不存在节点、环路、空成员或不允许的 DIRECT fallback；
- SmartDNS 路由规则落在 `MATCH` 之后，或 catch-all 缺失/不是 REJECT；
- DNS/代理 bootstrap 依赖自身代理链形成环路；
- IPv6 DNS 被启用但 IPv6 TUN/egress enforcement 未配置；
- RouterOS flavor 含不支持的 TUN/iptables/nftables 假设；
- duplicate YAML keys、类型错配、合并后产生的策略覆盖。

Validator 应返回稳定的错误码、JSON path、风险等级和修复提示，供主控 UI 与 Agent ACK 使用。不能只返回一段不稳定的 Mihomo CLI 原始日志。

### 9.5 统一配置产物与测试策略

- 建立 canonical default fragments / typed config model，避免 SmartDNS、no-SmartDNS、RouterOS 三份默认配置复制粘贴漂移。
- 由同一构建器生成默认配置和主控配置；镜像内置配置只作为 clean bootstrap seed，主控生成配置必须经过同一 validator。
- 对生成配置执行 Mihomo 对应版本的 `-t` 校验，再执行策略 validator；两者不能互相替代。
- golden fixtures 覆盖全部 flavor/lifecycle/routing mode；测试配置结构，不只测试字符串。
- 加入 DNS 请求与 egress packet capture / network namespace tests，证明失败关闭且没有未经授权的直连。
- 对每个配置记录 source、schema version、revision、SHA256、SmartDNS mode、routing mode、validator version 与 ACK；回滚只能回滚到最近一次已验证配置。


### 9.6 主控生成规则的额外风险（基线 c902594）

源码中的 `BuildConfigForMachine` 按 routing mode 生成不同的终端规则。审计必须把“业务流量策略”和“DNS 专用出口策略”拆开：

- `split` 模式在没有可用节点时生成 `MATCH,DIRECT`；这会让所有未命中流量直连。即使业务模式暂时保留该兼容行为，也必须确保 DNS socket 在更高优先级规则中被独立强制隔离，且绝不继承这个 DIRECT。
- `return` 模式对 CN 使用代理、其余流量使用 DIRECT；当前代码没有在该模式生成统一的 SmartDNS process rule。DNS 上游不能因此自动继承普通业务的 DIRECT 规则。
- `game` 模式保留普通流量 DIRECT；DNS 专用出口同样不能继承这个业务例外。
- 当前共享模式使用 `PROCESS-NAME,smartdns,<proxy>` 将整个 SmartDNS 进程送往一个出口。该规则无法按 6053 与 6054 listener 区分同一进程发出的上游连接；因此仅靠同一进程名无法证明国际/国内两个 DNS listener 使用不同出口。
- `per-client` 模式的 Mihomo SOCKS listener 与 SmartDNS 客户端组映射必须端到端验证；不能把“listener 已创建”视为 DNS 请求一定从对应 listener 发出。

重构必须为 DNS egress 建立独立策略域，并明确回答：是否要求 6053/6054 使用不同代理出口？若是，必须采用可区分的进程/UID/cgroup/网络命名空间或等价隔离，不允许依赖同一进程名规则实现伪隔离。无论业务 routing mode 是 `global`、`rule`、`split`、`return` 或 `game`，DNS 的 fail-closed 约束都不能被覆盖。

### 9.7 默认配置的 Bootstrap 例外必须可审计

当前默认配置为让 Agent 首次连接主控，使用字面 IP 的 AliDNS DoT（223.5.5.5 / 223.6.6.6）解析 `v2net.cc`，并配置了相应的 DIRECT 规则。它不是明文 DNS，但仍然是向指定第三方解析器发送 DNS 查询。产品文档和 UI 必须将其标记为“受限 bootstrap resolver”，而不是笼统声称所有 DNS 查询都不会离开代理隧道。

最终策略应允许管理员选择：
- 通过 out-of-band 固定主控 IP / 证书 pinning 的 bootstrap（避免向公共 resolver 查询主控域名）；
- 受控的加密 bootstrap resolver（明确 resolver、查询域名范围、目标 IP、TLS SNI、日志与出口 ACL）。

如果用户要求绝对不向第三方 resolver 暴露查询，则必须提供固定主控 IP/可信本地 resolver/预置安全隧道等方案；在没有任何带外引导信息时，首次解析主控域名在逻辑上无法做到“零第三方可见性”。此限制必须在产品中明确，而不是以不可能的保证误导用户。


### 9.8 空白 SmartDNS 路由设置的控制平面缺陷（已修复，待完整回归）

基线代码把“路由设置键存在但值为空字符串”视为显式保留旧路由，不会生成 shared SmartDNS process route。若机器的 `smartdns_enabled_<machineCode>` 为 true，这会造成 daemon 运行但 Mihomo 配置缺少 `PROCESS-NAME,smartdns,...`，SmartDNS 上游随后命中业务 catch-all（生产现场正观察到这一类现象）。

本分支已调整为：只要 SmartDNS desired state 为 true 且 Agent 支持 SmartDNS，空白/缺失 routing config 都按默认 shared 策略生成；有可用代理时绑定 `SMARTDNS-PROXY`，无可用代理时显式 `PROCESS-NAME,smartdns,REJECT`。不再将空字符串当作“允许 DNS 直连/沿用旧路由”的隐式开关。新增回归测试覆盖空白配置与有代理场景。


### 9.9 第二阶段：代理图结构校验已接入（当前分支）

新增 `server/internal/app/mihomo_graph.go`，在 YAML 语法校验之外，对生成和合并后的代理图执行结构化校验：

- proxy 名称重复、与内置策略冲突；
- proxy-group 名称重复、与 proxy/内置策略冲突；
- group 成员引用不存在的 proxy/group；
- `use` 引用不存在的 proxy-provider；
- proxy-group 嵌套环路；
- 规则 target（包括最终 `MATCH` target）引用不存在的策略；
- 最终必须且只能有一条位于末尾的 `MATCH`；
- SmartDNS process rule 不得指向 `DIRECT`，不得指向可间接到达 `DIRECT` 的 group；
- `SMARTDNS-PROXY` 不得直接或间接包含 `DIRECT`；
- SmartDNS process rule 之前只允许精确的控制端例外：`DOMAIN-SUFFIX,v2net.cc,DIRECT`、一个精确 `DOMAIN,<controller-host>,DIRECT`，或一个带 `no-resolve` 的单 IP 主控例外（/32 或 /128）；
- 拒绝任何 GEOIP、业务 DOMAIN-SUFFIX、SRC-IP-CIDR 等业务规则抢在 SmartDNS route 之前，以免 DNS 出口继承业务 DIRECT 策略；
- SmartDNS shared desired state 启用时，必须恰好有一条 process route；无可用代理时由 shared routing plan 显式使用 `REJECT`。

校验已接入：
- Agent 配置生成完成后；
- 全局自定义配置与数据库管理代理/规则合并后；
- 节点自定义 YAML 与生成配置合并、归一化后。

新增测试覆盖 dangling member、重复名称、group cycle、SmartDNS 直接/间接 DIRECT、缺失 SmartDNS route、无代理 REJECT、provider 引用、错误 MATCH target 和 malformed group collection。

当前完整代码验证提交：`32aae607f6efb2d4c25c1422343c153eea1ff62b`（包含代理图校验、SmartDNS 规则优先级收紧、GeoIP fail-closed 修复及回归测试）。六组 Actions 在该提交上均完成且成功：DNS bootstrap template validation、Installer Validation、SmartDNS routing plan validation、SmartDNS per-client Agent validation、SmartDNS + RouterOS multi-arch image/runtime smoke、No-SmartDNS multi-arch runtime smoke。GHCR publication 按 PR 流程跳过。

### 9.10 第二阶段审计确认的边界与未完成项

代理图校验是控制面保证，不是网络层零泄露证明。对当前分支源码的检查确认：

- `scripts/host-ingress/controller.py` 只管理独立的 `inet s5m_agent_ingress` 入站 nftables 表；其规则明确不管理 DNS 出站，也不修改普通 Docker bridge 默认出口。
- 普通 Linux Agent 容器有 `NET_ADMIN` 和 TUN 设备，但运行镜像未安装 nftables；RouterOS Container 镜像也没有相同的 NET_ADMIN/TUN 能力契约。因此不能把 Linux 容器内 nftables 方案直接套用到 RouterOS。
- `PROCESS-NAME,smartdns,...` 能约束 Mihomo 规则选择，但不能独立证明 TUN/Mihomo 不可用时不存在绕行出口。
- SmartDNS `services/smartdns/run` 在 per-client 配置下每 5 秒重新检查 host ingress proof；proof 失效时会 TERM 当前 SmartDNS 并等待 proof 恢复。这是现有 fail-closed 生命周期行为，但仍需补充明确状态/失败原因与重启抖动验收，不能把所有 SIGTERM 都归因于配置更新。
- 当前 run/healthcheck 对 DNS 结果的探测不能替代外部抓包和实际 proxy CONNECT 出口验证。
- Agent 的 SmartDNS s6 service-start guard 当前调用宽松的 `validateSmartDNSUpstreamRoute`，以兼容 `s5m-agent/smartdns/tests/ci-mihomo-config.yaml` 中明确隔离的 CI-only `PROCESS-NAME,smartdns,DIRECT` fixture；Docker healthcheck 在绑定后调用严格的 `validateSmartDNSUpstreamRouteForDeployment`。因此不能把 service-start 与生产 readiness 描述为已使用完全相同的严格策略。直接把 service-start 改为严格校验会使现有 AMD64/ARM64 集成烟测在启动前拒绝 CI fixture（PR #187 已因该回归关闭）。后续应先将 CI fixture 改为真实代理路径，再统一 service-start/readiness 合同；生产默认配置和 readiness 仍必须保持 fail-closed。

因此本阶段没有宣称“DNS 零泄露”。后续网络隔离设计必须分别覆盖：
1. Linux Docker host：对 Agent 容器外层 egress 建立可持久、精确归属、可 read-back 的 allowlist/deny policy；保留 loopback、已授权代理端点、控制端 bootstrap 等最小路径，覆盖 IPv4/IPv6；失败时不允许默认 bridge 直连。
2. RouterOS：以 RouterOS firewall/address-list/routing 规则实现等价出口策略，单独提供可回滚脚本和 RouterOS 7.x 实机测试；不能假设容器内部 nftables 可用。
3. DNS bootstrap：明确批准的 DoT bootstrap 例外及第三方解析器可见性；不能把加密传输等同于零信息披露。
4. packet-level negative tests：验证 UDP/TCP 53、UDP/TCP 853、IPv4/IPv6、Mihomo/TUN 故障、SmartDNS process route 缺失等场景均不能从未授权接口直连；DoH/DoQ 需要按目的端点/代理出口 ACL 处理，不能只封端口。
5. GeoIP/MMDB：独立安全 bootstrap、校验 hash、原子安装和保留旧数据库仍未实现。


### 9.11 GeoIP/MMDB 校验失败不再绕过（当前代码已修复，独立引导仍待实现）

Agent 之前存在一条 validation-only workaround：当 Mihomo `-t` 因 MMDB 下载失败时，临时把内存中的 `fallback-filter.geoip` 改为 false，再用不同策略重试校验；成功后恢复原始 YAML 再写盘。这意味着候选配置最终写入的策略并没有以原样通过校验，可能掩盖真实 MMDB bootstrap 故障。

本分支已删除该 workaround：
- MMDB 下载/GeoIP 初始化失败时，候选配置校验直接失败；
- 不会临时关闭 GeoIP fallback，也不会用不同 YAML 证明原 YAML 可用；
- 失败时删除临时候选文件并保留当前运行配置；
- 新增 fake-Mihomo 回归测试，模拟 `can't initial GeoIP: can't download MMDB: EOF`，验证配置不被覆盖且候选文件被清理。

这只是恢复“校验对象必须等于提交对象”的 fail-closed 语义，不代表 MMDB 下载问题已解决。独立的、固定可信来源并验证完整性、原子安装且保留旧数据库的 bootstrap 仍是后续必做项；在该路径完成前，MMDB 不可用时配置应用会明确失败，而不是假装成功。


## 10. Phase 2 — 宿主机 DNS 出口防护第一层（新增，尚未接入部署）

新增 `scripts/host-egress/controller.py`，与既有 `scripts/host-ingress/controller.py` 分离。它根据 Docker 实时 inspect 读取指定 Agent 容器的 bridge IPv4/IPv6 地址，并创建独立、带所有权标记的 nftables `inet` 表及 `input` / `forward` 两个 base chain，覆盖容器访问宿主机本地 resolver 和经宿主机转发的外部 DNS 流量。

当前策略仅覆盖以下流量：
- Agent 容器直接 UDP/53、TCP/53：DROP；
- Agent 容器直接 UDP/853（包含 DoQ）：DROP；
- Agent 容器 TCP/853：仅允许配置文件列出的字面 IPv4/IPv6 bootstrap resolver，其余 DROP；
- 只管理 `s5m_agent_dns_egress` 自己的 nftables 表；替换/删除前校验 table-level ownership comment；应用前先执行 nft transaction check；
- 拒绝 host-network、privileged、非运行态或没有 bridge IP 的容器；
- 配置文件拒绝重复 JSON key、未知字段、hostname bootstrap、重复 IP、错误地址族、非安全权限和符号链接。

新增 `scripts/host-egress/test_controller.py` 覆盖配置校验、双栈 input/forward 规则渲染、53/853 阻断、TCP/853 精确 bootstrap 例外、无 bootstrap 时拒绝 DoT 例外、容器身份与网络模式拒绝路径。Apply/remove 使用 root-owned、O_NOFOLLOW 的 flock 锁串行化。Installer Validation workflow 已纳入该目录的 Python 编译和单元测试。

**严格边界：这只是 DNS 端口的第一层负向约束，不是完整 DNS 零泄露实现。**
- TCP/443 上的任意 DoH/HTTPS 尚未被该 guard 阻断；
- 该 guard 尚未接入安装器、systemd 自动重应用或 Agent readiness/ACK；
- 容器重建或 IP 变化后需要重新 apply，尚无自动生命周期同步；
- 还没有实际主机上的双栈抓包验收；
- RouterOS 没有使用这套 nftables 控制器；
- TCP/853 bootstrap allowlist 本身仍是有意的第三方解析器披露例外。

因此当前不得仅凭 `apply` 成功标记 DNS ready，也不能把本阶段报告为“出口隔离完成”。下一步必须完成受控出站目的地 allowlist（含节点/主控动态 IP 与 DoH 威胁模型）、容器重建同步、signed egress attestation、抓包负向验收以及 RouterOS 等价策略。
