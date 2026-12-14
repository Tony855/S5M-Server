# Host DNS Egress 能力门控与分阶段启用（阶段 6）

状态：能力门控策略与纯函数评估器已实现；Host Egress 签名证明、Agent verifier/ACK 与 Server readiness 投影已接通，并由 #256 增加端到端回归。能力门控不等同于所有网络路径均已强制隔离；生产强制范围仍受已验证路径与明确排除项约束。

## 目标
只有完整、当前且相互绑定的能力与证明均通过时，才允许将 DNS egress 状态提升为 ready/enforced。能力缺失时明确显示 unsupported/degraded/blocked，不得静默降级或虚报隔离成功。

## 能力维度
分别检测并记录 host controller、nftables 与 owned-table readback、Docker bridge identity、活动 Mihomo config provenance、Agent runtime rules readback、generation binding、signed DNS evidence、5D ACK/recovery persistence、IPv4/IPv6、DoH coverage、Docker embedded DNS path。缺失或非布尔的能力值按 false 处理。

## 门控级别
- disabled：功能关闭，不声称存在 host DNS egress enforcement。
- observe：只采集证据，不改变流量路径。
- prepared：核心证据链完整，但不启用强制执行。
- enforced_limited：只对明确列出的已验证路径启用；未覆盖路径必须显式显示。
- blocked：任何核心能力缺失、证据过期、ACK 未确认或恢复状态未解决时禁止进入强制执行。

## 当前准入范围
进入 enforced_limited 需要全部核心能力为 true：controller、nftables/readback、Docker identity、active config provenance、Agent runtime rules readback、generation binding、signed host attestation、Agent host-proof verifier/ACK sender、signed DNS evidence、5D ACK/recovery persistence、host attestation fresh、Agent acknowledged、recovery clear，并且 IPv4 capability 已验证。

当前默认 scope 仅限容器 UDP/TCP 53 guard、UDP 853 guard，以及显式 bootstrap IP 的 TCP 853 allowlist。任意 TCP/443 DoH、Docker embedded DNS 上游和未验收 IPv6 DNS 路径未验证时必须列入 excluded_paths，不能被暗示覆盖。IPv6 与 RouterOS 实机验收按用户要求跳过，因此状态为 skipped_not_verified，不得显示 passed。即使进入 enforced_limited，也不得宣称 DNS zero-leak 或 full protection。

## 实现边界
scripts/host-egress/capability_gate.py 是纯策略评估器，不执行防火墙变更、不改变 DNS 路由，也不自动把 observe/prepared 提升为 enforced。Server overview 与 Agent list API 暴露持久 ACK 状态、代际和过期时间；overview 的 `host_egress_ready` 仅在持久 ACK 与最新 heartbeat/verifier 证明精确匹配、Agent 在线且运行时规则健康时为 true，负向证明会撤销 ready。该信号是有限范围 readiness，不等于任意 DNS 路径均已强制隔离，也不替代真实双栈外部抓包验收。

## 必需测试
能力缺失/非布尔、disabled/observe/prepared 不启用 enforcement、IPv4 不支持、DoH/embedded DNS 未覆盖、IPv6 跳过、显式已验证路径扩展及非法门控级别。
