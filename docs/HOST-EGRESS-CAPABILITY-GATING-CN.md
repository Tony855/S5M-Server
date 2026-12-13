# Host DNS Egress 能力门控与分阶段启用（阶段 6）

状态：门控策略基线；不代表已对生产环境启用强制策略。

## 目标
只有完整、当前且相互绑定的能力与证明均通过时，才允许将 DNS egress 状态提升为 ready/enforced。能力缺失时明确显示 unsupported/degraded/blocked，不得静默降级或虚报隔离成功。

## 能力维度
分别检测并记录：
- host_egress_controller_installed
- nftables_supported 与 owned_table_readback_supported
- docker_bridge_identity_supported
- active_mihomo_config_provenance_supported
- agent_runtime_rules_readback_supported
- runtime_generation_binding_supported
- signed_dns_evidence_valid
- ack_recovery_persistence_supported
- ipv4_supported、ipv6_supported
- doh_egress_policy_covered（当前窄规则不覆盖任意 TCP/443，默认 false）
- docker_embedded_dns_path_verified（未完成真实证据时默认 false）

每个能力包含 status、reason、observed_at、expires_at 和 evidence digest；不得用全局 SmartDNS 开关替代逐 Agent 能力状态。

## 门控级别
1. disabled：功能未启用，不声称存在 host DNS egress enforcement。
2. observe：只采集身份、配置来源、Agent runtime 和 nft readback 证据，不改变流量路径。
3. prepared：证据链完整且策略可验证，但尚未启用强制执行。
4. enforced_limited：仅在明确列出的协议、地址族和路径范围内执行；UI/API 必须同时展示未覆盖范围。
5. blocked：任一必需能力缺失、证据过期/不匹配、ACK 未确认或恢复状态未解决时禁止进入 enforced。

## 准入条件
进入 enforced_limited 必须同时满足：容器和网络身份稳定；活动 config.yaml host provenance 与 Agent runtime SHA/generation 匹配；Mihomo rules API readback 成功；nft transaction apply 与 kernel readback 匹配；签名 DNS Evidence 有效且绑定相同 config/generation；5D ACK 已持久确认；相关证据未过期；恢复状态为空。

任一条件失效立即撤销 ready，并回到 observe 或 blocked。禁止用旧 telemetry、缓存过期 Evidence、controller-config.yaml、空字段或手工 UI 开关绕过门控。

## 明确未覆盖范围
当前窄规则不阻止任意 TCP/443 DoH；Docker embedded DNS 上游路径仍需真实网络证据。不得显示 DNS zero-leak、full protection 或等价承诺。Linux 双栈抓包与 RouterOS 实机验收按用户要求跳过，因此 IPv6/RouterOS 物理验收状态必须显示 skipped/not verified，而非 passed。

## UI/API 语义
分别呈现 capability、evidence freshness、attestation、ACK、enforcement scope 和 failure reason。在线、Mihomo API healthy、Agent runtime rules verified、host egress ready 是不同状态，不能合并成一个绿色健康灯。

## 必需测试
覆盖能力缺失、证据过期、generation/SHA 不匹配、ACK 未确认、恢复未解决、IPv4/IPv6 能力差异、DoH 未覆盖、Docker embedded DNS 未验证、撤销 readiness 后拒绝继续显示 enforced。测试确保任何不满足准入条件的组合都不能进入 enforced_limited。

## 堆叠关系
本 PR 依赖 5C 的 readiness 证据字段和 5D 的持久 ACK/恢复状态。严格合并顺序：#227 → 5C → 5D → 阶段 6。
