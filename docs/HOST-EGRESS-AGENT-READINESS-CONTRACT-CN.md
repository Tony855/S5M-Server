# Host Egress 与 Agent Readiness 绑定契约（5C）

状态：#251–#255 已接通 Host Egress 信任文件、签名证明、Agent verifier、ACK 持久化/重放与 Server readiness 投影；#256 已增加 WebSocket ACK、overview readiness 和负向撤销的端到端回归。该链路仍不构成 DNS 零泄漏证明，也不代表未验证路径已受保护。

## 目标
将主机侧可验证事实与 Agent 已激活的 Mihomo 运行状态绑定到同一 Agent、容器身份、配置摘要和 generation。字段缺失、过期或不一致均不得报告 host-egress ready。

## 证据字段
- Agent 稳定身份（以服务端认证身份为准，不接受请求体自报身份作为授权依据）。
- Docker 完整 container ID，以及完整 network ID、网络名称、driver 和容器地址集合。
- 活动 Mihomo 配置来源：由 Docker inspect 的 MIHOMO_HOME（缺省 /data）和唯一可写挂载解析到 host-side config.yaml；禁止用 controller-config.yaml 代替。
- 活动配置 SHA-256、文件大小、容器内配置路径、挂载类型。
- Agent runtime_config_sha256、正整数 runtime_config_generation、mihomo_runtime_rules_verified。
- nft owned table 的预期摘要、内核 readback 摘要及事务状态。
- Host Ed25519 attestation 的 payload SHA、network identity SHA、host generation 和 Agent 已验证状态。
- Server 已持久化的 ACK tuple，以及最新 Agent heartbeat 中与 ACK 精确匹配的 transaction ID、host generation、attestation SHA、runtime config SHA 和 runtime generation。

## 交叉验证规则
1. Controller 在同一锁保护范围内采集 container/network identity、活动配置来源和 nft 状态。
2. nft mutation 前重新采集完整 Docker identity；与初始快照不一致则拒绝 apply。
3. 活动配置 SHA 必须与 Agent telemetry 的 runtime_config_sha256 一致。
4. Agent generation 必须为正整数；只有 Managed、PolicyActivated、AppliedGeneration、AcknowledgedGeneration、ActivatedGeneration 全部一致时才视为已激活（Agent 侧由现有 runtime verification 负责）。
5. Agent 规则回读、活动配置摘要和 generation 必须属于同一采样窗口；配置变化则拒绝。
6. nft apply 后读取内核 owned table 并比较摘要；失败时沿用既有事务恢复并验证恢复结果。
7. 证明过期、容器/网络重建、配置摘要变化、Agent 断连或 runtime generation 变化时，立即撤销 readiness。
8. Server 只有在 ACK 已持久化、ACK 仍在 freshness 窗口内，且最新 heartbeat 的 verifier 状态、Host transaction ID/generation/attestation SHA、runtime config SHA/generation 全部与 ACK 一致，同时 Agent 在线且 Mihomo runtime rules 健康时，才发布 `host_egress_ready=true`。任一字段缺失或不一致立即为 false。

## 状态边界
分别表达 identity_verified、active_config_provenance_verified、agent_runtime_verified、nft_readback_verified 和聚合 host_egress_ready。任何单项成功都不能提升为聚合成功。

本契约不声称覆盖任意 TCP/443 DoH、Docker embedded DNS 上游路径，也不声称完成双栈外部抓包验收。用户已明确跳过 Linux 双栈抓包与 RouterOS 实机验收；该验收不能标为通过。

## 失败语义
所有不一致均 fail-closed：不得报告 ready，不得通过空值、旧 telemetry、旧 generation 或 controller-config.yaml 兜底。事务未开始时不得产生 nft mutation；事务已开始时沿用已验证的原子恢复路径。

## 必需测试
- container/network ID、地址或挂载来源变化导致拒绝。
- MIHOMO_HOME 默认值和显式值解析正确；缺失、重复、重叠、只读挂载拒绝。
- config.yaml 符号链接、非普通文件、权限不安全、空文件、超限、读取中替换拒绝。
- Agent runtime SHA 不同、generation 缺失/为零/小数/回退均拒绝。
- Mihomo rules readback 失败或采样期间配置变化拒绝。
- nft readback 不一致、事务状态异常、证据过期均拒绝。
- 所有拒绝路径不产生未经授权的 nft mutation。

## 与 PR #227 的关系
本阶段以 PR #227 最终提交为基线，复用活动配置来源解析能力。#227 只证明 host 可读到的挂载文件字节；Agent Mihomo API/rules readback 是独立证据，二者必须绑定而不能互相替代。
