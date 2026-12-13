# Host Egress 与 Agent Readiness 绑定契约（5C）

状态：实施基线；不是生产 readiness 实现或 DNS 零泄漏证明。

## 目标
将主机侧可验证事实与 Agent 已激活的 Mihomo 运行状态绑定到同一 Agent、容器身份、配置摘要和 generation。字段缺失、过期或不一致均不得报告 host-egress ready。

## 证据字段
- Agent 稳定身份（以服务端认证身份为准，不接受请求体自报身份作为授权依据）。
- Docker 完整 64 位 container ID，以及完整 network ID、网络名称、driver 和容器地址集合。
- 活动 Mihomo 配置来源：由 Docker inspect 的 MIHOMO_HOME（缺省 /data）和唯一可写挂载解析到 host-side config.yaml；禁止用 controller-config.yaml 代替。
- 活动配置 SHA-256、文件大小、容器内配置路径、挂载类型；读取期间拒绝符号链接、文件替换和内容变化。
- Agent runtime_config_sha256、正整数 runtime_config_generation、mihomo_runtime_rules_verified。
- nft owned table 的预期快照摘要、内核 readback 摘要、应用时间及 controller transaction 状态。

## 交叉验证规则
1. Controller 在持有同一 flock 时采集 container/network identity、活动配置来源和 nft 前后状态。
2. 任何 nft mutation 前重新采集完整 Docker identity；与初始快照不一致则拒绝 apply。
3. 活动配置 SHA 必须与 Agent telemetry 的 runtime_config_sha256 一致。
4. Agent generation 必须为正整数；只有 Managed、PolicyActivated、AppliedGeneration、AcknowledgedGeneration、ActivatedGeneration 全部一致时才视为已激活。
5. Agent 规则回读、活动配置摘要和 generation 必须属于同一采样窗口；配置在读取/验证期间变化则拒绝。
6. nft apply 后读取内核实际 owned table 并比较规范化摘要；失败时沿用既有事务恢复并验证恢复结果。
7. 证明过期、容器/网络重建、配置摘要变化、Agent 断连或 runtime generation 变化时，立即撤销 readiness。事件/定时 reconcile 只是恢复机制，不是 readiness 证明。

## 状态边界
分别表达 identity_verified、active_config_provenance_verified、agent_runtime_verified、nft_readback_verified 和聚合 host_egress_ready。禁止将任一单项成功提升为聚合成功。

本契约不声称覆盖任意 TCP/443 DoH、Docker embedded DNS 上游路径，也不声称完成双栈外部抓包验收。用户已明确跳过 Linux 双栈抓包与 RouterOS 实机验收；该验收不能标为通过。

## 失败语义
所有不一致均 fail-closed：不得报告 ready，不得通过空值、旧 telemetry、旧 generation 或 controller-config.yaml 兜底。若 nft 事务尚未开始，不得产生 nft mutation；若事务已开始，则沿用已验证的原子恢复路径并将恢复失败报告为硬故障。

## 必需测试
- container ID、network ID、地址或挂载来源变化导致拒绝。
- MIHOMO_HOME 默认值和显式值解析正确；缺失、重复、重叠、只读挂载拒绝。
- config.yaml 符号链接、非普通文件、权限不安全、空文件、超限、读取中替换拒绝。
- Agent runtime SHA 与 host SHA 不同、generation 缺失/为零/小数/回退均拒绝。
- Mihomo rules readback 失败或采样期间配置变化拒绝。
- nft apply 后 readback 不一致时恢复并验证；恢复失败不得报告 ready。
- 所有拒绝路径验证没有越权 nft mutation。

## 与 PR #227 的关系
本 PR 堆叠在 #227 之上，复用其活动配置来源解析能力。合并顺序必须先 #227，再 5C。该模块只证明 host 可读到的挂载文件字节；Agent Mihomo API/rules readback 是独立证据，二者必须绑定而不能互相替代。
