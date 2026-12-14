# Host Egress Attestation ACK 与恢复关联契约（5D）

状态：Host Ed25519 签名/采集、Agent 验证、ACK 本地持久化与精确重放、Server 接收持久化及 readiness 关联均已接入（#241–#255）；#256 覆盖端到端 ACK 与 readiness 回归。ACK/readiness 仅表示当前证据链匹配，不代表 DNS 零泄漏或未验收路径已受保护。

## 目标
将每次 host-egress attestation、Agent readiness、nft transaction 和服务端确认绑定为可重放、可去重、可恢复的单一 generation 事务。

## ACK 身份
- Agent 身份来自已认证 WebSocket 会话，不采信 payload 自报值。
- 配置 request ID 与 config generation 必须匹配服务端已 Activated 的配置事务。
- 每个 Host Egress ACK 包含独立 transaction_id 与严格递增 host_egress_generation；transaction_id 必须以 heg-<generation>- 开头，generation 计数器独立持久化，不随 Mihomo 配置事务重建而归零。
- config/runtime SHA、network identity、host attestation、nft expected/readback 摘要必须绑定同一事务。
- observed_at / expires_at 使用 Unix 秒；服务端验证证据窗口不超过 5 分钟、观测不超过 120 秒且尚未过期。
- 不持久化私钥、token 或配置明文。

## 状态机
服务端接受 acknowledged、recovery_required、recovered、rejected、expired。
只有 acknowledged 可表示 host-egress 证据通过；任何恢复、拒绝或过期状态都必须明确撤销 readiness。
状态只能按严格递增 generation 更新；同一 generation 的完全相同重放幂等，内容冲突拒绝。

## ACK 与恢复规则
1. ACK 只能关联已 Activated 且 ApplyState=applied 的 Agent 配置事务。
2. Agent runtime config SHA 必须等于当前事务的 AppliedSHA256。
3. acknowledged 必须包含有效 host attestation/network/nft 摘要，且 nft expected 与 kernel readback 摘要相等。
4. nft apply 失败且原子恢复验证成功：Agent 上报 recovered，ready 保持 false，随后必须创建新 Host Egress transaction。
5. nft apply/readback 失败且恢复也失败：上报 recovery_required，服务端持久化非 ready 硬故障状态。
6. 断线或 ACK 丢失不能推断成功/失败；Agent 重连后以相同 transaction ID、generation 和摘要重放。
7. 旧 generation、generation gap、transaction ID 复用、同 generation 冲突、配置代际变化和过期证据全部拒绝。

## 当前实现边界
- Server WebSocket host_egress.ack 使用已认证 Agent 会话身份及现有 per-Agent 锁/授权复核。
- ACK 与现有持久化 agent_config_transaction 记录同一 JSON 状态，避免内存 map 作为真相源。
- Server 接收端已实现严格验证、持久化、幂等重放及恢复状态撤销；完全相同的已持久化 ACK 即使在证据 freshness 窗口结束后重放，也按原已验证事务幂等确认。
- Agent verifier 与 WebSocket ACK 发送端已接入：Agent 先将完整 ACK tuple 原子持久化到数据卷，再发送；只有收到 ID、config generation、host generation、state 全部匹配的确认后才删除本地记录。断线、写入失败或确认不匹配均保留原 tuple 供精确重放。
- 配置代际变化时不把旧证明冒充新配置的成功 ACK；待确认记录保留并阻止错误发送，需显式恢复处理。
- Server 收到 ACK 不等同于真实主机强制执行证明；readiness publisher 已按持久 ACK 与最新 Agent heartbeat/verifier 证据匹配结果发布有限范围的 `host_egress_ready`，负向 verifier heartbeat 会撤销 ready。
- 不证明任意 TCP/443 DoH 覆盖、Docker embedded DNS 上游隔离、DNS 零泄漏或跳过的 Linux 双栈/RouterOS 实机验收。

## 必需测试
重复 ACK、ACK 内容冲突、旧/未来 generation、事务 ID 复用、配置未 Activated、runtime SHA 不匹配、nft readback 不匹配、证据过期、恢复状态撤销 readiness，以及持久状态读取验证。

## 堆叠关系
基于 5C PR #232；合并顺序为 #227 → 5C #232 → 5D。本 PR 不应直接合并到尚未包含 5C 的 main。
