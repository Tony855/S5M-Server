# Host Egress Attestation ACK 与恢复关联契约（5D）

状态：协议实施基线；不是已部署的 ACK 服务。

## 目标
将每次 host-egress attestation、Agent readiness、nft transaction 和服务端确认绑定为可重放、可去重、可恢复的单一 generation 事务。

## ACK 身份
每个事务必须包含：
- agent_id：来自已认证 WebSocket 会话，不采信 payload 自报值。
- generation：正整数、严格单调递增。
- transaction_id：每次新事务唯一且不可复用。
- config_sha256：活动 Mihomo config.yaml 的 SHA-256。
- mapping_sha256：对应 per-client mapping artifact 摘要。
- container_id 与 network identity digest。
- host_attestation_sha256：规范化 host attestation 文档摘要。
- nft_expected_sha256 与 nft_readback_sha256。
- created_at、expires_at、状态和协议 schema_version。

## 状态机
允许状态：pending、applied、attested、acknowledged、recovery_required、recovered、rejected、expired。
状态只能沿允许边迁移；终态不可被旧消息复活。acknowledged 只能在同一事务的 host attestation、Agent runtime digest/generation、nft readback 全部匹配后写入。

## 幂等与重放防护
1. 相同 agent_id、generation、transaction_id、摘要的重复 ACK 是幂等成功，不重复触发副作用。
2. 相同 transaction_id 携带不同摘要必须拒绝并记录冲突。
3. 旧 generation ACK 不得覆盖新 generation；未来未知 generation 不得被预先确认。
4. Agent 重连后只重放服务端持久化的待确认事务；重放必须保留原 transaction_id 和所有摘要。
5. 过期、撤销、身份变化、container/network 变化或证据摘要变化使待确认事务失效并进入 recovery_required/rejected。
6. 断线、超时或 ACK 丢失不能推断事务失败或成功；重连后通过持久状态对账。

## 恢复关联
- nft apply 失败且原子恢复验证成功：事务进入 recovered，ready 保持 false，必须重新生成新 transaction。
- nft apply/readback 失败且恢复也失败：进入 recovery_required，报告硬故障，不允许自动确认 ready。
- Agent runtime generation 或 SHA 与 host attestation 不匹配：拒绝 ACK，不回退到旧 generation。
- 进程重启后从持久化状态恢复事务；不能仅依赖内存 map 或 WebSocket 连接状态。
- 恢复流程必须保留必要自动恢复能力；本契约不移除部署失败恢复、Agent 配置失败恢复或数据库事务回滚。

## 存储与一致性
服务端必须在发送 ACK/确认消息前持久化事务状态。更新采用事务性 compare-and-swap：要求当前状态、generation 和摘要均与预期一致。并发重复消息只能产生一个状态迁移。持久化记录不得包含私钥或敏感配置明文。

## 必需测试
覆盖重复 ACK、ACK 丢失后重连、服务端重启、Agent 会话替换、旧/未来 generation、transaction_id 摘要冲突、证据过期、撤销、nft readback 不匹配、恢复成功及恢复失败。每个测试验证持久状态和 readiness，不只验证 WebSocket 响应。

## 堆叠关系
本 PR 基于 5C 的 attestation 字段契约。合并顺序为 #227 → 5C → 5D；不能将本 PR 单独合并到缺少 5C 字段的 main。
