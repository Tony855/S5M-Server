# Native ↔ Compose 停写屏障与最终同步设计契约

> 状态：设计/验收契约，不是可执行操作手册或生产工具。当前版本不冻结 API 写入、不停止后台任务、不配置 PostgreSQL 复制，也不授权部署切换。

## 1. 目标与不可绕过条件

停写屏障的唯一目标，是建立一个可证明的时间边界：屏障确认后，源端不再接受业务写入，且所有屏障前已开始的写事务、异步任务和外部回调都已完成或被安全拒绝。仅停止 systemd/容器进程、返回维护页、或观察连接数为零，单独都不足以证明停写成功。

- 屏障必须由服务端强制执行，不能只依赖 UI、Nginx 或人工公告。
- 所有写入口必须覆盖：HTTP API、后台 worker、定时任务、Agent 上报/配置回调、管理后台写操作、内部异步队列消费者。
- 维护模式必须持久化且有事务 ID、单调递增 generation、创建时间和操作者/审批记录；不得存储密钥。
- 源端必须拒绝新写入；已开始事务必须完成或明确回滚，不能被静默遗弃。
- 两个部署模式只能有一个写者。目标端在切换授权前必须保持写保护。
- 屏障状态不等同于 deployment-mode 标记；不得通过手工改标记模拟屏障。
- 若任何写入口无法纳入屏障，状态必须为 blocked/manual_recovery，不能继续同步或切换。

## 2. 屏障状态机

| 状态 | 语义 | 允许的下一步 |
|---|---|---|
| open | 源端正常写入 | requested |
| requested | 屏障请求已持久化，开始拒绝新写入 | draining / failed |
| draining | 等待活动事务、worker、队列和回调排空 | frozen / failed |
| frozen | 所有写入口已关闭，活动写事务为零，队列达到约定边界 | final_sync |
| final_sync | 执行最后同步并记录一致性证据 | sync_verified / failed |
| sync_verified | 源/目标数据一致性证据完整 | cutover_authorized |
| cutover_authorized | 独立人工审批已通过 | target_write_enabled |
| target_write_enabled | 目标端成为唯一写者 | accepted / manual_recovery |
| failed | 屏障/同步失败，禁止切换 | reopen_source / manual_recovery |
| reopen_source | 已证明目标端未写入，正在安全恢复源端 | open |
| manual_recovery | 自动恢复无法证明安全，冻结两端写入并保留数据 | 仅人工处置 |

禁止从 requested 或 draining 直接跳到 cutover_authorized。禁止目标端提前接受写入。禁止源端与目标端并行写入。

## 3. 写入口清单与排空证明

实施前必须在仓库中维护机器可检查的写入口清单，每项至少记录 owner、入口类型、服务/进程、阻断机制、活动任务观测、恢复机制和测试位置。

排空证明至少包含：
1. API 写请求在服务端返回明确维护状态，所有实例均加载同一 barrier generation。
2. 后台 worker 与 scheduler 已停止领取新任务；在途任务已完成或可靠回队列。
3. Agent webhook/回调写入已被屏障覆盖，不能绕过 API 中间件。
4. PostgreSQL 活动写事务为零；prepared transactions 为零；不存在未处理的业务写入队列。
5. 屏障 generation 与事务 ledger ID 匹配，源端服务实例列表完整。
6. 所有检查都带采样时间和失败原因；超时或观测缺失均视为失败。

数据库连接数为零不是必需条件；只读连接可以保留，但必须证明没有写事务。不能仅靠 pg_stat_activity 的瞬时快照推断没有外部异步写入。

## 4. 最终同步证据

最终同步必须明确采用哪一种受支持机制（例如 PostgreSQL 物理复制切换或逻辑复制/应用级增量同步），并先在 PostgreSQL 17 隔离环境验证。不得将两种机制混用而没有一致性证明。

证据包应包含：
- 源/目标实例身份、PostgreSQL 主版本、数据库和扩展清单。
- 屏障 generation、冻结时间、最后一个已提交事务边界。
- 复制/同步延迟归零证据、复制槽状态及 WAL/LSN 边界（按选定机制定义）。
- 目标端只读校验结果：关键表行数/业务不变量、序列状态、约束和索引有效性。
- 角色、所有权、ACL、扩展版本与数据库 locale 校验。
- 每份证据的生成时间、工具版本、SHA-256 和事务 ID。

当前仓库的 inventory parity helper 只能比较结构性元数据，不能代替行级数据校验、LSN 一致性证明或业务不变量检查。pg_restore --list 只能证明归档目录可读，不能证明目标数据与源端一致。

## 5. 失败处理和恢复边界

- 屏障前失败：源端保持原写者；清理仅限本事务创建的临时状态。
- 屏障后、目标写入前失败：只有在确认目标未接受任何写入、源端数据仍为权威副本时，才允许重新开放源端。
- 目标写入启用后：不得直接恢复源端写入；必须执行经过演练的反向同步并验证一致性。
- 同步证据缺失、事务边界不明、未知 worker 或实例未排空：进入 manual_recovery。
- 故障注入必须覆盖 API 实例失联、worker 卡死、队列重复投递、网络分区、PostgreSQL 主备延迟、屏障 generation 不一致、进程崩溃和主机重启。

## 6. 实施顺序

1. 枚举并测试全部业务写入口，确认每个入口都有服务端屏障钩子。
2. 实现持久化 barrier record 与 generation CAS，拒绝过期实例和重复请求。
3. 接入 API、worker、scheduler、Agent 回调和队列消费者。
4. 实现 drain observer，汇总活动事务、在途任务和队列边界。
5. 选择并实现 PostgreSQL 最终同步机制，生成可验证证据包。
6. 实现 cutover coordinator，将 barrier、transaction ledger、目标只读验收器和 deployment marker 原子协调。
7. 完成双向 Debian 13 / PostgreSQL 17 / Docker Compose 全链路 E2E 和故障注入后，再评估生产准入。

## 7. 当前能力边界

目前已有 root-only 事务元数据账本、PostgreSQL 17 备份/恢复工具、双向配置映射和只读目标运行态验收。它们尚未接入服务端写入路径，也不会停止 worker、排空队列、执行 WAL/LSN 最终同步或切换唯一写者。此设计文档不改变这些事实；Native/Compose 跨模式安装继续 fail-closed，生产迁移仍不支持。
