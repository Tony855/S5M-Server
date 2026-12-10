# Native ↔ Compose 迁移控制面写入路径审计

> 审计类型：源代码/脚本静态盘点。不是运行时屏障实现，不授权生产迁移。

## 范围与分类

必须区分三类写入：业务数据库写入、数据库生命周期/维护写入、迁移控制元数据或本地文件写入。应用层事务屏障不会自动覆盖 shell/Python 脚本、管理员 SQL 或 PostgreSQL 超级用户操作。

| 路径 | 主要职责 | 写入性质 | 迁移屏障要求 |
|---|---|---|---|
| scripts/s5m-migration-postgres-capture.sh | pg_dump、globals 与清单采集 | 源数据库读取；本地受保护备份文件写入 | 必须只读源业务库；凭据/产物目录权限受限；记录一致性边界 |
| scripts/s5m-migration-postgres-restore.sh | pg_restore/目标库恢复 | 数据库生命周期与数据写入 | 独立维护租约、目标隔离、连接排空、候选库验证和故障恢复 |
| scripts/s5m-migration-postgres-restore-preflight.py | 恢复前检查 | 预检/读取 | 不得产生业务写入；预检失败必须阻止恢复 |
| scripts/s5m-migration-postgres-inventory-compare.py | 源/目标结构清单比较 | 读取与报告文件 | 只读；不能把结构一致当作数据一致 |
| scripts/s5m-migration-config-map.py | Native 配置映射 | 本地目标配置文件写入 | root-only、拒绝覆盖、symlink hardening；不应修改生产配置 |
| scripts/s5m-migration-compose-config-map.py | Compose 配置反向映射 | 本地目标配置文件写入 | 同样需要 root-only、拒绝覆盖和 symlink hardening |
| scripts/s5m-migration-transaction.py | 迁移事务账本 | 本地控制元数据文件写入 | 记录状态，不拦截 Server 的数据库业务事务；并发/损坏状态必须 fail-closed |
| scripts/s5m-migration-target-validate.sh | 目标运行时健康验证 | 读取 systemd/Compose/端口/health | 只读；不能证明唯一写者、队列排空或最终同步 |
| scripts/s5m-migration-preflight.sh | 迁移前环境检查 | 读取系统配置/依赖 | 只读；不得自动触发生产重启或数据库改动 |

## 已确认的隔离边界

1. Capture 与 restore 不是同一种操作。备份采集应只读源库；restore 会创建/删除/改名数据库，必须走维护控制面。
2. 配置映射器写本地文件，不等于数据库写屏障；其文件安全属性不能替代生产部署授权。
3. 事务账本的状态机是迁移协调元数据，不会拦截应用实例通过 PostgreSQL 连接池执行的 SQL。
4. 目标运行时 validator 只证明检查时的服务/端口/health 条件，不证明源端已冻结或目标端已获得唯一写权限。
5. 管理员、安装器、定时任务和人工 SQL 是屏障旁路候选，必须在维护窗口和权限模型中单独管理。

## 必须补齐的实现证据

- [ ] capture 记录数据库一致性快照/LSN，并证明导出期间的写入一致性策略。
- [ ] restore 只能在显式维护租约有效且应用实例/worker 已隔离时执行。
- [ ] restore 在每个 CREATE/DROP/ALTER/RENAME 边界注入故障，保留原目标并可靠进入 manual_recovery。
- [ ] 账本状态与实际部署模式、数据库身份、写者 epoch 进行交叉核验，不能单靠本地 JSON 状态授权切换。
- [ ] 所有安装器、systemd unit、Compose entrypoint、启动迁移和后台任务均纳入写入者清单。
- [ ] 管理员/人工 SQL 的特权操作要么被权限隔离，要么被显式维护租约与审计流程包围。
- [ ] Native→Compose 与 Compose→Native 双向执行同一维护授权和恢复测试。

## 未覆盖范围与限制

此文档按仓库中已知迁移脚本职责进行静态分类，不证明仓库外 cron、人工命令、外部备份代理或数据库管理平台不存在。要声称控制面写入者清单完整，仍需部署环境清单、systemd/cron/容器入口检查和数据库角色权限审计。

当前不应启用生产 cutover。迁移控制面写入者未全部受控，且运行时写屏障、排空证明、最终同步、唯一写者和反向恢复仍未实现。