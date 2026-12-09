# Native ↔ Compose 全仓写入面审计（第二轮）

> 基准：`main` 合并提交 `c76a3adfeeae4181e3eb8b20c0dd77c63c300bb3`（2026-12-10）
>
> 本文是对当前可见 Go 服务核心路径的第二轮静态盘点，目标是为数据库提交边界写入屏障确定覆盖面。它不是形式化全仓穷尽证明，也没有运行时追踪、生产验证或迁移授权。

## 1. 审计结论

当前服务存在多个持久化入口，不能只在 HTTP Router 或 handler middleware 层实现维护模式：

1. 普通 HTTP handlers 通过 `a.store.*` 写入 PostgreSQL。
2. Agent HTTP/WebSocket 回调会更新心跳、遥测/状态、配置 ACK、激活 ACK、命令 ACK，并排队管理命令。
3. 浏览器 WebSocket 把管理 RPC 转发给既有 HTTP handlers；屏障必须在最终持久化层生效，不能只保护某一种入口。
4. 模板管理使用独立 SQL transaction。
5. `handlers.go` 有直接访问 `a.store.db` 的写操作，绕过 Store API。
6. PostgreSQL restore 路径会创建/删除临时数据库、阻断连接并重命名数据库；它不是普通业务事务，必须作为高风险维护操作单独门控。
7. 启动初始化和 schema migration 本身也写数据库，需区分“启动/升级维护写”与在线业务写，不能不加区分地套用在线请求屏障。

## 2. Store 层业务写入口

对 `server/internal/app/store.go` 的静态扫描发现以下写方法/事务族（行号以本审计基准附近版本为参考，后续提交可能变化）：

- 初始化：`initializeSettings` 写入初始 `agent_token`。
- Agent 授权与命令：`CreateSettingIfAbsent`、`queueAuthorizedAgentCommand`、`AckAgentCommandWithConfig`。
- 安全状态：`InvalidateRestoredSecurityState`、`UpdatePassword`、`CreateUserWithPasswordChange`。
- 通用设置：`UpdateSettings`、`DeleteSettings`。
- 实例与节点：`CreateInstance`、`DeleteInstance`、`SetMachineProxyMode`、`DeleteAgentBinding`。
- 代理：`CreateProxy`、`UpdateProxy`、`DeleteProxy`、`DeleteProxies`、`BindProxiesToMachine`。
- 节点配置：`SaveNodeConfig`、`SaveNodeConfigIfUnchanged`、`SaveNodeConfigs`、`SaveNodeConfigsIfUnchanged`、`SaveNodeConfigIfEmpty`。

多数写操作经 `Store` 的 DB wrapper 或 transaction 执行，但“所有写操作都集中在 Store”并不成立（见第 5 节）。

## 3. 入口覆盖矩阵

| 入口/路径 | 已确认的写行为 | 屏障要求 |
|---|---|---|
| 普通管理 HTTP | 设置、密码、代理、实例、节点配置、模板、Agent 绑定/命令等 | 请求入口尽早拒绝；DB commit 仍需二次强制 |
| Agent HTTP | 心跳/状态、配置保存、命令 ACK、配置/遥测上报 | 必须识别为在线业务写；不能因 Agent token 认证而绕过 |
| Agent WebSocket | `UpdateSettings` 状态字段、`SaveNodeConfigIfUnchanged`、配置 ACK、激活 ACK、命令 ACK | 每个持久化事务都要校验 generation；异步 ACK 也必须被覆盖 |
| Browser WebSocket | `runBrowserHTTPHandler` 转发到密码、设置、模板、代理等 HTTP handler | 转发后的 handler 不能成为绕过通道；以 DB 层守门为最终边界 |
| 模板事务 | `template.go` 中模板发布、应用、删除/回滚等事务 | transaction commit 统一检查，不允许独立 tx 绕过 |
| 直接 DB 访问 | `handlers.go` 的节点模板绑定 SQL 直接调用 `a.store.db.Exec` | 消除直接访问或让底层 DB wrapper 强制执行屏障 |
| PostgreSQL restore | `postgres_backup.go` 使用独立连接执行 CREATE/DROP/ALTER DATABASE 和 pg_restore | 只能在显式维护状态/独占锁下执行；需要专用状态机和失败恢复证明 |
| 启动/schema 初始化 | `OpenStore`、`migrate`、`initializeSettings`、首次管理员初始化 | 作为启动维护阶段处理；启动前确认没有其他实例在线写，避免初始化与切换并发 |

## 4. Agent 与 WebSocket 的具体观察

`agent_websocket.go` 中确认的持久化调用包括：

- `UpdateSettings`：Agent 状态、配置请求时间、配置/策略相关元数据。
- `SaveNodeConfigIfUnchanged`：Agent 配置同步时的条件保存。
- `QueueAuthorizedAgentCommand` / `QueueAgentSmartDNSCommand` / `QueueAgentSmartDNSReadCommand`：服务端命令队列。
- `AckAgentCommandWithConfig`：命令 ACK 与配置结果写入。
- 配置 ACK、激活 ACK 对设置记录的更新。

浏览器 WebSocket 的 ping ticker 仅是连接保活，不是业务 DB worker；但其 RPC 消息会转发到 HTTP handler，因此要按真实 handler 的业务写路径覆盖。

## 5. 绕过风险与特殊写入

### 5.1 直接 DB 访问

`handlers.go` 的 `handleSaveNodeConfig` 路径在保存节点配置和策略审查后，直接执行 `a.store.db.Exec` 更新 `node_template_bindings`。该调用绕过 Store 方法边界。若屏障只加在 Store API，这条路径会漏拦。

### 5.2 模板事务

`template.go` 使用 `BeginTxx` / `ExecContext` / `Commit`，覆盖模板版本、节点绑定、历史与节点配置。屏障必须覆盖事务提交，而不是只覆盖 `Exec` 前的单次检查，否则“检查后冻结、随后提交”的竞态仍然存在。

### 5.3 PostgreSQL restore

`postgres_backup.go` 的恢复流程会：
- 创建临时数据库并通过 `pg_restore` 填充；
- 必要时 DROP 临时数据库；
- 将目标数据库设为不允许连接；
- 重命名目标数据库为备份名，再将临时库改名为目标名；
- 在失败分支尝试恢复数据库名与连接状态。

这是数据库级切换，不会被应用数据库连接上的普通 transaction guard 自动覆盖。必须要求维护锁/唯一执行者、阻断应用写入、连接排空、明确恢复证据；不得把它当作可由普通 API 维护中间件保护的写操作。

### 5.4 启动和测试引导写入

`OpenStore` 的测试 fixture 分支可创建独立测试数据库；`migrate` 会建立迁移表并执行迁移事务；`initializeSettings` 和首次管理员初始化也会写入。它们应有明确的启动/迁移身份与互斥约束，不能被错误地视为在线请求写入。

## 6. 建议的实现边界

下一步实现应优先建立底层强制边界：

1. 使用 PostgreSQL 持久化 barrier state + monotonically increasing generation；不能依赖单进程内存 bool。
2. 每个业务 transaction 在开始/提交时读取并锁定/验证 generation；提交必须与冻结请求有明确的串行化顺序，防止“检查通过后才冻结”的竞态。
3. 所有事务入口（包括 `database/sql` wrapper、`sqlx` wrapper、Store 事务、模板事务）必须统一到一个受控 API；逐步禁止直接暴露底层 `*sql.DB`。
4. 屏障状态读取失败、generation 不一致、锁冲突或数据库不可用时 fail closed。
5. HTTP/Agent HTTP/Agent WS/Browser WS 入口层只负责快速拒绝和清晰响应；最终正确性由 DB commit boundary 保证。
6. 命令队列、异步 ACK、定时任务及外部 DB 客户端必须列入 drain proof；不能只检查 HTTP 请求数。
7. PostgreSQL restore/rename 采用单独的维护流程，要求应用全实例停止/隔离、连接排空和可验证恢复点。
8. 加入多实例并发测试：冻结与提交竞态、旧 generation 事务、长事务、WS ACK 延迟、队列重试、数据库不可用、进程崩溃与恢复。
9. 仅在全部入口覆盖、故障注入通过后，才可把屏障接入 Native ↔ Compose 切换状态机。

## 7. 尚未证明的事项

本轮是静态代码路径扫描，仍未证明：

- 全仓所有包、脚本、外部运维工具及直接 SQL 客户端均已枚举；
- 是否存在运行时动态启动的后台任务或第三方集成写数据库；
- 所有 SQLx/标准库 transaction 创建点已被统一抽象；
- PostgreSQL restore 的所有失败时序均可自动恢复；
- 多实例部署下 barrier generation 和事务提交已实现串行化；
- Agent 队列、外部任务和正在执行的操作能够完全 drain；
- 行级数据、WAL/LSN、业务不变量和序列状态已完成最终同步验证。

因此本文件只定义覆盖面与下一步工程边界，不代表写入屏障已实现，也不构成生产迁移批准。


### 5.5 当前 DB wrapper 本身还不能作为屏障边界

对 `postgres_db.go` 的进一步检查发现：

- `postgresDB` 通过匿名嵌入暴露 `*sql.DB`；因此调用方可以访问 `db.DB.Exec/Begin/Prepare`，绕过 `postgresDB.Exec/Beginx` 等包装方法。
- `postgresTx` 匿名嵌入 `*sql.Tx`，`Commit` 当前是提升的方法；没有自定义提交校验钩子。
- `postgresDB.Prepare` 返回原生 `*sql.Stmt`，后续 `Stmt.Exec` 不经过当前 wrapper。
- `OpenStore` 中迁移初始化直接使用 `conn.ExecContext`、`conn.BeginTx`；这些是启动迁移专用路径，但必须有独立的启动互斥/维护协议。

因此，不能简单地在现有 `postgresDB.Exec` 中加一个 barrier 检查就认为覆盖完成。实现前应先收紧底层类型封装：不再匿名暴露原生 DB/Tx/Stmt；统一受控 transaction 类型并实现显式 `Commit`；对 prepare、connection、raw SQL 和迁移/恢复特权入口建立清晰的能力边界。提交时的 generation 校验必须与冻结操作在 PostgreSQL 内形成可证明的串行化顺序。
