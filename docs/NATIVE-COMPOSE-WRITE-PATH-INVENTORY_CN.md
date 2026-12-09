# Native ↔ Compose 迁移写入路径盘点（实施基线）

> 状态：代码盘点与实现边界；不是写入屏障实现，不授权停写或生产切换。
> 基线：main `45c09539fcbfd27eadbe55f54fab60755bd0cc12`。

## 1. 结论

当前迁移事务账本只记录元数据状态，不控制 Server 的业务写入。写入入口分布在 HTTP handler、Agent HTTP 回调、Agent WebSocket 消息、浏览器 WebSocket 转发的管理操作，以及 Store 层 PostgreSQL 持久化方法。仅在 HTTP Router 增加维护模式判断是不完整的：Agent 的 HTTP/WebSocket 通道可能绕过该判断，浏览器 WebSocket 也能转发到管理 handler。

**建议以 Store/数据库事务边界作为最终强制门，再在入口层返回可识别的维护响应。** 多进程部署还必须有跨实例共享的数据库屏障代次/锁；单进程内存布尔值不足以证明唯一写者。

## 2. 已确认的 HTTP 路由入口

依据 `server/internal/app/router.go`：

### 公开或 Agent 入口
- `POST /api/v1/agent/register`：Agent 注册/绑定持久化。
- `GET /api/v1/agent/ws`：Agent WebSocket，连接内承载心跳、遥测、配置回执、命令 ACK 等消息。
- `POST /api/v1/auth/login`、`GET /api/v1/subscribe`：需逐 handler 检查副作用，不能只按 HTTP method 判定只读。

### 已认证管理入口中的写操作
- 账户/设置：`PUT /api/v1/auth/password`、`PUT /api/v1/settings`。
- Agent 管理：`POST /api/v1/agents/generate`、`POST /api/v1/agents/kernel-update`、`DELETE /api/v1/agents`。
- Mihomo 模板：`PUT /api/v1/mihomo/template`、`POST /api/v1/mihomo/template/publish`、`DELETE /api/v1/mihomo/template/{version}`、`POST /api/v1/mihomo/template/apply`、`POST /api/v1/mihomo/template/rollback`。
- 节点策略/配置：`PUT /api/v1/nodes/{code}/proxy-mode`、`PUT /api/v1/nodes/{code}/smartdns`、`PUT /api/v1/nodes/{code}/smartdns-routing`、`PUT /api/v1/nodes/{code}/config`、`POST /api/v1/nodes/config-sync`。
- 实例/代理：`POST /api/v1/instances`、`DELETE /api/v1/instances/{id}`、`POST /api/v1/proxies`、`POST /api/v1/proxies/import`、`PUT /api/v1/proxies/{id}`、`DELETE /api/v1/proxies/{id}`、`POST /api/v1/proxies/bulk-delete`、`POST /api/v1/proxies/bulk-bind`。
- 恢复：`POST /api/v1/restore`，属于高风险写入口，必须受屏障保护并禁止在迁移冻结期执行。

`POST /api/v1/events/ticket` 会创建短期 WebSocket ticket，也需要纳入会话/控制面副作用评估；不能简单按“数据库业务数据”遗漏。

## 3. Agent 与 WebSocket 持久化入口

依据 `server/internal/app/agent_websocket.go` 与 `handlers.go`：

- Agent WebSocket 心跳、遥测快照、配置 ACK、激活回执、命令 ACK 会更新数据库状态。
- Agent HTTP 侧包括注册、命令 ACK、心跳/遥测、配置同步相关 handler。
- Agent 命令队列由管理 API 触发，队列写入与 ACK 回写都必须被覆盖。
- 浏览器事件 WebSocket 可将请求转交给管理 HTTP handler；屏障必须覆盖被转发的 handler，而不只是普通 HTTP listener。
- 连接建立、读消息、发送消息本身不等于数据库写入；必须在每个持久化动作提交前检查屏障代次，不能仅在 WebSocket 握手时检查一次。

## 4. Store 层确认的持久化类别

依据 `server/internal/app/store.go` 的 SQL 写入点，至少包括：

| 类别 | 持久化内容 | 主要风险 |
|---|---|---|
| 系统设置 | settings、Agent token/binding、pending command、运行策略 | 令牌绑定与命令队列竞态 |
| 用户与认证 | users、密码哈希、auth_version | 冻结期间仍可能更改账户/会话 |
| Agent 状态 | Agent binding、heartbeat、telemetry、command result/ACK | WebSocket 长连接绕过入口级冻结 |
| 节点配置 | node_configs、node_template_bindings | Agent ACK 与配置发布可能并发 |
| 业务配置 | instances、proxies、machine_proxy_settings | 普通管理 API 写入 |
| Schema 初始化 | schema_migrations、初始设置、产品身份检查 | 启动迁移不是运行期业务写入；迁移冻结时不得让新实例绕过协调器启动并自动改 schema |

盘点也覆盖 `handlers.go` 中直接调用数据库的节点模板绑定写入。后续实施时必须全仓扫描 `Exec`、`BeginTx`、`CopyFrom` 等写路径，不能把当前表格视为穷尽所有数据库写入的证明。

## 5. 尚未确认/需要专项扫描的写入者

- 后台 goroutine、定时任务、重试循环与未来新增 worker：当前盘点未证明其不存在。
- 数据库外部写入：安装器、备份/恢复脚本、人工 SQL、Agent 外部服务。
- WebSocket handler 内部异步回调与关闭时的最终 ACK。
- 直接使用 `a.store.db` 的调用点和绕过 Store 方法的事务。

因此本文件是第一轮静态盘点，不声称已经完成全仓运行时写者枚举。

## 6. 屏障实施要求

1. **单一权威状态**：数据库持久化屏障代次、状态和更新时间；状态至少区分 open、draining、frozen。每个 Server 实例启动时读取代次。
2. **提交前验证**：每个写事务在提交前验证仍持有当前代次；旧代次实例必须拒绝提交。只在请求入口检查一次不够。
3. **跨通道一致**：HTTP、Agent HTTP、Agent WebSocket、浏览器 WebSocket 转发、队列消费者和后台任务统一调用同一写入门。
4. **排空证明**：记录活跃写事务、队列任务、Agent 回执处理和后台任务；冻结状态必须证明这些计数归零，并确认没有 prepared transaction。
5. **恢复安全**：屏障状态不明、数据库不可达、代次冲突或进程未完成注册时一律拒绝写入；不得 fail-open。
6. **旁路约束**：DB 管理员/安装器/人工 SQL 不受应用门自动保护，迁移流程必须通过权限边界、维护窗口和独立审计控制这些旁路。
7. **读写分离**：只读健康检查与必要诊断可继续工作，但任何可能触发惰性初始化、审计写入或状态刷新接口必须按写操作处理。

## 7. 下一步验收

- 为每个 Store 写方法建立测试覆盖矩阵，证明屏障关闭时不发生持久化。
- 覆盖 Agent WebSocket 在连接已建立后进入冻结、旧代次 ACK、冻结期间重连等竞态。
- 覆盖浏览器 WebSocket 转发管理请求与普通 HTTP 请求行为一致。
- 多实例测试：实例 A 冻结后，实例 B 的旧代次写入必须失败。
- 排空测试：长事务、队列积压、Agent ACK 延迟、进程崩溃与恢复。
- 只有完成实际屏障实现及隔离环境 E2E，才可考虑推进迁移协调器；此文档不改变安装器 fail-closed 行为。
