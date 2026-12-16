> **当前基线提示（2026-12-15）**：本文保留原始架构审计和阶段性方案的历史记录。本文中的目录统计、待办状态、历史 PR/commit、建议方案不自动代表当前 main 的状态。当前仓库边界、设备级代理归属、`__GLOBAL__` 退役语义、五种业务模式、Mihomo DNS/SmartDNS 分离及管理 UI 结构，以 [当前架构与文档统一基线](CURRENT-ARCHITECTURE-BASELINE_CN.md) 为准。已完成事项不得重新作为未完成任务执行；如本文旧章节与当前基线冲突，以当前基线和 main 实现为准。

# S5M-Server 完整架构审计与精简重构方案

> 状态：**历史审计与阶段性重构方案；当前执行基线见 `docs/architecture/CURRENT-ARCHITECTURE-BASELINE_CN.md`**
> 审计基线：2026-12-10，仓库 `main`
> 范围：本仓库的 Server 控制器、Agent 运行时、SmartDNS/Mihomo 集成、宿主机网络辅助服务、安装部署、迁移、文档和 CI。
> 边界：`Tony855/S5M-Master` 是独立主控项目；本方案不授权修改 Master，也不改变 Master 与 Server/Agent 之间已发布的 API/协议契约。

## 1. 目标与原则

目标不是重写平台或追求最少文件数，而是用**最少的长期维护入口**保留现有必需能力：

1. Server 和 Agent 共用一个源码仓库、分别构建和发布；Master 保持独立，通过版本化 API/协议连接。
2. Server 只负责管理控制面、持久化和 Agent 控制连接；不在 Server 主机运行 Mihomo/SmartDNS 代理数据面。
3. Agent 负责本机 Mihomo、可选 SmartDNS、配置应用、状态上报和命令执行。
4. PostgreSQL 17 是 Server 唯一受支持的应用数据库；不恢复 SQLite 双数据库兼容。
5. 一个职责只保留一个正式入口；交互菜单、快捷命令和兼容入口应复用同一实现，不复制部署逻辑。
6. 默认配置和安装路径简单；高级网络能力必须显式启用，不在普通安装中暗中安装额外守护进程。
7. 删除非必要的用户操作功能和重复实现；**不为减少代码而牺牲数据完整性、故障隔离或可诊断性**。
8. 以现有代码、测试和 CI 为准。设计文档、实验室结果、CI 结果和生产实机验收必须明确区分。

## 2. 审计时架构盘点（2026-12-10）

本次以 GitHub `main` 的递归树和关键入口/契约/实现文件为基线：树中约 499 个路径项，包含 34 个 GitHub Actions 工作流；Server 侧有 69 个 Go 文件（含测试），Agent 侧有 38 个 Go 文件（含测试），另有约 174 个 scripts 路径项。数字是目录规模统计，不代表每个文件均已逐行审计。

| 区域 | 当前实现 | 主要复杂度来源 |
|---|---|---|
| Server | `server/`：Go HTTP 服务、管理 UI、PostgreSQL、迁移、Agent 注册与 WebSocket 控制面 | `internal/app` 集中大量业务、存储和 WebSocket 代码；`store.go`、`agent_websocket.go` 职责较重 |
| Agent | `s5m-agent/`：Go Agent、注册、长连接、配置事务、遥测、Mihomo 管理 | `main.go` 体量过大；运行时状态、配置、内核更新、网络路由逻辑集中 |
| 代理数据面 | Mihomo 必需；SmartDNS 作为可选组合；s6-overlay 管理进程 | SmartDNS/无 SmartDNS/Linux/RouterOS 多种镜像和启动资产需要保持契约一致 |
| 宿主机网络 | `scripts/host-egress`、`scripts/host-ingress`，systemd service/timer | 高级、特权、宿主机级功能；不能混入普通 Agent 默认安装 |
| Server 安装 | `install-server.sh` 统一入口，Native 默认，Compose 显式选择 | 两种部署生命周期不同，不能强行合并成同一套容器/主机逻辑 |
| Agent 部署 | `deploy-agent.sh` 自动部署；`deploy-s5m-agent.sh` 交互式管理 | 两份脚本存在镜像校验、数据目录、容器替换、就绪检查和恢复流程的重复实现 |
| 数据迁移 | 独立的预检、采集、清点、配置映射、恢复预检/执行、事务工具 | 步骤较多但属于高风险维护流程；应收敛入口，不应合并成不可审计的大脚本 |
| CI | 34 个工作流，覆盖安装、数据库、迁移、镜像、DNS、RouterOS、故障注入和 E2E | 工作流入口分散、重复触发和维护负担较高；验证覆盖本身不能简单删除 |
| 文档 | 约 41 个文档文件，含运行手册、API 契约、ADR、专项审计、实验说明 | 历史审计/提案与当前实现容易混淆；安装和部署说明必须保持单一主入口 |

### 当前架构中应保留的清晰边界

- Server ↔ Agent：Agent 主动建立一个认证持久 WebSocket；状态、配置、命令和 ACK 使用同一协议。不能再增加 HTTP 心跳/配置轮询/命令轮询作为隐式备用控制通道。
- Agent ↔ Mihomo：Mihomo 是本机代理核心；本地控制 API 只允许回环访问。
- SmartDNS ↔ Mihomo：SmartDNS 负责缓存和上游解析；Mihomo 负责 Fake-IP、域名映射和代理路由。SmartDNS 是可选能力，不应成为无 SmartDNS Agent 的硬依赖。
- Server ↔ PostgreSQL：Server 管理自己的数据库、角色、迁移和备份；不与 Master 共用数据库、schema、角色或数据目录。
- 宿主机 ingress/egress：独立、显式 opt-in 的宿主机服务；不能与容器内 Agent 的生命周期混为一谈。

## 3. 目标精简架构

```text
S5M-Master（独立仓库/独立产品）
       │ versioned API / protocol
       ▼
S5M-Server（本仓库的控制面）
  ├─ HTTP API + 管理 UI
  ├─ Agent Auth / Registration / WebSocket / Command ACK
  ├─ PostgreSQL 17（唯一应用数据库）
  └─ Backup / Restore / Forward-only Migrations
       │ Agent-initiated authenticated WebSocket
       ▼
S5M-Agent（本仓库的节点运行时）
  ├─ Registration + Control-plane client
  ├─ Config validation / atomic apply / recovery journal
  ├─ Mihomo（代理数据面，必需）
  ├─ SmartDNS（可选缓存/上游 DNS）
  └─ Telemetry / Health / Command execution
       │
       ├─ Linux SmartDNS image
       ├─ Linux no-SmartDNS image
       └─ RouterOS-specific image/runtime

可选宿主机服务（默认不安装）
  ├─ host-ingress controller
  └─ host-egress controller

交付与维护
  ├─ Server：Native 默认 / Docker Compose 可选
  ├─ Agent：统一部署引擎 + 自动入口 / 交互入口
  ├─ Migration：显式维护流程
  └─ CI：按职责分组的可复用验证工作流
```

## 4. 具体精简决策

### 4.1 Server 控制面

**保留**
- 一个 Go Server 进程、一个管理 UI、一个 API 路由入口。
- Agent 注册/授权、WebSocket、命令排队与 ACK、配置生成和节点状态。
- PostgreSQL 17、嵌入式顺序迁移、迁移 checksum、产品身份校验。
- 认证、权限、登录限流、健康检查和必要的诊断接口。

**精简**
- 不引入第二套 Agent HTTP 轮询或另一套命令传输机制。
- 将 `internal/app/store.go` 按数据领域拆分为同包文件（如 users/settings、agents/commands、proxies/configs）；先只移动代码，不改变 SQL、事务和公开行为。
- 将 `agent_websocket.go` 按 Agent 会话、协议校验、配置/命令 ACK、浏览器事件拆分；继续共用同一协议实现，不建立平行 WebSocket 服务。
- 将模板、代理配置、SmartDNS 配置等逻辑保持为独立领域文件；没有真实边界收益前，不拆成多层接口/抽象工厂。
- 管理 UI 暂维持嵌入式静态资源；只有当页面模块确实需要独立构建/测试时才拆模块，不引入新的前端框架。

### 4.2 Agent 运行时

**保留**
- 一个 Agent 二进制和一个长连接控制面客户端。
- 配置校验、原子写入、配置事务、启动恢复日志、Mihomo 健康确认。
- SmartDNS 可选启动与健康检查；无 SmartDNS 模式必须独立工作。
- Linux 与 RouterOS 的运行时差异通过明确构建/能力边界处理。

**精简**
- `s5m-agent/main.go` 当前承担过多职责。先按功能移动到同一 Go package 的文件，避免行为变化：控制面连接、配置/路由、Mihomo 内核更新、状态/遥测、设备身份与 HTTP 注册处理。
- 只有在同包文件整理和测试稳定后，才考虑抽出少量内部 package；不为每个小功能建立 package。
- SmartDNS 配置生成、严格校验、运行状态和容器服务启动必须使用同一份规则/契约，禁止三份逻辑各自演进。
- 三种运行产物维持清晰用途：Linux + SmartDNS、Linux 无 SmartDNS、RouterOS 专用。不要为了减少 Dockerfile 而把 RouterOS 的能力差异藏在运行时猜测中。

### 4.3 SmartDNS / Mihomo DNS

- 保持 SmartDNS 缓存/上游解析与 Mihomo Fake-IP/路由职责分离。
- Bootstrap DNS、代理节点域名解析和业务 DNS 解析必须独立，不能互相依赖形成解析环。
- 不健康时的 fallback 只能使用已验证的独立路径；不得自动降级到 DIRECT 或绕过 fail-closed。
- 默认只启用已实现且通过验证的入口。per-client LAN ingress、IPv6 ingress、宿主机 DNS 出口控制均为显式高级选项；未完成真实客户端 UDP/TCP、IPv4/IPv6、源地址保留和出口验证前，不得作为默认功能或宣称已生产就绪。
- 实验室 namespace/抓包脚本保留在 `scripts/lab`，不进入默认安装路径。

### 4.4 安装和部署入口

**Server**
- `scripts/install-server.sh` 是唯一公开安装入口；`scripts/install.sh` 仅作为兼容转发入口。
- Native 是默认部署；Docker Compose 通过 `--mode docker` 显式选择。
- Native 和 Compose 保留独立实现文件，因为 systemd/宿主机 PostgreSQL 与 Docker/Compose 生命周期不同；共用密钥、环境校验、部署模式和 readiness 辅助库。
- 部署模式标记继续阻止 Native/Compose 静默互切。模式迁移必须是单独、显式、可审计的操作。

**Agent**
- 保留自动部署入口和交互式运维入口，但只允许一个共享部署引擎负责镜像身份验证、配置解析、数据目录安全、容器替换、就绪检查和失败恢复。
- `deploy-agent.sh` 与 `deploy-s5m-agent.sh` 逐步改为薄入口/菜单层；共用逻辑放入受测试的 `scripts/lib`，不得继续复制同一套关键流程。
- 普通升级与全量重置必须是不同、明确的操作。默认升级保留绑定和数据；只有用户显式选择重置时才清空数据。
- 镜像引用优先使用经过验证的不可变版本/digest；部署前校验 OCI source/revision 和目标平台。

### 4.5 宿主机网络与可选功能

- `host-ingress`、`host-egress` 作为可选独立组件，不并入 Server 主进程，也不默认安装。
- 每个组件只保留一个生命周期控制器；systemd service 负责常驻工作，timer 仅在确实需要周期性 reconciliation 时保留。
- 删除未被默认流程、显式高级功能或测试引用的重复安装入口；先用引用扫描、卸载兼容检查和故障注入证明安全，再删除。
- 不把实验室验证器、数据生成器、证据签名提案或未接入的控制器合同包装成生产功能。

### 4.6 迁移、备份和恢复

- 迁移工具保留明确的阶段：preflight → capture/inventory → config mapping → target validation → restore → post-restore verification。
- 用户只面对一个迁移主入口；内部阶段脚本可以独立存在，便于单独测试和审计。
- PostgreSQL 迁移和恢复必须明确产品数据库、角色和数据目录边界；禁止触碰其他产品数据库。
- 保留备份校验、临时目标库验证、连接排空、维护租约、迁移状态账本和恢复后的安全状态失效处理。
- 迁移是高风险维护功能，不加入普通日常管理菜单，不自动执行破坏性清理。

### 4.7 回滚/恢复功能裁剪规则

**保留的安全机制**
- 数据库事务 `Rollback()`：保证 SQL 事务原子性。
- Agent 配置事务失败自动恢复和启动恢复：防止配置损坏/进程中断造成节点失联。
- 内核替换失败恢复：防止新 Mihomo 无法启动。
- 安装/升级失败恢复旧二进制、systemd unit 或旧容器：防止服务中断。
- 数据库恢复前的候选库验证和原库保留：防止数据丢失。
- 主机网络策略事务失败时恢复已知安全状态：防止网络断连或 DNS 泄漏。

**移除或不再新增**
- 单纯为了用户手动切回上一版模板/配置而存在的独立回滚 API、菜单和 RPC；保留必要的配置历史审计，不把历史记录当成第二套部署控制系统。
- 重复的“回滚/恢复/重试”入口、没有独立语义的二次备份和永远不会被调用的恢复分支。
- 仅为了补偿设计不清晰的跨模块副作用而增加的复杂回滚编排。应优先让每个事务有明确边界、提交点和幂等恢复。

**判定标准**
一项恢复能力只有同时满足“存在明确故障场景、能保护数据或服务、没有更简单的事务/原子替换方式、具备自动化故障测试”才保留。不能仅凭函数名包含 rollback/restore 就删除；也不能因为代码已经存在就默认保留。

当前独立模板人工回滚 API / WebSocket RPC / 旧测试与文档入口已在 PR #108 合并（commit `0401ae4921f4b014b0257199bf91d843e094fdc3`）。数据库事务回滚、Agent 配置失败自动恢复、部署失败自动恢复、数据恢复前校验等安全机制仍保留；不得把它们误删为“人工回滚功能”。

### 4.8 CI 与文档治理

**CI 目标分组**
1. Pull Request 快速门禁：格式、静态检查、单元测试、协议/配置合同。
2. Server 验证：PostgreSQL 17、迁移、并发/事务、API/ACK、备份恢复。
3. Agent 验证：Linux 两种变体、配置事务、SmartDNS 组合、AMD64/ARM64。
4. 安装部署验证：Debian 13 Native、Compose、systemd、Agent 升级和数据保留。
5. 网络专项验证：SmartDNS routing、per-client ingress、host egress、RouterOS。
6. E2E/故障注入：真实 daemon、Compose、数据库恢复、安装升级失败场景。
7. Release：仅在显式发布条件下构建/推送镜像和发布资产。

先通过 reusable workflows、统一输入和 path filters 减少重复 YAML；专项网络/硬件/E2E 可保留为手动或定时工作流。**不能以减少工作流数量为由删掉覆盖场景，也不能把未执行的实机测试标为通过。**

**文档单一事实源**
- 根 README：项目范围、架构图、最短入口。
- `docs/README.md`：唯一文档索引。
- `docs/deployment/INSTALL_DEPLOY_RUNBOOK_CN.md`：唯一安装/升级/备份/恢复主手册。
- `docs/api/AGENT_API_CONTRACT.md`：Server/Agent 当前协议权威契约。
- ADR：只记录决策、原因、状态和替代方案。
- 审计/实验文档：标注日期、分支/commit、已实现/提案/待现场验收；过时报告归档，不复制操作步骤。

## 5. 分阶段实施顺序

| 阶段 | 工作内容 | 通过条件 |
|---|---|---|
| P0 基线冻结 | 记录 main SHA、开放 PR、部署模式、镜像与协议版本；建立重复入口清单 | 所有改动从最新 main 独立分支开始；不直接改 main |
| P1 删除确定冗余 | 移除已确认无必要的人工操作入口、重复菜单项、死代码和过时文档链接 | 全仓引用扫描无残留；API/UI/WS/测试一致；旧客户端行为有兼容说明 |
| P2 部署入口收敛 | Agent 两个入口共用部署引擎；Server 公共校验逻辑收敛到 lib | 自动部署、交互部署、普通升级、显式重置全部通过隔离测试 |
| P3 大文件拆分 | 先同 package 拆分 Agent main.go、Server store.go 和 WebSocket 文件，不改业务行为 | Go test、race、静态检查、构建矩阵全过；差异仅为代码移动/小型封装 |
| P4 DNS/网络合同统一 | 统一 SmartDNS 配置生成/校验/运行时；审计可选 ingress/egress 生命周期 | DNS 无环、fail-closed、UDP/TCP、IPv4/IPv6 和故障注入达到对应验收矩阵 |
| P5 CI 收敛 | reusable workflow、path filters、分层触发，保留所有必要验证 | 新旧工作流结果对照，覆盖率不下降，PR 快速门禁更快 |
| P6 文档与正式验收 | 去重文档、校验安装/升级/迁移/发布手册，执行最终回归 | 代码、协议、文档、镜像、部署行为一致；生产验收与 CI 结果分别报告 |

每阶段按批次并行审计，**发现确定问题才修改**；每个批次独立 PR，先验证再合并。禁止将大规模重构、功能新增和删除冗余混在一个 PR。

## 6. 永久不做的事项

- 不重写整个 Server 或 Agent，不为了“架构整洁”引入微服务、消息队列或新的数据库。
- 不引入 SQLite 兼容层、双数据库运行模式或跨产品共享数据库。
- 不把 Mihomo 移到 Server 主机，不把 Agent 数据目录和 Server PostgreSQL 卷混用。
- 不增加 HTTP 轮询备用控制面，不暴露 Mihomo 8088 管理 API。
- 不默认安装宿主机 ingress/egress，不默认启用未完成真实网络验收的 LAN DNS 功能。
- 不删除事务原子性、必要的自动故障恢复、数据库保护和安全校验。
- 不为了“减少文件数”把安装、迁移、恢复、DNS 和发布塞进单一巨型脚本。
- 不修改 `Tony855/S5M-Master` 或其他仓库；跨仓库接口变化必须通过明确的版本化契约流程单独处理。
- 不直接在 `main` 上开发，不跳过 CI，不在必要检查未通过时合并或发布。

## 7. 每个 PR 的强制验收清单

- [ ] 变更来自最新 `main` 的独立分支，范围单一。
- [ ] 已扫描脚本、API 路由、WebSocket 消息、systemd 单元、Dockerfile、文档和 CI 引用。
- [ ] 删除功能时，确认没有活跃调用方/部署依赖，并为旧配置或旧客户端定义兼容行为。
- [ ] 保留数据目录、数据库角色、凭据、绑定状态和镜像版本的既有安全边界。
- [ ] Go：`gofmt`、`go test ./...`、必要时 `go test -race ./...`、构建矩阵。
- [ ] Shell/Python/JS：语法检查和对应回归测试。
- [ ] 安装/升级/恢复变更必须运行故障注入和数据保留测试。
- [ ] DNS/网络变更必须验证 fail-closed、无 DNS 环路、无意外 DIRECT、IPv4/IPv6 和 TCP/UDP。
- [ ] CI 结果对应 PR 最新 head SHA；所有 required checks 成功且无冲突后才合并。
- [ ] 合并后核对 main SHA、发布资产和文档状态；未实机执行的项目明确标记未验收。

## 8. 当前审计状态与后续优先级
本文件是基于 main 目录树、README、文档索引、数据库架构说明、API 契约、安装/部署脚本、关键 Go 文件和工作流清单形成的**架构级审计与目标方案**，不是对 499 个路径逐行审计完成的声明。

截至 2026-12-11，以下已合并到 main：
- #107 Agent WebSocket 路由刷新 worker 生命周期修复。
- #108 删除非必要模板人工回滚 API / RPC / 旧测试与文档入口，同时保留自动恢复机制。
- #110 下载器瞬时错误有界重试。
- #111 Agent telemetry status 同包拆分。
- #112 Store settings persistence 同包拆分。
- #115 Agent Mihomo route management 同包拆分。
- #117 多个客户服务联系入口配置模块。
- #119 Browser Events WebSocket 同包拆分。
- #120 Installer Validation 重复 path filters 清理。
- #121 部署就绪状态降级处理：已绑定 Agent 的代理出口/DNS 暂时不可用时保留候选容器，真正部署失败仍执行自动恢复。
- #122 更新架构重构进度记录。
- #123 修复 Debian 13 systemd 启动竞态。
- #125 校正 DNS 架构审计文档中的实现状态。
- #126 修复 DNS 工作流 push path filters 覆盖一致性。
- #127 为 per-client SOCKS 分配保留 SmartDNS 6053/6054 监听端口，并通过 Server/Agent 合同与多架构验证。
- #128 修复 Agent 镜像导出错误提示和 docker load 导入命令的换行输出。
- #130 更新架构审计进度文档。
- #131 将 Agent machine identity 提取为同 package 模块，保持运行行为不变。
- #132 将自动部署与交互部署入口中完全等价的 OCI 镜像身份校验提取到共享 helper。
- #133 增加 IPv6 DoH 双栈 Docker 抓包验收探针；该变更只增强实验室证据，不代表生产出口策略已完成。
- #134 将 Agent WebSocket 纯协议辅助函数提取到独立同 package 文件。
- #135 删除 Agent SmartDNS 命令构造中的不可达分支，简化三个字符串字段的构造。
- #135 合并后 main `a06616f9ac70b789e58dc96bd9e8f0bdeeb50416` 的 16 项 Check Runs 已全部结束：15 success、1 skipped、0 failure；覆盖 Debian 13 Native、PostgreSQL 17、Compose E2E、Agent/Server、多架构构建与部署合同。

**截至 2026-12-11 的验收边界**
- GitHub CI 已通过上述 main SHA 的完整检查；这只证明自动化覆盖范围内的验证通过，不替代生产主机验收。
- Issue #129（Agent DNS egress leak）仍开放。当前窄策略不能阻止任意 TCP/443 DoH；未完成真实双栈 Docker 主机抓包前，不得宣称 DNS 零泄漏，也不得把实验室探针当作生产策略验收。
- WebSocket 会话替换、generation fencing、命令 ACK 原子性及 per-Agent 并发已有专项测试；当前审计未确认新的可修复缺陷，因此不新增行为性重构。
- 自动/交互 Agent 部署脚本仍有语义不同的生命周期与安全分支；除已验证等价的镜像身份校验外，不应机械合并函数。

下一阶段优先推进：
1. P2：继续审计 `deploy-agent.sh` 与 `deploy-s5m-agent.sh` 的共享引擎边界；只提取语义和安全约束完全一致的逻辑，不合并差异化数据目录、容器替换和 ingress 生命周期代码。
2. P3：继续按同 package、无行为变化原则拆分 `s5m-agent/main.go`、`server/internal/app/store.go` 与 Agent WebSocket 剩余职责。
3. P4：统一 SmartDNS 配置生成、校验和运行时合同；补齐 DNS 环路、fail-closed、IPv4/IPv6、UDP/TCP 与真实 LAN 源地址验收。
4. P5：梳理 Actions 工作流触发条件、重复步骤和覆盖矩阵；优先收敛可复用步骤，不删除必要验证场景。
5. P6：完成 Debian 13 Native、Compose、Agent 多架构镜像、升级/重置/数据保护与发布流程的端到端验收。

任何优先级都不得覆盖 P0 的数据安全、控制面稳定性和 fail-closed 要求。


## 9. 执行进度更新（2026-12-13）

本节为当前执行状态增量；前文截至 2026-12-11 的架构盘点和历史记录保留作为审计快照，不应视为最新进度。

### P5 CI 收敛：完成

- Agent Go 公共验证已由 reusable workflow 统一，调用方包括 `s5m-agent.yml`、`s5m-agent-smartdns.yml` 和 `release.yml`。
- PR #194、#195、#196、#197 已合并；四个 PR 对应的验证 workflow runs 均成功。#197 合并后的 main SHA 为 `f6cfd3f7110ae43b952ed6105fcefd7ed9580d5b`，主分支构建与运行验证全部结束且成功。
- 重复 Go 测试步骤已收敛；AMD64/ARM64、RouterOS、SmartDNS、DNS、runtime smoke 和发布验证职责保留。没有同口径的历史耗时基线，因此不宣称 PR 门禁已提速；本次验收确认的是重复步骤减少且既有验证职责未被删除。
- P5 结论：CI 结构收敛和验证职责保留已完成；性能提升幅度未量化。

### P6 文档与正式验收：进行中

- 当前 main 基线：`f6cfd3f7110ae43b952ed6105fcefd7ed9580d5b`；开始本批次时无开放 PR。
- 本批次修订重点：纠正 Agent 部署说明中“每次部署都会重置数据目录”的过时描述；区分 RouterOS 一键安装脚本的直连 VETH 网关拓扑与手工 bridge 替代拓扑；同步本执行进度。
- 后续仍需完成：文档索引和规范手册交叉核对、迁移/备份/恢复/发布说明核对、文档链接验证及代码 CI 最终回归。
- Issue #129 的真实 Docker 主机抓包、真实 RouterOS 设备和真实 LAN ingress 验收仍属于现场验收；没有执行的项目不得标记为通过。

## 10. 执行进度更新（2026-12-13，P6 后续批次）

本节更新晚于第 9 节，作为当前状态；第 9 节保留为历史快照。

### 已完成的后续 PR

- #198：修正 Agent 部署数据目录保留、首次注册和 readiness 降级说明；已合并。
- #199：补充 RouterOS 一键安装拓扑与手工 bridge 替代拓扑说明；已合并。
- #200：更新本轮架构重构执行进度；已合并。
- #201：收敛 Release 工作流 PR path filters；已合并。
- #202：修正已绑定 Agent readiness 降级处理，保留候选容器并以警告状态退出；已合并。
- #203：同步规范运行手册的 readiness 降级与自动恢复边界。首次文档合同检查发现旧固定短语不匹配，修正文案后，PostgreSQL 17、本地测试 runner、Debian 13 Native/systemd、Server/Agent 部署合同、Agent 兼容性及文档入口检查全部成功；已合并。
- #204：补充 Release 工作流触发条件、GHCR 发布和 RouterOS Release 附件边界；已合并。
- #205：将 Native/Compose 迁移手册加入文档索引，并修复支持状态表中的字面转义换行；文档入口链接检查成功，已合并。
- #206：记录 P6 后续批次完成情况及现场验收边界；文档入口链接检查成功，已合并。

### 当前 P6 状态

- 当前 main：`9c14f544befa18d78f873605492ccef2d0480c23`。
- 当前没有开放 PR。
- 安装/部署主手册已明确区分首次注册等待、硬性失败自动恢复，以及已绑定 Agent 的代理出口/DNS readiness 降级提交行为；非零退出码 `2` 不代表旧容器已回滚。
- Release 手册、部署手册、Native/Compose 迁移手册和文档索引已按当前工作流与脚本边界同步。
- 迁移手册仍明确说明 Native ↔ Compose 生产自动迁移协调器、增量数据同步、停写屏障和自动切换未实现；不得把现有备份/配置 helper 描述为完整自动迁移。
- 文档 CI 已通过相关 PR 的实际检查；当前 main SHA 的完整 push workflow run 尚未返回，不将其表述为主分支全量回归已通过。

### 最终验收边界与剩余事项

1. P6 文档治理工作已完成；当前 main SHA 尚无 push workflow run/check-runs，需通过后续回归 PR 验证适用的 CI 路径并汇总结果。
2. Issue #129 的真实 Docker 主机双栈抓包仍延期；TCP/443 DoH 限制依旧存在，不能宣称 DNS 零泄漏。
3. 真实 RouterOS 设备与真实 LAN ingress 验收未执行；实验室和 CI 结果不替代现场验收。
4. Native ↔ Compose 自动迁移不属于当前已交付能力；本阶段只交付受控人工迁移手册和已有独立准备/恢复工具。

