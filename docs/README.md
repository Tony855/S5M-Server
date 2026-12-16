# S5M-Server 文档索引

本仓库统一维护 Server 控制器和 Agent 节点运行时。当前架构与术语以 [当前架构与文档统一基线](CURRENT-ARCHITECTURE-BASELINE_CN.md) 为准。旧项目名 S5M-Agent-SmartDNS 仅在历史镜像、兼容数据库/目录名或历史记录语境中保留，不再代表独立源码仓库。

本页是本仓库文档目录。**部署步骤以 [安装与部署运行手册](INSTALL_DEPLOY_RUNBOOK_CN.md) 为唯一主入口**；部署参考手册已集中归类到 [deployment/](deployment/README.md)。具体行为以当前 main 的脚本、配置、源码和 CI 为准。

| 文档 | 状态 |
|---|---|
| [DNS egress domain separation ADR](adr/ADR-DNS-EGRESS-DOMAIN-SEPARATION.md) | 提案/架构决策；实现和现场验收以 ADR 状态说明为准 |

## 0. 当前架构与 UI

| 文档 | 用途 / 状态 |
|---|---|
| [当前架构与文档统一基线](CURRENT-ARCHITECTURE-BASELINE_CN.md) | 当前仓库边界、节点设备、代理资源归属、业务模式、Mihomo DNS/SmartDNS 和 UI 结构 |
| [主控端架构与 UI 优化基线](ADMIN_UI_REFACTOR_CN.md) | 已实施的导航、设备详情和代理资源 UI 基线 |

## 1. 安装、部署与运维

| 文档 | 用途 / 状态 |
|---|---|
| [安装与部署运行手册](INSTALL_DEPLOY_RUNBOOK_CN.md) | **主控与 Agent 部署规范手册**：主控 Native / Docker 双模式、目录布局、Agent 部署、绑定、数据保留升级、显式重置和回滚 |
| [部署指南入口](DEPLOYMENT_GUIDE_CN.md) | 简短入口，转到规范手册及 RouterOS 专项说明 |
| [Native / Compose 迁移手册](NATIVE-COMPOSE-MIGRATION-RUNBOOK_CN.md) | 人工受控迁移盘点、备份恢复门槛和当前不支持的自动切换边界 |
| [注册页多入口客服配置](deployment/TELEGRAM_SUPPORT_REGISTRATION_CN.md) | 可选 Telegram、WhatsApp、官网和文档入口；不配置时自动隐藏 |
| [Agent 一键部署参考](AGENT-DEPLOYMENT.md) | deploy-agent.sh 参数、Compose 镜像覆盖、端口和安全约束；不是第二套安装步骤 |
| [RouterOS 原生容器部署](ROUTEROS_NATIVE_AGENT_CN.md) | MikroTik RouterOS 专用镜像、导入、网络和验收 |
| [RouterOS deployment guide (English)](routeros/DEPLOYMENT_EN.md) | English counterpart of the RouterOS-specific installation, binding, validation, upgrade and recovery guide |
| [爱快容器部署评估（中文）](ikuai/DEPLOYMENT_CN.md) | 实验性兼容性评估；明确 Docker、TUN、NET_ADMIN、持久化和网络验收门槛，未宣称正式支持 |
| [iKuai container deployment assessment (English)](ikuai/DEPLOYMENT_EN.md) | Experimental compatibility assessment; prerequisites, lab-only procedure and official-support acceptance gates |
| [Agent 部署生命周期](../s5m-agent/docs/DEPLOYMENT-LIFECYCLE.md) | 普通替换、显式全量重置及回滚生命周期 |
| [安装目录布局规范](deployment/SERVER_INSTALL_DIRECTORY_LAYOUT_CN.md) | 源码、程序、配置、状态、备份和日志的标准路径与权限 |
| [Docker Compose 部署](../server/DOCKER_DEPLOY.md) | 可选容器化管理服务部署；不是原生安装器的替代说明 |
| [正式版本与资产说明](deployment/S5M_AGENT_RELEASES.md) | Release 工作流、附件和镜像发布边界 |

## 2. 架构、接口与数据库

| 文档 | 用途 / 状态 |
|---|---|
| [完整架构审计与精简重构方案](ARCHITECTURE-REFACTORING-PLAN_CN.md) | 历史架构审计；当前基线见上文 |
|---|---|
| [Agent API 契约](AGENT_API_CONTRACT.md) | **当前控制器/Agent API 与能力行为的权威接口说明** |
| [WebSocket 迁移记录](AGENT_WEBSOCKET_MIGRATION_CN.md) | 历史迁移设计；当前协议以 API 契约和 main 实现为准 |
| [SmartDNS / Mihomo 集成](SmartDNS-Mihomo-Integration-CN.md) | SmartDNS 可选缓存、Mihomo DNS 路由与故障边界 |
| [per-client DNS ingress ADR](SMARTDNS-PER-CLIENT-DNS-INGRESS-ADR-CN.md) | 架构决策与实验记录；物理 LAN 验收仍需单独确认 |
| [宿主机 ingress attestation](SMARTDNS-INGRESS-HOST-ATTESTATION-CN.md) | ingress 证明合同、生命周期和现场验收要求 |
| [PostgreSQL-only 架构](architecture/postgresql-only-refactor.md) | PostgreSQL 17 唯一数据库、产品隔离和迁移门槛 |
| [服务端 PostgreSQL 说明](../server/POSTGRESQL.md) | 数据库角色、迁移、备份/恢复的实现细节 |

## 3. SmartDNS / DNS 出口专项

| 文档 | 用途 / 状态 |
|---|---|
| [DNS / Mihomo 架构重构](DNS-Mihomo-Architecture-Refactor-CN.md) | DNS 路径、防泄漏和默认配置设计合同；按章节标注实现状态 |
| [DNS 全出口白名单审计](DNS-EGRESS-ALLOWLIST-AUDIT-CN.md) | 审计与实施路线；不是已启用的全出口防火墙策略 |
| [Host egress guard](../scripts/host-egress/README.md) | 当前窄范围、显式 opt-in 的宿主机 DNS egress guard |
| [Host egress attestation 合同](HOST-EGRESS-ATTESTATION-READINESS-CONTRACT.md) | 提案/合同；不能作为现有运行态证明 |
| [DNS Evidence signer 合同](HOST-EGRESS-DNS-EVIDENCE-SIGNER-CONTRACT.md) | 受信签名器和密钥生命周期设计；不是生产 signer |
| [DNS Evidence v2](HOST-EGRESS-DNS-EVIDENCE-V2.md) | 签名证据 schema 与当前实现边界 |
| [DNS Runtime Plan v2](HOST-EGRESS-DNS-RUNTIME-PLAN-V2.md) | 部分实现的数据合同；不是完整强制执行策略 |
| [Plan v2 Controller apply 合同](HOST-EGRESS-PLAN-V2-CONTROLLER-APPLY-CONTRACT.md) | Controller 接入设计；当前未接入时不得声称已执行 |
| [DNS ingress 实验](../scripts/lab/smartdns-dns-ingress/README.md) | namespace / 抓包实验；CI 不能替代真实 LAN 现场证据 |

## 4. 测试、恢复与构建

| 文档 | 用途 / 状态 |
|---|---|
| [配置事务回滚故障矩阵](CONFIG-TRANSACTION-ROLLBACK-FAULT-MATRIX.md) | 故障注入覆盖清单；矩阵未执行的项不视为已验证 |
| [Agent 构建矩阵](deployment/S5M_AGENT_BUILD_MATRIX_CN.md) | Linux 与 RouterOS 产物、架构及用途区分 |
| [SmartDNS 组合镜像](../s5m-agent/smartdns/README.md) | Agent + Mihomo + SmartDNS 可选组合镜像 |
| [Docker SmartDNS 说明](../docker/smartdns/README.md) | SmartDNS 镜像/Compose 说明 |
| [Admin UI 重构基线](ADMIN_UI_REFACTOR_CN.md) | 已实施的 UI 结构和维护原则，不代表人工视觉验收已完成 |

## 5. 其他专项文档

| 文档 | 用途 / 状态 |
|---|---|
| [Host egress ACK recovery contract](HOST-EGRESS-ACK-RECOVERY-CONTRACT-CN.md) | 恢复 ACK 语义合同 |
| [Host egress Agent readiness contract](HOST-EGRESS-AGENT-READINESS-CONTRACT-CN.md) | Agent readiness 数据合同 |
| [Host egress capability gating](HOST-EGRESS-CAPABILITY-GATING-CN.md) | 能力门控设计说明 |
| [Host egress signed attestation](HOST-EGRESS-SIGNED-ATTESTATION-V1-CN.md) | 签名证明协议说明 |
| [Native / Compose WebSocket write-path audit](NATIVE-COMPOSE-AGENT-WEBSOCKET-WRITE-PATH-AUDIT_CN.md) | 写入路径审计记录 |
| [Native / Compose control-plane write audit](NATIVE-COMPOSE-MIGRATION-CONTROL-PLANE-WRITE-AUDIT_CN.md) | 控制面写入审计记录 |
| [Native / Compose PostgreSQL maintenance isolation](NATIVE-COMPOSE-POSTGRES-MAINTENANCE-ISOLATION_CN.md) | 数据库维护连接隔离设计 |
| [Native / Compose PostgreSQL write-path audit](NATIVE-COMPOSE-POSTGRES-WRITE-PATH-AUDIT_CN.md) | PostgreSQL 写入路径审计 |
| [Native / Compose write-barrier acceptance matrix](NATIVE-COMPOSE-WRITE-BARRIER-ACCEPTANCE-MATRIX_CN.md) | 写入屏障验收矩阵 |
| [Native / Compose write-barrier design](NATIVE-COMPOSE-WRITE-BARRIER-DESIGN_CN.md) | 写入屏障设计记录 |
| [Native / Compose write-path inventory](NATIVE-COMPOSE-WRITE-PATH-INVENTORY_CN.md) | 写入路径盘点 |
| [Native / Compose write-surface audit](NATIVE-COMPOSE-WRITE-SURFACE-AUDIT_CN.md) | 写入面审计 |
| [Server source migration audit](SERVER-SOURCE-MIGRATION-AUDIT.md) | Server 源码迁移审计记录 |
| [RouterOS install transaction recovery contract](ROUTEROS-INSTALL-TRANSACTION-ROLLBACK-CONTRACT.md) | RouterOS 安装事务安全合同 |
| [Host ingress](../scripts/host-ingress/README.md) | 宿主机 ingress 生命周期和网络边界 |
| [Agent runtime lifecycle](../s5m-agent/docs/AGENT-RUNTIME-LIFECYCLE.md) | Agent 运行生命周期说明 |
| [Agent policy identity/apply contract](../s5m-agent/docs/AGENT-POLICY-IDENTITY-APPLY.md) | 跨项目身份与 Apply 合同，不定义代理 N:M 关系 |
| [GeoIP MMDB bootstrap](../s5m-agent/docs/GEOIP-MMDB-BOOTSTRAP.md) | MMDB 引导与更新边界 |
| [Server Release](../server/RELEASE.md) | Server 发布资产和版本说明 |
| [SmartDNS ingress lab data](../scripts/lab/smartdns-dns-ingress/domestic-domains.txt) | 实验数据清单，不是用户手册 |

## 6. 文档治理规则

- 本页和根目录 README 只负责导航，不复制安装命令。
- 安装、升级、备份、恢复步骤只在规范运行手册维护；脚本参数说明留在 Agent 部署参考。
- API/配置/安全行为以当前 main 代码和自动化测试为准；协议文档若与代码不一致，必须修订文档或明确标记为历史记录。
- ADR、审计报告、设计合同必须标注状态（已实现、部分实现、提案、待现场验收），不得将 CI 通过写成生产验收通过。
- 与 Master 仓库共享的接口/安全合同应同步；仓库专属路径、镜像、数据库名、角色名不得跨仓库照抄。
- scripts/lab/smartdns-dns-ingress/domestic-domains.txt 是实验数据清单，不是用户手册。
