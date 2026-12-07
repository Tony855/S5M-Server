# S5M-Server 文档索引

本页是本仓库文档目录。**部署步骤以 [安装与部署运行手册](INSTALL_DEPLOY_RUNBOOK_CN.md) 为唯一主入口**；具体行为以当前 main 的脚本、配置、源码和 CI 为准。

## 1. 安装、部署与运维

| 文档 | 用途 / 状态 |
|---|---|
| [安装与部署运行手册](INSTALL_DEPLOY_RUNBOOK_CN.md) | **规范手册**：原生主控安装、PostgreSQL 17、Agent 部署、绑定、升级、备份和回滚 |
| [部署指南入口](DEPLOYMENT_GUIDE_CN.md) | 简短入口，转到规范手册及 RouterOS 专项说明 |
| [Agent 一键部署参考](AGENT-DEPLOYMENT.md) | deploy-agent.sh 参数、Compose 镜像覆盖、端口与安全约束；不是第二套安装步骤 |
| [RouterOS 原生容器部署](ROUTEROS_NATIVE_AGENT_CN.md) | MikroTik RouterOS 专用镜像、导入、网络和验收 |
| [Agent 部署生命周期](../s5m-agent/docs/DEPLOYMENT-LIFECYCLE.md) | 普通替换、显式全量重置及回滚生命周期 |
| [Docker Compose 部署](../server/DOCKER_DEPLOY.md) | 可选容器化管理服务部署；不是原生安装器的替代说明 |
| [正式版本与资产说明](S5M_AGENT_RELEASES.md) | Release 工作流、附件和镜像发布边界 |

## 2. 架构与接口契约

| 文档 | 用途 / 状态 |
|---|---|
| [Agent API 契约](AGENT_API_CONTRACT.md) | **当前控制器/Agent API 与能力行为的权威接口说明** |
| [WebSocket 迁移记录](AGENT_WEBSOCKET_MIGRATION_CN.md) | 历史迁移设计；当前协议以 API 契约和 main 实现为准 |
| [SmartDNS / Mihomo 集成](SmartDNS-Mihomo-Integration-CN.md) | SmartDNS 可选缓存、Mihomo DNS 路由与故障边界 |
| [per-client DNS ingress ADR](SMARTDNS-PER-CLIENT-DNS-INGRESS-ADR-CN.md) | 架构决策与实验记录；物理 LAN 验收仍需单独确认 |
| [宿主机 ingress attestation](SMARTDNS-INGRESS-HOST-ATTESTATION-CN.md) | ingress 证明合同、生命周期和现场验收要求 |
| [PostgreSQL-only 架构](architecture/postgresql-only-refactor.md) | PostgreSQL 17 唯一数据库、产品隔离和迁移门槛 |
| [服务端 PostgreSQL 说明](../server/POSTGRESQL.md) | 数据库角色、迁移、备份/恢复的实现细节 |

## 3. 构建与可选组件

| 文档 | 用途 / 状态 |
|---|---|
| [Agent 构建矩阵](S5M_AGENT_BUILD_MATRIX_CN.md) | Linux 与 RouterOS 产物、架构及用途区分 |
| [SmartDNS 组合镜像](../s5m-agent/smartdns/README.md) | Agent + Mihomo + SmartDNS 可选组合镜像 |
| [Docker SmartDNS 说明](../docker/smartdns/README.md) | SmartDNS 镜像/Compose 说明 |
| [Admin UI 重构基线](ADMIN_UI_REFACTOR_CN.md) | UI 维护原则和待办基线，不代表视觉验收已完成 |

## 4. ingress 工具与实验

| 文档 | 用途 / 状态 |
|---|---|
| [Host ingress controller](../scripts/host-ingress/README.md) | 宿主机 nftables ingress 管理器及其权限边界 |
| [DNS ingress 实验](../scripts/lab/smartdns-dns-ingress/README.md) | namespace / 抓包实验；CI 结果不能替代真实 LAN 现场证据 |

## 5. 文档治理规则

- 本页和根目录 README 只负责导航，不复制安装命令。
- 安装、升级、备份、恢复步骤只在规范运行手册维护；脚本参数说明留在 Agent 部署参考。
- API/配置/安全行为以当前 main 代码和自动化测试为准；协议文档若与代码不一致，必须修订文档或明确标记为历史记录。
- ADR、审计报告、设计合同必须标注状态（已实现、部分实现、提案、待现场验收），不得将 CI 通过写成生产验收通过。
- 与 Agent-SmartDNS 仓库共享的接口/安全合同应同步；仓库专属路径、镜像、数据库名、角色名不得跨仓库照抄。
- scripts/lab/smartdns-dns-ingress/domestic-domains.txt 是实验数据清单，不是用户手册。
