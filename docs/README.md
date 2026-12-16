# S5M-Server 文档中心

本目录按主题归档全部项目手册、接口契约、架构设计、运维审计和测试验收资料。**部署操作以 [安装与部署运行手册](deployment/INSTALL_DEPLOY_RUNBOOK_CN.md) 为唯一主入口**；历史方案、审计记录和 ADR 不应替代当前代码与 CI 事实。

## 文档分类

| 目录 | 内容 |
|---|---|
| [architecture/](architecture/) | 当前架构基线、架构重构、UI 规范、数据库架构及源码边界 |
| [api/](api/) | Agent API、Apply 协议、WebSocket 协议与迁移记录 |
| [deployment/](deployment/README.md) | 安装、升级、部署、平台专用手册（RouterOS、iKuai）和构建发布资料 |
| [dns/](dns/) | DNS / Mihomo 架构、SmartDNS、DNS 出口策略与 Host Egress 契约 |
| [operations/](operations/) | Native / Compose 迁移、PostgreSQL 写入路径、维护与恢复运维资料 |
| [testing/](testing/) | 故障注入矩阵、写入屏障验收矩阵及验证范围 |

## 当前权威入口

- **安装部署：** [安装与部署运行手册](deployment/INSTALL_DEPLOY_RUNBOOK_CN.md)
- **当前架构：** [当前架构与文档统一基线](architecture/CURRENT-ARCHITECTURE-BASELINE_CN.md)
- **接口契约：** [Agent API 契约](api/AGENT_API_CONTRACT.md)
- **DNS 架构：** [Mihomo 与 DNS 安全架构](dns/architecture/DNS-Mihomo-Architecture-Refactor-CN.md)
- **Agent 部署参考：** [Agent 一键部署](deployment/AGENT-DEPLOYMENT.md)
- **平台部署：** [RouterOS](deployment/routeros/ROUTEROS_NATIVE_AGENT_CN.md) · [iKuai 中文](deployment/ikuai/DEPLOYMENT_CN.md) · [iKuai English](deployment/ikuai/DEPLOYMENT_EN.md)

## 文档治理

- 根目录保留本索引及旧路径兼容指引；所有手册正文、契约、设计和审计文档按主题放入对应目录。
- 部署步骤只在规范运行手册维护；平台手册只描述对应平台差异。
- ADR、审计报告和设计合同必须区分已实现、部分实现、提案及待现场验收状态。
- API、安全与配置行为以当前 main 代码和自动化测试为准；CI 通过不等于生产现场验收。
- 原有文档路径保留轻量兼容指引，避免外部书签或旧相对链接直接失效；实际正文只维护在新分类目录。
