# S5M 部署指南

本页已收敛为入口页。完整且与当前安装器/部署脚本同步的步骤请查看：

**[《S5M 安装与部署运行手册》](INSTALL_DEPLOY_RUNBOOK_CN.md)**

涉及 RouterOS 的设备架构、镜像导入和网络配置，请继续查看 [RouterOS 原生容器部署说明](routeros/ROUTEROS_NATIVE_AGENT_CN.md)。Agent 镜像部署变量及回滚事务细节请查看 [Agent 一键部署说明](AGENT-DEPLOYMENT.md)。

> 不要照搬旧版手工 `docker run` 命令覆盖现有容器。当前推荐使用仓库的 `scripts/deploy-agent.sh`，它会先校验官方镜像身份并固定 Image ID，再进行容器替换和失败恢复。

本页所属仓库：`Tony855/S5M-Server`（统一维护 Server 与 Agent 源码）。
