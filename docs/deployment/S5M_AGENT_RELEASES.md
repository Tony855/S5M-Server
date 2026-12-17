# S5M Agent 正式版本发布与资产说明

正式版本统一由 `.github/workflows/release.yml` 发布。只有经过 CI 验证并合并到 `main` 的提交才能创建正式 Release。

## 正式发布流程

1. 确认目标提交已合并到 `main`，并且所需 CI 检查全部成功。
2. 在 GitHub Actions 中选择 **S5M Agent SmartDNS Release** 工作流。
3. 选择 `main` 分支并输入新版本号，例如 `v1.4.8`。
4. 工作流先验证 Agent、AMD64 / ARM64 和两个镜像变体，再发布 GHCR 多架构镜像并生成 Release 附件。
5. Release 创建前检查所有必需附件非空，并运行 `sha256sum -c SHA256SUMS`。

不要覆盖或复用已经存在的版本标签。

## 正式 Release 附件

| 附件 | 说明 |
|---|---|
| `s5m-agent-VERSION-deployment.tar.gz` | 部署脚本与 Compose 示例 |
| `s5m-agent-VERSION-deployment.zip` | 同一部署包 ZIP 格式 |
| `s5m-agent-VERSION-smartdns-linux-amd64.docker.tar.gz` | Agent + Mihomo + SmartDNS，AMD64 |
| `s5m-agent-VERSION-smartdns-linux-arm64.docker.tar.gz` | Agent + Mihomo + SmartDNS，ARM64 |
| `s5m-agent-VERSION-no-smartdns-linux-amd64.docker.tar.gz` | Agent + Mihomo，无 SmartDNS，AMD64 |
| `s5m-agent-VERSION-no-smartdns-linux-arm64.docker.tar.gz` | Agent + Mihomo，无 SmartDNS，ARM64 |
| `SHA256SUMS` | 上述归档的 SHA-256 校验清单 |

将文件名中的 `VERSION` 替换为不带 `v` 的版本号，例如 `1.4.8`。

## 通用镜像与 GHCR

两个通用 Linux 镜像都发布到 GHCR，均支持 `linux/amd64` 与 `linux/arm64`，可供 RouterOS、OpenWrt、爱快 iKuai 和标准 Linux Docker 环境使用：

- 带 SmartDNS：`ghcr.io/tony855/s5m-agent-smartdns:VERSION`
- 不带 SmartDNS：`ghcr.io/tony855/s5m-agent-no-smartdns:VERSION`

两个镜像是功能变体，不是平台变体。仓库不再生成 RouterOS 专用 Docker 镜像或 RouterOS 专用 Release 归档。

## 校验与导入

下载同一 Release 的附件到电脑后执行：

```bash
sha256sum -c SHA256SUMS
```

RouterOS 等不方便直接从 GHCR 拉取镜像的容器平台，可下载对应架构的通用 no-SmartDNS Docker 归档，解压后再按平台的容器导入流程导入。OpenWrt、爱快或标准 Linux Docker 环境可按平台能力选择 GHCR 拉取或离线导入。

PR 验证通过、合并到 main 或 CI 镜像构建成功，都不代表正式 Release 已创建。生产环境优先使用经过校验的版本标签，不要依赖可变的 `latest` 或 `dev` 标签。
