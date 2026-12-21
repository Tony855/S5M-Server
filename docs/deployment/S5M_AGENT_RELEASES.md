# S5M Agent 正式版本发布与资产说明

正式版本由 `.github/workflows/release.yml` 发布。Agent Linux 运行时只有一个 Mihomo-only 镜像包；RouterOS 镜像作为独立 Release 附件，不发布到 GHCR。

## 正式发布流程

1. 确认目标提交已合并到 `main`，且所有必要 CI 检查通过。
2. 在 GitHub Actions 中选择 **S5M Agent Mihomo-only Release**。
3. 选择 `main`，输入新的版本号（例如 `v2.2.0`）；预发布版本使用 `-rc.N` 后缀并启用 prerelease。
4. 工作流构建并验证 Linux AMD64/ARM64 统一 Agent 镜像，以及 RouterOS AMD64/ARM64 镜像。
5. 正式发布时将单一 Linux 多架构镜像推送至 GHCR，再生成 Release 附件和 SHA256 清单。

已存在的版本标签不会被覆盖。PR 指向 `dev` 时只执行构建与运行验证，不发布镜像、不创建 Release。

## Release 附件

| 附件 | 说明 |
|---|---|
| `s5m-agent-VERSION-deployment.tar.gz` | 部署脚本、Compose 示例和文档 |
| `s5m-agent-VERSION-deployment.zip` | 同一部署包 ZIP 格式 |
| `s5m-agent-VERSION-linux-amd64.docker.tar.gz` | 统一 Mihomo-only Agent，AMD64 |
| `s5m-agent-VERSION-linux-arm64.docker.tar.gz` | 统一 Mihomo-only Agent，ARM64 |
| `s5m-agent-VERSION-routeros-amd64.tar.gz` | RouterOS Agent + Mihomo，AMD64 |
| `s5m-agent-VERSION-routeros-arm64.tar.gz` | RouterOS Agent + Mihomo，ARM64 |
| `SHA256SUMS` | 所有归档文件的 SHA-256 校验清单 |

文件名中的 `VERSION` 使用不带 `v` 的版本号，例如 `2.2.0`。

## GHCR 镜像

仅发布一个 Linux 多架构 Agent 镜像：

```bash
docker pull ghcr.io/tony855/s5m-agent:VERSION
docker pull ghcr.io/tony855/s5m-agent:stable
```

正式版本还会更新 `:latest` 和 `:MAJOR.MINOR` 滚动标签。稳定标签 `:stable` 由独立的 **Promote S5M Agent Stable Release** 工作流按明确选择的正式版本提升；预发布版本不能提升为 stable。

RouterOS 镜像只作为 GitHub Release 附件，不发布到 GHCR。它使用 `s5m-agent/Dockerfile.routeros`，按设备架构下载对应归档。

## 校验与导入

下载 Release 的全部附件到同一目录，执行：

```bash
sha256sum -c SHA256SUMS
```

Docker 主机导入 Linux Agent 镜像：

```bash
gzip -dk s5m-agent-VERSION-linux-amd64.docker.tar.gz
docker load -i s5m-agent-VERSION-linux-amd64.docker.tar
```

RouterOS 归档解压后上传至设备外接存储，再按 [RouterOS 部署手册](../ROUTEROS_NATIVE_AGENT_CN.md) 导入。AMD64 与 ARM64 归档不可混用。
