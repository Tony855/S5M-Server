# S5M Agent 正式版本发布与资产说明

本仓库的正式版本统一由 `.github/workflows/release.yml` 发布。只有经过 CI 验证的 `main` 分支提交才能创建正式 Release。

## 正式发布流程

1. 确认目标提交已合并到 `main`，并且所需 CI 检查全部成功。
2. 在 GitHub Actions 中选择 **S5M Agent SmartDNS Release** 工作流。
3. 选择 `main` 分支，输入新版本号（例如 `v1.4.7`）；正式版本将 `prerelease` 设为 `false`。
4. 工作流先构建并验证所有架构，再发布 GHCR 镜像，最后生成 Release 附件。
5. Release 创建前会检查所有必需附件非空，并运行 `sha256sum -c SHA256SUMS`；缺少附件或校验失败时发布作业失败。

不要覆盖或复用已经存在的版本标签。

## 正式 Release 必须包含的 9 个附件

| 附件 | 说明 |
|---|---|
| `s5m-agent-VERSION-deployment.tar.gz` | 部署脚本与 Compose 示例 |
| `s5m-agent-VERSION-deployment.zip` | 同一部署包 ZIP 格式 |
| `s5m-agent-VERSION-smartdns-linux-amd64.docker.tar.gz` | SmartDNS + Agent，AMD64 |
| `s5m-agent-VERSION-smartdns-linux-arm64.docker.tar.gz` | SmartDNS + Agent，ARM64 |
| `s5m-agent-VERSION-no-smartdns-linux-amd64.docker.tar.gz` | 无 SmartDNS Agent，AMD64 |
| `s5m-agent-VERSION-no-smartdns-linux-arm64.docker.tar.gz` | 无 SmartDNS Agent，ARM64 |
| `s5m-agent-VERSION-routeros-amd64.tar.gz` | RouterOS Agent + Mihomo，AMD64 |
| `s5m-agent-VERSION-routeros-arm64.tar.gz` | RouterOS Agent + Mihomo，ARM64 |
| `SHA256SUMS` | 上述 8 个归档的 SHA-256 校验清单 |

将文件名中的 `VERSION` 替换为不带 `v` 的版本号，例如 `1.4.7`。


## 工作流触发与发布边界

- Pull Request 只执行验证，不发布 GHCR 镜像，也不创建正式 Release。PR 触发范围按 `.github/workflows/release.yml` 的 `paths` 过滤：Agent 运行时、部署脚本、Go 构建输入、Docker 构建输入、`LICENSE`、Agent 部署参考文档以及 Release/reusable workflow 本身；与发布产物无关的文档编辑不会触发整套多架构发布验证。
- 正式发布通过 GitHub Actions 手动运行 **S5M Agent SmartDNS Release**，选择 `main` 并填写新的 `vMAJOR.MINOR.PATCH` 版本号；已存在的版本标签会被拒绝。预发布可使用 `-rc.N` 版本或将 `prerelease` 设为 `true`。
- 手动发布前，目标提交必须已经包含在 `origin/main`。工作流先完成 Agent Go、AMD64/ARM64、无 SmartDNS 和 RouterOS 构建/运行验证；仅 `workflow_dispatch` 且 ref 为 `main` 的作业会发布两个 Linux 多架构 GHCR 镜像。RouterOS 镜像只作为 GitHub Release 附件，不发布 GHCR。
- 稳定版浮动标签只会在 SmartDNS 与无 SmartDNS 两个版本镜像均发布成功后提升；预发布不提升稳定标签。Release 创建前会核对必需归档和 SHA256 清单。PR 验证通过、main 合并或镜像构建成功，单独都不代表正式 Release 已创建。

## GHCR 发布策略

以下两个通用 Linux 容器镜像发布到 GHCR，均包含 `linux/amd64` 与 `linux/arm64`：

- SmartDNS 版本：`ghcr.io/tony855/s5m-agent-smartdns:VERSION`
- 无 SmartDNS 版本：`ghcr.io/tony855/s5m-agent-no-smartdns:VERSION`

**RouterOS 镜像只发布为 GitHub Release 附件，不发布到 GHCR。** RouterOS 使用独立的 `Dockerfile.routeros`，不包含 SmartDNS；请按设备架构下载对应的 `routeros-amd64` 或 `routeros-arm64` 归档。

## 校验与导入

下载 Release 的所有附件到同一目录，执行：

```bash
sha256sum -c SHA256SUMS
```

校验成功后，将对应的 RouterOS 文件解压：

```bash
gzip -dk s5m-agent-VERSION-routeros-arm64.tar.gz
```

将解压后的 Docker image tar 上传至 RouterOS 外接存储，再按 [RouterOS 部署手册](../ROUTEROS_NATIVE_AGENT_CN.md) 导入。AMD64 设备使用 `routeros-amd64` 文件；ARM64 设备使用 `routeros-arm64` 文件。不要混用架构。

Docker 主机上的镜像归档可使用：

```bash
gzip -dk s5m-agent-VERSION-smartdns-linux-amd64.docker.tar.gz
docker load -i s5m-agent-VERSION-smartdns-linux-amd64.docker.tar
```

生产环境应优先使用经过校验的版本标签，不要依赖可变的 `latest` 或 `dev` 标签。
