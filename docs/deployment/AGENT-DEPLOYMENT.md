# S5M Agent 部署指南

## 运行方式

在 Debian/Ubuntu 主机上以 root 执行自动部署入口：

```bash
curl -fsSL https://raw.githubusercontent.com/Tony855/S5M-Server/main/scripts/deploy-agent.sh -o /usr/local/sbin/s5m-agent-deploy
chmod 0755 /usr/local/sbin/s5m-agent-deploy
/usr/local/sbin/s5m-agent-deploy
```

交互式管理菜单使用 `scripts/deploy-s5m-agent.sh`：

```bash
wget -O /root/deploy-s5m-agent.sh https://raw.githubusercontent.com/Tony855/S5M-Server/main/scripts/deploy-s5m-agent.sh
chmod 0755 /root/deploy-s5m-agent.sh
bash -n /root/deploy-s5m-agent.sh
bash /root/deploy-s5m-agent.sh
```

两个入口均使用同一个 Agent 镜像身份校验库，并在替换现有容器前校验镜像来源、revision 和不可变镜像 ID。交互菜单提供安装/更新、运行控制、状态诊断、卸载和镜像导出。普通更新保留 Agent 数据和主控绑定；完整重装会清空数据，必须经过精确确认。

自动部署入口 `/usr/local/sbin/s5m-agent-deploy` 与交互式管理菜单职责不同；不要与上面的 `scripts/deploy-agent.sh` 混用。普通部署/升级默认保留现有 `DATA_DIR`（默认 `/opt/s5m-agent/data`）及 Agent 身份。只有明确设置 `WIPE_DATA=1` 并完成确认时才允许清空数据；完整重装会清空 Agent 数据。

升级失败处理遵循部署结果状态：非零退出不代表容器已回滚，候选容器会继续保留；硬性部署失败才会进入恢复路径。执行前应确认数据目录可用并保留必要备份，不要因 readiness 告警直接删除数据卷。

当前统一 Linux Agent 镜像：

```text
ghcr.io/tony855/s5m-agent:latest
ghcr.io/tony855/s5m-agent:stable
ghcr.io/tony855/s5m-agent:vMAJOR.MINOR.PATCH
```

生产环境建议固定到已验证的版本标签或多架构 manifest digest，不要长期依赖可变的 `:latest`。

## DNS 运行方式

Agent 只使用 Mihomo 内置 DNS：DNS 监听、缓存和上游解析均由 Mihomo 负责；主控端按设备实例下发 DNS 上游配置。Agent 不再部署或依赖 SmartDNS，也不再提供独立的 6053/6054 DNS 服务端口。

- 不要为 Agent 容器发布独立 DNS 端口。
- 旧配置中的 `DNS_PORT` 必须为 `0`；非零值会被部署脚本拒绝。
- 受管 DNS 上游由主控下发并受 Mihomo DNS 路由策略约束；推荐使用 DoH/DoT。显式配置 UDP/TCP/DoQ 时也必须经授权代理出口，不能成为故障时的 DIRECT fallback。
- Agent 首次连接主控所需的 Bootstrap DNS 必须独立于主控下发的 Mihomo DNS 配置，避免启动依赖环。

## 常用配置

| 变量 | 默认值 | 说明 |
|---|---|---|
| `IMAGE` | `ghcr.io/tony855/s5m-agent:latest` | 统一 Agent 镜像 |
| `CONTAINER_NAME` | `s5m-agent` | 容器名称 |
| `S5M_HOSTNAME` | 系统 hostname | Agent 上报主机名 |
| `WEB_BIND_IP` | `0.0.0.0` | 注册页面/API 绑定地址 |
| `WEB_PORT` | `80` | 注册页面端口；首次注册必须启用 |
| `PROXY_PORT` | `0` | 是否映射容器代理端口 7890 |
| `PROXY_BIND_IP` | `127.0.0.1` | 代理端口绑定地址 |
| `DATA_DIR` | `/opt/s5m-agent/data` | Agent 持久化目录 |
| `RESTART_POLICY` | `unless-stopped` | Docker 重启策略 |
| `ENABLE_TUN` | `1` | 启用 TUN；需要 NET_ADMIN 和 /dev/net/tun |
| `EXTRA_ENV_FILE` | 空 | 可选 Docker env-file |
| `PULL_IMAGE` | `1` | 部署前拉取镜像 |

新安装使用 `/etc/default/s5m-agent`；升级时仍兼容读取旧路径 `/etc/default/s5m-agent-smartdns`。旧路径仅用于配置迁移，不代表镜像或运行时包含 SmartDNS。

## Docker Compose

`s5m-agent/docker-compose.yml` 默认使用统一镜像，也可通过 `S5M_AGENT_IMAGE` 覆盖：

```dotenv
S5M_AGENT_IMAGE=ghcr.io/tony855/s5m-agent:vX.Y.Z
```

检查并应用：

```bash
docker buildx imagetools inspect ghcr.io/tony855/s5m-agent:vX.Y.Z
docker compose config
docker compose pull
docker compose up -d
```

生产环境固定多架构 manifest/index digest，确保 AMD64 与 ARM64 主机使用同一镜像身份。不要提交包含私有凭据的 `.env` 文件。

## 首次注册与就绪状态

首次安装后，Agent 会保留注册页面并等待主控绑定。未绑定期间容器可以运行，但不代表生产就绪；代理和 DNS 必须保持 fail-closed。绑定主控并收到有效 Mihomo 配置后，Agent 执行配置校验、应用和 DNS 健康检查，全部通过才视为生产就绪。

普通升级保留现有 `DATA_DIR`、Agent 身份和主控绑定。代理出口或 DNS readiness 暂时失败时，部署脚本报告 `DEPLOYED_WITH_WARNINGS` 并保留候选容器；硬性启动、镜像身份或配置完整性错误才进入回滚路径。非零退出码可能表示 readiness 降级，不应直接推断容器已回滚。

## 安全注意事项

- 注册页面默认绑定所有宿主机接口；必须使用主机或上游防火墙限制可信管理来源。
- 代理端口默认不发布；如需开放，应指定可信绑定地址并配置防火墙/认证。
- Mihomo 控制 API 不应映射到公网。
- 配置文件和额外 env 文件只允许 root 读取；不要将 Token、密码或密钥提交到 Git。
- 不要给容器添加 Docker `--init`；镜像使用 s6-overlay 的 `/init` 作为 PID 1。
- TUN 默认启用。部署前确认宿主机提供 `/dev/net/tun`。

## 卸载容器（保留数据）

```bash
docker rm -f s5m-agent
```

持久化数据默认位于 `/opt/s5m-agent/data`；需要保留节点身份和配置时，不要删除该目录。
