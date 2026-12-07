# S5M-Master 一键部署

## 运行方式

在 Debian/Ubuntu 主机上以 root 执行：

```bash
curl -fsSL https://raw.githubusercontent.com/Tony855/S5M-Server/main/scripts/deploy-agent.sh -o /usr/local/sbin/s5m-agent-deploy
chmod 0755 /usr/local/sbin/s5m-agent-deploy
/usr/local/sbin/s5m-agent-deploy
```

首次运行会生成 `/etc/default/s5m-agent-smartdns`，随后按默认配置拉取并启动容器。修改配置后，再次运行脚本即可应用配置。

## 可配置项

| 变量 | 默认值 | 说明 |
|---|---|---|
| `IMAGE` | `ghcr.io/tony855/s5m-master-agent-smartdns:latest` | Agent 镜像 |
| `CONTAINER_NAME` | `s5m-agent` | 容器名称 |
| `S5M_HOSTNAME` | 空（自动使用系统 hostname） | Agent 上报主机名 |
| `BIND_IP` | `0.0.0.0` | DNS 端口等通用宿主机绑定地址 |
| `WEB_BIND_IP` | `0.0.0.0` | Agent 注册管理页面/API 监听所有宿主机网络接口，首次安装后可直接访问 |
| `WEB_PORT` | `80` | 映射容器 Web 端口；首次注册期间必须保持大于 `0` |
| `PROXY_PORT` | `0` | 映射容器代理端口 7890；设为 `0` 禁用 |
| `PROXY_BIND_IP` | `127.0.0.1`（新配置） | 代理端口独立绑定地址；旧配置缺少此项时沿用 `BIND_IP`，保持升级兼容 |
| `DNS_PORT` | `0` | 保留兼容字段；当前必须为 `0`。SmartDNS 只监听容器回环地址，Docker 发布端口无法到达该监听 |
| `DATA_DIR` | `/opt/s5m-agent/data` | 持久化数据目录 |
| `RESTART_POLICY` | `unless-stopped` | Docker 重启策略 |
| `ENABLE_TUN` | `1` | 默认启用 TUN；设为 `0` 可关闭，启用时需要 NET_ADMIN 和 /dev/net/tun |
| `EXTRA_ENV_FILE` | 空 | 可选 Docker env-file 路径 |
| `PULL_IMAGE` | `1` | 是否先拉取镜像；设为 `0` 使用本地镜像 |


## Compose 镜像版本固定与覆盖

Compose 示例允许通过环境变量覆盖镜像引用，默认值保持现有行为，不会自动切换到其他版本：

| Compose 服务 | 环境变量 | 默认镜像 |
|---|---|---|
| Agent（两个 Compose 示例） | `S5M_AGENT_IMAGE` | `ghcr.io/tony855/s5m-master-agent-smartdns:dev` |
| 独立 SmartDNS | `SMARTDNS_IMAGE` | `ghcr.io/tony855/s5m-master-smartdns:latest` |
| 主控 Mihomo | `MIHOMO_IMAGE` | `metacubex/mihomo:v1.19.12` |

在 Compose 项目目录（通常是执行 `docker compose` 命令的工作目录）创建仅本机使用的 `.env`，并填入经过验证的固定版本标签或 digest。若从其他目录调用 Compose，请使用 `--project-directory` 明确指定项目目录，避免 `.env` 被从错误位置读取：

```dotenv
S5M_AGENT_IMAGE=ghcr.io/tony855/s5m-master-agent-smartdns@sha256:替换为已验证的多架构manifest-digest
SMARTDNS_IMAGE=ghcr.io/tony855/s5m-master-smartdns@sha256:替换为已验证的digest
MIHOMO_IMAGE=metacubex/mihomo@sha256:替换为已验证的digest
```

使用前先确认目标镜像确实包含设备所需架构，并核对 digest：

```bash
docker buildx imagetools inspect ghcr.io/tony855/s5m-master-agent-smartdns:dev
docker compose config
docker compose pull
docker compose up -d
```

多架构 Agent 镜像应固定 manifest-list/index digest，而不是只固定某一架构的子镜像 digest，以便 AMD64/ARM64 主机使用同一引用。`:dev` 和 `:latest` 是可变标签；生产环境应使用已验收的发布版本或 digest。`.env` 不要提交包含私有仓库凭据的内容；不要因为更新主分支就自动替换生产 digest。回滚时将 `.env` 中的引用恢复到上一已验证版本，再执行 `docker compose up -d`。

## Docker Compose 管理页面绑定

`s5m-agent/docker-compose.yml` 与 `s5m-agent/smartdns/docker-compose.example.yml` 的注册页面默认绑定 `0.0.0.0:80`，首次安装后可直接访问。该设置监听所有宿主机网络接口，必须通过主机/上游防火墙限制可信管理来源；不要无保护地暴露给不可信公网。

## 部署就绪与首次注册

部署脚本不会再把 Docker 的 `healthy` 状态直接当作生产就绪。已绑定的 SmartDNS Agent 必须通过 SmartDNS 代理路由配置校验，并且容器内完整 DNS 健康检查成功，部署事务才会提交并删除旧容器备份。无可用代理出口、Mihomo 配置校验失败或 SmartDNS DNS 探测失败都会触发失败回滚；不会关闭 fail-closed 或切换 DIRECT 来绕过检查。

全新安装的 SmartDNS Agent 启动后会自动检测是否已绑定主控。若尚未绑定，部署脚本会保留容器和注册页面，页面状态显示“等待绑定主控”，无需设置额外环境变量，也不会回滚首次安装容器。注册页面默认映射到宿主机 `0.0.0.0:80`，可直接通过 `http://AGENT_HOST:80` 访问。此时 Agent 尚未生产就绪，代理/DNS 保持 fail-closed，不会宣称 DNS 已就绪。未绑定期间容器继续运行并保留注册页面，但 Docker 健康检查显示 `unhealthy`，这是预期的等待绑定状态，不代表容器停止。完成主控绑定并收到配置后，Agent 自动执行代理路由、SmartDNS 配置和完整 DNS 健康检查；全部通过后 Docker 健康状态才转为 `healthy`，表示生产就绪。首次安装注册状态不会被当作生产部署成功。当前部署脚本每次执行都会重置 Agent 运行数据目录（先暂存旧数据，候选容器完成启动与 ingress 验收后再清理备份），因此未绑定是重新注册流程的正常状态，容器和注册页面会保留。若采用保留原数据的升级路径却意外检测到未绑定，则应回滚并恢复旧容器，保护已有绑定。

## 自定义环境变量

将镜像代码已经实现并识别的环境变量写入独立文件，例如：

```bash
install -m 600 /dev/null /etc/s5m-agent-smartdns.env
nano /etc/s5m-agent-smartdns.env
```

然后在 `/etc/default/s5m-agent-smartdns` 中设置：

```bash
EXTRA_ENV_FILE="/etc/s5m-agent-smartdns.env"
```

只有 Agent 镜像实际支持的变量才会生效；任意自定义名称不会自动改变程序行为。不要把密码、Token 等秘密提交到 Git。

## 安全注意事项

- 代理端口默认不发布（`PROXY_PORT=0`）。新配置即使启用 `PROXY_PORT`，也默认只绑定 `127.0.0.1`；需要 LAN 客户端访问时，显式设置 `PROXY_BIND_IP` 为指定 LAN 地址，并配置防火墙来源 IP 白名单或 Mihomo 代理认证。不要绑定 `0.0.0.0` 后直接暴露公网。
- 为兼容旧部署，已有配置文件若没有 `PROXY_BIND_IP`，升级脚本继续沿用原来的 `BIND_IP`，不会擅自把既有 7890 映射改成回环地址。
- Agent 注册页面和 `/api/bind` 会改变节点主控地址及注册凭据。注册页面默认绑定 `0.0.0.0`，即所有宿主机网络接口；部署后应通过防火墙限制可信管理来源，避免将注册页面直接暴露给不可信公网。
- `WEB_BIND_IP` 由部署脚本固定为 `0.0.0.0`，确保首次安装时注册页面可直接访问。
- Agent 内部 API 端口 8088 不会映射到宿主机。
- SmartDNS 当前只监听容器回环地址（`127.0.0.1` / `::1`）。旧版 `DNS_PORT` 的 Docker 端口映射并不能到达该监听，因此部署脚本现在拒绝任何非零 `DNS_PORT`，避免用户误以为 LAN DNS 已经可用。只有独立 DNS ingress 完成来源 IP 保留、UDP/TCP、IPv4/IPv6 和真实客户端出口验收后，才会重新开放 LAN DNS 发布。
- TUN 默认启用。部署前确认宿主机存在 `/dev/net/tun`；脚本会授予容器 NET_ADMIN 和设备映射。若需关闭，显式设置 `ENABLE_TUN=0`。
- 每次部署都会先暂存旧 `DATA_DIR` 并创建干净运行目录；候选容器启动及 ingress 验收通过后清理旧数据备份，失败时先恢复旧数据再启动旧容器。重新部署后需要重新绑定主控。
- 执行部署前应备份需要保留的 Agent 数据；数据目录重置是当前部署脚本的明确行为，不应误认为普通原地升级。
- 配置文件与额外 env 文件会设置为仅 root 可读写（权限 0600），并拒绝符号链接；持久化目录权限为 0700。IPv6 的 BIND_IP 会自动使用 Docker 端口映射所需的方括号格式。
- **不要添加 Docker `--init` 参数**：镜像使用 s6-overlay 的 `/init` 作为 PID 1。

## 卸载容器（保留数据）

```bash
docker rm -f s5m-agent
```

持久化数据默认位于 `/opt/s5m-agent/data`，需要保留时不要删除该目录。
