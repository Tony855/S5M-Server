# S5M-Server 与 Agent 安装、部署和运行手册（Tony855/S5M-Server）

> 本仓库统一维护 S5M-Server 主控与 Agent 节点源码。主控服务位于 `server/`，Agent 与 SmartDNS/Mihomo 运行时位于 `s5m-agent/`；两者共享同一源码仓库，但运行数据和数据库必须隔离。

## 1. 部署边界与拓扑

- **S5M-Server 主控**：源码与部署定义位于本仓库 `server/`；通过 `scripts/install-server.sh` 安装，使用 PostgreSQL，并通过管理界面执行数据库备份与恢复。
- **Agent 节点**：本仓库维护独立 Docker 容器，包含 Agent 与 Mihomo；SmartDNS 版本还包含 SmartDNS。每个节点持有独立的持久化数据目录。
- **数据隔离**：Agent 的 `DATA_DIR` 仅保存节点运行状态、绑定和运行配置；不得用它存放主控数据库，也不得将 Master 的数据库/环境文件复制到 Agent 节点。
- **连接方向**：Agent 主动连接主控 HTTPS 地址。Agent 容器不连接 PostgreSQL；主控不需要直接访问 Agent 的 Mihomo API。

## 2. 主控安装（在本仓库执行）

默认原生部署（Debian 13 Trixie；Ubuntu 24.04 Noble、26.04 Resolute 同样支持）：

```bash
sudo install -d -o root -g root -m 0755 /usr/local/src
sudo git clone https://github.com/Tony855/S5M-Server.git /usr/local/src/S5M-Server
cd /usr/local/src/S5M-Server
sudo install -d -o root -g root -m 0750 /etc/s5m-server
sudo install -o root -g root -m 0600 server/.env.example /etc/s5m-server/config.env
# 安装器自动生成 JWT、Agent API 和三组独立 PostgreSQL 密钥，并以 0600 权限保存。
sudo bash scripts/install-server.sh
```

如果你以前按照旧手册把源码克隆到了 `/opt/S5M-Server`，请先将源码目录迁移到 `/usr/local/src/S5M-Server`；新的运行目录 `/opt/S5M-Server` 专门保留给程序文件，安装器会拒绝在源码 checkout 内安装。原生安装器支持 Debian 13 和 Ubuntu 24.04/26.04；新装固定安装 PostgreSQL 17；已有原生安装仅接受 PostgreSQL 17 集群，其他主版本会拒绝继续，不会自动执行 PostgreSQL 主版本迁移。安装器会配置 PostgreSQL PGDG 软件源，并在系统默认 Go 低于 1.23 时选择可用的版本化 Go 工具链。默认安装器不要求 Docker。安装交互按以下顺序执行：先检查部署模式和已有实例/配置；若 `config.env` 尚不存在，自动创建配置文件并继续；新安装使用统一的初始管理员密码，JWT、Agent 配置 API 和 PostgreSQL 凭据等其他随机密钥自动独立生成并持久化。已有配置则保留已设置的管理员密码和密钥，仅补齐缺失项。随后在安装依赖、初始化/迁移数据库或替换服务之前，收集主控域名、TLS 方式（Let’s Encrypt、已有证书或跳过）及邮箱/证书路径，并验证输入。安装器先检查 Python 3 引导依赖（精简 Debian 未预装时会先安装该依赖），再收集并验证域名/TLS 选择；确认配置后才安装 PostgreSQL 17、客户端和 Go，备份数据库、构建并启动原生 Server；Server 与数据库健康检查通过后，才安装/配置 Nginx、申请证书并切换反向代理。这样不会在新后端尚未健康时把公网流量切过去。域名和 TLS 选项保存在 `/etc/s5m-server/config.env`，升级时沿用；Nginx 仅反向代理到实际配置的 `S5M_SERVER_PORT`（默认 18086），不将应用端口直接暴露到公网。Let’s Encrypt 需要域名 A/AAAA 记录指向本机且公网 TCP 80 可达；自动续期由 certbot.timer 负责，续期后通过 deploy hook 校验并 reload Nginx。TLS 配置失败不会回滚已健康的 Server/数据库部署。管理 API 默认只监听 `127.0.0.1:18086`，生产环境应通过反向代理提供 HTTPS。

初始管理员账号为 `admin`。新安装统一使用初始密码 `Hcd@1008610086`；首次登录会由后端强制修改密码，在修改前管理 API 不开放；修改成功后需要重新登录。JWT、Agent 配置 API 和 PostgreSQL 等其他随机密钥仍由安装器独立生成，并保存在权限为 0600 的 `/etc/s5m-server/config.env`。安装器只补齐缺失密钥，已有管理员密码和其他凭据均会保留，升级不会自动轮换。旧实例若仍使用该初始密码且没有首次修改门禁，应立即手动修改。若检测到旧版 `/etc/s5m-server/server.env`，会先迁移其中的现有数据库与管理员凭据，避免新密钥与旧数据库不匹配。不要公开或提交 `/etc/s5m-server/config.env`。

可选 Docker Compose 部署：

```bash
sudo bash scripts/install-server.sh --mode docker
```

Docker 模式仍按其 Compose 配置部署 Server 与 PostgreSQL 17，不包含 Mihomo 或 SmartDNS sidecar。主控只负责管理、生成 Agent 配置和下发命令；代理内核、TUN、DNS 劫持和流量转发由 Agent 节点负责。部署模式会写入 `/etc/s5m-server/deployment-mode`；安装器拒绝直接在 native/docker 模式间切换。现有 Compose 命名卷不会被原生安装器接管。**从旧 Compose 安装迁移到原生模式需要单独的数据迁移步骤，不能直接切换安装命令。** 详细的只读盘点、备份门槛、迁移顺序和回滚边界见 [Native / Compose 部署模式迁移手册](NATIVE-COMPOSE-MIGRATION-RUNBOOK_CN.md)。

原生模式目录严格分离：源码 `/usr/local/src/S5M-Server`；程序 `/opt/S5M-Server/bin/S5M-Server`；配置 `/etc/s5m-server/config.env`（systemd 使用安装器生成的 `/etc/s5m-server/runtime.env`）；运行状态 `/var/lib/s5m-server`；数据库备份 `/var/backups/s5m-server/database`；旧版程序和 unit 回滚文件 `/var/backups/s5m-server/releases`。PostgreSQL 自身数据仍由系统管理，Debian 13 的数据目录由 PGDG 集群管理器按 PostgreSQL 17 创建。升级前创建 PostgreSQL custom-format 备份；新版本健康检查失败时恢复旧 Server 二进制和旧 systemd 单元；数据库迁移采用向前兼容策略，不会自动回滚数据库迁移。主控端不安装、不启动或更新 Mihomo。代理内核、TUN、DNS 劫持和流量转发均属于 Agent 节点职责；Server 只管理节点配置、状态与升级命令。Agent 节点自己的 Mihomo 运行不受影响。

## 3. Agent 节点部署（Docker）

### 3.1 前置检查

在每个节点执行：

```bash
uname -m
docker version
docker info
test -c /dev/net/tun && echo "TUN device available"
```

架构映射：`x86_64 → linux/amd64`，`aarch64 → linux/arm64`。确认设备有足够内存、磁盘空间和可写持久化目录。启用 TUN 时，宿主机必须提供 `/dev/net/tun`。

### 3.2 使用仓库部署脚本（推荐）

在 Agent 节点安装 Docker Engine 后，下载本仓库部署脚本：

```bash
sudo curl -fsSL https://raw.githubusercontent.com/Tony855/S5M-Server/main/scripts/deploy-agent.sh -o /usr/local/sbin/s5m-agent-deploy
sudo chmod 0755 /usr/local/sbin/s5m-agent-deploy
sudo /usr/local/sbin/s5m-agent-deploy
```

首次运行会创建配置文件 `/etc/default/s5m-agent-smartdns`，并使用配置中的官方镜像引用部署容器。请先检查配置，再按发布流程选择已验证的正式版本标签：

```bash
sudoedit /etc/default/s5m-agent-smartdns
sudo /usr/local/sbin/s5m-agent-deploy
```

默认配置的关键项：

| 变量 | 默认/说明 |
|---|---|
| `IMAGE` | `ghcr.io/tony855/s5m-agent-smartdns:latest`（部署脚本初始默认值）；首次部署前应改为已验证的正式版本标签 |
| `CONTAINER_NAME` | `s5m-agent` |
| `WEB_BIND_IP` | `0.0.0.0`，注册页面监听所有宿主机网络接口 |
| `WEB_PORT` | `80`；首次注册期间必须保持大于 `0` |
| `PROXY_PORT` | `0`，默认不发布 7890 |
| `DNS_PORT` | 必须为 `0`；当前 SmartDNS 仅监听容器回环 |
| `DATA_DIR` | `/opt/s5m-agent/data`，必须持久化；与主控数据库目录分开 |
| `ENABLE_TUN` | `1`；启用时需要 NET_ADMIN 与 `/dev/net/tun` |
| `PULL_IMAGE` | `1`，部署前拉取所选镜像 |

部署脚本会校验镜像 OCI 来源/版本元数据，并在替换容器前解析不可变 Image ID。默认升级保留现有 `DATA_DIR`、Agent 绑定和运行配置，不会每次创建空目录。只有显式设置 `WIPE_DATA=1`，并将 `CONFIRM_DATA_WIPE` 精确设置为 `DELETE:<DATA_DIR>` 时才允许全量重置。部署状态分为三类：首次安装或显式重置后的未绑定状态会保留注册页面并等待绑定；硬性启动、配置完整性或 ingress provisioning 失败会在回滚仍处于 armed 状态时恢复旧容器/数据；已绑定 Agent 的代理出口或 DNS readiness 降级则保留候选容器，不自动回滚。该降级路径会先提交容器替换、解除自动回滚并清理暂存备份，再输出 `DEPLOYED_WITH_WARNINGS` 并以退出码 `2` 返回；退出码非零不表示旧容器已恢复。最终 readiness 检查若重试成功，则清除临时降级标记并按正常成功路径退出。执行前仍应备份需要保留的数据。不要绕过镜像身份校验，也不要手工先删除旧容器。

如需使用无 SmartDNS 版本，请只选择该仓库对应的官方无 SmartDNS 镜像，并保持 SmartDNS 专属功能关闭。以下为部署脚本的可变默认标签，生产环境应替换为已验证的正式版本标签或 digest：
`ghcr.io/tony855/s5m-agent-no-smartdns:latest`。

### 3.3 管理页面访问

新部署注册页面默认绑定 `0.0.0.0:80`，首次安装后可直接在浏览器打开 `http://AGENT_HOST:80/` 完成主控绑定。该地址监听所有宿主机网络接口；必须通过主机/上游防火墙限制可信管理来源，禁止将注册页面无保护地暴露给不可信公网。

### 3.4 验证

```bash
sudo docker ps --filter name=s5m-agent
sudo docker logs --tail 200 s5m-agent
sudo docker inspect s5m-agent --format '{{json .State.Health}}'
sudo docker exec s5m-agent /usr/local/bin/mihomo -v
curl -fsS http://127.0.0.1:80/api/machine-id
curl -fsS http://127.0.0.1:80/api/hostname
```

未绑定主控期间容器应保持 running，Docker 健康状态为 `unhealthy` 属于预期，注册页面仍可访问；完成绑定后，只有代理路由、SmartDNS 配置和完整 DNS 探测全部通过，健康状态才应转为 `healthy`。机器 ID/主机名接口应返回有效数据；这不代表 LAN DNS ingress 已启用。

## 4. Agent 与主控绑定

1. 在主控管理页面创建该节点的注册授权密钥。
2. 直接打开 `http://AGENT_HOST:80/`；注册页面默认监听 `0.0.0.0`。请确保防火墙仅允许可信管理来源访问。
3. 填写主控完整 HTTPS 地址和该节点授权密钥，提交绑定。
4. 返回主控节点列表确认节点已注册。
5. 至少等待一个心跳周期，确认在线状态、心跳和状态上报持续正常。

默认拒绝使用明文 HTTP 发送注册 Token。不要为了省事在公网启用不安全 HTTP；只有可信隔离内网的临时场景才可显式启用项目提供的 insecure HTTP 开关。

## 5. 升级、备份与回滚

### 升级前备份

- 主控：PostgreSQL 数据库通过主控管理界面的备份/恢复功能维护；同时备份 `server/.env` 与部署配置。不要将主控数据库备份放入 Agent 的 `DATA_DIR`，也不要将 Agent 节点数据卷用于主控数据库。
- Agent：备份 `/opt/s5m-agent/data`（即部署配置中的 DATA_DIR），并记录当前镜像引用。

示例（先确认环境文件中的数据库 URL 变量名及本机 PostgreSQL 权限）：

```bash
sudo install -d -m 0700 /var/backups/s5m
sudo tar -czf /var/backups/s5m/agent-data-$(date +%F-%H%M).tar.gz -C "$(dirname "/opt/s5m-agent/data")" "$(basename "/opt/s5m-agent/data")"
```

Agent 数据备份只覆盖 `DATA_DIR`。主控 PostgreSQL 备份与恢复通过 Server 管理界面执行；恢复前核对目标数据库和备份来源，并先在隔离环境验证。

### 升级与回滚原则

- 通过 `/usr/local/sbin/s5m-agent-deploy` 更新，不要先删除现有容器。
- 默认升级保留现有 `DATA_DIR`、节点绑定与运行配置；不要在普通升级时清空 `/opt/s5m-agent/data`。
- 只有明确执行完整重置时才设置 `WIPE_DATA=1`，并同时提供 `CONFIRM_DATA_WIPE=DELETE:<DATA_DIR>`（例如 `CONFIRM_DATA_WIPE=DELETE:/opt/s5m-agent/data`）；缺少精确确认时脚本必须拒绝清理。
- 每次升级前记录镜像 tag、Image ID 和数据备份。
- 启动/健康检查失败：若属于硬性启动、配置完整性或 ingress provisioning 失败，部署脚本会在 rollback 仍启用时恢复旧容器/数据；已绑定节点的代理出口或 DNS readiness 降级属于明确例外：候选容器会被提交并保留，备份清理后以退出码 `2` 返回 `DEPLOYED_WITH_WARNINGS`，不能将其误判为已回滚或生产就绪。
- 容器回滚不等于回滚共享 `/data` 中被新版本修改的数据；不兼容数据格式必须先在测试节点验证。
- 主控升级后检查 Compose 服务状态、健康接口、数据库迁移日志，再确认 Agent 心跳与配置下发。

## 6. 发布与镜像来源

- PR CI 负责测试、构建和运行冒烟验证；PR 验证本身不等于镜像已发布。
- 只有工作流按其发布条件成功完成后，GHCR 标签才可使用。不要推断 main 合并就一定发布镜像。
- 生产部署固定正式版本标签；记录镜像 digest、平台和对应 Git commit。不要把可变 `:dev` 或 `:latest` 当作生产锁定版本。
- 不得将本仓库镜像与另一 S5M 仓库的镜像标签混用。

## 7. 常见故障

| 现象 | 排查 |
|---|---|
| 主控安装失败 | 原生模式检查 `journalctl -u s5m-server`、`systemctl status postgresql` 和 `/api/v1/health`；Docker 模式检查 `docker compose -p s5m-agent-smartdns ps` 及容器日志 |
| HTTPS 健康检查失败 | 检查 DNS、80/443、安全组、Nginx 配置、证书和 certbot timer |
| Agent 容器无法启动 | `docker logs s5m-agent`；核对架构、镜像身份、目录权限、TUN 设备和配置 |
| Agent 注册页面无法访问 | 检查 Agent 容器端口映射、`WEB_PORT` 和防火墙来源规则 |
| 节点绑定但离线 | 检查主控 HTTPS 可达性、系统时间、Token、Agent 日志和心跳 |
| SmartDNS 端口映射无响应 | 当前 6053 只监听容器回环；`DNS_PORT` 必须保持 0，不能当作 LAN DNS 服务 |

## 8. 上线检查清单

- [ ] Server 与 Agent 均来自本仓库；部署版本符合 Master API/协议兼容要求。
- [ ] Server `/api/v1/health` 返回成功；公网 HTTPS 由前置反向代理提供且证书有效。
- [ ] PostgreSQL 所选主版本正常；本项目数据库、应用账号、维护账号和密钥均独立；部署模式标记与实际运行方式一致。
- [ ] 主控环境文件权限为 0600，备份不可被普通用户读取。
- [ ] Agent 镜像来源与架构正确，/data 已持久化。
- [ ] Agent 注册页面仅对受信任管理来源开放。
- [ ] 8088 未发布；7890 未意外暴露；DNS_PORT=0。
- [ ] TUN 配置与容器 NET_ADMIN、/dev/net/tun 权限一致。
- [ ] 节点绑定后心跳、配置下发和状态上报均正常。
- [ ] 已记录当前镜像版本、digest、备份位置及回滚步骤。

## 9. 相关文档

- [Agent 一键部署与变量说明](AGENT-DEPLOYMENT.md)
- [RouterOS 原生容器部署说明](routeros/ROUTEROS_NATIVE_AGENT_CN.md)
- [Agent API 契约](../api/AGENT_API_CONTRACT.md)
- [PostgreSQL 维护与恢复实现](../../server/internal/app/)
