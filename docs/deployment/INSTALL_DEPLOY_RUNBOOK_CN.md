# S5M-Server 主控端安装与运维手册

> 本手册只描述 **S5M-Server 主控端** 的安装、初始化、升级、备份、恢复和故障处理。Agent 节点部署请使用 [Agent 一键部署手册](AGENT-DEPLOYMENT.md)。虽然 Server 与 Agent 源码位于同一仓库，但两者是独立运行单元，数据库、配置、凭据和持久化数据不得混用。

## 1. 主控职责与部署边界

S5M-Server 主控负责：

- Web 管理界面与管理 API；
- Agent 注册、身份认证、授权和心跳管理；
- 节点配置生成、版本管理、配置下发及管理命令；
- PostgreSQL 数据存储、数据库迁移、备份与恢复。

主控端**不负责**运行或安装 Mihomo、SmartDNS、TUN、DNS 劫持、透明代理或代理流量转发。这些运行时能力属于 Agent 节点。主控不需要直连 Agent 的 Mihomo API；Agent 主动通过主控 HTTPS 入口建立受认证的管理连接，Agent 进程不直接连接 PostgreSQL。

### 1.1 支持的部署方式

| 模式 | 默认/用途 | 服务组成 | 是否需要 Docker |
|---|---|---|---|
| Native | **默认推荐** | S5M-Server + systemd + PostgreSQL 17 + Nginx/TLS（按配置） | 否 |
| Docker Compose | 可选隔离部署 | S5M-Server 容器 + PostgreSQL 17 容器 | 是 |

两种模式互斥。同一主控实例只能由一种模式管理。安装器通过 `/etc/s5m-server/deployment-mode` 记录模式，并拒绝直接切换。不要通过删除标记、清空卷或重复运行另一模式安装器来迁移。

### 1.2 支持平台与数据库

- Native 安装器支持 Debian 13（Trixie）、Ubuntu 24.04（Noble）和 Ubuntu 26.04（Resolute）。
- 新建 Native 和 Compose 部署使用 PostgreSQL 17。
- 已有 Native 安装只接受 PostgreSQL 17 集群；检测到其他 PostgreSQL 主版本时会拒绝继续，不会自动执行主版本迁移。
- PostgreSQL 是唯一受支持的应用数据库；不支持 SQLite 回退或自动导入旧 SQLite 文件。
- Native 安装器会在系统 Go 版本低于要求时选择可用的 Go 1.23 或更高版本工具链。

## 2. 部署前准备

### 2.1 主机与网络

准备一台专用于主控服务的 Linux 主机：

- 建议使用全新或已完成部署盘点的受支持系统，使用 root 权限执行安装。
- 准备一个解析到主控主机的域名；使用 Let’s Encrypt 时，域名 A/AAAA 记录必须正确指向该主机。
- 对公网提供服务时，放行 SSH 管理端口及 HTTPS 443；Let’s Encrypt HTTP-01 验证还需要公网 TCP 80 可达。
- 应用默认监听 `127.0.0.1:18086`，由 Nginx 等反向代理提供公网 HTTPS；不要将应用端口或 PostgreSQL 5432 直接暴露到公网。
- 确保系统时间准确，并为 PostgreSQL 数据、应用状态和备份预留足够磁盘空间。

Native 模式不需要安装 Docker，也不需要安装 Mihomo、SmartDNS 或 TUN 相关组件。

### 2.2 获取源码

以下命令在主控服务器执行。源码目录与运行目录必须分开：

```bash
sudo install -d -o root -g root -m 0755 /usr/local/src
sudo git clone https://github.com/Tony855/S5M-Server.git /usr/local/src/S5M-Server
cd /usr/local/src/S5M-Server
```

生产部署应使用经过验证的代码版本；部署前确认当前 checkout 的分支/标签和工作区状态。不要把源码 checkout 放在 `/opt/S5M-Server`，该路径由 Native 安装器用于存放运行程序。

## 3. Native 默认安装

### 3.1 初始化配置文件

```bash
sudo install -d -o root -g root -m 0750 /etc/s5m-server
sudo install -o root -g root -m 0600 server/.env.example /etc/s5m-server/config.env
```

如果已有 `/etc/s5m-server/config.env`，不要覆盖它，也不要用模板替换已有生产凭据。安装器会自动生成缺失的 JWT、Agent API 和 PostgreSQL 随机密钥；已有密钥和管理员凭据会被保留。配置文件必须保持 root 所有、权限 0600，不能提交到 Git 或发送到公开日志。

### 3.2 执行安装

```bash
sudo bash scripts/install-server.sh
```

不指定模式时默认 Native。安装器会检查部署模式、已有实例和配置，然后执行必要的依赖安装、PostgreSQL 17 初始化/迁移、数据库备份、Server 构建与 systemd 部署。

首次安装流程会收集主控域名和 TLS 方式，可选择 Let’s Encrypt、已有证书或暂不配置 TLS。Let’s Encrypt 需要公网 DNS 与 TCP 80 验证条件；已有证书模式需要提供正确的证书和私钥路径。域名/TLS 配置保存在 `/etc/s5m-server/config.env`，升级时沿用。

安装器先启动并验证 Server 与 PostgreSQL；只有后端和数据库健康检查通过后，才配置 Nginx、申请证书并切换反向代理。TLS 配置失败不会回滚已经健康运行的 Server 和数据库，可在修复域名、端口或证书问题后单独重试 TLS 配置。

### 3.3 初次登录

- 初始管理员用户名为 `admin`。
- 新安装初始管理员用户名为 `admin`，统一初始密码为 `Hcd@1008610086`；首次登录必须按后端提示修改密码。修改完成后重新登录。该密码仅用于新实例首次登录，不应继续用于生产管理。
- 已有安装会保留当前管理员密码；升级不会自动重置或轮换管理员密码。
- 旧实例若仍使用初始密码且没有强制首次修改门禁，应立即修改。
- JWT、Agent API 和 PostgreSQL 密钥由安装器独立生成，不应与管理员密码共用。

不要在命令行参数、工单、CI 日志或聊天记录中粘贴 `config.env`、`runtime.env`、数据库连接串或任何密钥。

### 3.4 Native 目录布局

| 用途 | 路径 | 说明 |
|---|---|---|
| 源码 | `/usr/local/src/S5M-Server` | Git checkout 和构建输入 |
| 程序 | `/opt/S5M-Server/bin/S5M-Server` | 主控可执行文件 |
| 主配置 | `/etc/s5m-server/config.env` | root:root，0600 |
| 运行环境 | `/etc/s5m-server/runtime.env` | systemd 使用，由安装器生成，root-only |
| 部署模式 | `/etc/s5m-server/deployment-mode` | Native / Docker 互斥标记 |
| 应用状态 | `/var/lib/s5m-server` | 由服务账号管理 |
| 数据库备份 | `/var/backups/s5m-server/database` | PostgreSQL custom-format 备份 |
| 发布回滚 | `/var/backups/s5m-server/releases` | 旧二进制与 systemd unit |
| PostgreSQL 数据 | PostgreSQL 17 集群目录 | 由 PostgreSQL 自身管理，不放入 Server 目录 |

PostgreSQL 日志由系统 PostgreSQL 服务管理；Server 日志进入 systemd journal。不要自行创建第二套应用日志文件或把数据库文件移动到 Agent 数据目录。

## 4. 可选 Docker Compose 安装

Docker Compose 是独立可选模式，不是 Native 安装失败时的自动回退方式。只有明确选择 Compose 时才需要 Docker Engine 和 Compose v2 插件。

首次安装前同样需要准备配置文件：

```bash
sudo install -d -o root -g root -m 0750 /etc/s5m-server
sudo install -o root -g root -m 0600 server/.env.example /etc/s5m-server/config.env
sudo bash scripts/install-server.sh --mode docker
```

Compose 模式只部署 S5M-Server 和 PostgreSQL 17，不包含 Mihomo、SmartDNS 或 Agent sidecar。敏感配置保存在宿主机 `/etc/s5m-server/config.env`；数据库和应用持久化由 Compose named volumes 管理。

如使用预构建 Server 镜像，在 `config.env` 中将 `S5M_SERVER_IMAGE` 设置为已批准的固定版本标签；安装器要求使用固定的 `MAJOR.MINOR.PATCH` 版本标签，不要使用 `latest` 或 `dev` 作为生产版本锁定。未指定远程镜像时，安装器按当前源码构建本地镜像。

常用状态与日志命令（在仓库的 `server/` 目录执行）：

```bash
cd /usr/local/src/S5M-Server/server
sudo docker compose --env-file /etc/s5m-server/config.env -p s5m-agent-smartdns ps
sudo docker compose --env-file /etc/s5m-server/config.env -p s5m-agent-smartdns logs --tail=200 s5m-server postgres
```

**禁止**在常规升级、停止或排障时执行 `docker compose down -v`、`docker volume rm` 或清理 PostgreSQL 数据卷。Native 与 Compose 之间不能直接切换安装命令；需要迁移时必须遵循 [Native / Compose 迁移手册](NATIVE-COMPOSE-MIGRATION-RUNBOOK_CN.md)。

## 5. 安装后验收

### 5.1 Native 检查

```bash
sudo systemctl is-active s5m-server postgresql
sudo systemctl is-enabled s5m-server
sudo ss -ltnp | grep -E '127\\.0\\.0\\.1:18086|:5432'
curl -fsS http://127.0.0.1:18086/api/v1/health
sudo journalctl -u s5m-server -n 100 --no-pager
```

健康接口应返回成功状态，且数据库状态为 `ok`。公网启用 HTTPS 后，还应从外部网络访问配置的域名，验证证书链、反向代理和管理页面资源加载。

### 5.2 Compose 检查

```bash
cd /usr/local/src/S5M-Server/server
sudo docker compose --env-file /etc/s5m-server/config.env -p s5m-agent-smartdns ps
curl -fsS http://127.0.0.1:18086/api/v1/health
```

确认 Server 和 PostgreSQL 容器均处于预期健康状态，并检查前端/后端 readiness。安装器会执行后端、数据库和前端资源检查；已配置域名且 TLS 成功时还会执行公网 HTTPS 检查。

### 5.3 Agent 接入检查

主控部署成功后，在管理界面创建节点注册授权，并按 [Agent 部署手册](AGENT-DEPLOYMENT.md) 在节点侧完成安装和绑定。回到主控节点列表，确认注册、在线心跳、状态上报和配置下发正常。Agent 节点数据与主控 PostgreSQL 始终独立。

## 6. 日常运行与故障排查

### 6.1 Native 服务管理

```bash
sudo systemctl status s5m-server postgresql --no-pager
sudo systemctl restart s5m-server
sudo journalctl -u s5m-server -n 200 --no-pager
sudo journalctl -u s5m-server -f
```

优先检查 Server 服务日志、PostgreSQL 服务状态和本机健康接口。不要通过删除数据库、重建空白实例或清空应用状态来处理普通启动故障。

### 6.2 Compose 服务管理

```bash
cd /usr/local/src/S5M-Server/server
sudo docker compose --env-file /etc/s5m-server/config.env -p s5m-agent-smartdns ps
sudo docker compose --env-file /etc/s5m-server/config.env -p s5m-agent-smartdns logs --tail=200 s5m-server postgres
sudo docker compose --env-file /etc/s5m-server/config.env -p s5m-agent-smartdns restart s5m-server
```

Compose 项目名称和配置文件必须与现有部署一致。不要在不确认项目身份时启动第二套 Compose 项目。

### 6.3 常见问题

| 现象 | 主控端排查方向 |
|---|---|
| 安装器提示未检测到 Docker | Native 默认不需要 Docker；确认没有误传 `--mode docker`，不要为 Native 安装额外 Docker |
| 服务无法启动 | Native 检查 `systemctl status s5m-server postgresql` 和 journal；Compose 检查容器状态与日志 |
| 健康接口数据库状态异常 | 检查 PostgreSQL 17 集群、数据库角色/凭据、磁盘空间及迁移日志；不要手工改库名或角色名 |
| 公网 HTTPS 不可用 | 检查域名 A/AAAA、TCP 80/443、安全组、Nginx 配置、证书路径和 certbot.timer |
| Agent 显示离线 | 检查主控 HTTPS 入口、证书、系统时间、注册授权和 Agent 心跳日志；不要在主控安装 Mihomo |
| 安装/升级提示部署模式冲突 | 停止操作，确认 `deployment-mode` 与真实服务/数据卷；不要删除标记绕过保护 |

## 7. 升级、备份与恢复

### 7.1 升级前检查

升级前应安排维护窗口，并确认：

1. 当前部署模式、运行版本、源码版本和数据库版本；
2. `/etc/s5m-server/config.env`、证书/反向代理配置和部署元数据可安全读取；
3. PostgreSQL 备份空间充足，最近一次备份可读取；
4. Agent 连接和当前主控健康状态已记录；
5. 已确认目标版本的发布说明、数据库迁移兼容性及回滚边界。

不要在升级过程中更换 Native/Compose 模式，也不要顺手修改 PostgreSQL 主版本。

### 7.2 Native 升级

在源码目录切换到已验证的新版本后执行：

```bash
cd /usr/local/src/S5M-Server
sudo bash scripts/install-server.sh
```

Native 安装器在替换现有程序前创建 PostgreSQL custom-format 数据库备份，并验证备份归档可读；同时保存旧二进制和旧 systemd unit。升级后执行服务、数据库、健康接口和前端资源检查。若新服务健康检查失败，安装器会尝试恢复旧二进制、旧 unit 和旧运行环境文件。

### 7.3 Compose 升级

使用已批准的固定 Server 镜像版本更新 `S5M_SERVER_IMAGE`，或按当前源码构建本地镜像，然后执行：

```bash
cd /usr/local/src/S5M-Server
sudo bash scripts/install-server.sh --mode docker
```

安装器会校验 Compose 配置、保留现有持久化卷，并在启动后执行健康检查。镜像拉取或启动失败时，不会主动删除数据库卷。不要用 `down -v` 代替升级。

### 7.4 数据库备份与恢复

- 生产数据库备份使用 PostgreSQL custom-format（`pg_dump -Fc`）归档。
- 可通过主控管理界面提供的数据库备份/恢复功能执行日常备份与恢复；恢复前核对备份来源、数据库产品身份和目标实例。
- 恢复流程会先在独立临时数据库中载入并校验备份，再执行数据库切换，并保留恢复前数据库作为回退对象。
- 备份文件和密钥属于敏感数据，应限制访问权限并存放在独立、安全的备份介质；定期在隔离环境实际恢复验证。
- 不要把 Agent 的 `DATA_DIR` 或 Agent Docker 卷当作主控数据库备份。

Native 升级失败时恢复旧二进制和 systemd unit，**不代表数据库 schema 已回滚**。数据库迁移按向前兼容策略执行；不要仅恢复旧二进制后就假设它一定兼容已迁移的数据库。若数据库状态不确定，先停止进一步升级/写入，保留现场和备份，再执行受控恢复流程。

### 7.5 Native / Compose 模式迁移

部署模式迁移不是升级，也不是更换一个命令参数。当前安装器会主动拒绝直接切换模式。需要跨模式迁移时，先执行只读盘点、完整 PostgreSQL 备份、角色导出和隔离恢复演练，再按 [Native / Compose 迁移手册](NATIVE-COMPOSE-MIGRATION-RUNBOOK_CN.md) 处理。当前迁移手册描述的是受控人工迁移方案，不应视为生产一键迁移工具。

## 8. 安全与数据保护红线

1. 不公开 `config.env`、`runtime.env`、数据库连接串、JWT、Agent API 密钥或证书私钥。
2. 不将 PostgreSQL 5432 或应用端口 18086 直接暴露到公网；公网入口使用 HTTPS 反向代理。
3. 不在主控主机安装或运行 Mihomo、SmartDNS、TUN 和代理转发服务。
4. 不将 Agent 节点数据、Agent 镜像卷或 Agent 凭据复用为主控数据库存储。
5. 不删除或手工修改 Native/Compose 部署模式标记以绕过保护。
6. 不执行 `docker compose down -v`、`docker volume rm` 或未经确认的 PostgreSQL 数据目录清理。
7. 不把恢复数据库、回滚二进制和切换部署模式当作同一操作；每项都必须先核对备份与兼容性。

## 9. 相关文档

- [Agent 一键部署手册](AGENT-DEPLOYMENT.md)：Agent 容器部署、配置变量、升级和节点侧回滚。
- [Native / Compose 迁移手册](NATIVE-COMPOSE-MIGRATION-RUNBOOK_CN.md)：跨部署模式迁移的盘点、备份和回滚边界。
- [主控安装目录布局规范](SERVER_INSTALL_DIRECTORY_LAYOUT_CN.md)：Native/Compose 文件、数据和权限边界。
- [PostgreSQL 数据库架构说明](../../server/POSTGRESQL.md)：数据库身份、迁移、备份和恢复实现约束。
- [S5M-Server 文档中心](../README.md)：架构、API、DNS、运维与测试文档索引。
