# S5M 安装与部署运行手册（Tony855/S5M-Server）

> 本手册以本仓库安装器、部署脚本和 CI 工作流为准。请勿混用另一个 S5M 仓库的镜像标签、环境文件或数据目录。生产环境必须通过 `S5M_INSTALL_REF` 固定到已验证的正式版本 tag 或完整 commit SHA；`main` 仅用于开发/临时验证，Agent 镜像的 `:dev` / `:latest` 仅用于测试。安装器会输出最终解析的 commit SHA。

## 1. 部署边界与拓扑

本仓库同时包含主控源码和 Agent 镜像构建定义，但二者是**独立部署单元**：

- **S5M-Server 主控**：Debian/Ubuntu 原生 systemd 服务，提供 Web/API、节点注册、授权、配置下发；由 `scripts/install.sh` 安装。
- **Agent 节点**：独立 Docker 容器，包含 Agent 与 Mihomo；SmartDNS 版本还包含 SmartDNS。每个节点单独持有持久化目录 `/data`。
- **数据库**：主控使用 PostgreSQL 17，SQLite 已废弃，不提供 SQLite 兼容或旧 SQLite 数据迁移。数据库、应用账号、维护账号和密钥必须独立于其他 S5M 项目。 本仓库安装器创建的数据库为 `s5m_master`，应用角色为 `s5m_master_app`，维护角色为 `s5m_master_maintenance`。
- **连接方向**：Agent 主动连接主控 HTTPS 地址。Agent 容器不连接 PostgreSQL；主控不需要直接访问 Agent 的 Mihomo API。

| 端口 | 绑定原则 |
|---|---|
| 主控 Web/API | 默认本机服务端口；公网访问应由 HTTPS 反向代理提供 |
| Agent Web 注册页面 | 新部署默认绑定 `0.0.0.0:80`，可直接访问；必须用防火墙限制可信管理来源 |
| Mihomo API `8088` | 容器内部回环，不得映射到宿主机或公网 |
| Mihomo 代理端口 `7890` | 默认不发布；如确需发布，只绑定可信接口并限制来源 |
| SmartDNS `6053` | 当前容器回环监听，不得将 Docker 端口映射误认为 LAN DNS 已开放 |

## 2. 主控安装（Debian / Ubuntu）

### 系统准备

- 新建或已备份的 Debian/Ubuntu 服务器，root/sudo 权限。
- 可访问 GitHub、Go 模块源及 PostgreSQL 17 软件源。
- 配置正确的 DNS、系统时间和防火墙。
- 准备专用主控域名；公网 Agent 绑定必须使用有效 HTTPS。

### PostgreSQL PGDG 软件源权限故障

安装器通过 PostgreSQL 官方 PGDG 仓库安装 PostgreSQL 17，并使用独立的 `Signed-By` 公钥文件。APT 会以低权限的 `_apt` 用户读取该文件，因此 keyring 文件必须可读、父目录必须可遍历。安装器会在首次 APT 更新前修复其自己管理的 root-owned keyring 权限，并以 `0644` 安装公钥、以 `0755` 设置 keyring 目录；不会关闭签名验证，也不会使用 `trusted=yes`。

如果看到 `sqv ... apt.postgresql.org.asc ... Permission denied`，先检查路径权限：

```bash
sudo namei -l /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc
sudo stat -c '%A %a %U:%G %n' /usr/share/postgresql-common/pgdg /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc
```

仅当目录和文件确认为 root 拥有的真实目录/普通文件（不是符号链接）时，才修复权限：

```bash
sudo test -d /usr/share/postgresql-common/pgdg
sudo test ! -L /usr/share/postgresql-common/pgdg
sudo test -f /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc
sudo test ! -L /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc
sudo chmod 0755 /usr/share/postgresql-common/pgdg
sudo chmod 0644 /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc
sudo apt-get update
```

如果所有权不正确、路径组件是符号链接，或 `apt-get update` 仍失败，请停止操作并先审计 APT 源/keyring；不要直接 `chown -R`、删除密钥、改用不安全仓库或关闭签名验证。

### 安装

安装入口固定使用 `/root/S5M-Server`。先将仓库克隆到该目录，再执行安装器；不要在普通用户 home 下 clone 后直接运行相对路径，也不要把 clone 和安装命令混为同一个工作目录。

生产首次安装必须选择已验证的正式版本 tag（示例名称仅作占位，替换为仓库实际存在的 tag）：

```bash
sudo git clone https://github.com/Tony855/S5M-Server.git /root/S5M-Server
sudo env S5M_INSTALL_REF=vX.Y.Z bash /root/S5M-Server/scripts/install.sh
```

如需按不可变 commit 安装，将 `S5M_INSTALL_REF` 设置为完整 commit SHA。仅开发/临时验证可显式使用 `S5M_INSTALL_REF=main`。安装器会先检查现有目录的 Git 来源和工作区是否干净，再获取指定 ref 并以 detached HEAD 安装；不会自动跟进 main。已有目录存在未提交修改、origin 不匹配或 ref 无法解析时会停止，不覆盖本地修改。

首次安装不启用 HTTPS（二选一）：

```bash
sudo env S5M_INSTALL_REF=vX.Y.Z bash /root/S5M-Server/scripts/install.sh
```

### 安装时配置 HTTPS（推荐）

先将域名 A/AAAA 记录指向主控服务器，确保公网 TCP 80/443 可达。首次安装时将版本和域名参数放在同一次调用中（二选一，不要再单独运行第二遍安装器）：

```bash
sudo env S5M_INSTALL_REF=vX.Y.Z S5M_DOMAIN=panel.example.com S5M_EMAIL=admin@example.com bash /root/S5M-Server/scripts/install.sh
```

替换为实际正式 tag、域名和邮箱。安装器会配置 Nginx、申请 Let's Encrypt 证书、设置 HTTPS 反向代理和续期检查。签发或 HTTPS 健康检查失败时安装器会执行回滚。若已有 HTTPS 配置，先检查现有 Nginx/证书，避免其他站点配置冲突。

### 安装后核验

```bash
sudo systemctl status s5m-server --no-pager -l
sudo systemctl status mihomo --no-pager -l
sudo journalctl -u s5m-server -n 100 --no-pager
sudo journalctl -u mihomo -n 100 --no-pager
ADDR="$(sudo sed -n 's/^S5M_ADDR=//p' /etc/s5m-master-server.env | tail -n1)"
PORT="${ADDR##*:}"
curl -fsS "http://127.0.0.1:${PORT}/api/v1/health"
sudo nginx -t
sudo systemctl is-enabled s5m-server mihomo
```

健康接口应返回 `"status":"ok"`。启用域名 HTTPS 后再验证：

```bash
curl -fsS https://panel.example.com/api/v1/health
sudo certbot certificates
sudo systemctl status certbot.timer --no-pager
```

首次创建环境时，管理员初始化凭据位于 root 专用文件 `/root/S5M-Server-credentials.txt`。立即登录并修改初始密码；不要复制到公开工单或聊天中。

### 主控关键路径

| 内容 | 路径 |
|---|---|
| 安装源码 | `/root/S5M-Server` |
| 主控二进制 | `/opt/S5M-Server/S5M-Server` |
| 环境配置 | `/etc/s5m-master-server.env`（应为 root-only，权限 0600） |
| 主控数据与 Mihomo 配置 | `/var/lib/s5m-master-server` |
| systemd 服务 | `s5m-server`、`mihomo` |

不要在日志、截图或 issue 中暴露数据库 URL 密码、应用/维护账号凭据、JWT、管理员密码、Agent 授权 Token 或 Mihomo secret。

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
| `IMAGE` | `ghcr.io/tony855/s5m-master-agent-smartdns:latest`（部署脚本初始默认值）；首次部署前应改为已验证的正式版本标签 |
| `CONTAINER_NAME` | `s5m-agent` |
| `WEB_BIND_IP` | `0.0.0.0`，注册页面监听所有宿主机网络接口 |
| `WEB_PORT` | `80`；首次注册期间必须保持大于 `0` |
| `PROXY_PORT` | `0`，默认不发布 7890 |
| `DNS_PORT` | 必须为 `0`；当前 SmartDNS 仅监听容器回环 |
| `DATA_DIR` | `/opt/s5m-agent/data`，必须持久化；与主控数据库目录分开 |
| `ENABLE_TUN` | `1`；启用时需要 NET_ADMIN 与 `/dev/net/tun` |
| `PULL_IMAGE` | `1`，部署前拉取所选镜像 |

部署脚本会校验镜像 OCI 来源/版本元数据，并在替换容器前解析不可变 Image ID。**普通安装/升级默认保留现有 `DATA_DIR`、主控绑定配置和运行状态**；新容器通过启动、业务 readiness 与已启用的 ingress 验收后，才清理旧容器回滚副本。只有明确执行完整重置时才会暂存旧 `DATA_DIR` 并创建空目录：设置 `WIPE_DATA=1`（或 `FULL_RESET=true`），同时提供精确确认值 `CONFIRM_DATA_WIPE=DELETE:<DATA_DIR>`；重置成功前保留旧数据备份，候选部署失败时恢复旧数据和旧容器。完整重置会清除原有 Agent 绑定配置，之后需要重新绑定主控。执行完整重置前请先备份需要保留的数据。不要绕过镜像身份校验，也不要手工先删除旧容器。

如需使用无 SmartDNS 版本，请只选择该仓库对应的官方无 SmartDNS 镜像，并保持 SmartDNS 专属功能关闭。以下为部署脚本的可变默认标签，生产环境应替换为已验证的正式版本标签或 digest：
`ghcr.io/tony855/s5m-master-agent-no-smartdns:latest`。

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

- 主控：使用 PostgreSQL 原生 custom-format 备份，另行备份环境配置、主控 Mihomo 配置及证书配置。
- Agent：备份 `/opt/s5m-agent/data`（即部署配置中的 DATA_DIR），并记录当前镜像引用。

示例（先确认环境文件中的数据库 URL 变量名及本机 PostgreSQL 权限）：

```bash
sudo install -d -m 0700 /var/backups/s5m
sudo cp -a /etc/s5m-master-server.env /var/backups/s5m/
sudo tar -czf /var/backups/s5m/agent-data-$(date +%F-%H%M).tar.gz -C "$(dirname "/opt/s5m-agent/data")" "$(basename "/opt/s5m-agent/data")"
```

安装事务目录中的 `s5m.dump` 是安装前状态快照，仅用于该次安装失败回滚，不是定期备份。当前仓库手册没有提供独立、受支持的日常 PostgreSQL 备份/恢复 CLI；不要照抄自行拼接的 `pg_dump` / `pg_restore` 命令，也不要直接覆盖生产库。正式恢复流程必须由后续实现的维护工具负责：验证 custom-format 文件、恢复到隔离数据库、核对产品身份/迁移状态/管理员状态，再执行受控切换。当前阶段请将 PostgreSQL 备份纳入经验证的主机级备份方案，并在恢复工具完善前将数据库恢复列为人工维护操作。

### 升级与回滚原则

- 通过 `/usr/local/sbin/s5m-agent-deploy` 更新，不要先删除现有容器。
- 每次升级前记录镜像 tag、Image ID 和数据备份。
- 启动/健康检查失败时保留旧容器和日志，确认回滚完成后再清理。
- 容器回滚不等于回滚共享 `/data` 中被新版本修改的数据；不兼容数据格式必须先在测试节点验证。
- 主控升级后检查 systemd 状态、健康接口、数据库迁移日志，再确认 Agent 心跳与配置下发。

## 6. 发布与镜像来源

- PR CI 负责测试、构建和运行冒烟验证；PR 验证本身不等于镜像已发布。
- 只有工作流按其发布条件成功完成后，GHCR 标签才可使用。不要推断 main 合并就一定发布镜像。
- 生产部署固定正式版本标签；记录镜像 digest、平台和对应 Git commit。不要把可变 `:dev` 或 `:latest` 当作生产锁定版本。
- 不得将本仓库镜像与另一 S5M 仓库的镜像标签混用。

## 7. 常见故障

| 现象 | 排查 |
|---|---|
| 主控安装失败 | 检查安装器终端输出、`journalctl -u s5m-server`、PostgreSQL 服务与数据库连接 |
| HTTPS 健康检查失败 | 检查 DNS、80/443、安全组、Nginx 配置、证书和 certbot timer |
| Agent 容器无法启动 | `docker logs s5m-agent`；核对架构、镜像身份、目录权限、TUN 设备和配置 |
| Agent 注册页面无法访问 | 检查 Agent 容器端口映射、`WEB_PORT` 和防火墙来源规则 |
| 节点绑定但离线 | 检查主控 HTTPS 可达性、系统时间、Token、Agent 日志和心跳 |
| SmartDNS 端口映射无响应 | 当前 6053 只监听容器回环；`DNS_PORT` 必须保持 0，不能当作 LAN DNS 服务 |

## 8. 上线检查清单

- [ ] 主控与 Agent 使用同一仓库的兼容版本。
- [ ] 主控健康接口返回成功，HTTPS 证书有效且自动续期已启用。
- [ ] PostgreSQL 17 正常；本项目数据库、应用账号、维护账号和密钥均独立。
- [ ] 主控环境文件权限为 0600，备份不可被普通用户读取。
- [ ] Agent 镜像来源与架构正确，/data 已持久化。
- [ ] Agent 注册页面仅对受信任管理来源开放。
- [ ] 8088 未发布；7890 未意外暴露；DNS_PORT=0。
- [ ] TUN 配置与容器 NET_ADMIN、/dev/net/tun 权限一致。
- [ ] 节点绑定后心跳、配置下发和状态上报均正常。
- [ ] 已记录当前镜像版本、digest、备份位置及回滚步骤。

## 9. 相关文档

- [Agent 一键部署与变量说明](AGENT-DEPLOYMENT.md)
- [RouterOS 原生容器部署说明](ROUTEROS_NATIVE_AGENT_CN.md)
- [Agent API 契约](AGENT_API_CONTRACT.md)
- [PostgreSQL 维护与恢复实现](../server/internal/app/)
