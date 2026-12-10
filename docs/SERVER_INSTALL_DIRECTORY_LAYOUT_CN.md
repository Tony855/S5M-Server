# S5M-Server 安装目录布局规范

本规范适用于 `Tony855/S5M-Server` 的主控服务，不适用于 Agent 节点。Native 是默认部署方式；Docker Compose 是独立可选模式。

## Native 目录

| 类别 | 路径 | 内容 / 权限 |
|---|---|---|
| 源码 | `/usr/local/src/S5M-Server` | Git checkout、构建脚本和文档；不作为运行目录 |
| 程序 | `/opt/S5M-Server/bin/S5M-Server` | root:root、0755；只放主控可执行文件 |
| 配置 | `/etc/s5m-server/config.env` | root:root、0600；管理员/JWT/数据库原始密钥 |
| systemd 环境 | `/etc/s5m-server/runtime.env` | root:root、0600；每次安装/升级均从 config.env 校验并原子重建，包含运行时变量和数据库 DSN |
| 部署标记 | `/etc/s5m-server/deployment-mode` | root 管理；native/docker 模式互斥 |
| 运行状态 | `/var/lib/s5m-server` | s5m-server 用户可写；仅应用运行状态 |
| 数据库备份 | `/var/backups/s5m-server/database` | s5m-server 用户可写；PostgreSQL custom-format 备份 |
| 回滚备份 | `/var/backups/s5m-server/releases` | root-only；旧二进制和旧 systemd unit |
| PostgreSQL 数据 | `/var/lib/postgresql/17/main` | PostgreSQL 自己管理，不能放入 Server 目录 |
| PostgreSQL 日志 | `/var/log/postgresql` | PostgreSQL 自己管理 |
| Server 日志 | systemd journal | 使用 `journalctl -u s5m-server`；不重复写应用日志文件 |

## Docker Compose 目录与数据

- Compose 配置仍由源码中的 `server/docker-compose.yml` 管理。
- 敏感配置统一放在宿主机 `/etc/s5m-server/config.env`，不放在源码目录。
- PostgreSQL 和 Server 持久化仍由 Compose named volumes 管理；Server 容器内备份路径为 `/data/backups`。
- Docker 模式不会创建或接管 Native 的程序目录、状态目录或 PostgreSQL 主机数据目录。
- Native 与 Docker 模式仍通过 `/etc/s5m-server/deployment-mode` 互斥，切换必须执行单独迁移。

## 迁移与兼容

- 如果旧源码 checkout 本身位于 `/opt/S5M-Server`，必须先将源码目录迁移到 `/usr/local/src/S5M-Server`；安装器会检测并拒绝源码目录与运行目录重叠。
- 首次安装会自动生成 JWT、Agent 配置 API 和三个互不相同的 PostgreSQL 随机密钥，并以 0600 权限持久保存；不会在升级时轮换已有密钥。每次原生安装/升级会重新校验 config.env，并通过同目录临时文件 + fsync + 原子替换同步 runtime.env；无效配置不会覆盖旧 runtime.env。安装失败或健康检查失败时，安装器恢复升级前的 runtime.env，并与旧二进制/unit 一起回滚。为避免仅更新 DSN 却未同步 PostgreSQL 角色造成服务中断，已有实例的数据库密码不可直接修改 config.env；检测到数据库凭据变化时安装器会拒绝覆盖 runtime.env，必须先执行单独的 PostgreSQL 密码轮换流程。初始管理员账号为 `admin`；安装器为每次首次安装生成独立的 64 位十六进制随机密码，保存在权限为 0600 的 `/etc/s5m-server/config.env`，可通过 `sudo grep '^S5M_ADMIN_PASSWORD=' /etc/s5m-server/config.env` 查看。首次登录必须修改密码，修改前管理 API 不开放。旧版本曾公开固定初始密码；仍在使用该密码的既有实例应立即在管理界面修改。升级过程保留已有管理员凭据，不擅自轮换。
- 若发现旧版 `/etc/s5m-server/server.env`，安装器会解析旧 systemd 环境文件，提取现有管理员/JWT/数据库凭据，转换为新的 `config.env`；原文件保留，且不生成新的数据库密码覆盖旧库。
- 首次安装若发现旧版 `server/.env`，安装器只复制到 `/etc/s5m-server/config.env`，保留原文件，不打印密钥。
- 若发现旧版二进制 `/usr/local/libexec/s5m-server/S5M-Server`，安装器将其复制到新的 `/opt/S5M-Server/bin/S5M-Server`，保留旧文件。
- 旧版 systemd unit 会在升级前备份到 `/var/backups/s5m-server/releases/<UTC时间戳>/`。
- PostgreSQL 数据目录、数据库名、数据库角色和 schema 不因目录调整而改名或迁移。
- 安装器不得删除旧目录、数据库、Docker volumes 或用户数据；不得用空白新实例覆盖已有部署。

## 安全约束

1. `/etc/s5m-server` 不允许符号链接，密钥文件权限必须为 0600。
2. `/opt/S5M-Server` 由 root 管理，Server 运行用户不可修改程序。
3. `/var/lib/s5m-server` 与 `/var/backups/s5m-server/database` 只允许服务账号写入。
4. `/var/backups/s5m-server/releases` 仅 root 可访问。
5. Server 只运行主控 API/UI；不在主控机安装 Agent 镜像、SmartDNS、Mihomo 或 Docker（Native 模式）。
6. Server 日志统一由 journald 收集，不再额外创建重复的应用日志文件。
