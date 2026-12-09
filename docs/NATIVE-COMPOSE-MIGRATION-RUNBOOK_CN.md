# S5M-Server Native / Docker Compose 部署模式迁移手册

> 状态：**人工受控迁移方案；尚无自动迁移工具。** 当前 Native 与 Compose 安装器会拒绝直接切换部署模式。本手册用于审计、备份规划和隔离环境演练，不能作为生产一键迁移脚本。

## 1. 不可违反的安全边界

- Native 和 Compose 是两种互斥的主控部署形态；同一主控实例只能由其中一种方式管理。
- /etc/s5m-server/deployment-mode 是持久化防护标记。native 与 docker 标记必须与实际服务、数据目录和运行方式一致。
- **禁止**手工编辑/删除部署标记、绕过安装器检查、直接重跑另一模式安装器来切换。
- **禁止**执行 docker compose down -v、docker volume rm、rm -rf /var/lib/postgresql 或清理 /var/backups/s5m-server。
- 不要把 Agent 的 /opt/s5m-agent/data、Agent Docker 卷或 Mihomo/SmartDNS 数据复制到主控 PostgreSQL。
- 不得把 config.env、.env、runtime.env、数据库 URL、JWT/Agent API 密钥、证书私钥放进工单、CI 日志、聊天记录或公开备份目录。
- PostgreSQL 数据迁移不等于应用版本回滚。当前策略是数据库迁移向前兼容；不要假设恢复旧二进制就能安全逆转 schema 变更。
- 主控默认只监听回环地址；既有 Nginx/TLS 和 127.0.0.1:18086 入口约束必须保留。不要把应用端口暴露到公网。

## 2. 迁移前只读盘点

先确认当前真实部署形态，不要先停止服务或修改标记。

仓库提供只读预检脚本：`sudo bash scripts/s5m-migration-preflight.sh --source native` 或 `--source docker`。Native 模式会检查 systemd、PostgreSQL 集群、应用数据库和必需角色以及 127.0.0.1:18086 监听；Compose 模式要求 PostgreSQL 与 S5M Server 容器均处于 running/healthy。脚本不会输出配置内容或密钥值，不会停止服务、拉取镜像或修改数据。预检通过仅表示基础盘点可继续，不代表允许切换部署模式。

### Native 主控

```bash
sudo cat /etc/s5m-server/deployment-mode
sudo systemctl is-active s5m-server postgresql
sudo systemctl is-enabled s5m-server
sudo ss -ltnp | grep -E '127\.0\.0\.1:18086|:5432'
sudo stat -c '%U:%G %a %n' /etc/s5m-server/config.env /etc/s5m-server/runtime.env
sudo find /var/backups/s5m-server -maxdepth 3 -type f -printf '%M %u:%g %p\n'
sudo pg_lsclusters
```

### Compose 主控

在 Compose 项目目录执行只读检查：

```bash
sudo docker compose -p s5m-agent-smartdns ps
sudo docker compose -p s5m-agent-smartdns config --services
sudo docker compose -p s5m-agent-smartdns config --volumes
sudo docker volume ls --filter label=com.docker.compose.project=s5m-agent-smartdns
sudo docker inspect $(sudo docker compose -p s5m-agent-smartdns ps -q postgres)
```

Compose config 和 docker inspect 输出可能包含敏感环境变量；仅在受控终端查看，不要粘贴到外部日志。若项目名称或服务名不同，必须先从实际 Compose 文件确认，不能猜测卷名。

记录部署标记、源码版本、镜像 tag 与 digest、容器 ID、Compose 项目名、数据库版本/库名/角色、数据库卷实际挂载点、配置文件路径与权限、域名/TLS、Nginx 入口和当前健康状态。任何项目无法确认时停止迁移。

## 3. 迁移前备份与验收门槛

必须在隔离环境先完成一次完整演练，并由维护人员确认：

1. 维护窗口、回退负责人和业务停写时间已经确定。
2. PostgreSQL 使用 pg_dump -Fc 生成 custom-format 备份；记录数据库版本、扩展、角色、数据库名和备份时间。
3. 对全局角色另行导出并安全保管；不要把密码或连接串写入命令行历史/CI 日志。
4. 备份主控 config.env / Compose .env、systemd unit 或 Compose 文件、Nginx/TLS 配置、证书私钥及必要部署元数据；权限保持 root-only。
5. 对数据库备份执行 pg_restore --list，确认归档可读；在隔离 PostgreSQL 17 实例实际恢复，再运行应用健康检查与业务读写验收。
6. 文件级拷贝 PostgreSQL 数据目录必须在数据库干净停止或使用一致性快照后执行。
7. 记录原部署镜像 digest/二进制、unit/Compose 配置、密钥、数据库备份和入口配置。仅有数据库 dump 或仅有应用镜像都不构成完整回滚点。

若备份缺失、权限不正确、恢复演练失败、数据库版本/扩展不兼容或目标目录存在不明数据，**不进入切换阶段**。

## 4. Compose → Native：受控迁移顺序

当前没有自动迁移命令。下面是未来迁移工具应实现的阶段边界；生产操作必须经过独立变更审批和隔离演练。

1. 盘点 Compose 项目和卷，确认 PostgreSQL 服务、实际数据卷、数据库名/角色、镜像 digest 与环境文件。
2. 做一致性数据库备份和配置/密钥备份，并完成隔离恢复演练。
3. 准备独立 Native 目标环境和 PostgreSQL 17；**不要**让 Native 安装器在仍有 docker 模式标记或旧 Compose 卷时创建空白实例。现有安装器应继续拒绝这种操作。
4. 在目标 PostgreSQL 中恢复全局角色和数据库，核对所有权、扩展、迁移版本、行数/关键业务数据与应用连接权限。
5. 将 Compose 环境配置映射到 Native config.env，保留现有 JWT、Agent API、数据库和管理员密钥；runtime.env 必须由受支持的安装器/helper 生成。禁止用模板覆盖生产密钥。
6. 先在隔离环境验证 Native 服务、前端资源、API、数据库读写、Agent 心跳和配置下发；核对 127.0.0.1:18086 与反向代理/TLS。
7. 生产切换时先进入维护/停写窗口，确认最终增量数据已同步，再启动 Native 并完成健康验收。**部署标记的变更只能由未来经过审计的迁移工具原子完成**；当前不得手工改标记或绕过安装器。
8. 保留旧 Compose 容器、卷和配置作为回退点，直至业务验收和约定观察期结束；期间不删除卷、不执行 down -v。

## 5. Native → Compose：受控迁移顺序

1. 盘点 Native systemd unit、config.env、runtime.env、PostgreSQL 17 cluster、数据库角色、备份和 Nginx/TLS。
2. 生成并验证 PostgreSQL custom-format 备份及角色导出；在隔离 Compose PostgreSQL 17 实例实际恢复。
3. 确认 Compose 持久化卷为空且路径明确；不要将现有数据卷挂载到错误的 PostgreSQL 主版本。
4. 映射 Native 配置到 Compose 环境文件，保持所有现有密钥与数据库身份一致；文件权限必须限制为 root/授权服务用户。
5. 在隔离环境验证 Compose 容器健康、数据库读写、UI/API、Agent 通信和 HTTPS 入口。
6. 生产切换必须先停写并完成最终备份/同步，再由经过审计的迁移工具协调停止 Native、启动 Compose、验收和原子更新部署标记。**当前安装器不会自动完成该切换；不要先运行 install-server.sh --mode docker。**
7. 保留原生二进制、unit、配置、数据库备份和原生数据目录，直到观察期结束；禁止在验收前删除 PostgreSQL cluster 或旧备份。

## 6. 回滚原则

- 回滚目标必须是迁移前记录的完整部署快照：应用版本、数据库版本/数据、角色、配置密钥、服务定义、入口配置必须成套匹配。
- 如果目标端已接受新写入，不能仅切回旧服务；必须先决定并验证数据反向同步/恢复策略，避免丢失写入。
- 数据库 schema 已发生不兼容变化时，禁止直接恢复旧二进制并接入新 schema。
- 回滚时保持旧环境和备份不动，先在隔离环境验证恢复方案，再执行生产切换。
- 任何迁移失败都应保持 fail-closed：不自动删除卷、不清空数据库、不伪造部署标记、不启动两个主控实例同时写同一业务数据。

## 7. 当前支持状态

| 项目 | 当前状态 |
|---|---|
| Native 首次安装、升级和二进制/unit 回滚 | 已有安装器逻辑、Debian 13 首装 E2E 和真实 systemd 升级回滚 E2E；CI 已覆盖 |
| Native/Compose 直接互斥保护 | 已有标记和冲突检测；CI 覆盖 |
| 备份文件与权限验证 | 已有只读归档/快照验证器，拒绝符号链接并检查 root-only 权限 |
| PostgreSQL 17 备份采集 | 已有 root-only `scripts/s5m-migration-postgres-capture.sh`：生成 custom-format 归档、全局角色导出和脱敏清单；拒绝不安全 PGPASSFILE/输出路径 |
| PostgreSQL 17 角色与 custom-format 恢复 | 已有 root-only 恢复执行器；角色导入、custom-format `pg_restore --create`、数据库 owner/连接验收通过真实 PostgreSQL 17 隔离 E2E；失败保留诊断日志且不自动删除数据库/角色 |
| Native ↔ Compose 双向配置映射 | 已有 `scripts/s5m-migration-config-map.py` 与 `scripts/s5m-migration-compose-config-map.py`：双向使用共享白名单创建新文件，拒绝覆盖、未知键和不安全密钥；不读取 runtime.env |
| S5M Server 应用连接恢复后的数据库 | 已有真实 Server + PostgreSQL 17 恢复后启动与健康检查 E2E；CI 已通过 |
| 迁移事务状态账本 | 已有 root-only 状态机、单活动事务锁、原子状态文件更新、并发初始化/锁符号链接/损坏状态及非法跳转回归测试；仅记录迁移阶段，不执行实际切换 |
| Native/Compose 目标运行态验收 | 已有只读 `scripts/s5m-migration-target-validate.sh`；验证 PostgreSQL、Server 运行态和 API 健康，固定回环端口 18086；不执行切换 |\n| Native ↔ Compose 自动迁移协调器 | **未实现**；当前备份和配置 helper 是独立准备步骤，不得串联成生产自动切换 |
| 自动同步增量数据、停写屏障、原子切换标记 | **未实现** |
| 接受目标端写入后的反向同步与数据安全回滚 | **未实现**；必须进入人工恢复流程，不得直接切回旧端 |
| 生产自动切换/自动回滚 | **不支持** |

在自动迁移工具及端到端迁移验收完成前，正确行为是拒绝跨模式安装，而不是“尽力启动”一个空数据库实例。
