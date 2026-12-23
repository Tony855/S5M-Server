# S5M DNS 架构：Mihomo 内置 DNS（单运行时）

> 当前实现基线：2026-12-23。本文描述当前 Mihomo-only 架构；旧 SmartDNS 方案仅作为升级迁移背景，不再是可选运行模式。

## 1. 唯一 DNS 运行时

S5M Agent 只运行 Mihomo。DNS 解析由 Mihomo 内置 DNS 负责，包括客户端 DNS 接入、缓存、DNS 规则与 A/AAAA 解析；通过主控下发的 DoH/DoT 上游执行加密解析；DNS 上游连接按受管代理规则经授权代理节点和代理出口发送。

Agent 不安装、不启动、不探测、不管理独立 DNS daemon；不发布独立 DNS sidecar 端口；不提供 per-client DNS ingress 控制器。

## 2. 数据路径

```text
LAN / client DNS
    -> Agent Mihomo DNS listener
    -> Mihomo DNS cache and policy
    -> configured DoH / DoT upstream
    -> Mihomo proxy rules
    -> authorized proxy node and egress
```

Mihomo 负责 DNS 请求接入、缓存和上游连接。主控只管理 DNS 上游参数及策略，不运行 DNS 数据面，也不直接访问 Agent Mihomo API。

### Bootstrap

Bootstrap 是启动控制面连接所需的独立引导路径，不能依赖尚未接收主控配置的 Mihomo DNS 上游，也不能形成代理自举循环。Bootstrap 只允许使用明确配置的字面 IP 加密 resolver 或受控的系统引导路径；它不是普通客户端 DNS 的备用直连出口。

## 3. DNS 上游与出口约束

1. 主控维护并下发 Mihomo 原生 DoH/DoT 上游配置。
2. Mihomo DNS 上游必须使用受管代理规则；不得通过 DIRECT 或普通业务规则意外绕过代理。
3. 不允许把失效的本地 loopback DNS 监听地址当作有效上游。
4. 配置缺失、代理组为空、代理节点不可用、DNS 探测失败或策略校验失败时，不得回退为未授权直连。
5. IPv4/IPv6、UDP/TCP、DoH/DoT 的可用性分别验证；某一地址族失败不得被另一地址族的成功掩盖。

## 4. 配置事务与恢复

Agent 配置使用单一 Mihomo 事务，不因 DNS 配置简化而降低事务安全性：

- Generation 标识每次受管配置；
- 不可变配置快照及 SHA-256 摘要绑定请求；
- LKG（Last Known Good）保存最近一次已验证配置；
- Apply 成功后等待主控 ACK，再确认 Activated receipt；
- 配置写入、Mihomo reload、DNS 实际探测和控制面回执按事务顺序执行；
- 任一阶段失败，恢复旧快照并重新加载 Mihomo；
- 崩溃恢复读取旧事务日志，但只恢复 Mihomo 配置，不启动旧 DNS daemon。

旧版本事务记录中的 DNS 摘要字段只用于兼容读取，不再参与新事务身份或激活判断。

## 5. 旧版本升级迁移

升级迁移只处理历史残留，不构成第二套运行时：

- 从旧 Mihomo YAML 中清理 127.0.0.1:6053/6054 等失效本地 resolver 引用；
- 清理旧 DNS 进程规则及专属代理组引用；
- 在覆盖配置前安全创建原文件备份；拒绝符号链接、特殊文件、歧义 YAML 和不安全备份；
- 旧镜像标签自动映射到统一的 ghcr.io/tony855/s5m-agent:<tag>；
- 旧部署配置中的 per-client DNS ingress 开关若仍为启用状态，安装器会明确拒绝继续部署，要求移除已退役选项；
- 不删除用户数据，不在升级时执行无关的主机防火墙或 Docker 网络清理。

## 6. 业务模式

S5M 的 global、rule、split、return、game 是设备业务路由模式。它们不创建独立 DNS 进程或 DNS 专属代理资源。DNS 上游出口策略始终由 Mihomo DNS 规则单独约束，不得因为业务模式含有 DIRECT 路由而泄漏。

## 7. 验证要求

| 验证项 | 通过条件 |
|---|---|
| DNS 生成配置 | 仅包含 Mihomo 内置 DNS 与受管 DoH/DoT 上游 |
| 旧配置升级 | 6053/6054 和旧 DNS 进程路由被清理，原配置有安全备份 |
| DNS 出口 | DoH/DoT 连接经授权代理节点和出口 |
| 代理故障 | 不得静默回退到 DIRECT |
| A/AAAA | IPv4、IPv6 分开验证，分别报告结果 |
| 事务失败 | 恢复 LKG、重载 Mihomo，保持 fail-closed |
| 崩溃恢复 | 可读取旧事务日志，但不恢复旧 DNS daemon |
| 镜像 | AMD64、ARM64、RouterOS 产物均为统一 Agent 镜像 |

CI 通过状态以 PR 最新 HEAD 的 Actions 结果为准；旧提交的历史成功不能替代最新提交验证。物理 LAN、真实路由器和生产验收未执行时，不得宣称已通过现场验收。
