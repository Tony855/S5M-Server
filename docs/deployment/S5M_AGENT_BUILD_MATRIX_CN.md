# S5M Agent 通用 Linux 镜像构建矩阵

RouterOS、OpenWrt、爱快 iKuai 共用相同的通用 Linux Agent 镜像，不再构建或发布平台专用容器镜像。镜像只保留两个功能变体：

| 镜像变体 | 构建定义 | 组件 | 适用平台 |
|---|---|---|---|
| 无 SmartDNS | `s5m-agent/Dockerfile` | S5M Agent + Mihomo | RouterOS / OpenWrt / 爱快 / 标准 Linux Docker |
| 带 SmartDNS | `s5m-agent/Dockerfile.smartdns` | S5M Agent + Mihomo + SmartDNS | RouterOS / OpenWrt / 爱快 / 标准 Linux Docker |

两个变体均构建 AMD64 与 ARM64 多架构镜像，并共用相同的 Agent 运行时、注册协议、配置事务和 TUN 能力检测逻辑。SmartDNS 是可选组件，不代表不同平台。

## TUN 与平台能力

- 主控端 TUN 开关保留，仍由主控生成并下发节点配置。
- 镜像首次启动默认关闭 TUN，避免在容器尚未绑定或平台未映射 TUN 设备时启动失败。
- Agent 在容器内部检查 `/dev/net/tun` 和有效的 `CAP_NET_ADMIN`。
- 容器具备 TUN 能力时，按主控开关执行；不具备时，只在运行配置副本中关闭 TUN，不修改主控原始配置及其 SHA-256。
- RouterOS/OpenWrt/iKuai 的容器配置负责提供所需设备、权限和持久化挂载；Agent 不在宿主机上创建路由、修改防火墙或管理 veth。
- 没有 TUN 能力时，Agent 仍可注册和同步配置，但不能据此宣称透明代理已可用。透明代理必须由平台提供并验证可用的数据转发路径。

## 构建与验证

1. CI 分别构建无 SmartDNS 与带 SmartDNS 两个变体的 AMD64 / ARM64 镜像。
2. 两个变体分别验证镜像内容、空数据卷注册状态、健康检查和 DNS 行为。
3. 带 SmartDNS 变体额外验证 SmartDNS 服务监督、Mihomo → SmartDNS 依赖和 DNS 出口隔离。
4. 不再构建 RouterOS 专用 Dockerfile 或 RouterOS 专用镜像归档。
5. CI/QEMU 通过不等于真实 RouterOS、OpenWrt 或爱快设备已完成现场网络验收。

## 使用原则

- 需要 SmartDNS 时使用 `ghcr.io/tony855/s5m-agent-smartdns`。
- 不需要 SmartDNS 时使用 `ghcr.io/tony855/s5m-agent-no-smartdns`。
- 同一镜像标签可用于所有支持的容器平台；按设备 CPU 架构选择 AMD64 或 ARM64。
- 保留 `/data` 持久化目录。重建容器时不得误删 Agent 身份、绑定凭据和配置数据。
- TUN 权限按平台实际能力提供；不要为了让容器启动而盲目扩大宿主机权限。
