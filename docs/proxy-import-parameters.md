# 代理节点导入参数模板手册

> 适用范围：S5M-Server 当前管理端代理导入器与 Mihomo 配置生成器。本文按代码中的实际解析行为整理，不等同于 Mihomo 上游全部协议能力。
>
> 当前管理端仅允许六种代理类型：`socks5`、`http`、`ss`（Shadowsocks）、`vmess`、`vless`、`trojan`。其他 Mihomo 支持的协议不会因此自动成为 S5M-Server 可管理协议。

## 1. 导入方式与通用规则

- 文本导入：每行一个 URI；空行和以 `//` 开头的行会被忽略。
- 节点名称：URI 末尾使用 `#名称`，建议对空格、中文及特殊字符进行 URL 百分号编码，例如 `#Hong%20Kong`。
- 地址和端口：必须能解析出服务器主机名/IP 和 1–65535 的端口。
- 协议名按小写规范化。兼容别名：`socks`、`socks5h` 会归一为 `socks5`；`https` 会归一为 `http`。
- URI 导入默认建立启用状态、`rule` 模式的代理记录，来源网段初始值为 `0.0.0.0/0`；是否分发仍取决于后续节点设备关联和配置策略。
- 导入成功不代表节点连通性已验证。导入后仍应检查生成的 Mihomo 配置和实际连接。

## 2. 六种协议 URI 模板

### 2.1 SOCKS5

模板：

```text
socks5://用户名:密码@服务器地址:端口#节点名称
```

示例：

```text
socks5://user:pass@proxy.example.com:1080#SOCKS5-01
```

| URI 部分 | 解析结果 |
|---|---|
| 用户名 | `username` |
| 密码 | `password` |
| 主机、端口 | `server`、`port` |
| `socks5` / `socks5h` / `socks` | 管理类型 `socks5` |
| UDP | 导入器默认设置 `udp: true` |

无认证节点可使用 `socks5://服务器地址:端口#节点名称`。

### 2.2 HTTP / HTTPS

模板：

```text
http://用户名:密码@服务器地址:端口#节点名称
```

示例：

```text
http://user:pass@proxy.example.com:8080#HTTP-01
```

| URI 部分 | 解析结果 |
|---|---|
| 用户名 | `username` |
| 密码 | `password` |
| 主机、端口 | `server`、`port` |
| `http` / `https` | 管理类型统一为 `http` |

当前解析器将 `https://` 作为 `http` 类型别名；不要据此假定导入器会自动推断 TLS。若上游要求特定 TLS 参数，应在导入后核对生成配置。

### 2.3 Shadowsocks（SS / SIP002）

推荐 SIP002 模板：

```text
ss://BASE64(method:password)@服务器地址:端口/?plugin=插件参数#节点名称
```

不使用插件：

```text
ss://YWVzLTI1Ni1nY206dGVzdC1wYXNzd29yZA==@ss.example.com:8388#SS-01
```

其中示例认证内容解码为 `aes-256-gcm:test-password`。

带 v2ray-plugin：

```text
ss://YWVzLTI1Ni1nY206dGVzdC1wYXNzd29yZA==@ss.example.com:8388/?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Bhost%3Dcdn.example.com%3Bpath%3D%2Fss%3Btls#SS-WS
```

插件查询值需要进行 URL 编码。当前明确解析的插件和参数：

| 插件 | 支持参数 | 说明 |
|---|---|---|
| `v2ray-plugin` | `mode`、`host`、`path`、`tls`、`mux`、`skip-cert-verify` | 未填写 mode 时默认为 `websocket`；三个布尔项可写成标记或 `key=true/false` |
| `obfs-local`、`simple-obfs`、`obfs` | `obfs=http` 或 `obfs=tls`、`obfs-host`（或 `host`） | 输出插件名规范化为 `obfs` |

注意：
- 加密方法和密码必须同时提供，格式为 `method:password`。
- 插件参数不在白名单内时会报错，不会静默丢弃。
- 不支持的 SS 插件类型会被拒绝；不要将任意第三方插件参数直接套用到此模板。
- 解析器同时兼容将完整 `method:password@host:port` 内容整体 Base64 编码的旧式 SS URI。

### 2.4 VMess

VMess 使用 Base64 编码的 JSON，不是普通用户名密码 URI。

模板（先构造 JSON，再对整个 JSON 做标准或 URL-safe Base64 编码）：

```json
{
  "v": "2",
  "ps": "VMess-WS-TLS",
  "add": "vmess.example.com",
  "port": "443",
  "id": "11111111-2222-4333-8444-555555555555",
  "aid": "0",
  "scy": "auto",
  "net": "ws",
  "type": "none",
  "host": "cdn.example.com",
  "path": "/vmess",
  "tls": "tls",
  "sni": "cdn.example.com",
  "alpn": "h2,http/1.1",
  "fp": "chrome"
}
```

编码后的导入行：

```text
vmess://BASE64(JSON)#VMess-WS-TLS
```

字段映射：

| VMess JSON 字段 | 生成参数 / 说明 |
|---|---|
| `add`、`port` | 服务器地址、端口 |
| `ps` | 未提供 URI 片段名称时作为节点名称 |
| `id` | `uuid` |
| `scy` | `cipher`；缺省为 `auto` |
| `aid` | `alterId` |
| `net` | `network` |
| `tls` | 非空且不是 `none` 时启用 `tls: true` |
| `sni` | `servername` |
| `fp` | `client-fingerprint` |
| `alpn` | 以逗号拆分为 ALPN 列表 |
| `host`、`path` + `net=ws` | `ws-opts.headers.Host`、`ws-opts.path` |
| `host`、`path` + `net=tcp,type=http` | `http-opts` 的 Host、path |
| `path` + `net=grpc` | `grpc-opts.grpc-service-name` |

解析器会将未列入专门映射的 VMess JSON 字段保留到 Extra 中；但是否为 Mihomo 可识别参数，仍须以对应 Mihomo 版本的配置规范为准。建议使用上表列出的字段，不要依赖任意私有字段。

### 2.5 VLESS

基础模板：

```text
vless://UUID@服务器地址:端口?encryption=none&type=tcp#节点名称
```

Reality TCP 模板：

```text
vless://UUID@服务器地址:443?encryption=none&security=reality&sni=伪装域名&fp=chrome&pbk=REALITY_PUBLIC_KEY&sid=SHORT_ID&type=tcp#VLESS-Reality
```

TLS WebSocket 模板：

```text
vless://UUID@服务器地址:443?encryption=none&security=tls&sni=cdn.example.com&fp=chrome&type=ws&host=cdn.example.com&path=%2Fvless#VLESS-WS
```

| 查询参数 | 解析结果 |
|---|---|
| URI 用户信息中的 UUID | `uuid` |
| `encryption` | `encryption` |
| `security=tls`、`security=reality` 或 `tls=true` | `tls: true` |
| `sni`（优先）或 `peer` | `servername` |
| `fp` | `client-fingerprint` |
| `flow` | `flow` |
| `pbk`、`sid` 且 `security=reality` | `reality-opts.public-key`、`reality-opts.short-id` |
| `type=ws` + `host`、`path` | `ws-opts` |
| `type=grpc` + `serviceName` | `grpc-opts.grpc-service-name` |

Reality 建议使用 `type=tcp` 的模板，并确认服务端实际要求的 flow、public key 和 short ID。不要把不匹配的传输层参数拼在一起。

### 2.6 Trojan

TLS 模板：

```text
trojan://密码@服务器地址:443?security=tls&sni=证书域名#Trojan-TLS
```

gRPC 模板：

```text
trojan://密码@服务器地址:443?security=tls&sni=证书域名&type=grpc&serviceName=grpc-edge#Trojan-gRPC
```

| URI 部分 / 查询参数 | 解析结果 |
|---|---|
| URI 用户信息中的密码部分（用户名位置） | `password` |
| `security=tls` 或 `tls=true` | `tls: true` |
| `sni`（或 `peer`） | `servername` |
| `fp` | `client-fingerprint` |
| `type=ws` + `host`、`path` | `network`、`ws-opts` |
| `type=grpc` + `serviceName` | `network`、`grpc-opts.grpc-service-name` |

## 3. JSON 批量导入模板

导入器支持以 JSON 对象形式提交批量节点，基本结构如下：

```json
{
  "protocol": "socks5",
  "authentication": {
    "enabled": false,
    "username": "",
    "password": ""
  },
  "servers": [
    {
      "server": "proxy.example.com",
      "port": 1080,
      "name": "SOCKS5-JSON",
      "username": "user",
      "password": "pass",
      "udp": true
    }
  ]
}
```

当前 JSON 解析结构识别的字段：

- 顶层：`protocol`、`authentication.enabled`、`authentication.username`、`authentication.password`、`servers`。
- 每个 server：`server`（或备用 `address`）、`port`、`username`、`password`、`udp`、`name`（或备用 `remarks`）、`vmess_link`、`uuid`、`id`、`alterId`、`cipher`、`security`、`network`、`tls`、`servername`、`sni`、`host`、`path`。

JSON 注意事项：
- `protocol` 应明确填写六种管理协议之一。旧版 v2rayN 风格数据在顶层缺少 protocol 时，仅在检测到 UUID/ID 且同时存在 network 或正数 alterId 的情况下尝试推断为 VMess。
- `vmess_link` 可提供完整 VMess URI；该路径会复用 VMess URI 解析器，以保留 URI 中支持的传输、TLS、SNI 等字段。
- JSON 的 `authentication` 仅在单个节点没有填写 username 和 password 时作为认证回退值。
- 当前通用 JSON server 结构不是六种协议的完整通用配置规范。VMess 的字段映射较完整；其他协议请优先使用各自 URI 模板，避免误以为所有 JSON 字段都能映射为协议参数。
- `udp` 字段会按当前 JSON 解析逻辑写入节点 Extra；VMess URI 的默认 UDP 行为与 JSON 的显式 UDP 字段处理不同。

## 4. 当前不会作为受支持导入功能的协议

以下类型即使 Mihomo 或出口识别代码能够识别，也不在 S5M-Server 当前管理端六种协议白名单内：

`shadowsocksr`、`snell`、`ssh`、`anytls`、`hysteria`、`hysteria2`、`tuic`、`wireguard` 等。

导入这些类型时，可能在 URI 解析阶段失败，也可能在管理端类型校验阶段被拒绝；不能把“解析器读到了 URI”当成“节点可保存和生成配置”。

## 5. 导入后检查清单

1. 确认协议类型归一化为六种管理类型之一。
2. 确认服务器地址、端口、认证信息无误。
3. 对 VLESS Reality 检查 `tls`、`servername`、`reality-opts`、`flow`。
4. 对 WS / gRPC 检查 `ws-opts` 或 `grpc-opts` 的 Host、Path、service name。
5. 对 SS 插件检查 `plugin` 与 `plugin-opts`，特别是 URL 编码后的分号和等号。
6. 确认节点已关联到正确的节点设备；未关联的节点不会进入该设备的生成配置。
7. 检查最终生成的 Mihomo YAML，并在目标设备上验证连接。

## 6. 安全与兼容性提示

- 分享 URI 或 JSON 前请删除真实密码、UUID、密钥和 Reality public key 等凭据；本文示例全部使用占位或测试值。
- 参数名大小写、URL 编码和 Base64 编码会影响解析结果。
- 解析器只映射代码明确列出的 URI 查询参数；未列出的查询项不会自动成为 Mihomo 配置项。
- 本手册记录的是当前 S5M-Server 实现。若未来解析器行为变化，应同步更新本手册和对应回归测试。
