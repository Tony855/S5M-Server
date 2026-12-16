# Agent 注册页面：多入口客服与帮助配置

注册页面支持多个客服和帮助入口。入口由 Agent 容器环境变量统一配置；没有配置、JSON 无效或所有入口均不可用时，页面自动隐藏整个帮助区域。

## 配置环境变量

设置 `S5M_SUPPORT_LINKS` 为 JSON 数组，例如：

```json
[
  {
    "id": "telegram-support",
    "type": "telegram",
    "title": "Telegram 客服",
    "description": "技术问题与设备注册咨询",
    "url": "https://t.me/your_support_username",
    "enabled": true
  },
  {
    "id": "whatsapp-support",
    "type": "whatsapp",
    "title": "WhatsApp 客服",
    "description": "人工客服",
    "url": "https://wa.me/85512345678",
    "enabled": false
  },
  {
    "id": "help-center",
    "type": "docs",
    "title": "使用帮助",
    "description": "安装教程和常见问题",
    "url": "https://docs.example.com/agent",
    "enabled": true
  }
]
```

### 字段说明

- `id`：唯一标识，只允许英文字母、数字、连字符和下划线，最多 40 字符。
- `type`：`telegram`、`whatsapp`、`website` 或 `docs`。
- `title`：入口名称，最多 32 字符。
- `description`：可选说明，最多 80 字符。
- `url`：目标链接，最长 2048 字符。
- `enabled`：是否显示该入口；必须为 `true` 才显示。

最多配置 12 个入口，按 JSON 数组顺序显示。重复 ID、无效链接和未启用的项目会被跳过；JSON 格式错误或总长度超过 32 KiB 时不显示任何入口。

## 链接安全规则

- Telegram：仅允许 HTTPS 的 `t.me` 或 `telegram.me`，且必须有路径。
- WhatsApp：仅允许 HTTPS 的 `wa.me` 或 `api.whatsapp.com`，且必须有路径。
- Website / Docs：允许 HTTPS 网站地址。
- 所有类型均拒绝 URL 用户凭据和非 HTTPS 协议。
- 服务端校验配置，页面再次校验协议和允许的主机；标题与说明通过 DOM `textContent` 创建，不作为 HTML 执行。
- 链接在新标签页打开并设置 `noopener noreferrer`。

## 部署

Docker Compose 支持直接从环境变量读取配置：

```bash
export S5M_SUPPORT_LINKS='[{"id":"telegram-main","type":"telegram","title":"Telegram 在线客服","url":"https://t.me/your_support","enabled":true}]'
cd s5m-agent
docker compose up -d --force-recreate
```

也可将单行 JSON 写入 `s5m-agent/.env`，或通过 `scripts/deploy-agent.sh` 的 `EXTRA_ENV_FILE` 传入。若使用额外 env 文件，建议仅 root 可读写（`0600`），且不要提交真实客服配置到公开仓库。修改配置后需要重建容器使环境变量生效。

## API

`GET /api/support-links` 返回 `{"links":[...]}`，响应使用 `Cache-Control: no-store`。未配置时返回空数组；接口只允许 GET。配置内容属于公开客服信息，不要放入 Bot Token、密码或其他凭据。
