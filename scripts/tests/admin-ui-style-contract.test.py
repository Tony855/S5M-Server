#!/usr/bin/env python3
"""Static contract tests for the S5M admin UI stylesheet baseline."""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
CSS_PATH = ROOT / "server/web/app.css"
HTML_PATH = ROOT / "server/web/index.html"
APP_JS_PATH = ROOT / "server/web/app.js"

css = CSS_PATH.read_text(encoding="utf-8")
html = HTML_PATH.read_text(encoding="utf-8")
app_js = APP_JS_PATH.read_text(encoding="utf-8")

# Theme tokens must have one authoritative declaration, not late overrides.
assert len(re.findall(r"(?m)^\s*:root\s*\{", css)) == 1, "expected exactly one :root theme block"
for token in (
    "--brand:", "--brand-strong:", "--brand-soft:", "--bg:", "--surface:",
    "--surface-muted:", "--text:", "--sub:", "--border:", "--success:",
    "--danger:", "--warning:", "--shadow:", "--radius:",
):
    assert token in css, f"missing design token: {token}"

# Keyboard focus and reduced-motion preferences are global contracts.
assert ":focus-visible" in css, "keyboard focus indicator is missing"
assert "@media (prefers-reduced-motion: reduce)" in css, "reduced-motion support is missing"

# Verify the served HTML still loads the stylesheet and application bundle.
assert re.search(r'<link\s+rel="stylesheet"\s+href="/app\.css"', html)
assert re.search(r'<script[^>]+src="/app\.js"', html), "admin app bundle reference is missing"

# Catch accidental unbalanced CSS blocks after stylesheet edits.
without_comments = re.sub(r"/\*[\s\S]*?\*/", "", css)
depth = 0
for offset, char in enumerate(without_comments):
    if char == "{":
        depth += 1
    elif char == "}":
        depth -= 1
        assert depth >= 0, f"unexpected closing brace near character {offset}"
assert depth == 0, "unclosed CSS block"

# Application-shell accessibility and truthful connection-state presentation.
assert 'aria-label="后台主导航"' in html, "primary navigation needs an accessible label"
assert 'aria-label="后台内容区域"' in html, "main content needs an accessible label"
assert 'aria-live="polite"' in html, "realtime connection state should be announced politely"
assert re.search(r"\.topbar-dot\s*\{[^}]*background:\s*#98a2b3", css), "disconnected/unknown status must be neutral"
assert re.search(r"\.topbar-dot\.realtime-online\s*\{[^}]*background:\s*#16a34a", css), "connected state must be explicitly green"
assert re.search(r"\.aside\s*\{[^}]*border-right:\s*0", css), "mobile sidebar must remove the desktop divider"
assert ".aside .el-menu" in css and "overflow-x:auto" in css, "mobile navigation must remain horizontally scrollable"

# Dashboard metric sections keep node health separate from traffic telemetry.
assert 'aria-labelledby="dashboard-node-metrics-title"' in html, "node metric section is missing"
assert 'aria-labelledby="dashboard-traffic-metrics-title"' in html, "traffic metric section is missing"
assert 'dashboard-node-metrics' in html and 'dashboard-traffic-metrics' in html, "dashboard metric groups are missing"
assert re.search(r"\.dashboard-metric-grid\s*\{[^}]*grid-template-columns:\s*repeat\(3,\s*minmax\(0,1fr\)\)", css), "dashboard desktop metric grid is missing"
assert re.search(r"@media\s*\(max-width:\s*380px\)[^{]*\{[^}]*\.dashboard-metric-grid\s*\{[^}]*grid-template-columns:\s*minmax\(0,1fr\)", css), "dashboard narrow mobile layout is missing"

# Navigation order and compact device-scoped controls remain explicit UI contracts.
assert html.index('index="instances">节点设备管理') < html.index('index="proxies">代理资源管理'), "node device management must precede proxy resource management"
assert 'class="docker-controls instance-search-controls"' in html and 'class="instance-search-input"' in html, "registered device search must use compact, scoped controls"
assert ".instance-search-controls .instance-search-input" in css and "flex: 0 1 260px" in css, "registered device search must not stretch across the full card"
assert 'proxyGroupLabel(code)' in html, "proxy group labels should show the registered device hostname when available"
assert '刷新节点状态' not in html[html.index('label="Mihomo 配置"'):html.index('label="DNS 配置"')], "Mihomo config tab must not duplicate the device status refresh action"
assert html.count('class="config-quick-switch"') == 2, "TUN and Mihomo DNS switches must share the compact switch style"
assert 'inline-prompt active-text="开" inactive-text="关"' in html, "quick switches must use the compact 开/关 labels"

# Proxy group filters are native keyboard-operable buttons with an exposed selected state.
assert 'role="group" aria-label="代理资源设备筛选"' in html, "proxy group filters need an accessible group label"
assert 'class="group-tab"' in html and ':aria-pressed="activeGroup ===' in html, "proxy group filters must expose their selected state"
assert '<button type="button" class="group-tab' in html, "proxy group filters must be native buttons"
assert 'aria-label="代理资源列表"' in html, "desktop proxy table needs an accessible label"
assert 'role="region" aria-label="已选代理批量操作"' in html, "bulk proxy actions need a region label"
assert re.search(r"\.group-tab\s*\{[^}]*min-height:\s*40px", css), "proxy filter tabs need a usable touch target"



# Proxy resources are searchable and explicitly bound to at most one device.
assert 'proxy-filter-controls" role="search" aria-label="代理资源查询"' in html, "proxy resources need a search region"
assert 'v-model="proxySearch"' in html and 'aria-label="搜索代理资源"' in html, "proxy resource search must be bound to reactive state"
assert 'label="绑定设备"' in html and 'label="绑定设备与状态"' in html, "proxy ownership must be presented as a single-device binding"
assert '全部代理资源' in html and '未绑定 (' in html, "proxy filters must distinguish all resources from unbound staging"
assert '批量绑定设备' in html and '导入后绑定设备' in html, "bulk bind and import must target one device"
assert 'Mihomo 正常' in (ROOT / "server/web/app.js").read_text(encoding="utf-8"), "bound device health should remain visible in proxy resource management"
assert '.proxy-filter-controls .el-input' in css, "proxy search controls need responsive layout styling"

# Proxy editor and import dialogs retain their bindings while exposing responsive structure.
assert 'class="proxy-editor-dialog"' in html, "proxy editor dialog needs a scoped layout hook"
assert 'class="proxy-editor-form"' in html, "proxy editor form needs a scoped responsive layout hook"
assert 'class="proxy-json-input"' in html and 'proxy-field-help' in html, "advanced JSON field and help text need dedicated styling hooks"
assert 'class="proxy-import-dialog"' in html and 'class="proxy-import-tabs"' in html, "proxy import dialog needs scoped layout hooks"
assert 'class="proxy-import-file"' in html and 'aria-label="选择代理导入文件"' in html, "file upload control needs an accessible label"
assert 'proxy-import-security-note' in html, "import flow must warn that source data can contain credentials"
assert re.search(r"\.proxy-editor-dialog \.el-dialog__body,\s*\.proxy-import-dialog \.el-dialog__body\s*\{[^}]*max-height:", css), "proxy dialogs need bounded scrollable bodies"
assert "@media(max-width:600px)" in css and ".proxy-editor-form .el-form-item{display:block" in css, "proxy editor labels must stack on narrow screens"
assert re.search(r"\.proxy-json-input textarea[^}]*font-family:\s*ui-monospace", css), "advanced JSON editor needs a monospace font"


# Instance management cards expose meaningful semantic groups without changing actions.
assert 'role="list" aria-label="已注册节点设备"' in html, "instance list needs an accessible list label"
assert "{{ item.hostname || '主机名未上报' }}" in html, "registered device hostname must be the primary visible identity"
assert 'role="listitem" :aria-label="\'节点设备 \' + item.code' in html, "each instance card needs an accessible name"
assert 'role="group" aria-label="设备授权与连接状态"' in html, "instance authorization and connectivity statuses need a group label"
assert 'role="group" :aria-label="\'设备操作 \' + item.code' in html, "instance actions need a per-instance group label"
assert 'role="group" aria-label="当前设备代理模式"' in html and 'class="device-smartdns-toggle"' in html, "device mode and SmartDNS controls must be available in device details"
assert "@media(max-width:600px)" in css and ".machine-proxy-mode{display:grid!important" in css, "instance proxy mode controls must stack on mobile"
assert re.search(r"\.instance-actions \.el-button\s*\{[^}]*white-space:\s*normal", css), "instance action labels must wrap rather than overflow"


# Per-node YAML and SmartDNS configuration controls retain accessible labels and mobile layouts.
assert 'device-detail-header' in html and 'el-tabs v-model="deviceDetailTab"' in html, "per-device detail header and tabs must replace the global configuration selector"
assert '.config-node-selector' not in css, "removed global configuration selector must not leave unused responsive styles"
assert 'label="Mihomo 配置"' in html and 'label="DNS 配置"' in html, "Mihomo and DNS settings must have separate device tabs"
assert 'label="配置同步与诊断"' not in html and 'name="diagnostics"' not in html, "duplicate device diagnostics tab must be removed"
assert 'label="SmartDNS 管理"' in html, "SmartDNS management must remain a separate device tab"
overview_start = html.index('<el-tab-pane label="设备概览"')
overview_end = html.index('</el-tab-pane>', overview_start)
overview_tab = html[overview_start:overview_end]
assert '管理本设备代理资源' not in overview_tab and 'openProxiesForMachine(selectedConfigNode)' not in overview_tab, "proxy resource management must remain in the dedicated proxy management tab, not device overview"
mihomo_start = html.index('<el-tab-pane label="Mihomo 配置"')
mihomo_end = html.index('</el-tab-pane>', mihomo_start)
mihomo_tab = html[mihomo_start:mihomo_end]
assert '@click="retryNodeConfigSync"' not in mihomo_tab and '@click="loadNodeConfig"' in mihomo_tab, "Mihomo tab must expose only current-device config reload, not a global retry action"
assert 'retryNodeConfigSync' not in app_js and 'retryingNodeConfigSync' not in app_js, "retired global config retry client action must be removed"
assert 'aria-label="当前设备运行诊断"' in mihomo_tab, "current device runtime diagnostics must appear in the Mihomo tab"
assert 'class="node-config-toolbar" role="group"' in html, "node config refresh controls need a semantic group"
assert 'class="config-network-grid device-dns-grid" role="group" aria-label="当前设备 DNS 设置"' in html, "Mihomo DNS settings need a device-scoped semantic group"
assert 'class="node-yaml-editor" aria-label="当前节点完整 Mihomo YAML 配置"' in html, "node YAML editor needs an accessible label"
assert 'class="smartdns-yaml-editor" aria-label="当前节点 SmartDNS YAML 配置"' in html, "SmartDNS YAML editor needs an accessible label"
assert 'role="group" aria-label="SmartDNS 运行状态详情"' in html, "SmartDNS status summary needs a semantic group"
assert 'class="node-config-actions" role="group" aria-label="当前节点配置保存操作"' in html, "current node config save action needs a semantic group"
assert 'role="group" aria-label="SmartDNS 配置操作"' in html, "SmartDNS actions need a semantic group"
assert '@media(max-width:640px)' in css and '.device-detail-tabs .el-tabs__nav-wrap{overflow-x:auto}' in css, "device detail tabs must remain horizontally navigable on mobile"
assert '@media(max-width:600px)' in css and '.node-config-actions{display:grid!important' in css, "node config actions must stack on mobile"
assert '.node-yaml-editor textarea{min-height:360px}' in css, "node YAML editor needs a readable minimum height"


# System operations expose navigable logs and clearly grouped destructive/maintenance actions.
assert "主控服务器 Mihomo 内核" not in html, "controller UI must not expose a local Mihomo runtime panel"
assert "Agent / Mihomo 状态" in html, "Agent-side Mihomo telemetry must remain visible"
assert 'class="system-log-viewer" role="region" aria-label="最近 100 行 S5M 系统日志" tabindex="0"' in html, "system log viewer needs a keyboard-accessible region"
assert 'class="backup-actions" role="group" aria-label="数据库备份与恢复操作"' in html, "backup and restore actions need a semantic group"
assert 'aria-label="选择用于恢复的 PostgreSQL 数据库备份文件"' in html, "database restore file input needs an accessible label"
assert '@media(max-width:600px)' in css and '.backup-actions{display:grid!important' in css, "backup controls must stack on mobile"
assert '.system-log-viewer:focus-visible' in css, "system log viewer needs a visible keyboard focus state"


# A single reduced-motion media query owns all animation and transition overrides.
assert len(re.findall(r"@media\s*\(prefers-reduced-motion:\s*reduce\)", css)) == 1, "reduced-motion rules should be consolidated"
assert ".instance-row { transition: none; }" in css and ".instance-row:hover { transform: none; }" in css, "instance hover effects must respect reduced-motion preferences"
assert "animation-duration: .01ms !important" in css and "transition-duration: .01ms !important" in css, "global reduced-motion overrides must remain intact"


# Instance cards share one 760px breakpoint so component rules stay together.
assert ".instance-panel .docker-controls" in css and '.instance-row .instance-main' in css, "instance mobile layout rules must remain present"
assert css.count('@media (max-width: 760px) {') >= 1, "760px responsive breakpoint must remain defined"
assert 'grid-template-areas: "identity" "statuses" "host";' in css, "instance identity, status, and host regions must stack on mobile"
assert '.instance-row .instance-actions { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; }' in css, "instance actions must remain a two-column mobile grid"


# Responsive breakpoint contracts: keep tablet, compact-phone, and narrow-phone layouts distinct.
assert '@media(max-width:1100px){.dashboard-metric-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}' in css, "dashboard metrics must use two columns at tablet widths"
assert '@media(max-width:380px){.dashboard-metric-grid{grid-template-columns:minmax(0,1fr)}}' in css, "dashboard metrics must collapse to one column on narrow phones"
assert '@media(max-width:900px){.smartdns-status-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}' in css, "SmartDNS status cards must reduce columns on compact screens"
assert '@media(max-width:560px){.smartdns-status-grid{grid-template-columns:1fr 1fr}' in css, "SmartDNS status cards must retain the intended two-column phone layout"
assert '.proxy-editor-dialog .el-dialog__body,' in css and 'max-height:calc(100dvh - 190px)' in css, "proxy dialogs must fit within mobile viewport height"


# UI-only template changes must preserve critical Vue bindings and business event handlers.
for binding in (
    'v-model="proxyForm.extra_json"',
    '@click="saveProxy"',
    '@click="importProxies"',
    '@change="handleFileUpload"',
    '@click="safeCopy(item.code)"',
    '@click="loadSystemLogs"',
    '@change="restoreBackup"',
    '@input="syncConfigQuickSettingsFromYaml"',
    'v-model="deviceDetailTab"',
):
    assert binding in html, f"Critical Vue binding must remain unchanged: {binding}"


# The database restore picker must remain keyboard reachable inside its visible label.
assert 'class="backup-file-input-visually-hidden" type="file"' in html, "restore file picker must use a visually-hidden, focusable input"
assert 'aria-label="选择用于恢复的 PostgreSQL 数据库备份文件"' in html, "restore file picker needs an accessible name"
assert 'style="display:none;"' not in html[html.find('aria-label="选择用于恢复的 PostgreSQL 数据库备份文件"')-120:html.find('aria-label="选择用于恢复的 PostgreSQL 数据库备份文件"')+260], "restore file picker must not be removed from keyboard navigation"
assert '.backup-actions>label.el-button:focus-within' in css, "restore picker label needs a visible focus indicator"


# Proxy table and mobile cards must expose useful named regions to assistive technology.
assert 'class="proxy-table-region" role="region" aria-label="代理资源列表" tabindex="0"' in html, "desktop proxy table needs a named keyboard-scrollable region"
assert 'class="proxy-mobile-card" role="group" :aria-label="\'代理 \' + item.name"' in html, "mobile proxy cards need a named group role"
assert '.proxy-table-region:focus-visible' in css, "desktop proxy table region needs a visible focus indicator"

print("Admin UI stylesheet contract: PASS")


# Device detail shows a compact, read-only list of only the selected device's bound proxy resources.
proxy_tab_start = html.index('<el-tab-pane label="代理管理" name="proxies">')
proxy_tab_end = html.index('</el-tab-pane>', proxy_tab_start)
proxy_tab = html[proxy_tab_start:proxy_tab_end]
assert 'selectedMachineProxies' in proxy_tab and 'device-proxy-summary-list' in proxy_tab, "device proxy tab must render the selected device's bound resources"
assert 'openProxiesForMachine(selectedConfigNode)' not in proxy_tab, "device proxy tab must not be a navigation-only shortcut"
assert '当前设备尚未绑定代理节点资源' in proxy_tab and '未绑定资源及其他设备资源不会显示' in proxy_tab, "device proxy summary must explain empty and device-scoped states"
assert 'const selectedMachineProxies = computed' in app_js and 'selectedConfigNode.value' in app_js, "device proxy summary must derive resources reactively from the selected device"
assert 'selectedMachineProxies,' in app_js, "selected device proxy resources must be exposed to the Vue template"
