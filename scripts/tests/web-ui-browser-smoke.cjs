#!/usr/bin/env node
'use strict';

const assert = require('node:assert/strict');
const net = require('node:net');
const http = require('node:http');
const path = require('node:path');
const fs = require('node:fs');
const { spawn } = require('node:child_process');
const vm = require('node:vm');
const { chromium } = require('playwright');

async function getLocalHTTPStatus(url) {
  return await new Promise((resolve, reject) => {
    const request = http.get(url, response => {
      response.resume();
      response.once('end', () => resolve(response.statusCode));
    });
    request.setTimeout(2000, () => request.destroy(new Error('Local HTTP probe timed out')));
    request.once('error', reject);
  });
}

async function freePort() {
  return await new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      server.close(error => error ? reject(error) : resolve(address.port));
    });
  });
}

(async () => {
  const webRoot = path.resolve(__dirname, '../../server/web');
  const html = fs.readFileSync(path.join(webRoot, 'index.html'), 'utf8');
  const appJS = fs.readFileSync(path.join(webRoot, 'app.js'), 'utf8');
  const appCSS = fs.readFileSync(path.join(webRoot, 'app.css'), 'utf8');
  const freshnessHelperStart = appJS.indexOf('const isTelemetryFresh =');
  const freshnessHelperEnd = appJS.indexOf('const formatTelemetrySampledAt =', freshnessHelperStart);
  assert.ok(freshnessHelperStart >= 0 && freshnessHelperEnd > freshnessHelperStart,
    'Dashboard must define the existing server-receive-time telemetry freshness predicate');
  const freshnessHelper = appJS.slice(freshnessHelperStart, freshnessHelperEnd)
    .replace(/^\s*const isTelemetryFresh = /, 'const isTelemetryFresh = ');
  const freshnessWindowMatch = appJS.match(/const TELEMETRY_FRESHNESS_MS = (\d+);/);
  assert.ok(freshnessWindowMatch, 'Dashboard must define its existing telemetry freshness window');
  const isTelemetryFresh = vm.runInNewContext(
    'const TELEMETRY_FRESHNESS_MS = ' + freshnessWindowMatch[1] + ';\n' + freshnessHelper + '\nisTelemetryFresh'
  );
  const now = 1700000000000;
  assert.equal(isTelemetryFresh({ telemetryUpdatedAt: now, telemetryStale: false }, now), true,
    'A recently received non-stale telemetry sample must be fresh');
  assert.equal(isTelemetryFresh({ telemetryUpdatedAt: now - 15001, telemetryStale: false }, now), false,
    'Telemetry older than the freshness window must be stale');
  assert.equal(isTelemetryFresh({ telemetryUpdatedAt: now, telemetryStale: true }, now), false,
    'An Agent-declared stale sample must be stale');
  assert.equal(isTelemetryFresh({ telemetryUpdatedAt: now + 1, telemetryStale: false }, now), false,
    'A future server receive timestamp must not be treated as fresh');
  const telemetryNormalizerStart = appJS.indexOf('const normalizeTelemetryFields =');
  const telemetryNormalizerEnd = appJS.indexOf('// Keep the live dashboard health decision', telemetryNormalizerStart);
  assert.ok(telemetryNormalizerStart >= 0 && telemetryNormalizerEnd > telemetryNormalizerStart,
    'Dashboard must retain the existing telemetry normalization path');
  const telemetryNormalizer = appJS.slice(telemetryNormalizerStart, telemetryNormalizerEnd)
    .replace(/^\s*const normalizeTelemetryFields = /, 'const normalizeTelemetryFields = ');
  const normalizeTelemetryFields = vm.runInNewContext(telemetryNormalizer + '\nnormalizeTelemetryFields');
  assert.equal(normalizeTelemetryFields({ telemetry_stale: true }, now, 1234).telemetrySampledAt, 1234,
    'A stale frame without a new sample must preserve the last valid sample timestamp');
  const healthHelperStart = appJS.indexOf('const remoteAgentMihomoHealthy =');
  const healthHelperEnd = appJS.indexOf('const withRemoteNodeCounts =', healthHelperStart);
  assert.ok(healthHelperStart >= 0 && healthHelperEnd > healthHelperStart,
    'Dashboard must define the backend-aligned Mihomo health predicate');
  const healthHelper = appJS.slice(healthHelperStart, healthHelperEnd).replace(/^\s*const remoteAgentMihomoHealthy = /, 'const remoteAgentMihomoHealthy = ');
  const remoteAgentMihomoHealthy = vm.runInNewContext(healthHelper + '\nremoteAgentMihomoHealthy');
  const validRuntime = {
    mihomo_runtime_rules_verified: true,
    mihomo_runtime_config_readback: true,
    runtime_config_sha256: 'a'.repeat(64),
    runtime_config_generation: 7
  };
  assert.equal(remoteAgentMihomoHealthy(true, true, validRuntime), true, 'Verified Agent runtime must be counted healthy');
  const { mihomo_runtime_config_readback: _legacyTunReadback, ...legacyRuntime } = validRuntime;
  assert.equal(remoteAgentMihomoHealthy(true, true, legacyRuntime), true, 'Older Agent without a separate TUN readback field must retain backend compatibility');
  assert.equal(remoteAgentMihomoHealthy(true, true, {}), false, 'Legacy API-only Agent must not be counted healthy');
  assert.equal(remoteAgentMihomoHealthy(true, true, { ...validRuntime, mihomo_runtime_rules_verified: false }), false, 'Failed rule verification must be unhealthy');
  assert.equal(remoteAgentMihomoHealthy(true, true, { ...validRuntime, mihomo_runtime_config_readback: false }), false, 'Failed TUN readback must be unhealthy');
  assert.equal(remoteAgentMihomoHealthy(true, true, { ...validRuntime, runtime_config_sha256: '' }), false, 'Missing runtime digest must be unhealthy');
  assert.equal(remoteAgentMihomoHealthy(true, true, { ...validRuntime, runtime_config_generation: 0 }), false, 'Missing activated generation must be unhealthy');
  assert.equal(remoteAgentMihomoHealthy(true, true, { ...validRuntime, mihomo_runtime_config_readback: undefined }), false, 'Malformed TUN readback must be unhealthy');
  assert.equal(remoteAgentMihomoHealthy(false, true, validRuntime), false, 'Offline Agent must not be healthy');
  assert.ok(html.includes('index="proxies">代理资源管理</el-menu-item>'), 'Primary navigation must use the proxy resource label');
  assert.ok(html.includes('index="instances">节点设备管理</el-menu-item>'), 'Primary navigation must use the node device label');
  assert.doesNotMatch(html, /index="config">配置管理/, 'Standalone configuration navigation must be removed');
  for (const label of ['设备概览', '代理管理', 'Mihomo 配置', 'DNS 配置']) {
    assert.ok(html.includes('label="' + label + '"'), 'Device detail tab must exist: ' + label);
  }
  assert.doesNotMatch(html, /label="SmartDNS 管理"|name="smartdns"/,
    'Retired SmartDNS tab must not be rendered');
  assert.doesNotMatch(html, /label="配置同步与诊断"|name="diagnostics"/,
    'Duplicate diagnostics tab must be removed');
  const overviewStart = html.indexOf('<el-tab-pane label="设备概览"');
  const overviewEnd = html.indexOf('</el-tab-pane>', overviewStart);
  const overviewTab = html.slice(overviewStart, overviewEnd);
  assert.ok(!overviewTab.includes('管理本设备代理资源') && !overviewTab.includes('openProxiesForMachine(selectedConfigNode)'),
    'Device overview must not contain the proxy resource management shortcut');
  const proxyTabStart = html.indexOf('<el-tab-pane label="代理管理" name="proxies">');
  const proxyTabEnd = html.indexOf('</el-tab-pane>', proxyTabStart);
  const proxyTab = html.slice(proxyTabStart, proxyTabEnd);
  assert.ok(proxyTab.includes('device-proxy-summary-list') && proxyTab.includes('selectedMachineProxies'),
    'Device proxy tab must show a compact list of resources bound to the selected device');
  assert.ok(!proxyTab.includes('openProxiesForMachine(selectedConfigNode)'),
    'Device proxy tab must not be a navigation-only shortcut');
  assert.ok(appJS.includes('const selectedMachineProxies = computed'),
    'Device proxy summary must be derived reactively from the selected device');
  const mihomoTabStart = html.indexOf('<el-tab-pane label="Mihomo 配置"');
  const mihomoTabEnd = html.indexOf('</el-tab-pane>', mihomoTabStart);
  const mihomoTab = html.slice(mihomoTabStart, mihomoTabEnd);
  assert.ok(!mihomoTab.includes('retryNodeConfigSync'), 'Mihomo tab must not expose the retired global config retry action');
  assert.ok(!html.includes('retryNodeConfigSync') && !html.includes('retryingNodeConfigSync'), 'Global config retry action must be absent from the page');
  assert.ok(mihomoTab.includes('aria-label="当前设备运行诊断"'), 'Mihomo tab must show current device runtime diagnostics');
  assert.ok(html.includes('item.mihomoRuntimeRulesReadback') && html.includes('item.mihomoRuntimeConfigReadback'),
    'Device list must show Agent-reported rules and TUN readback independently');
  assert.ok(appJS.includes('runtime_config_sha256') && appJS.includes('runtime_config_generation'),
    'Live dashboard status must retain the Agent runtime digest and activated generation');
  assert.ok(appJS.includes('remoteAgentMihomoHealthy(true, item.mihomoApiHealthy, runtimeStatus)'),
    'Proxy resource status must use the same strict Mihomo health predicate as the dashboard and backend');
  assert.ok(html.includes("node.mihomo_runtime_config_readback === true ? 'TUN 回读一致'"),
    'Mobile dashboard cards must show the same TUN readback state as desktop');
  assert.ok(html.includes("!node.online ? '规则回读状态未知（Agent 离线）'") &&
    html.includes("!node.online ? 'TUN 回读状态未知（Agent 离线）'"),
    'Dashboard must not present historical Agent readback as current after heartbeat timeout');
  assert.ok(html.includes('node.online && node.mihomo_api_online && isTelemetryFresh(node) ? node.connections :'),
    'Desktop and mobile per-node connection counts must be hidden when telemetry is stale or unavailable');
  assert.ok(html.split('formatTelemetrySampledAt(node.telemetrySampledAt)').length >= 3,
    'Desktop and mobile views must show the last valid Agent sample time');
  assert.ok(html.includes("traffic.contributingNodes > 0 ? traffic.conns : '—'"),
    'Aggregate active connections must be unknown when no fresh telemetry contributes');
  assert.ok(appJS.includes('const formatTelemetrySampledAt ='),
    'Dashboard must format the existing Agent telemetry sample timestamp');
  const listStart = html.indexOf('v-if="page === \'instances\'"');
  const detailStart = html.indexOf('v-if="page === \'device-detail\'"');
  assert.ok(listStart >= 0 && detailStart > listStart, 'Device list and detail pages must be present in order');
  const deviceListMarkup = html.slice(listStart, detailStart);
  assert.doesNotMatch(deviceListMarkup, /machine-proxy-mode|machine-smartdns/, 'Per-device settings must live in the detail view, not the list rows');
  assert.ok(appJS.includes("const PAGES = ['dashboard','proxies','instances','device-detail','system'];"), 'Device detail must be a supported internal route');
  const selectedNodeWatcherStart = appJS.indexOf('watch(selectedConfigNode');
  const selectedNodeWatcherEnd = appJS.indexOf('});', selectedNodeWatcherStart);
  assert.ok(selectedNodeWatcherStart >= 0 && selectedNodeWatcherEnd > selectedNodeWatcherStart &&
    appJS.slice(selectedNodeWatcherStart, selectedNodeWatcherEnd).includes('loadSettings();'),
    'Changing the selected device must refresh its subscription URL');
  assert.ok(appJS.includes('subscriptionLoadGeneration') &&
    appJS.includes('generation !== subscriptionLoadGeneration'),
    'Late subscription responses must not overwrite the currently selected device URL');
  const socketOpenStart = appJS.indexOf('socket.onopen =');
  const socketOpenEnd = appJS.indexOf('socket.onmessage =', socketOpenStart);
  assert.ok(socketOpenStart >= 0 && socketOpenEnd > socketOpenStart &&
    appJS.slice(socketOpenStart, socketOpenEnd).includes('loadSettings()'),
    'WebSocket reconnect must preserve an issued device URL without rotating credentials');
  assert.ok(appJS.includes('generateSubscriptionLink') &&
    html.includes('@click="generateSubscriptionLink"') &&
    html.includes('@click="revokeSubscriptionLink"') && html.includes('生成/轮换订阅链接') &&
    appJS.includes('subUrlError'),
    'Device subscription credentials must support explicit generation, rotation, revocation, and visible errors');
  assert.ok(appJS.includes("watch(selectedConfigNode") && appJS.includes('loadSettings();'), 'Changing the selected device must refresh its subscription URL');
  assert.ok(appCSS.includes('device-detail-tabs'), 'Device detail tabs must have responsive styling');
  const port = await freePort();
  const server = spawn('python3', [
    '-m', 'http.server', String(port), '--bind', '127.0.0.1', '--directory', webRoot
  ], { stdio: ['ignore', 'ignore', 'pipe'] });
  let serverError = '';
  server.stderr.on('data', chunk => { serverError += chunk.toString(); });

  let browser;
  try {
    const baseURL = `http://127.0.0.1:${port}`;
    let listening = false;
    for (let i = 0; i < 50; i++) {
      if (server.exitCode !== null) throw new Error(`Static web server exited: ${serverError}`);
      try {
        const statusCode = await getLocalHTTPStatus(baseURL);
        if (statusCode === 200) { listening = true; break; }
      } catch {}
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    assert.ok(listening, `Static web server did not start: ${serverError}`);

    browser = await chromium.launch({ headless: true });
    const page = await browser.newPage();
    await page.route('**/favicon.ico', route => route.fulfill({ status: 204, body: '' }));
    const pageErrors = [];
    const failedRequests = [];
    page.on('pageerror', error => pageErrors.push(error.stack || error.message));
    page.on('console', message => {
      if (message.type() === 'error') pageErrors.push(message.text());
    });
    page.on('requestfailed', request => {
      failedRequests.push(`${request.method()} ${request.url()}: ${request.failure()?.errorText || 'request failed'}`);
    });
    page.on('response', response => {
      if (response.status() >= 400) {
        failedRequests.push(`${response.status()} ${response.request().method()} ${response.url()}`);
      }
    });

    const response = await page.goto(baseURL, { waitUntil: 'networkidle', timeout: 30000 });
    assert.equal(response.status(), 200, 'Homepage must return HTTP 200');

    try {
      await page.waitForFunction(() => {
        const root = document.querySelector('#app');
        return root && !root.hasAttribute('v-cloak') && root.children.length > 0;
      }, undefined, { timeout: 15000 });
    } catch (error) {
      const diagnostics = await page.evaluate(() => {
        const root = document.querySelector('#app');
        return {
          readyState: document.readyState,
          rootExists: Boolean(root),
          cloakPresent: root?.hasAttribute('v-cloak') ?? null,
          rootChildren: root?.children.length ?? null,
          rootText: root?.innerText?.slice(0, 500) ?? null,
          vueGlobal: typeof window.Vue,
          elementPlusGlobal: typeof window.ElementPlus,
          rootDisplay: root ? getComputedStyle(root).display : null,
          rootVisibility: root ? getComputedStyle(root).visibility : null,
        };
      });
      throw new Error([
        `Vue did not mount: ${error.message}`,
        `DOM diagnostics: ${JSON.stringify(diagnostics)}`,
        `Page errors: ${pageErrors.join(' | ') || '(none)' }`,
        `Failed requests: ${failedRequests.join(' | ') || '(none)' }`,
      ].join('\\n'));
    }

    await page.locator('.login-wrap').waitFor({ state: 'visible', timeout: 10000 });
    assert.match(await page.locator('#app').innerText(), /欢迎登录/, 'Login screen must render');
    assert.deepEqual(pageErrors, [], `Browser JavaScript runtime errors: ${pageErrors.join('; ')}`);

    // A valid session requiring an initial password change must restore the
    // mandatory dialog after refresh and must not open the privileged WS ticket.
    const forcedPage = await browser.newPage();
    await forcedPage.addInitScript(() => {
      localStorage.setItem('s5m_next_token', 'forced-password-token');
      localStorage.setItem('s5m_next_user', 'admin');
    });
    let forcedTicketRequests = 0;
    let forcedAuthMeRequests = 0;
    await forcedPage.route('**/api/v1/auth/me', route => {
      forcedAuthMeRequests++;
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ username: 'admin', must_change_password: true })
      });
    });
    await forcedPage.route('**/api/v1/events/ticket', route => {
      forcedTicketRequests++;
      return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ticket: 'unexpected' }) });
    });
    await forcedPage.goto(baseURL, { waitUntil: 'networkidle', timeout: 30000 });
    try {
      await forcedPage.getByText('首次登录必须修改初始密码后才能使用管理功能').waitFor({ state: 'visible', timeout: 10000 });
      assert.equal(await forcedPage.locator('.el-dialog__headerbtn').count(), 0,
        'Forced-password dialog must not expose a close button');
      assert.equal(await forcedPage.getByRole('button', { name: '取消' }).count(), 0,
        'Forced-password dialog must not expose a cancel action');
    } catch (error) {
      const diagnostics = await forcedPage.evaluate(() => ({
        appText: document.querySelector('#app')?.innerText?.slice(0, 1200) || '',
        bodyText: document.body.innerText.slice(0, 1600),
        tokenPresent: Boolean(localStorage.getItem('s5m_next_token')),
        dialogs: Array.from(document.querySelectorAll('.el-dialog')).map(node => ({
          text: node.innerText.slice(0, 500),
          display: getComputedStyle(node).display,
          visibility: getComputedStyle(node).visibility
        }))
      }));
      throw new Error(`Forced-password dialog was not restored: ${error.message}; auth/me requests=${forcedAuthMeRequests}; diagnostics=${JSON.stringify(diagnostics)}`);
    }
    assert.equal(forcedAuthMeRequests, 1, 'Refresh must verify the current account exactly once');
    assert.equal(forcedTicketRequests, 0, 'Forced-password sessions must not request a privileged WebSocket ticket');
    await forcedPage.close();

    // Expired sessions are cleared before any authenticated data channel starts.
    const expiredPage = await browser.newPage();
    await expiredPage.addInitScript(() => {
      localStorage.setItem('s5m_next_token', 'expired-token');
      localStorage.setItem('s5m_next_user', 'admin');
    });
    let expiredTicketRequests = 0;
    await expiredPage.route('**/api/v1/auth/me', route => route.fulfill({
      status: 401,
      contentType: 'application/json',
      body: JSON.stringify({ error: '登录已失效' })
    }));
    await expiredPage.route('**/api/v1/events/ticket', route => {
      expiredTicketRequests++;
      return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ticket: 'unexpected' }) });
    });
    await expiredPage.goto(baseURL, { waitUntil: 'networkidle', timeout: 30000 });
    await expiredPage.locator('.login-wrap').waitFor({ state: 'visible', timeout: 10000 });
    assert.equal(await expiredPage.evaluate(() => localStorage.getItem('s5m_next_token')), null,
      'Expired sessions must remove the stored token');
    assert.equal(expiredTicketRequests, 0, 'Expired sessions must not request a privileged WebSocket ticket');
    await expiredPage.close();

    console.log('Browser UI smoke test passed: Vue mounts; login, forced-password refresh, and expired-session flows behave correctly.');
  } finally {
    if (browser) await browser.close();
    server.kill('SIGTERM');
    await new Promise(resolve => server.once('exit', resolve));
  }
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
