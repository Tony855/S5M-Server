#!/usr/bin/env node
'use strict';

const assert = require('node:assert/strict');
const net = require('node:net');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { chromium } = require('playwright');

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
        const response = await fetch(baseURL);
        if (response.ok) { listening = true; break; }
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
