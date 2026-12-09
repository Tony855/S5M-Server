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

    console.log('Browser UI smoke test passed: Vue mounted, v-cloak removed, login screen visible, no page errors.');
  } finally {
    if (browser) await browser.close();
    server.kill('SIGTERM');
    await new Promise(resolve => server.once('exit', resolve));
  }
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
