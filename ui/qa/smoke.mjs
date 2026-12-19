#!/usr/bin/env node
// Browser smoke test for the Ferrous admin UI.
// Run from the repo root: node ui/qa/smoke.mjs
// Requires ui/dist (npm ci && npm run build in ui) and a debug binary
// (cargo build -p ferrous --bin ferrous, or FERROUS_BIN=/path/to/ferrous).
import { chromium } from 'playwright';
import { spawn } from 'node:child_process';
import { createServer } from 'node:net';
import { createSocket } from 'node:dgram';
import { appendFileSync, existsSync, mkdirSync } from 'node:fs';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '../..');
const distDir = path.join(repoRoot, 'ui', 'dist');
const binPath = process.env.FERROUS_BIN
  ? path.resolve(process.env.FERROUS_BIN)
  : path.join(repoRoot, 'target', 'debug', 'ferrous');
const headed = process.argv.includes('--headed') || process.env.SMOKE_HEADED === '1';
const shotsDir = process.env.SMOKE_SHOTS_DIR ? path.resolve(process.env.SMOKE_SHOTS_DIR) : null;

const UPDATE_STUB = {
  currentVersion: '0.0.0-smoke',
  latestVersion: '0.0.0-smoke',
  updateAvailable: false,
  releaseUrl: '',
};

const results = [];
let currentSection = 'setup';
const issues = { console: [], pageerror: [], request: [] };

function section(name) {
  currentSection = name;
  console.log(`\n[${name}]`);
}

function check(name, cond, detail = '') {
  const ok = Boolean(cond);
  results.push({ section: currentSection, name, ok, detail });
  if (ok) console.log(`  ✓ ${name}`);
  else console.log(`  ✗ ${name}${detail ? ` — ${detail}` : ''}`);
  return ok;
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function poll(fn, timeout = 8000, interval = 100) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    try {
      if (await fn()) return true;
    } catch {
      // Keep polling while the page is transitioning.
    }
    await sleep(interval);
  }
  return false;
}

function tail(text, lines = 30) {
  const out = String(text || '').trim();
  if (!out) return '(no output)';
  return out.split('\n').slice(-lines).join('\n');
}

// ---------- preflight ----------
if (!existsSync(path.join(distDir, 'index.html'))) {
  console.error(
    `UI build missing at ${path.join(distDir, 'index.html')}.\n` +
      'Build it first from the repo root:\n' +
      '  cd ui && npm ci && npm run build',
  );
  process.exit(1);
}
if (!existsSync(binPath)) {
  console.error(
    `Ferrous binary missing at ${binPath}.\n` +
      'Build it first from the repo root:\n' +
      '  cargo build -p ferrous --bin ferrous\n' +
      'Or point FERROUS_BIN=/path/to/ferrous at an existing debug binary.',
  );
  process.exit(1);
}

// ---------- resources / cleanup ----------
let child = null;
let childExited = false;
let tempDir = null;
let logPath = null;
let serverLog = '';
let browser = null;
let context = null;
let cleanupPromise = null;

const capture = (chunk) => {
  const text = chunk.toString();
  serverLog += text;
  if (logPath) {
    try {
      appendFileSync(logPath, text);
    } catch {
      // Log capture is best effort.
    }
  }
};

async function stopServer() {
  if (!child || childExited) return;
  const exited = new Promise((resolve) => child.once('exit', resolve));
  try {
    child.kill('SIGTERM');
  } catch {
    return;
  }
  const waitExit = (ms) =>
    Promise.race([exited.then(() => true), sleep(ms).then(() => childExited)]);
  if (!(await waitExit(3000))) {
    try {
      child.kill('SIGKILL');
    } catch {
      // Already gone.
    }
    await Promise.race([exited, sleep(2000)]);
  }
}

function cleanup() {
  if (!cleanupPromise) {
    cleanupPromise = (async () => {
      try {
        if (context) await context.close().catch(() => {});
      } catch {}
      try {
        if (browser) await browser.close().catch(() => {});
      } catch {}
      await stopServer();
      if (tempDir) {
        await rm(tempDir, { recursive: true, force: true, maxRetries: 5 }).catch(() => {});
      }
    })();
  }
  return cleanupPromise;
}

for (const signal of ['SIGINT', 'SIGTERM']) {
  process.once(signal, () => {
    cleanup().finally(() => process.exit(signal === 'SIGINT' ? 130 : 143));
  });
}

// ---------- helpers ----------
function freePort() {
  return new Promise((resolve, reject) => {
    const srv = createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

function sendDnsQuery(port, name = 'example.com') {
  return new Promise((resolve, reject) => {
    const socket = createSocket('udp4');
    const header = Buffer.alloc(12);
    header.writeUInt16BE(0x4242, 0); // id
    header.writeUInt16BE(0x0100, 2); // standard query, recursion desired
    header.writeUInt16BE(1, 4); // one question
    const qname = Buffer.concat([
      ...name.split('.').map((label) => {
        const buf = Buffer.from(label, 'ascii');
        return Buffer.concat([Buffer.from([buf.length]), buf]);
      }),
      Buffer.from([0]),
    ]);
    const question = Buffer.concat([qname, Buffer.from([0, 1, 0, 1])]); // A, IN
    const packet = Buffer.concat([header, question]);
    const done = (err) => {
      try {
        socket.close();
      } catch {}
      if (err) reject(err);
      else resolve();
    };
    socket.once('error', done);
    socket.send(packet, port, '127.0.0.1', (err) => done(err));
  });
}

async function launchBrowser() {
  const base = { headless: !headed };
  if (process.env.CHROME_PATH) {
    return chromium.launch({ ...base, executablePath: process.env.CHROME_PATH });
  }
  const errors = [];
  try {
    return await chromium.launch(base);
  } catch (err) {
    errors.push(err.message);
  }
  for (const channel of ['chrome', 'msedge']) {
    try {
      return await chromium.launch({ ...base, channel });
    } catch (err) {
      errors.push(`${channel}: ${err.message}`);
    }
  }
  throw new Error(
    'Could not launch Chromium. Run "npx playwright install chromium" in ui/ or set CHROME_PATH.\n' +
      errors.join('\n'),
  );
}

async function shot(page, name) {
  if (!shotsDir) return;
  try {
    mkdirSync(shotsDir, { recursive: true });
    await page.screenshot({ path: path.join(shotsDir, `${name}.png`), fullPage: true });
  } catch {
    // Screenshots are optional debug output.
  }
}

async function navTo(page, label) {
  const nav = page.locator('#app-sidebar nav');
  const toggle = page.getByRole('button', { name: 'Open navigation', exact: true });
  const mobile = await toggle.isVisible();
  if (mobile) {
    if ((await toggle.getAttribute('aria-expanded')) !== 'true') {
      await toggle.click();
    }
    await poll(
      async () =>
        (await toggle.getAttribute('aria-expanded')) === 'true' && (await nav.isVisible()),
      3000,
    );
  }
  await nav.getByRole('button', { name: label, exact: true }).click();
  if (mobile) {
    await poll(async () => (await toggle.getAttribute('aria-expanded')) === 'false', 3000);
  }
}

function hubTabs(page) {
  return page.locator('[role="tablist"]').first();
}

async function hubTabTexts(page) {
  return (await hubTabs(page).getByRole('tab').allInnerTexts()).map((t) => t.trim());
}

async function clickHubTab(page, label) {
  await hubTabs(page).getByRole('tab', { name: label, exact: true }).click();
  await poll(async () => {
    const selected = hubTabs(page).getByRole('tab', { name: label, exact: true });
    return (await selected.getAttribute('aria-selected')) === 'true';
  }, 3000);
}

async function waitH1(page, expected, timeout = 8000) {
  return poll(async () => {
    const texts = (await page.locator('h1').allInnerTexts())
      .map((t) => t.trim())
      .filter(Boolean);
    return texts.length === 1 && texts[0] === expected;
  }, timeout);
}

async function assertH1(page, expected, timeout = 8000) {
  const ok = await waitH1(page, expected, timeout);
  let detail = '';
  if (!ok) {
    const actual = (await page.locator('h1').allInnerTexts()).map((t) => t.trim());
    detail = `found: ${actual.filter(Boolean).join(' | ') || '(none)'}`;
  }
  return check(`h1 is "${expected}"`, ok, detail);
}

async function assertTabs(page, expected, timeout = 5000) {
  const ok = await poll(async () => {
    const texts = await hubTabTexts(page);
    return texts.length === expected.length && texts.every((t, i) => t === expected[i]);
  }, timeout);
  const actual = await hubTabTexts(page);
  return check(
    `tabs are ${expected.join(' / ')}`,
    ok,
    ok ? '' : `found: ${actual.join(' / ') || '(none)'}`,
  );
}

async function overflowState(page) {
  return page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    innerWidth: window.innerWidth,
  }));
}

async function checkNoOverflow(page, label) {
  await sleep(150);
  const ok = await poll(async () => {
    const s = await overflowState(page);
    return s.scrollWidth <= s.innerWidth;
  }, 3000);
  const s = await overflowState(page);
  check(
    `${label}: no horizontal overflow`,
    ok && s.scrollWidth <= s.innerWidth,
    `scrollWidth ${s.scrollWidth} > innerWidth ${s.innerWidth}`,
  );
}

// ---------- main ----------
async function main() {
  const dnsPort = await freePort();
  let apiPort = await freePort();
  while (apiPort === dnsPort) apiPort = await freePort();

  tempDir = await mkdtemp(path.join(tmpdir(), 'ferrous-smoke-'));
  logPath = path.join(tempDir, 'ferrous.log');
  const stateDb = path.join(tempDir, 'state.db');
  const queryLog = path.join(tempDir, 'queries.db');
  const configPath = path.join(tempDir, 'ferrous.toml');
  const config = [
    `listen = ["127.0.0.1:${dnsPort}"]`,
    'upstream = ["1.1.1.1:53"]',
    'default_lists = false',
    `state_db = ${JSON.stringify(stateDb)}`,
    `query_log = ${JSON.stringify(queryLog)}`,
    `api_listen = "127.0.0.1:${apiPort}"`,
    `ui_dir = ${JSON.stringify(distDir)}`,
    '',
  ].join('\n');
  await writeFile(configPath, config, 'utf8');

  child = spawn(binPath, ['--config', configPath], {
    cwd: tempDir,
    env: process.env,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stdout.on('data', capture);
  child.stderr.on('data', capture);
  child.once('exit', () => {
    childExited = true;
  });
  child.once('error', (err) => {
    childExited = true;
    capture(`\n[spawn error] ${err.message}\n`);
  });

  const baseUrl = `http://127.0.0.1:${apiPort}`;
  section('boot & navigation');

  const serverUp = await poll(async () => {
    if (childExited) return false;
    const res = await fetch(`${baseUrl}/api/status`, {
      signal: AbortSignal.timeout(1000),
    });
    return res.status === 200;
  }, 20000, 150);
  if (!serverUp) {
    check('Ferrous API becomes ready', false, `childExited=${childExited}`);
    throw new Error(
      `Ferrous did not answer GET ${baseUrl}/api/status within 20s\n` +
        tail(serverLog),
    );
  }
  check('Ferrous API answers GET /api/status with 200', true);

  // Queue one real DNS query so the query log has a row to act on. The test
  // upstream may be unreachable (offline CI); the query is logged regardless.
  const dnsSend = sendDnsQuery(dnsPort, 'example.com').catch(() => {});

  browser = await launchBrowser();
  context = await browser.newContext({ viewport: { width: 1440, height: 900 } });

  await context.route('**/api/update', (route) =>
    route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify(UPDATE_STUB),
    }),
  );
  await context.route('**/favicon.ico', (route) => route.fulfill({ status: 204, body: '' }));

  const page = await context.newPage();

  page.on('console', (msg) => {
    const type = msg.type();
    if (type === 'error' || type === 'warning') {
      issues.console.push(`${type}: ${msg.text()} (${msg.location().url || 'unknown'})`);
    }
  });
  page.on('pageerror', (err) => {
    issues.pageerror.push(err.stack || err.message || String(err));
  });
  const ignoreRequest = (url) => /\/favicon\.ico(?:\?|$)/.test(url);
  page.on('requestfailed', (req) => {
    if (ignoreRequest(req.url())) return;
    const failure = req.failure();
    issues.request.push(`requestfailed: ${req.method()} ${req.url()} (${failure?.errorText || 'unknown'})`);
  });
  page.on('response', (res) => {
    if (res.status() >= 400 && !ignoreRequest(res.url())) {
      issues.request.push(`HTTP ${res.status()}: ${res.request().method()} ${res.url()}`);
    }
  });

  await page.goto(`${baseUrl}/`, { waitUntil: 'domcontentloaded' });

  const navItems = page.locator('#app-sidebar nav .nav-item');
  const ready = await poll(async () => (await navItems.count()) === 8, 20000, 150);
  const openMode = ready
    ? (await page.locator('#app-sidebar .sidebar-foot').innerText()).includes('Open mode')
    : false;
  if (!ready) {
    const body = (await page.locator('body').innerText().catch(() => '')).trim().slice(0, 400);
    check('App loads in loopback open mode', false, body || 'sidebar never rendered');
    throw new Error('App did not render the sidebar; cannot continue');
  }
  check('App loads in loopback open mode', openMode, openMode ? '' : 'sidebar footer lacks "Open mode"');

  const expectedNav = [
    'Dashboard',
    'Query log',
    'Clients & devices',
    'Filtering',
    'Network',
    'Guardian',
    'WireGuard',
    'Backup',
  ];
  const actualNav = (await navItems.allInnerTexts()).map((t) => t.trim());
  check(
    'Sidebar shows exactly 8 top-level nav labels',
    actualNav.length === expectedNav.length &&
      actualNav.every((label, i) => label === expectedNav[i]),
    `found: ${actualNav.join(' | ')}`,
  );
  const groupLabels = (await page.locator('#app-sidebar .nav-label').allInnerTexts()).map((t) =>
    t.trim().toUpperCase(),
  );
  check(
    'Sidebar group labels are MONITOR / MANAGE / SYSTEM',
    groupLabels.length === 3 &&
      ['MONITOR', 'MANAGE', 'SYSTEM'].every((g, i) => groupLabels[i] === g),
    `found: ${groupLabels.join(' / ')}`,
  );
  await shot(page, '01-dashboard');

  // Dashboard hub
  section('dashboard');
  await assertH1(page, 'Dashboard');
  await assertTabs(page, ['Overview', 'Statistics']);
  await clickHubTab(page, 'Statistics');
  await assertH1(page, 'Statistics');
  await shot(page, '02-statistics');
  await clickHubTab(page, 'Overview');
  await assertH1(page, 'Dashboard');
  await clickHubTab(page, 'Statistics');
  await assertH1(page, 'Statistics');
  await clickHubTab(page, 'Overview');
  await assertH1(page, 'Dashboard');

  // Clients & devices
  section('clients & devices');
  await navTo(page, 'Clients & devices');
  await assertH1(page, 'Clients');
  await assertTabs(page, ['Clients', 'Devices']);
  await clickHubTab(page, 'Devices');
  await assertH1(page, 'Devices');

  // Filtering
  section('filtering');
  await navTo(page, 'Filtering');
  await assertH1(page, 'Blocklists');
  await assertTabs(page, ['Blocklists', 'Presets & rules', 'Blocked services']);
  await clickHubTab(page, 'Presets & rules');
  await assertH1(page, 'Filters');
  const parentalCard = page.locator('.shortcut-card', {
    has: page.getByRole('heading', { name: 'Parental control', exact: true }),
  });
  const safeBrowsingCard = page.locator('.shortcut-card', {
    has: page.getByRole('heading', { name: 'Safe Browsing', exact: true }),
  });
  const shortcutsReady = await poll(
    async () =>
      (await parentalCard.count()) > 0 &&
      (await parentalCard.first().isVisible()) &&
      (await safeBrowsingCard.count()) > 0 &&
      (await safeBrowsingCard.first().isVisible()),
    8000,
  );
  check(
    'Presets & rules shows Parental control and Safe Browsing cards',
    shortcutsReady,
    'shortcut cards did not render',
  );
  const safetyButton = parentalCard.getByRole('button', { name: /Turn (on|off) Safe Search/ });
  const safetyReady = await poll(
    async () => (await safetyButton.count()) > 0 && safetyButton.first().isVisible(),
    8000,
  );
  check('Safe Search toggle is available', safetyReady, 'Safe Search button did not appear');
  if (safetyReady) {
    const before = (await safetyButton.first().innerText()).trim();
    const expected = before.includes('Turn on') ? 'Turn off Safe Search' : 'Turn on Safe Search';
    await safetyButton.first().click();
    const toggled = await poll(
      async () => (await safetyButton.first().innerText()).trim().includes(expected),
      5000,
    );
    check('Safe Search can be turned off and on', toggled, `button did not switch to ${expected}`);
    if (toggled) {
      await safetyButton.first().click();
      await poll(
        async () => (await safetyButton.first().innerText()).trim().includes(before),
        5000,
      );
    }
  }
  await shot(page, '03-presets');
  await clickHubTab(page, 'Blocked services');
  await assertH1(page, 'Blocked services');

  // Network
  section('network');
  await navTo(page, 'Network');
  await assertH1(page, 'DNS settings');
  await assertTabs(page, ['DNS', 'Encryption', 'DHCP']);
  const dnsTabButtons = page.locator('.dns-tabs button');
  const expectedDnsTabs = ['Resolver', 'Access & protection', 'Rewrites'];
  const dnsTabsOk = await poll(async () => {
    const texts = (await dnsTabButtons.allInnerTexts()).map((t) => t.trim());
    return (
      texts.length === expectedDnsTabs.length &&
      texts.every((t, i) => t === expectedDnsTabs[i])
    );
  }, 5000);
  const actualDnsTabs = (await dnsTabButtons.allInnerTexts()).map((t) => t.trim());
  check(
    'DNS inner tabs are Resolver / Access & protection / Rewrites',
    dnsTabsOk,
    `found: ${actualDnsTabs.join(' / ')}`,
  );
  const dnsBody = await page.locator('body').innerText();
  check(
    'DNS settings page does not contain Safe Search',
    !/safe search/i.test(dnsBody),
    'found "Safe Search" on the DNS settings page',
  );
  await shot(page, '04-dns');
  await clickHubTab(page, 'Encryption');
  await assertH1(page, 'Encryption');
  await clickHubTab(page, 'DHCP');
  await assertH1(page, 'DHCP server');

  // Remaining section pages
  section('other pages');
  await navTo(page, 'Guardian');
  await assertH1(page, 'Guardian');
  await navTo(page, 'WireGuard');
  await assertH1(page, 'WireGuard');
  await navTo(page, 'Backup');
  await assertH1(page, 'Backup & restore');

  // Query log
  section('query log');
  await dnsSend;
  await navTo(page, 'Query log');
  await assertH1(page, 'Query log');
  const logSettingsBtn = page.getByRole('button', { name: 'Log settings', exact: true });
  check(
    'Query log shows the Log settings button',
    await poll(async () => (await logSettingsBtn.count()) > 0 && (await logSettingsBtn.isVisible()), 5000),
  );

  const row = page.locator('.table-querylog tbody tr', { hasText: 'example.com' }).first();
  let rowReady = await poll(async () => (await row.count()) > 0 && (await row.isVisible()), 5000);
  if (!rowReady) {
    const refreshBtn = page.getByRole('button', { name: 'Refresh', exact: true });
    if ((await refreshBtn.count()) > 0) await refreshBtn.click().catch(() => {});
    rowReady = await poll(async () => (await row.count()) > 0 && (await row.isVisible()), 15000, 200);
  }
  check('Query log shows the example.com row from the live DNS query', rowReady);

  if (rowReady) {
    const blockBtn = row.getByRole('button', { name: 'Block example.com', exact: true });
    const allowBtn = row.getByRole('button', { name: 'Allow example.com', exact: true });
    const actionsOk = await poll(
      async () =>
        (await blockBtn.count()) > 0 &&
        (await blockBtn.isVisible()) &&
        (await allowBtn.count()) > 0 &&
        (await allowBtn.isVisible()),
      3000,
    );
    check('Query row has Block and Allow buttons', actionsOk);

    if (actionsOk) {
      await blockBtn.click();
      const dialog = page.locator('[role="dialog"][aria-labelledby="ql-rule-title"]');
      const dialogOpen = await poll(async () => (await dialog.count()) > 0 && (await dialog.isVisible()), 3000);
      check('Block dialog opens', dialogOpen);
      if (dialogOpen) {
        const input = dialog.locator('input[name="ruleText"]');
        const value = await input.inputValue();
        check(
          'Block dialog rule is prefilled with ||example.com^',
          value === '||example.com^',
          `found: ${JSON.stringify(value)}`,
        );
        const focused = await poll(
          () => page.evaluate(() => document.activeElement?.getAttribute('aria-label') === 'Rule text'),
          2000,
        );
        check('Block dialog focuses the rule input', focused);

        await page.keyboard.press('Escape');
        const closed = await poll(async () => (await dialog.count()) === 0 || !(await dialog.isVisible()), 3000);
        check('Escape closes the Block dialog', closed);
        const focusReleased = await page.evaluate(
          () => !document.activeElement?.closest('[role="dialog"]'),
        );
        check('Focus is not left inside the closed dialog', focusReleased);
      }
    }
  }
  await shot(page, '05-querylog');

  // Device risk report
  section('device risk');
  await navTo(page, 'Clients & devices');
  await poll(async () => (await hubTabTexts(page)).includes('Devices'), 5000);
  await clickHubTab(page, 'Devices');
  await assertH1(page, 'Devices');
  const riskBtn = page.getByRole('button', { name: /^View risk for / }).first();
  let riskBtnReady = await poll(
    async () => (await riskBtn.count()) > 0 && (await riskBtn.isVisible()),
    8000,
  );
  if (!riskBtnReady) {
    const refreshDevices = page.getByRole('button', { name: /^Refresh/ }).first();
    if ((await refreshDevices.count()) > 0) await refreshDevices.click().catch(() => {});
    riskBtnReady = await poll(
      async () => (await riskBtn.count()) > 0 && (await riskBtn.isVisible()),
      10000,
    );
  }
  check('Devices shows a Risk action', riskBtnReady);
  if (riskBtnReady) {
    await riskBtn.click();
    const riskDialog = page.locator('[role="dialog"][aria-labelledby="device-risk-title"]');
    const riskOpen = await poll(
      async () => (await riskDialog.count()) > 0 && (await riskDialog.isVisible()),
      5000,
    );
    check('Device risk report opens', riskOpen);
    if (riskOpen) {
      const riskLoaded = await poll(
        async () =>
          (await riskDialog.locator('.risk-stats').count()) > 0 ||
          (await riskDialog.locator('.alert-error').count()) > 0,
        8000,
      );
      check('Device risk report loads content', riskLoaded);
      const rangeBtn = riskDialog.getByRole('button', { name: '30 days', exact: true });
      check('Device risk report has a 30-day range', (await rangeBtn.count()) === 1);
      if ((await rangeBtn.count()) === 1) {
        await rangeBtn.click();
        const rangeOk = await poll(
          async () => (await rangeBtn.getAttribute('aria-pressed')) === 'true',
          5000,
        );
        check('Device risk range switches to 30 days', rangeOk);
      }
      await riskDialog.getByRole('button', { name: 'Close', exact: true }).click();
      const riskClosed = await poll(
        async () => (await riskDialog.count()) === 0 || !(await riskDialog.isVisible()),
        3000,
      );
      check('Device risk report closes', riskClosed);
    }
  }

  // Mobile overflow
  section('mobile (390x844)');
  await page.setViewportSize({ width: 390, height: 844 });
  await sleep(200);

  await navTo(page, 'Dashboard');
  await waitH1(page, 'Dashboard');
  await checkNoOverflow(page, 'Dashboard');
  await shot(page, '06-mobile-dashboard');

  await navTo(page, 'Filtering');
  await poll(async () => (await hubTabTexts(page)).includes('Presets & rules'), 5000);
  await clickHubTab(page, 'Presets & rules');
  await waitH1(page, 'Filters');
  await poll(async () => (await page.locator('.shortcut-card').count()) > 0, 8000);
  await checkNoOverflow(page, 'Filtering — Presets & rules');
  await shot(page, '07-mobile-filtering');

  await navTo(page, 'Network');
  await poll(async () => (await hubTabTexts(page)).includes('DNS'), 5000);
  await clickHubTab(page, 'DNS');
  await waitH1(page, 'DNS settings');
  await poll(async () => (await dnsTabButtons.count()) === 3, 5000);
  await checkNoOverflow(page, 'Network — DNS');
  await shot(page, '08-mobile-network');

  await navTo(page, 'Query log');
  await waitH1(page, 'Query log');
  await checkNoOverflow(page, 'Query log');
  await shot(page, '09-mobile-querylog');

  // Runtime errors
  section('runtime');
  await sleep(300);
  check(
    'Zero unexpected console errors/warnings',
    issues.console.length === 0,
    issues.console.join('\n'),
  );
  check('Zero page errors', issues.pageerror.length === 0, issues.pageerror.join('\n'));
  check(
    'Zero failed requests (HTTP >= 400 or requestfailed)',
    issues.request.length === 0,
    issues.request.join('\n'),
  );
}

function printSummary() {
  const bySection = new Map();
  for (const r of results) {
    if (!bySection.has(r.section)) bySection.set(r.section, []);
    bySection.get(r.section).push(r);
  }
  console.log('\nSummary:');
  for (const [name, list] of bySection) {
    const passed = list.filter((r) => r.ok).length;
    console.log(`  ${name}: ${passed}/${list.length} passed`);
    for (const r of list.filter((item) => !item.ok)) {
      const detail = r.detail ? ` — ${String(r.detail).replace(/\n/g, '\n      ')}` : '';
      console.log(`    FAIL: ${r.name}${detail}`);
    }
  }
  const failed = results.filter((r) => !r.ok).length;
  console.log(
    `\n${results.length - failed}/${results.length} checks passed${failed ? `, ${failed} failed` : ''}.`,
  );
}

let fatal = null;
try {
  await main();
} catch (err) {
  fatal = err;
  console.error(`\nSmoke run aborted: ${err?.stack || err}`);
  console.error(`\nFerrous log tail:\n${tail(serverLog)}`);
  const runtimeIssues = [
    ...issues.console.map((m) => `console ${m}`),
    ...issues.pageerror.map((m) => `pageerror ${m}`),
    ...issues.request.map((m) => `request ${m}`),
  ];
  if (runtimeIssues.length) {
    console.error(`\nBrowser issues:\n${runtimeIssues.join('\n')}`);
  }
} finally {
  await cleanup();
  printSummary();
  process.exitCode = fatal || results.some((r) => !r.ok) ? 1 : 0;
}
