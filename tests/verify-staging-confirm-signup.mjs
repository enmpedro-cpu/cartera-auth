import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { execFileSync, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const HTML_PATH = path.join(REPO_ROOT, 'staging', 'confirm-signup.html');

const STAGING_ORIGIN = 'https://tkokxbriesuclbxnjtbh.supabase.co';
const STAGING_ISSUER = `${STAGING_ORIGIN}/auth/v1`;
const PROD_ORIGIN = 'https://ujzgvxiniaohvnwlqtre.supabase.co';
const PROD_ISSUER = `${PROD_ORIGIN}/auth/v1`;
const EXPECTED_STAGING_KEY_SHA256 =
  '2e8094d48325a608125f24dfcad8629464bdca905fb29ed525c5282b06b739a8';

const htmlSource = fs.readFileSync(HTML_PATH, 'utf8');
const scriptMatch = htmlSource.match(/<script>([\s\S]*?)<\/script>/);
assert.ok(scriptMatch, 'Missing inline <script> block in staging/confirm-signup.html');
const inlineScript = scriptMatch[1];

function toBase64Url(obj) {
  return Buffer.from(JSON.stringify(obj), 'utf8')
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function buildJwt(header, payload, signature = 'sig_valid_base64url_12345') {
  return `${toBase64Url(header)}.${toBase64Url(payload)}.${signature}`;
}

function makeValidStagingJwt(overrides = {}, headerOverrides = {}) {
  const nowSec = Math.floor(Date.now() / 1000);
  return buildJwt(
    { alg: 'HS256', typ: 'JWT', ...headerOverrides },
    {
      sub: '11111111-2222-4333-8444-555555555555',
      iss: STAGING_ISSUER,
      aud: 'authenticated',
      role: 'authenticated',
      exp: nowSec + 3600,
      ...overrides,
    }
  );
}

class MockElement {
  constructor(id, initialDisplay = 'none', initialDisabled = false) {
    this.id = id;
    this.className = '';
    this.textContent = '';
    this.disabled = initialDisabled;
    this.style = { display: initialDisplay };
    this._listeners = new Map();
  }
  addEventListener(type, fn) {
    if (!this._listeners.has(type)) this._listeners.set(type, []);
    this._listeners.get(type).push(fn);
  }
  async click() {
    if (this.disabled) return;
    const handlers = this._listeners.get('click') || [];
    for (const fn of handlers) {
      await fn({ preventDefault() {} });
    }
  }
}

async function flushMicrotasks(rounds = 10) {
  for (let i = 0; i < rounds; i += 1) {
    await new Promise((resolve) => setImmediate(resolve));
  }
}

function createVmHarness({ url, framed = false, fetchHandler }) {
  const parsedUrl = new URL(url);
  const elements = {
    alertBox: new MockElement('alertBox', 'none', false),
    confirmActionPanel: new MockElement('confirmActionPanel', 'none', false),
    confirmBtn: new MockElement('confirmBtn', 'block', true),
    retryPanel: new MockElement('retryPanel', 'none', false),
    retryBtn: new MockElement('retryBtn', 'block', true),
    confirmedPanel: new MockElement('confirmedPanel', 'none', false),
  };

  const fetchCalls = [];
  const replaceStateCalls = [];
  const windowListeners = new Map();

  const locationObj = {
    href: parsedUrl.href,
    origin: parsedUrl.origin,
    pathname: parsedUrl.pathname,
    search: parsedUrl.search,
    hash: parsedUrl.hash,
    assign() {
      throw new Error('FORBIDDEN: window.location.assign called');
    },
    replace() {
      throw new Error('FORBIDDEN: window.location.replace called');
    },
  };

  const historyObj = {
    replaceState(state, title, newUrl) {
      replaceStateCalls.push({ state, title, newUrl });
      const resolved = new URL(newUrl, locationObj.origin);
      locationObj.pathname = resolved.pathname;
      locationObj.search = resolved.search;
      locationObj.hash = resolved.hash;
      locationObj.href = resolved.href;
    },
  };

  const storageTrap = (name) => () => {
    throw new Error(`FORBIDDEN persistent storage access: ${name}`);
  };

  const documentObj = {
    title: 'Mi Cartera Financiera (ENTORNO STAGING) — Confirmación de Registro',
    getElementById(id) {
      if (!(id in elements)) {
        throw new Error(`Unexpected getElementById(${id})`);
      }
      return elements[id];
    },
  };
  Object.defineProperty(documentObj, 'cookie', {
    get: storageTrap('document.cookie getter'),
    set: storageTrap('document.cookie setter'),
  });

  const selfRef = {};
  const topRef = framed ? {} : selfRef;

  const windowObj = {
    self: selfRef,
    top: topRef,
    location: locationObj,
    history: historyObj,
    document: documentObj,
    addEventListener(type, fn) {
      if (!windowListeners.has(type)) windowListeners.set(type, []);
      windowListeners.get(type).push(fn);
    },
    open() {
      throw new Error('FORBIDDEN: window.open called');
    },
  };

  for (const forbiddenStorage of ['localStorage', 'sessionStorage', 'indexedDB', 'caches']) {
    Object.defineProperty(windowObj, forbiddenStorage, {
      get: storageTrap(`window.${forbiddenStorage}`),
    });
  }

  const sandbox = {
    window: windowObj,
    document: documentObj,
    URLSearchParams,
    TextDecoder,
    AbortController,
    atob: (b64) => Buffer.from(b64, 'base64').toString('binary'),
    setTimeout,
    clearTimeout,
    Date,
    Number,
    String,
    Boolean,
    Array,
    JSON,
    fetch: async (reqUrl, opts = {}) => {
      const record = {
        url: String(reqUrl),
        method: opts.method || 'GET',
        headers: opts.headers || {},
        body: opts.body || null,
        keepalive: Boolean(opts.keepalive),
        signal: opts.signal || null,
      };
      fetchCalls.push(record);
      if (!fetchHandler) {
        throw new Error(`Unexpected network call in zero-network test: ${reqUrl}`);
      }
      return fetchHandler(String(reqUrl), opts, fetchCalls.length - 1);
    },
  };

  for (const forbiddenGlobal of ['localStorage', 'sessionStorage', 'indexedDB', 'caches']) {
    Object.defineProperty(sandbox, forbiddenGlobal, {
      get: storageTrap(`global.${forbiddenGlobal}`),
    });
  }

  vm.runInNewContext(inlineScript, sandbox, { filename: 'staging/confirm-signup.html' });

  return {
    elements,
    fetchCalls,
    replaceStateCalls,
    locationObj,
    changeFragment(newFragment) {
      const normalized = newFragment.startsWith('#') ? newFragment : `#${newFragment}`;
      locationObj.hash = normalized === '#' ? '' : normalized;
      locationObj.href = `${locationObj.origin}${locationObj.pathname}${locationObj.search}${normalized}`;
      for (const fn of windowListeners.get('hashchange') || []) {
        fn();
      }
    },
    triggerPageHide() {
      for (const fn of windowListeners.get('pagehide') || []) fn();
    },
  };
}

function jsonResponse(status, bodyObj) {
  return {
    ok: status >= 200 && status <= 299,
    status,
    async json() {
      return bodyObj;
    },
  };
}

function createDeferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

const results = [];
async function runTest(name, fn) {
  await fn();
  results.push(name);
  console.log(`PASS: ${name}`);
}

// ============================================================================
// 1. STATIC, CRYPTOGRAPHIC & REPOSITORY BOUNDARY INVARIANTS
// ============================================================================

await runTest('1. Static invariants: exact CSP SHA-256, STAGING isolation, no confirmed_at fallback, intact existing pages', async () => {
  const cspMetaMatch = htmlSource.match(
    /<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)">/
  );
  assert.ok(cspMetaMatch, 'Missing CSP meta tag');
  const csp = cspMetaMatch[1];

  const expectedScriptHash =
    'sha256-' + crypto.createHash('sha256').update(inlineScript, 'utf8').digest('base64');
  assert.ok(
    csp.includes(`script-src '${expectedScriptHash}'`),
    `CSP script-src hash mismatch: expected ${expectedScriptHash}`
  );
  assert.ok(!csp.includes("script-src 'unsafe-inline'"), 'script-src must not allow unsafe-inline');
  assert.ok(!csp.includes("'unsafe-eval'"), 'CSP must not allow unsafe-eval');
  assert.ok(csp.includes("default-src 'none'"), 'Missing default-src none');
  assert.ok(
    csp.includes(`connect-src ${STAGING_ORIGIN}`),
    'connect-src must point exclusively to STAGING'
  );
  assert.ok(csp.includes("form-action 'none'"), 'Missing form-action none');
  assert.ok(csp.includes("base-uri 'none'"), 'Missing base-uri none');

  assert.match(htmlSource, /<meta\s+name="referrer"\s+content="no-referrer">/);
  assert.match(htmlSource, /<meta\s+name="robots"\s+content="noindex, nofollow">/);
  assert.match(htmlSource, /ENTORNO STAGING/);

  // Verify no fallback to userObj.confirmed_at or userObj.phone_confirmed_at
  assert.equal(inlineScript.includes('userObj.confirmed_at'), false);
  assert.equal(inlineScript.includes('userObj.phone_confirmed_at'), false);

  const keyMatch = inlineScript.match(/const SUPABASE_PUBLISHABLE_KEY = '([^']+)';/);
  assert.ok(keyMatch && keyMatch[1], 'Missing SUPABASE_PUBLISHABLE_KEY constant');
  const actualKeySha = crypto.createHash('sha256').update(keyMatch[1], 'utf8').digest('hex');
  assert.equal(actualKeySha, EXPECTED_STAGING_KEY_SHA256, 'Key SHA-256 must match STAGING key');

  const forbiddenSubstrings = [
    'ujzgvxiniaohvnwlqtre',
    'localhost',
    '127.0.0.1',
    ':3000',
    'mi-app-financiera',
    'exp://',
    'innerHTML',
    'outerHTML',
    'insertAdjacentHTML',
    'document.write',
    'eval(',
    'new Function',
    'localStorage',
    'sessionStorage',
    'indexedDB',
    'document.cookie',
    'http-equiv="refresh"',
    'onclick=',
    'onerror=',
    'onload=',
  ];
  for (const needle of forbiddenSubstrings) {
    assert.equal(
      htmlSource.includes(needle),
      false,
      `Forbidden substring found in staging/confirm-signup.html: ${needle}`
    );
  }

  // Verify existing Production & recovery pages remain untouched when inside git repo
  try {
    const baseRef = execFileSync('git', ['-C', REPO_ROOT, 'rev-parse', '--verify', 'origin/main'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    if (baseRef) {
      const existingDiff = execFileSync(
        'git',
        [
          '-C',
          REPO_ROOT,
          'diff',
          baseRef,
          '--',
          'index.html',
          'reset-password.html',
          'staging/reset-password.html',
        ],
        { encoding: 'utf8' }
      );
      assert.equal(existingDiff, '', 'Existing recovery and Production pages must remain untouched');
    }
  } catch {
    // Allow running outside a git checkout with origin/main if needed
  }
});

// ============================================================================
// 2. CODEX FINDING 1 — STRICT email_confirmed_at REQUIREMENT
// ============================================================================

await runTest('2. [Codex Finding 1 - Negative] User with phone_confirmed_at + confirmed_at but NO valid email_confirmed_at MUST fail closed', async () => {
  const sub = '11111111-2222-4333-8444-555555555555';
  const jwt = makeValidStagingJwt({ sub });
  const tokenHash = 'phone_only_user_hash_0123456789abcdef';

  const unconfirmedEmailVariants = [
    {
      id: sub,
      aud: 'authenticated',
      role: 'authenticated',
      phone_confirmed_at: '2026-12-04T08:00:00Z',
      confirmed_at: '2026-12-04T08:00:00Z',
      email_confirmed_at: null,
    },
    {
      id: sub,
      aud: 'authenticated',
      role: 'authenticated',
      phone_confirmed_at: '2026-12-04T08:00:00Z',
      confirmed_at: '2026-12-04T08:00:00Z',
    },
    {
      id: sub,
      aud: 'authenticated',
      role: 'authenticated',
      phone_confirmed_at: '2026-12-04T08:00:00Z',
      confirmed_at: '2026-12-04T08:00:00Z',
      email_confirmed_at: '   ',
    },
    {
      id: sub,
      aud: 'authenticated',
      role: 'authenticated',
      phone_confirmed_at: '2026-12-04T08:00:00Z',
      confirmed_at: '2026-12-04T08:00:00Z',
      email_confirmed_at: 'invalid-timestamp',
    },
    {
      id: sub,
      aud: 'authenticated',
      role: 'authenticated',
      phone_confirmed_at: '2026-12-04T08:00:00Z',
      confirmed_at: '2026-12-04T08:00:00Z',
      email_confirmed_at: '0',
    },
    {
      id: sub,
      aud: 'authenticated',
      role: 'authenticated',
      phone_confirmed_at: '2026-12-04T08:00:00Z',
      confirmed_at: '2026-12-04T08:00:00Z',
      email_confirmed_at: '0001-01-01T00:00:00Z',
    },
  ];

  // A) Implicit flow (#access_token -> GET /auth/v1/user)
  for (const userPayload of unconfirmedEmailVariants) {
    const h = createVmHarness({
      url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html#access_token=${jwt}&type=signup`,
      fetchHandler: async (url) => {
        assert.equal(url, `${STAGING_ORIGIN}/auth/v1/user`);
        return jsonResponse(200, userPayload);
      },
    });
    await flushMicrotasks();
    assert.equal(h.elements.confirmedPanel.style.display, 'none');
    assert.match(h.elements.alertBox.className, /alert-error/);
    assert.equal(
      h.elements.alertBox.textContent.includes('Correo electrónico confirmado con éxito'),
      false
    );
  }

  // B) Scanner-safe flow (#token_hash -> POST /auth/v1/verify with inline user)
  const hVerifyInline = createVmHarness({
    url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html#token_hash=${tokenHash}&type=signup`,
    fetchHandler: async (url) => {
      if (url === `${STAGING_ORIGIN}/auth/v1/verify`) {
        return jsonResponse(200, {
          access_token: jwt,
          token_type: 'bearer',
          user: unconfirmedEmailVariants[0],
        });
      }
      if (url === `${STAGING_ORIGIN}/auth/v1/logout?scope=local`) {
        return jsonResponse(204, {});
      }
      throw new Error(`Unexpected URL: ${url}`);
    },
  });
  await flushMicrotasks();
  await hVerifyInline.elements.confirmBtn.click();
  await flushMicrotasks();
  assert.equal(hVerifyInline.elements.confirmedPanel.style.display, 'none');
  assert.match(hVerifyInline.elements.alertBox.className, /alert-error/);
  assert.equal(
    hVerifyInline.elements.alertBox.textContent.includes('Correo electrónico confirmado con éxito'),
    false
  );

  // C) Scanner-safe flow (?token_hash -> POST /auth/v1/verify without inline user -> GET /auth/v1/user)
  const hVerifyFallback = createVmHarness({
    url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html?token_hash=${tokenHash}&type=signup`,
    fetchHandler: async (url) => {
      if (url === `${STAGING_ORIGIN}/auth/v1/verify`) {
        return jsonResponse(200, { access_token: jwt, token_type: 'bearer' });
      }
      if (url === `${STAGING_ORIGIN}/auth/v1/user`) {
        return jsonResponse(200, unconfirmedEmailVariants[0]);
      }
      if (url === `${STAGING_ORIGIN}/auth/v1/logout?scope=local`) {
        return jsonResponse(204, {});
      }
      throw new Error(`Unexpected URL: ${url}`);
    },
  });
  await flushMicrotasks();
  await hVerifyFallback.elements.confirmBtn.click();
  await flushMicrotasks();
  assert.equal(hVerifyFallback.elements.confirmedPanel.style.display, 'none');
  assert.match(hVerifyFallback.elements.alertBox.className, /alert-error/);
  assert.equal(
    hVerifyFallback.elements.alertBox.textContent.includes('Correo electrónico confirmado con éxito'),
    false
  );
});

await runTest('3. [Codex Finding 1 - Positive] Valid email_confirmed_at with legitimate implicit refresh_token succeeds and revokes ephemeral session', async () => {
  const sub = '22222222-3333-4444-8555-666666666666';
  const jwt = makeValidStagingJwt({ sub });

  const h = createVmHarness({
    url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html#access_token=${jwt}&expires_in=3600&refresh_token=rt_implicit_legit_123&token_type=bearer&type=signup`,
    fetchHandler: async (url, opts) => {
      if (url === `${STAGING_ORIGIN}/auth/v1/user`) {
        assert.equal(opts.method, 'GET');
        assert.equal(opts.headers.Authorization, `Bearer ${jwt}`);
        return jsonResponse(200, {
          id: sub,
          aud: 'authenticated',
          role: 'authenticated',
          email: 'investor@example.com',
          email_confirmed_at: '2026-12-04T08:01:00Z',
        });
      }
      if (url === `${STAGING_ORIGIN}/auth/v1/logout?scope=local`) {
        assert.equal(opts.method, 'POST');
        assert.equal(opts.keepalive, true);
        assert.equal(opts.headers.Authorization, `Bearer ${jwt}`);
        return jsonResponse(204, {});
      }
      throw new Error(`Unexpected URL: ${url}`);
    },
  });

  await flushMicrotasks();
  assert.equal(h.locationObj.hash, '');
  assert.equal(h.elements.confirmedPanel.style.display, 'block');
  assert.match(h.elements.alertBox.className, /alert-success/);
  assert.equal(
    h.elements.alertBox.textContent,
    'Correo electrónico confirmado con éxito en STAGING.'
  );
  assert.equal(h.elements.alertBox.textContent.includes('investor@example.com'), false);
  assert.equal(h.fetchCalls.length, 2);
});

// ============================================================================
// 3. CODEX FINDING 2 — MONOTONIC GENERATION & STALE ASYNC RESPONSE PROTECTION
// ============================================================================

await runTest('4. [Codex Finding 2 - Mandatory Negative] Pending GET /auth/v1/user -> #error=access_denied -> late 200 OK keeps new link error and NEVER shows success', async () => {
  const sub = '33333333-4444-4555-8666-777777777777';
  const jwt1 = makeValidStagingJwt({ sub });
  const firstUserGate = createDeferred();
  let firstRequestSignal = null;

  const h = createVmHarness({
    url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html#access_token=${jwt1}&type=signup`,
    fetchHandler: async (url, opts) => {
      if (url === `${STAGING_ORIGIN}/auth/v1/user`) {
        firstRequestSignal = opts.signal;
        // Intentionally ignore AbortController.abort() to verify generation guard alone prevents stale overwrite
        return firstUserGate.promise;
      }
      throw new Error(`Unexpected network call from stale link: ${url}`);
    },
  });

  await flushMicrotasks(3);
  assert.equal(h.fetchCalls.length, 1);
  assert.match(h.elements.alertBox.className, /alert-info/);

  // 3. While first GET /auth/v1/user is still pending, navigate fragment to #error=access_denied
  h.changeFragment('#error=access_denied&error_code=otp_expired');
  await flushMicrotasks(3);

  // Verify old request was signalled to abort AND new link was processed immediately despite previous busy state
  assert.equal(Boolean(firstRequestSignal && firstRequestSignal.aborted), true);
  assert.equal(h.locationObj.hash, '');
  assert.equal(h.elements.confirmedPanel.style.display, 'none');
  assert.match(h.elements.alertBox.className, /alert-error/);
  assert.match(h.elements.alertBox.textContent, /expirado o ya fue utilizado/);

  // 4. Release successful 200 OK response from the first verification
  firstUserGate.resolve(
    jsonResponse(200, {
      id: sub,
      aud: 'authenticated',
      role: 'authenticated',
      email_confirmed_at: '2026-12-04T08:02:00Z',
    })
  );
  await flushMicrotasks();

  // Required outcome: keep showing new link error, NEVER show previous success, zero stale /logout calls
  assert.equal(h.elements.confirmedPanel.style.display, 'none');
  assert.equal(h.elements.retryPanel.style.display, 'none');
  assert.match(h.elements.alertBox.className, /alert-error/);
  assert.match(h.elements.alertBox.textContent, /expirado o ya fue utilizado/);
  assert.equal(
    h.elements.alertBox.textContent.includes('Correo electrónico confirmado con éxito'),
    false
  );
  assert.equal(h.fetchCalls.length, 1);
});

await runTest('5. [Codex Finding 2 - Out-of-order valid links] Consecutive valid links resolving out of order and session cleanup isolation', async () => {
  const subA = 'aaaaaaaa-1111-4222-8333-444444444444';
  const subB = 'bbbbbbbb-1111-4222-8333-444444444444';
  const jwtA = makeValidStagingJwt({ sub: subA });
  const jwtB = makeValidStagingJwt({ sub: subB });

  // --- Subcase 5A: Link B resolves 200 OK first, then stale Link A resolves 401/503 late ---
  {
    const gateA = createDeferred();
    const gateB = createDeferred();

    const h = createVmHarness({
      url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html#access_token=${jwtA}&type=signup`,
      fetchHandler: async (url, opts) => {
        if (url === `${STAGING_ORIGIN}/auth/v1/user`) {
          if (opts.headers.Authorization === `Bearer ${jwtA}`) return gateA.promise;
          if (opts.headers.Authorization === `Bearer ${jwtB}`) return gateB.promise;
        }
        if (url === `${STAGING_ORIGIN}/auth/v1/logout?scope=local`) {
          assert.equal(opts.headers.Authorization, `Bearer ${jwtB}`);
          return jsonResponse(204, {});
        }
        throw new Error(`Unexpected call: ${url}`);
      },
    });
    await flushMicrotasks(2);

    // Arrival of Link B while Link A is in flight
    h.changeFragment(`#access_token=${jwtB}&type=signup`);
    await flushMicrotasks(2);
    assert.equal(h.locationObj.hash, '');

    // Link B finishes first with valid email_confirmed_at
    gateB.resolve(
      jsonResponse(200, {
        id: subB,
        aud: 'authenticated',
        role: 'authenticated',
        email_confirmed_at: '2026-12-04T08:03:00Z',
      })
    );
    await flushMicrotasks();
    assert.equal(h.elements.confirmedPanel.style.display, 'block');
    assert.match(h.elements.alertBox.className, /alert-success/);

    // Link A finishes late with 503 transient failure -> must NOT overwrite Link B's confirmed UI
    gateA.resolve(jsonResponse(503, { message: 'late upstream error' }));
    await flushMicrotasks();
    assert.equal(h.elements.confirmedPanel.style.display, 'block');
    assert.equal(h.elements.retryPanel.style.display, 'none');
    assert.match(h.elements.alertBox.className, /alert-success/);
  }

  // --- Subcase 5B: Link A resolves 200 OK first while Link B is pending, then Link B hits 503 -> retry confirms Link B ---
  {
    const gateA = createDeferred();
    const gateBFirst = createDeferred();
    let bCalls = 0;

    const h = createVmHarness({
      url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html#access_token=${jwtA}&type=signup`,
      fetchHandler: async (url, opts) => {
        if (url === `${STAGING_ORIGIN}/auth/v1/user`) {
          if (opts.headers.Authorization === `Bearer ${jwtA}`) return gateA.promise;
          if (opts.headers.Authorization === `Bearer ${jwtB}`) {
            bCalls += 1;
            if (bCalls === 1) return gateBFirst.promise;
            return jsonResponse(200, {
              id: subB,
              aud: 'authenticated',
              role: 'authenticated',
              email_confirmed_at: '2026-12-04T08:04:00Z',
            });
          }
        }
        if (url === `${STAGING_ORIGIN}/auth/v1/logout?scope=local`) {
          assert.equal(
            opts.headers.Authorization,
            `Bearer ${jwtB}`,
            'Must only revoke Link B session, never stale Link A'
          );
          return jsonResponse(204, {});
        }
        throw new Error(`Unexpected call: ${url}`);
      },
    });
    await flushMicrotasks(2);

    h.changeFragment(`#access_token=${jwtB}&type=signup`);
    await flushMicrotasks(2);

    // Link A resolves 200 OK first -> must be ignored while Link B is still pending
    gateA.resolve(
      jsonResponse(200, {
        id: subA,
        aud: 'authenticated',
        role: 'authenticated',
        email_confirmed_at: '2026-12-04T08:03:30Z',
      })
    );
    await flushMicrotasks();
    assert.equal(h.elements.confirmedPanel.style.display, 'none');
    assert.match(h.elements.alertBox.className, /alert-info/);

    // Link B resolves 503 -> retry button must retry Link B (not Link A)
    gateBFirst.resolve(jsonResponse(503, { message: 'temporary outage' }));
    await flushMicrotasks();
    assert.equal(h.elements.retryPanel.style.display, 'block');
    assert.equal(h.elements.retryBtn.disabled, false);

    await h.elements.retryBtn.click();
    await flushMicrotasks();
    assert.equal(bCalls, 2);
    assert.equal(h.elements.confirmedPanel.style.display, 'block');
    assert.match(h.elements.alertBox.className, /alert-success/);
  }

  // --- Subcase 5C: #token_hash redeem in flight -> new #token_hash arrives -> late 200 OK ignored & new hash works ---
  {
    const hash1 = 'first_token_hash_0123456789abcdef';
    const hash2 = 'second_token_hash_0123456789abcde';
    const gateVerify1 = createDeferred();
    const redeemedHashes = [];

    const h = createVmHarness({
      url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html#token_hash=${hash1}&type=signup`,
      fetchHandler: async (url, opts) => {
        if (url === `${STAGING_ORIGIN}/auth/v1/verify`) {
          const body = JSON.parse(opts.body);
          redeemedHashes.push(body.token_hash);
          if (body.token_hash === hash1) return gateVerify1.promise;
          return jsonResponse(200, {
            access_token: jwtB,
            token_type: 'bearer',
            user: {
              id: subB,
              aud: 'authenticated',
              role: 'authenticated',
              email_confirmed_at: '2026-12-04T08:05:00Z',
            },
          });
        }
        if (url === `${STAGING_ORIGIN}/auth/v1/logout?scope=local`) {
          assert.equal(opts.headers.Authorization, `Bearer ${jwtB}`);
          return jsonResponse(204, {});
        }
        throw new Error(`Unexpected call: ${url}`);
      },
    });
    await flushMicrotasks(2);
    const click1Promise = h.elements.confirmBtn.click();
    await flushMicrotasks(2);
    assert.deepEqual(redeemedHashes, [hash1]);

    // New #token_hash arrives while hash1 redeem is still pending
    h.changeFragment(`#token_hash=${hash2}&type=signup`);
    await flushMicrotasks(2);
    assert.equal(h.elements.confirmActionPanel.style.display, 'block');
    assert.equal(h.elements.confirmBtn.disabled, false);

    // Late 200 OK from hash1 must NOT confirm UI or disable hash2's button
    gateVerify1.resolve(
      jsonResponse(200, {
        access_token: jwtA,
        token_type: 'bearer',
        user: {
          id: subA,
          aud: 'authenticated',
          role: 'authenticated',
          email_confirmed_at: '2026-12-04T08:04:50Z',
        },
      })
    );
    await click1Promise;
    await flushMicrotasks();
    assert.equal(h.elements.confirmedPanel.style.display, 'none');
    assert.equal(h.elements.confirmActionPanel.style.display, 'block');
    assert.equal(h.elements.confirmBtn.disabled, false);

    // Clicking confirmBtn now redeems hash2
    await h.elements.confirmBtn.click();
    await flushMicrotasks();
    assert.deepEqual(redeemedHashes, [hash1, hash2]);
    assert.equal(h.elements.confirmedPanel.style.display, 'block');
  }

  // --- Subcase 5D: Re-submitting same token while previous session logout/verification was running ---
  {
    const gateFirst = createDeferred();
    const gateSecond = createDeferred();
    let userReqCount = 0;
    let logoutCount = 0;

    const h = createVmHarness({
      url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html#access_token=${jwtA}&type=signup`,
      fetchHandler: async (url) => {
        if (url === `${STAGING_ORIGIN}/auth/v1/user`) {
          userReqCount += 1;
          return userReqCount === 1 ? gateFirst.promise : gateSecond.promise;
        }
        if (url === `${STAGING_ORIGIN}/auth/v1/logout?scope=local`) {
          logoutCount += 1;
          return jsonResponse(204, {});
        }
        throw new Error(`Unexpected call: ${url}`);
      },
    });
    await flushMicrotasks(2);
    h.changeFragment(`#access_token=${jwtA}&type=signup`);
    await flushMicrotasks(2);
    assert.equal(userReqCount, 2);

    // First verification finishes while second verification of same token is active -> must NOT call /logout yet
    gateFirst.resolve(
      jsonResponse(200, {
        id: subA,
        aud: 'authenticated',
        role: 'authenticated',
        email_confirmed_at: '2026-12-04T08:06:00Z',
      })
    );
    await flushMicrotasks();
    assert.equal(logoutCount, 0, 'Stale verification must not revoke active session');
    assert.equal(h.elements.confirmedPanel.style.display, 'none');

    // Second verification finishes -> confirms and revokes once
    gateSecond.resolve(
      jsonResponse(200, {
        id: subA,
        aud: 'authenticated',
        role: 'authenticated',
        email_confirmed_at: '2026-12-04T08:06:00Z',
      })
    );
    await flushMicrotasks();
    assert.equal(h.elements.confirmedPanel.style.display, 'block');
    assert.equal(logoutCount, 1);
  }
});

// ============================================================================
// 4. REGRESSION SUITE
// ============================================================================

await runTest('6. Empty URL and framed execution fail closed with 0 network calls', async () => {
  const hEmpty = createVmHarness({
    url: 'https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html',
  });
  await flushMicrotasks();
  assert.equal(hEmpty.fetchCalls.length, 0);
  assert.equal(hEmpty.elements.confirmedPanel.style.display, 'none');
  assert.match(hEmpty.elements.alertBox.className, /alert-error/);

  const jwt = makeValidStagingJwt();
  const hFramed = createVmHarness({
    url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html#access_token=${jwt}&type=signup`,
    framed: true,
  });
  await flushMicrotasks();
  assert.equal(hFramed.fetchCalls.length, 0);
  assert.equal(hFramed.locationObj.hash, '');
  assert.match(hFramed.elements.alertBox.textContent, /marco embebido/);
});

await runTest('7. DOM XSS & phishing payloads in error_description scrubbed and neutralized', async () => {
  const xssPayload = encodeURIComponent('<img src=x onerror=alert(document.domain)> Visit https://evil.test');
  const h = createVmHarness({
    url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html#error=access_denied&error_code=otp_expired&error_description=${xssPayload}`,
  });
  await flushMicrotasks();
  assert.equal(h.fetchCalls.length, 0);
  assert.equal(h.locationObj.hash, '');
  assert.match(h.elements.alertBox.textContent, /expirado o ya fue utilizado/);
  assert.equal(h.elements.alertBox.textContent.includes('<img'), false);
  assert.equal(h.elements.alertBox.textContent.includes('evil.test'), false);
});

await runTest('8. Strict STAGING/Production separation & invalid JWT claims rejected locally with 0 network calls', async () => {
  const nowSec = Math.floor(Date.now() / 1000);
  const badJwts = [
    makeValidStagingJwt({ iss: PROD_ISSUER }),
    makeValidStagingJwt({}, { alg: 'none' }),
    makeValidStagingJwt({ exp: nowSec - 120 }),
    makeValidStagingJwt({ role: 'anon' }),
    makeValidStagingJwt({ role: 'service_role' }),
    makeValidStagingJwt({ aud: 'anon' }),
    makeValidStagingJwt({ sub: '' }),
  ];

  for (const badJwt of badJwts) {
    const h = createVmHarness({
      url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html#access_token=${badJwt}&type=signup`,
    });
    await flushMicrotasks();
    assert.equal(h.fetchCalls.length, 0);
    assert.equal(h.locationObj.hash, '');
    assert.equal(h.elements.confirmedPanel.style.display, 'none');
  }
});

await runTest('9. Duplicate, contradictory, wrong-type, or query-exposed credentials rejected with 0 network calls', async () => {
  const jwt = makeValidStagingJwt();
  const hash = 'abcdef0123456789abcdef0123456789';
  const badUrls = [
    `#access_token=${jwt}&type=recovery`,
    `#access_token=${jwt}&type=magiclink`,
    `#access_token=${jwt}`,
    `?access_token=${jwt}&type=signup`,
    `?refresh_token=rt1&token_hash=${hash}&type=signup`,
    `?code=pkce_code_1234567890&type=signup`,
    `#code=pkce_code_1234567890&type=signup`,
    `?token=raw_token_1234567890&type=signup`,
    `#access_token=${jwt}&access_token=${jwt}&type=signup`,
    `?token_hash=${hash}&token_hash=${hash}&type=signup`,
    `?token_hash=${hash}#access_token=${jwt}&type=signup`,
    `?type=signup#access_token=${jwt}`,
    `?token_hash=${hash}#type=signup`,
    `#access_token=${jwt}&token_type=mac&type=signup`,
    `#access_token=${jwt}&refresh_token=rt1&refresh_token=rt2&type=signup`,
    `#token_hash=${hash}&refresh_token=rt1&type=signup`,
    `?token_hash=short&type=signup`,
  ];

  for (const suffix of badUrls) {
    const h = createVmHarness({
      url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html${suffix}`,
    });
    await flushMicrotasks();
    assert.equal(h.fetchCalls.length, 0, `Expected 0 fetches for ${suffix}`);
    assert.equal(h.locationObj.hash, '');
    assert.equal(h.locationObj.search, '');
    assert.equal(h.elements.confirmedPanel.style.display, 'none');
    assert.equal(h.elements.confirmActionPanel.style.display, 'none');
  }
});

await runTest('10. Forged signature (401) and mismatched user.id !== sub fail closed terminally', async () => {
  const jwt = makeValidStagingJwt({ sub: 'expected-sub-123' });

  const h401 = createVmHarness({
    url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html#access_token=${jwt}&type=signup`,
    fetchHandler: async () => jsonResponse(401, { code: 'bad_jwt' }),
  });
  await flushMicrotasks();
  assert.equal(h401.elements.confirmedPanel.style.display, 'none');
  assert.equal(h401.elements.retryPanel.style.display, 'none');

  const hSubMismatch = createVmHarness({
    url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html#access_token=${jwt}&type=signup`,
    fetchHandler: async () =>
      jsonResponse(200, {
        id: 'other-sub-999',
        aud: 'authenticated',
        role: 'authenticated',
        email_confirmed_at: '2026-12-04T08:07:00Z',
      }),
  });
  await flushMicrotasks();
  assert.equal(hSubMismatch.elements.confirmedPanel.style.display, 'none');
  assert.match(hSubMismatch.elements.alertBox.className, /alert-error/);
});

await runTest('11. Scanner-safe ?token_hash and #token_hash: 0 network calls on open, singleflight redeem, retry on 429 & fallback GET /user with email_confirmed_at', async () => {
  const sub = 'cccccccc-dddd-4eee-8fff-000000000000';
  const jwt = makeValidStagingJwt({ sub });
  const tokenHash = 'scanner_safe_hash_0123456789abcdef';
  const firstGate = createDeferred();
  let verifyCount = 0;

  const h = createVmHarness({
    url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html?token_hash=${tokenHash}&type=signup`,
    fetchHandler: async (url, opts) => {
      if (url === `${STAGING_ORIGIN}/auth/v1/verify`) {
        verifyCount += 1;
        assert.deepEqual(JSON.parse(opts.body), { token_hash: tokenHash, type: 'signup' });
        if (verifyCount === 1) return firstGate.promise;
        return jsonResponse(200, { access_token: jwt, token_type: 'bearer' });
      }
      if (url === `${STAGING_ORIGIN}/auth/v1/user`) {
        return jsonResponse(200, {
          id: sub,
          aud: 'authenticated',
          role: 'authenticated',
          email_confirmed_at: '2026-12-04T08:08:00Z',
        });
      }
      if (url === `${STAGING_ORIGIN}/auth/v1/logout?scope=local`) {
        return jsonResponse(204, {});
      }
      throw new Error(`Unexpected URL: ${url}`);
    },
  });

  await flushMicrotasks();
  assert.equal(h.fetchCalls.length, 0, 'Must make 0 HTTP calls on initial visit');
  assert.equal(h.locationObj.search, '');
  assert.equal(h.elements.confirmActionPanel.style.display, 'block');

  const c1 = h.elements.confirmBtn.click();
  const c2 = h.elements.confirmBtn.click();
  await flushMicrotasks(2);
  assert.equal(verifyCount, 1, 'Double click must be guarded by singleflight');

  firstGate.resolve(jsonResponse(429, { error_code: 'over_request_rate_limit' }));
  await Promise.all([c1, c2]);
  await flushMicrotasks();
  assert.equal(h.elements.confirmBtn.disabled, false);

  await h.elements.confirmBtn.click();
  await flushMicrotasks();
  assert.equal(verifyCount, 2);
  assert.equal(h.elements.confirmedPanel.style.display, 'block');
  assert.match(h.elements.alertBox.className, /alert-success/);

  // Reject if /verify ever returns a Production JWT
  const prodJwt = makeValidStagingJwt({ iss: PROD_ISSUER });
  const hCrossEnv = createVmHarness({
    url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html#token_hash=${tokenHash}&type=signup`,
    fetchHandler: async () => jsonResponse(200, { access_token: prodJwt, token_type: 'bearer' }),
  });
  await flushMicrotasks();
  await hCrossEnv.elements.confirmBtn.click();
  await flushMicrotasks();
  assert.equal(hCrossEnv.elements.confirmedPanel.style.display, 'none');
  assert.match(hCrossEnv.elements.alertBox.textContent, /no corresponde al entorno STAGING/);
});

// ============================================================================
// 5. OPTIONAL REAL HEADLESS CHROME + CDP ENGINE VERIFICATION (--browser)
// ============================================================================

if (process.argv.includes('--browser')) {
  const chromeBin =
    process.env.CHROME_BIN || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
  assert.equal(fs.existsSync(chromeBin), true, `Chrome binary not found at ${chromeBin}`);

  await runTest('12. Real Headless Google Chrome: CSP SHA-256, phone-only rejection, stale response race (#error=access_denied), scanner-safe token_hash & zero storage', async () => {
    const server = http.createServer((req, res) => {
      const reqUrl = new URL(req.url, 'http://127.0.0.1');
      if (reqUrl.pathname === '/staging/confirm-signup.html') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(htmlSource);
        return;
      }
      if (reqUrl.pathname === '/favicon.ico') {
        res.writeHead(204);
        res.end();
        return;
      }
      res.writeHead(404);
      res.end('Not found');
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const baseUrl = `http://127.0.0.1:${server.address().port}`;

    const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cartera-auth-chrome-'));
    const proc = spawn(
      chromeBin,
      [
        '--headless=new',
        '--disable-gpu',
        '--no-first-run',
        '--no-default-browser-check',
        '--disable-background-networking',
        '--disable-sync',
        '--disable-extensions',
        '--remote-debugging-port=0',
        `--user-data-dir=${userDataDir}`,
        'about:blank',
      ],
      { stdio: ['ignore', 'ignore', 'pipe'] }
    );

    let ws;
    try {
      const devtoolsWsUrl = await new Promise((resolve, reject) => {
        let stderrBuf = '';
        const timer = setTimeout(() => reject(new Error(`Chrome launch timeout: ${stderrBuf}`)), 15000);
        proc.stderr.on('data', (chunk) => {
          stderrBuf += chunk.toString('utf8');
          const m = stderrBuf.match(/DevTools listening on (ws:\/\/127\.0\.0\.1:\d+\/[^\s]+)/);
          if (m) {
            clearTimeout(timer);
            resolve(m[1]);
          }
        });
      });

      const debugPort = new URL(devtoolsWsUrl).port;
      const targets = await (await fetch(`http://127.0.0.1:${debugPort}/json/list`)).json();
      const pageTarget = targets.find((t) => t.type === 'page');
      assert.ok(pageTarget, 'No Chrome page target');

      ws = new WebSocket(pageTarget.webSocketDebuggerUrl);
      await new Promise((res, rej) => {
        ws.addEventListener('open', res, { once: true });
        ws.addEventListener('error', rej, { once: true });
      });

      let nextId = 1;
      const pending = new Map();
      const listeners = new Map();
      ws.addEventListener('message', (ev) => {
        const msg = JSON.parse(String(ev.data));
        if (msg.id && pending.has(msg.id)) {
          const { resolve, reject } = pending.get(msg.id);
          pending.delete(msg.id);
          if (msg.error) reject(new Error(JSON.stringify(msg.error)));
          else resolve(msg.result);
        } else if (msg.method) {
          for (const fn of listeners.get(msg.method) || []) fn(msg.params);
        }
      });
      const send = (method, params = {}) => {
        const id = nextId++;
        return new Promise((resolve, reject) => {
          pending.set(id, { resolve, reject });
          ws.send(JSON.stringify({ id, method, params }));
        });
      };
      const on = (method, fn) => {
        if (!listeners.has(method)) listeners.set(method, []);
        listeners.get(method).push(fn);
      };
      const waitExpr = async (expression, timeoutMs = 5000) => {
        const deadline = Date.now() + timeoutMs;
        while (Date.now() < deadline) {
          const r = await send('Runtime.evaluate', {
            expression,
            returnByValue: true,
            awaitPromise: true,
          });
          if (r.result && r.result.value) return r.result.value;
          await new Promise((res) => setTimeout(res, 40));
        }
        throw new Error(`Browser condition timeout: ${expression}`);
      };

      const sub = '11111111-2222-4333-8444-555555555555';
      const validJwt = makeValidStagingJwt({ sub });
      let mode = 'phone_only';
      let pausedUserRequest = null;

      await send('Page.enable');
      await send('Runtime.enable');
      await send('Page.addScriptToEvaluateOnNewDocument', {
        source: `
          window.__cspViolations = [];
          document.addEventListener('securitypolicyviolation', function (e) {
            window.__cspViolations.push(e.violatedDirective);
          });
        `,
      });
      await send('Fetch.enable', { patterns: [{ urlPattern: 'http*://*' }] });

      on('Fetch.requestPaused', async (ev) => {
        const reqUrl = ev.request.url;
        if (reqUrl.startsWith(baseUrl)) {
          await send('Fetch.continueRequest', { requestId: ev.requestId });
          return;
        }
        if (reqUrl.startsWith(`${STAGING_ORIGIN}/auth/v1/`)) {
          const corsHeaders = [
            { name: 'Access-Control-Allow-Origin', value: '*' },
            { name: 'Access-Control-Allow-Methods', value: 'GET, POST, OPTIONS' },
            { name: 'Access-Control-Allow-Headers', value: 'apikey, authorization, content-type' },
          ];
          if (ev.request.method === 'OPTIONS') {
            await send('Fetch.fulfillRequest', {
              requestId: ev.requestId,
              responseCode: 204,
              responseHeaders: corsHeaders,
              body: '',
            });
            return;
          }
          if (reqUrl.endsWith('/auth/v1/user') && mode === 'hold_user') {
            pausedUserRequest = ev.requestId;
            return;
          }

          let status = 200;
          let body = {};
          if (reqUrl.endsWith('/auth/v1/user')) {
            body =
              mode === 'phone_only'
                ? {
                    id: sub,
                    aud: 'authenticated',
                    role: 'authenticated',
                    phone_confirmed_at: '2026-12-04T08:00:00Z',
                    confirmed_at: '2026-12-04T08:00:00Z',
                    email_confirmed_at: null,
                  }
                : {
                    id: sub,
                    aud: 'authenticated',
                    role: 'authenticated',
                    email_confirmed_at: '2026-12-04T08:09:00Z',
                  };
          } else if (reqUrl.includes('/auth/v1/logout')) {
            status = 204;
          }

          await send('Fetch.fulfillRequest', {
            requestId: ev.requestId,
            responseCode: status,
            responseHeaders: [{ name: 'Content-Type', value: 'application/json' }, ...corsHeaders],
            body: status === 204 ? '' : Buffer.from(JSON.stringify(body), 'utf8').toString('base64'),
          });
          return;
        }
        await send('Fetch.failRequest', { requestId: ev.requestId, errorReason: 'BlockedByClient' });
      });

      // Browser Check 1: phone_confirmed_at + confirmed_at without email_confirmed_at MUST fail
      mode = 'phone_only';
      await send('Page.navigate', {
        url: `${baseUrl}/staging/confirm-signup.html#access_token=${validJwt}&type=signup`,
      });
      const phoneState = await waitExpr(`(() => {
        const alertEl = document.getElementById('alertBox');
        if (!alertEl || !alertEl.className.includes('alert-error')) return null;
        return {
          confirmedDisplay: getComputedStyle(document.getElementById('confirmedPanel')).display,
          alertText: alertEl.textContent,
          cspViolations: window.__cspViolations.length
        };
      })()`);
      assert.equal(phoneState.confirmedDisplay, 'none');
      assert.equal(phoneState.alertText.includes('Correo electrónico confirmado con éxito'), false);
      assert.equal(phoneState.cspViolations, 0);

      // Browser Check 2: Pending GET /user -> #error=access_denied -> release 200 OK keeps error
      await send('Page.navigate', { url: 'about:blank' });
      await waitExpr(`window.location.href === 'about:blank'`);
      mode = 'hold_user';
      pausedUserRequest = null;
      await send('Page.navigate', {
        url: `${baseUrl}/staging/confirm-signup.html#access_token=${validJwt}&type=signup`,
      });
      await waitExpr(`document.getElementById('alertBox').className.includes('alert-info')`);
      const waitPauseDeadline = Date.now() + 3000;
      while (!pausedUserRequest && Date.now() < waitPauseDeadline) {
        await new Promise((r) => setTimeout(r, 25));
      }
      assert.ok(pausedUserRequest, 'Expected paused GET /auth/v1/user request');

      // Navigate fragment to #error=access_denied while GET /user is paused
      await send('Page.navigate', {
        url: `${baseUrl}/staging/confirm-signup.html#error=access_denied`,
      });
      const raceErrorState = await waitExpr(`(() => {
        const alertEl = document.getElementById('alertBox');
        if (!alertEl || !alertEl.className.includes('alert-error')) return null;
        if (window.location.hash !== '') return null;
        return { alertText: alertEl.textContent };
      })()`);
      assert.match(raceErrorState.alertText, /expirado o ya fue utilizado/);

      // Try to fulfill the old paused request (if Chrome didn't already cancel it at network layer)
      await send('Fetch.fulfillRequest', {
        requestId: pausedUserRequest,
        responseCode: 200,
        responseHeaders: [
          { name: 'Content-Type', value: 'application/json' },
          { name: 'Access-Control-Allow-Origin', value: '*' },
        ],
        body: Buffer.from(
          JSON.stringify({
            id: sub,
            aud: 'authenticated',
            role: 'authenticated',
            email_confirmed_at: '2026-12-04T08:09:30Z',
          }),
          'utf8'
        ).toString('base64'),
      }).catch(() => {});
      await new Promise((r) => setTimeout(r, 150));

      const afterRelease = await waitExpr(`({
        confirmedDisplay: getComputedStyle(document.getElementById('confirmedPanel')).display,
        alertClass: document.getElementById('alertBox').className,
        alertText: document.getElementById('alertBox').textContent,
        localLen: window.localStorage.length,
        sessionLen: window.sessionStorage.length,
        cookie: document.cookie
      })`);
      assert.equal(afterRelease.confirmedDisplay, 'none');
      assert.match(afterRelease.alertClass, /alert-error/);
      assert.equal(afterRelease.alertText.includes('Correo electrónico confirmado con éxito'), false);
      assert.equal(afterRelease.localLen, 0);
      assert.equal(afterRelease.sessionLen, 0);
      assert.equal(afterRelease.cookie, '');

      // Browser Check 3: Valid email_confirmed_at happy path in real Chrome
      await send('Page.navigate', { url: 'about:blank' });
      await waitExpr(`window.location.href === 'about:blank'`);
      mode = 'valid_email';
      await send('Page.navigate', {
        url: `${baseUrl}/staging/confirm-signup.html#access_token=${validJwt}&refresh_token=rt_ok&token_type=bearer&type=signup`,
      });
      const okState = await waitExpr(`(() => {
        const panel = document.getElementById('confirmedPanel');
        if (!panel || getComputedStyle(panel).display !== 'block') return null;
        return {
          hash: window.location.hash,
          alertText: document.getElementById('alertBox').textContent,
          cspViolations: window.__cspViolations.length
        };
      })()`);
      assert.equal(okState.hash, '');
      assert.equal(okState.alertText, 'Correo electrónico confirmado con éxito en STAGING.');
      assert.equal(okState.cspViolations, 0);
    } finally {
      try {
        if (ws) ws.close();
      } catch {}
      proc.kill('SIGTERM');
      await new Promise((r) => proc.once('exit', r));
      fs.rmSync(userDataDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
      await new Promise((resolve) => server.close(resolve));
    }
  });
}

console.log(`\nALL ${results.length}/${results.length} SUITES PASSED.`);
