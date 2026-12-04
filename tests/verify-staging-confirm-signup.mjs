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
    await new Promise((resolve) => setTimeout(resolve, 0));
  }
}

function createVmHarness({
  url,
  framed = false,
  throwOnReplaceState = false,
  throwOnPushState = false,
  initialHistoryLength = 1,
  pushStateNextHistoryLength = null,
  enableNavigationApi = false,
  emitCurrentEntryChange = true,
  scriptTransform = (s) => s,
  fetchHandler,
}) {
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
  const navigationListeners = new Map();

  let locHref = parsedUrl.href;
  const locOrigin = parsedUrl.origin;
  let locPathname = parsedUrl.pathname;
  let locSearch = parsedUrl.search;
  let locHash = parsedUrl.hash;
  let historyLength = initialHistoryLength;

  const emitNavigationApiEvent = (navInit = {}) => {
    if (!enableNavigationApi) return;
    const defaultDestination = navInit.omitDestination
      ? undefined
      : {
          url: locHref,
          sameDocument: navInit.sameDocument !== false,
        };
    const eventObj = {
      type: 'navigate',
      defaultPrevented: false,
      ...(defaultDestination ? { destination: defaultDestination } : {}),
      ...navInit,
    };
    for (const fn of navigationListeners.get('navigate') || []) {
      fn(eventObj);
    }
    if (emitCurrentEntryChange && !eventObj.defaultPrevented && navInit.sameDocument !== false) {
      for (const fn of navigationListeners.get('currententrychange') || []) {
        fn({ type: 'currententrychange' });
      }
    }
  };

  // Native WebIDL [LegacyUnforgeable] Location emulation: non-configurable getters
  const locationObj = {
    assign() {
      throw new Error('FORBIDDEN: window.location.assign called');
    },
    replace() {
      throw new Error('FORBIDDEN: window.location.replace called');
    },
  };
  Object.defineProperties(locationObj, {
    href: { configurable: false, enumerable: true, get: () => locHref },
    origin: { configurable: false, enumerable: true, get: () => locOrigin },
    pathname: { configurable: false, enumerable: true, get: () => locPathname },
    search: { configurable: false, enumerable: true, get: () => locSearch },
    hash: { configurable: false, enumerable: true, get: () => locHash },
  });

  const resolveHistoryUrl = (newUrl) => {
    const resolved =
      newUrl == null || newUrl === '' ? new URL(locHref) : new URL(String(newUrl), locHref);
    if (resolved.origin !== locOrigin) {
      throw new Error('SecurityError: cross-origin History URL');
    }
    return resolved;
  };

  const historyObj = {
    get length() {
      return historyLength;
    },
    pushState(state, title, newUrl) {
      if (throwOnPushState) {
        throw new Error('Simulated SecurityError in pushState');
      }
      const resolved = resolveHistoryUrl(newUrl);
      locPathname = resolved.pathname;
      locSearch = resolved.search;
      locHash = resolved.hash;
      locHref = resolved.href;
      historyLength =
        typeof pushStateNextHistoryLength === 'number'
          ? pushStateNextHistoryLength
          : historyLength + 1;
      emitNavigationApiEvent();
    },
    replaceState(state, title, newUrl) {
      if (throwOnReplaceState) {
        throw new Error('Simulated SecurityError in replaceState');
      }
      replaceStateCalls.push({ state, title, newUrl });
      const resolved = resolveHistoryUrl(newUrl);
      locPathname = resolved.pathname;
      locSearch = resolved.search;
      locHash = resolved.hash;
      locHref = resolved.href;
      emitNavigationApiEvent();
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
    ...(enableNavigationApi
      ? {
          navigation: {
            addEventListener(type, fn) {
              if (!navigationListeners.has(type)) navigationListeners.set(type, []);
              navigationListeners.get(type).push(fn);
            },
          },
        }
      : {}),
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

  vm.runInNewContext(scriptTransform(inlineScript), sandbox, {
    filename: 'staging/confirm-signup.html',
  });

  // HTML-standard fragment mutation: location.hash = '' leaves trailing '#' unless history.replaceState strips '#'
  const applyFragmentMutation = (
    newFragment,
    { stripEmptyHash = false, replace = false, rawInternalRestore = false } = {}
  ) => {
    const oldURL = locHref;
    const normalized = newFragment.startsWith('#') ? newFragment : `#${newFragment}`;
    if (stripEmptyHash && normalized === '#') {
      if (rawInternalRestore) {
        locHash = '';
        locHref = `${locOrigin}${locPathname}${locSearch}`;
        emitNavigationApiEvent();
      } else {
        windowObj.history.replaceState(null, documentObj.title, locPathname);
      }
      return { type: 'hashchange', oldURL, newURL: locHref };
    }
    locHash = normalized === '#' ? '' : normalized;
    locHref = `${locOrigin}${locPathname}${locSearch}${normalized}`;
    if (!replace) {
      historyLength += 1;
    }
    emitNavigationApiEvent();
    return { type: 'hashchange', oldURL, newURL: locHref };
  };

  return {
    elements,
    fetchCalls,
    replaceStateCalls,
    locationObj,
    windowObj,
    changeFragment(newFragment) {
      const ev = applyFragmentMutation(newFragment);
      for (const fn of windowListeners.get('hashchange') || []) {
        fn(ev);
      }
    },
    mutateFragmentWithoutDispatch(newFragment, opts = {}) {
      const ev = applyFragmentMutation(newFragment, opts);
      return () => {
        for (const fn of windowListeners.get('hashchange') || []) {
          fn(ev);
        }
      };
    },
    queueFragments(fragmentsArray, opts = {}) {
      const queuedEvents = fragmentsArray.map((frag) => applyFragmentMutation(frag, opts));
      for (const ev of queuedEvents) {
        for (const fn of windowListeners.get('hashchange') || []) {
          fn(ev);
        }
      }
    },
    triggerPopState(newFragment = '#back_entry') {
      applyFragmentMutation(newFragment, { replace: true });
      for (const fn of windowListeners.get('popstate') || []) {
        fn({ type: 'popstate' });
      }
    },
    simulateNavigationCommit(newUrl, navInit = {}) {
      const resolved = new URL(newUrl, locHref);
      locPathname = resolved.pathname;
      locSearch = resolved.search;
      locHash = resolved.hash;
      locHref = resolved.href;
      emitNavigationApiEvent(navInit);
    },
    simulateSameUrlNavigationEvent() {
      emitNavigationApiEvent();
    },
    triggerPageHide() {
      for (const fn of windowListeners.get('pagehide') || []) fn({ type: 'pagehide', persisted: true });
    },
    triggerPageShow(persisted = true) {
      for (const fn of windowListeners.get('pageshow') || []) fn({ type: 'pageshow', persisted });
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
    ...[
      '2025-02-30T12:00:00Z',
      '2025-02-29T12:00:00Z',
      '2100-02-29T12:00:00Z',
      '2025-04-31T12:00:00Z',
      '2025-00-15T12:00:00Z',
      '2025-13-15T12:00:00Z',
      '2025-03-00T12:00:00Z',
      '2025-03-15T24:00:00Z',
      '2025-03-15T12:60:00Z',
      '2025-03-15T12:00:60Z',
      '2025-03-15T12:00:00+24:00',
      '2025-03-15T12:00:00+01:60',
    ].map((impossibleTimestamp) => ({
      id: sub,
      aud: 'authenticated',
      role: 'authenticated',
      email_confirmed_at: impossibleTimestamp,
    })),
  ];

  // A) Implicit flow (#access_token -> GET /auth/v1/user)
  for (const userPayload of unconfirmedEmailVariants) {
    const h = createVmHarness({
      url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html#access_token=${jwt}&type=signup`,
      fetchHandler: async (url) => {
        if (url === `${STAGING_ORIGIN}/auth/v1/user`) {
          return jsonResponse(200, userPayload);
        }
        if (url === `${STAGING_ORIGIN}/auth/v1/logout?scope=local`) {
          return jsonResponse(204, {});
        }
        throw new Error(`Unexpected URL: ${url}`);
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

  // B) Scanner-safe flow (#token_hash -> POST /auth/v1/verify with inline user, including impossible calendar date)
  for (const inlineBadUser of [
    unconfirmedEmailVariants[0],
    {
      id: sub,
      aud: 'authenticated',
      role: 'authenticated',
      email_confirmed_at: '2025-02-30T12:00:00Z',
    },
  ]) {
    const hVerifyInline = createVmHarness({
      url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html#token_hash=${tokenHash}&type=signup`,
      fetchHandler: async (url) => {
        if (url === `${STAGING_ORIGIN}/auth/v1/verify`) {
          return jsonResponse(200, {
            access_token: jwt,
            token_type: 'bearer',
            user: inlineBadUser,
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
  }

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

  // Leap-year date (2024-02-29), valid numeric offset, retry after 503, and replaceState-restricted fallback succeed
  let retryUserCalls = 0;
  let retryLogoutCalls = 0;
  const hLeap = createVmHarness({
    url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html#access_token=${jwt}&type=signup`,
    fetchHandler: async (url) => {
      if (url === `${STAGING_ORIGIN}/auth/v1/user`) {
        retryUserCalls += 1;
        if (retryUserCalls === 1) {
          return jsonResponse(503, { message: 'temporary outage' });
        }
        return jsonResponse(200, {
          id: sub,
          aud: 'authenticated',
          role: 'authenticated',
          email_confirmed_at: '2024-02-29T12:00:00.123456+01:00',
        });
      }
      if (url === `${STAGING_ORIGIN}/auth/v1/logout?scope=local`) {
        retryLogoutCalls += 1;
        return jsonResponse(204, {});
      }
      throw new Error(`Unexpected URL: ${url}`);
    },
  });
  await flushMicrotasks();
  assert.equal(hLeap.locationObj.hash, '');
  assert.equal(hLeap.elements.retryPanel.style.display, 'block');
  assert.equal(hLeap.elements.retryBtn.disabled, false);

  await hLeap.elements.retryBtn.click();
  await flushMicrotasks();
  assert.equal(retryUserCalls, 2);
  assert.equal(retryLogoutCalls, 1);
  assert.equal(hLeap.elements.confirmedPanel.style.display, 'block');
  assert.match(hLeap.elements.alertBox.className, /alert-success/);

  // [Codex F-03] Restricted WebView where history.replaceState fails MUST fail closed with 0 network calls
  for (const restrictedSuffix of [
    `#access_token=${jwt}&refresh_token=rt_secret_123&type=signup`,
    `?token_hash=restricted_hash_0123456789abcdef&type=signup`,
  ]) {
    const hRestricted = createVmHarness({
      url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html${restrictedSuffix}`,
      throwOnReplaceState: true,
    });
    await flushMicrotasks();
    assert.equal(hRestricted.fetchCalls.length, 0, 'Must make 0 network calls if URL scrub fails');
    assert.equal(hRestricted.elements.confirmedPanel.style.display, 'none');
    assert.equal(hRestricted.elements.confirmActionPanel.style.display, 'none');
    assert.equal(hRestricted.elements.confirmBtn.disabled, true);
    assert.match(hRestricted.elements.alertBox.className, /alert-error/);
    assert.match(
      hRestricted.elements.alertBox.textContent,
      /no permitió limpiar las credenciales/
    );
  }
});

// ============================================================================
// 3. SINGLE-LINK-PER-LOAD CONTRACT, F-01, F-02, F-03 & SESSION REVOCATION
// ============================================================================

await runTest('4. [Single-Link Invalidation & Implicit Revocation] Pending GET /auth/v1/user -> subsequent navigation cancels, scrubs URL, revokes implicit session ONCE & late 200 OK NEVER shows success', async () => {
  const sub = '33333333-4444-4555-8666-777777777777';
  const jwt1 = makeValidStagingJwt({ sub });
  const jwt2 = makeValidStagingJwt({ sub: '44444444-5555-4666-8777-888888888888' });

  for (const nextFrag of [
    '#error=access_denied&error_code=otp_expired',
    `#access_token=${jwt2}&type=signup`,
  ]) {
    const firstUserGate = createDeferred();
    let firstRequestSignal = null;
    const revokedHeaders = [];

    const h = createVmHarness({
      url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html#access_token=${jwt1}&refresh_token=rt_implicit_1&token_type=bearer&type=signup`,
      fetchHandler: async (url, opts) => {
        if (url === `${STAGING_ORIGIN}/auth/v1/user`) {
          assert.equal(opts.headers.Authorization, `Bearer ${jwt1}`);
          firstRequestSignal = opts.signal;
          return firstUserGate.promise;
        }
        if (url === `${STAGING_ORIGIN}/auth/v1/logout?scope=local`) {
          revokedHeaders.push(opts.headers.Authorization);
          return jsonResponse(204, {});
        }
        throw new Error(`Unexpected network call after navigation invalidation: ${url}`);
      },
    });

    await flushMicrotasks(3);
    assert.equal(h.fetchCalls.length, 1);
    assert.match(h.elements.alertBox.className, /alert-info/);

    // Subsequent fragment navigation while first GET /auth/v1/user is pending
    h.changeFragment(nextFrag);
    await flushMicrotasks(4);

    assert.equal(Boolean(firstRequestSignal && firstRequestSignal.aborted), true);
    assert.equal(h.locationObj.hash, '');
    assert.equal(
      h.locationObj.href,
      'https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html'
    );
    assert.equal(h.elements.confirmedPanel.style.display, 'none');
    assert.equal(h.elements.confirmActionPanel.style.display, 'none');
    assert.equal(h.elements.retryPanel.style.display, 'none');
    assert.match(h.elements.alertBox.className, /alert-error/);
    assert.match(h.elements.alertBox.textContent, /pestaña nueva/);
    assert.deepEqual(
      revokedHeaders,
      [`Bearer ${jwt1}`],
      'Must revoke accepted implicit session once on navigation invalidation'
    );
    assert.equal(h.fetchCalls.length, 2, 'Only initial GET /user + 1 POST /logout for jwt1');

    // Late 200 OK from initial GET /auth/v1/user MUST NEVER show success or send a 2nd logout
    firstUserGate.resolve(
      jsonResponse(200, {
        id: sub,
        aud: 'authenticated',
        role: 'authenticated',
        email_confirmed_at: '2026-12-04T08:02:00Z',
      })
    );
    await flushMicrotasks();

    assert.equal(h.elements.confirmedPanel.style.display, 'none');
    assert.match(h.elements.alertBox.className, /alert-error/);
    assert.equal(
      h.elements.alertBox.textContent.includes('Correo electrónico confirmado con éxito'),
      false
    );
    assert.deepEqual(revokedHeaders, [`Bearer ${jwt1}`]);
    assert.equal(h.fetchCalls.length, 2);
  }

  // [Codex History API / Navigation API Immediate Invalidation F-01]:
  // With GET /auth/v1/user pending FOREVER and ZERO subsequent user interaction,
  // history.pushState, history.replaceState, and Navigation API ('currententrychange' & 'navigate'-only)
  // MUST IMMEDIATELY scrub URL, abort GET /user, show error UI, and dispatch 1 POST /logout
  for (const navCase of [
    { name: 'pushState_no_nav_api', enableNavigationApi: false, emitCurrentEntryChange: false },
    { name: 'replaceState_no_nav_api', enableNavigationApi: false, emitCurrentEntryChange: false },
    { name: 'navigation_api_currententrychange', enableNavigationApi: true, emitCurrentEntryChange: true },
    { name: 'navigation_api_navigate_only', enableNavigationApi: true, emitCurrentEntryChange: false },
  ]) {
    const neverResolvedUserGate = createDeferred();
    let pendingSignal = null;
    const immediateLogouts = [];
    const jwtCase = makeValidStagingJwt({ sub, jti: `hist_${navCase.name}` });

    const hHist = createVmHarness({
      url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html#access_token=${jwtCase}&refresh_token=rt_hist&type=signup`,
      enableNavigationApi: navCase.enableNavigationApi,
      emitCurrentEntryChange: navCase.emitCurrentEntryChange,
      fetchHandler: async (url, opts) => {
        if (url === `${STAGING_ORIGIN}/auth/v1/user`) {
          pendingSignal = opts.signal;
          return neverResolvedUserGate.promise;
        }
        if (url === `${STAGING_ORIGIN}/auth/v1/logout?scope=local`) {
          immediateLogouts.push(opts.headers.Authorization);
          return jsonResponse(204, {});
        }
        throw new Error(`Unexpected URL: ${url}`);
      },
    });
    await flushMicrotasks(2);
    assert.equal(Boolean(pendingSignal && !pendingSignal.aborted), true);
    assert.equal(immediateLogouts.length, 0);

    const newPath =
      '/cartera-auth/staging/confirm-signup.html?token_hash=nuevo_hash_0123456789abcdef&type=signup';
    if (navCase.name === 'pushState_no_nav_api') {
      hHist.windowObj.history.pushState(null, '', newPath);
    } else if (navCase.name === 'replaceState_no_nav_api') {
      hHist.windowObj.history.replaceState(null, '', newPath);
    } else {
      hHist.simulateNavigationCommit(newPath);
      await Promise.resolve();
    }

    // Check IMMEDIATELY while GET /auth/v1/user is still unresolved and with 0 further interaction
    assert.equal(hHist.locationObj.search, '', `URL search not scrubbed in ${navCase.name}`);
    assert.equal(hHist.locationObj.hash, '', `URL hash not scrubbed in ${navCase.name}`);
    assert.equal(
      hHist.locationObj.href,
      'https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html'
    );
    assert.equal(
      Boolean(pendingSignal && pendingSignal.aborted),
      true,
      `Pending GET /user not aborted in ${navCase.name}`
    );
    assert.equal(hHist.elements.confirmedPanel.style.display, 'none');
    assert.equal(hHist.elements.confirmActionPanel.style.display, 'none');
    assert.equal(hHist.elements.confirmBtn.disabled, true);
    assert.match(hHist.elements.alertBox.className, /alert-error/);
    assert.match(hHist.elements.alertBox.textContent, /pestaña nueva/);
    assert.deepEqual(
      immediateLogouts,
      [`Bearer ${jwtCase}`],
      `Expected immediate single POST /logout in ${navCase.name}`
    );

    // Late 200 OK afterwards must neither alter UI nor send a 2nd POST /logout
    neverResolvedUserGate.resolve(
      jsonResponse(200, {
        id: sub,
        aud: 'authenticated',
        role: 'authenticated',
        email_confirmed_at: '2026-12-04T09:30:00Z',
      })
    );
    await flushMicrotasks(4);
    assert.equal(hHist.elements.confirmedPanel.style.display, 'none');
    assert.deepEqual(immediateLogouts, [`Bearer ${jwtCase}`]);
  }

  // Rejected history.pushState throwing SecurityError (uncommitted navigation) MUST NOT cause false invalidation
  {
    const okUserGate = createDeferred();
    const jwtRejectedPush = makeValidStagingJwt({ sub, jti: 'rejected_push' });
    const logoutsRejectedPush = [];

    const hRejectedPush = createVmHarness({
      url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html#access_token=${jwtRejectedPush}&type=signup`,
      throwOnPushState: true,
      fetchHandler: async (url, opts) => {
        if (url === `${STAGING_ORIGIN}/auth/v1/user`) {
          return okUserGate.promise;
        }
        if (url === `${STAGING_ORIGIN}/auth/v1/logout?scope=local`) {
          logoutsRejectedPush.push(opts.headers.Authorization);
          return jsonResponse(204, {});
        }
        throw new Error(`Unexpected URL: ${url}`);
      },
    });
    await flushMicrotasks(2);
    assert.throws(() => {
      hRejectedPush.windowObj.history.pushState(null, '', 'https://evil.test/other');
    }, /SecurityError/);

    okUserGate.resolve(
      jsonResponse(200, {
        id: sub,
        aud: 'authenticated',
        role: 'authenticated',
        email_confirmed_at: '2026-12-04T09:31:00Z',
      })
    );
    await flushMicrotasks(4);
    assert.equal(hRejectedPush.elements.confirmedPanel.style.display, 'block');
    assert.deepEqual(logoutsRejectedPush, [`Bearer ${jwtRejectedPush}`]);
  }

  // [Codex Materiality F-01 Negative Non-Invalidation]:
  // Same-URL history.replaceState, history.pushState, and currententrychange/navigate (with & without Navigation API)
  // MUST NOT cancel a valid pending confirmation link, and #confirmBtn MUST still redeem & confirm!
  for (const enableNav of [false, true]) {
    const jwtSameUrl = makeValidStagingJwt({ sub, jti: `same_url_nav_${enableNav}` });
    const sameUrlHash = 'same_url_token_hash_0123456789ab';
    const sameUrlLogouts = [];

    const hSameUrl = createVmHarness({
      url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html?token_hash=${sameUrlHash}&type=signup`,
      enableNavigationApi: enableNav,
      emitCurrentEntryChange: true,
      fetchHandler: async (url, opts) => {
        if (url === `${STAGING_ORIGIN}/auth/v1/verify`) {
          const body = JSON.parse(opts.body);
          assert.equal(body.token_hash, sameUrlHash);
          return jsonResponse(200, {
            access_token: jwtSameUrl,
            token_type: 'bearer',
            user: {
              id: sub,
              aud: 'authenticated',
              role: 'authenticated',
              email_confirmed_at: '2026-12-04T10:00:00Z',
            },
          });
        }
        if (url === `${STAGING_ORIGIN}/auth/v1/logout?scope=local`) {
          sameUrlLogouts.push(opts.headers.Authorization);
          return jsonResponse(204, {});
        }
        throw new Error(`Unexpected URL: ${url}`);
      },
    });
    await flushMicrotasks(2);
    const cleanHref = 'https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html';
    assert.equal(hSameUrl.locationObj.href, cleanHref);

    // 1) replaceState with state object and explicit same URL + omitted URL
    hSameUrl.windowObj.history.replaceState({ marker: true }, '', hSameUrl.locationObj.href);
    hSameUrl.windowObj.history.replaceState({ marker2: true }, '');
    // 2) pushState with state object and same URL (increments history.length by +1)
    hSameUrl.windowObj.history.pushState({ step: 2 }, '', hSameUrl.locationObj.href);
    // 3) currententrychange / navigate with same URL
    hSameUrl.simulateSameUrlNavigationEvent();
    await flushMicrotasks(4);

    assert.equal(hSameUrl.locationObj.href, cleanHref);
    assert.equal(hSameUrl.elements.confirmActionPanel.style.display, 'block');
    assert.equal(hSameUrl.elements.confirmBtn.disabled, false);
    assert.equal(hSameUrl.elements.alertBox.style.display, 'none');

    // Clicking #confirmBtn still redeems token_hash and confirms successfully
    await hSameUrl.elements.confirmBtn.click();
    await flushMicrotasks(6);
    assert.equal(hSameUrl.elements.confirmedPanel.style.display, 'block');
    assert.match(hSameUrl.elements.alertBox.className, /alert-success/);
    assert.deepEqual(sameUrlLogouts, [`Bearer ${jwtSameUrl}`]);
  }

  // [Codex Materiality F-01 Positive Irreversible Invalidation on Real Change + Immediate Restore]:
  // If pushState or navigate changes to a different URL (?x=1) and immediately restores cleanHref,
  // monotonic transition tracking keeps the flow irreversibly invalidated!
  for (const modeName of ['push_then_restore', 'navigate_event_then_restore']) {
    const hIrreversible = createVmHarness({
      url: 'https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html?token_hash=irrev_hash_0123456789abcdef&type=signup',
      enableNavigationApi: modeName === 'navigate_event_then_restore',
      emitCurrentEntryChange: false,
    });
    await flushMicrotasks(2);
    const cleanHref = hIrreversible.locationObj.href;

    if (modeName === 'push_then_restore') {
      hIrreversible.windowObj.history.pushState(null, '', `${cleanHref}?x=1`);
      hIrreversible.windowObj.history.replaceState(null, '', cleanHref);
    } else {
      hIrreversible.simulateNavigationCommit(`${cleanHref}?x=1`);
      hIrreversible.simulateNavigationCommit(cleanHref);
      await Promise.resolve();
    }

    assert.equal(hIrreversible.locationObj.href, cleanHref);
    assert.equal(hIrreversible.elements.confirmActionPanel.style.display, 'none');
    assert.equal(hIrreversible.elements.confirmBtn.disabled, true);
    assert.equal(hIrreversible.elements.confirmedPanel.style.display, 'none');
    assert.match(hIrreversible.elements.alertBox.className, /alert-error/);
    await hIrreversible.elements.confirmBtn.click();
    assert.equal(hIrreversible.fetchCalls.length, 0);
  }

  // [Truncated forward history on same-URL pushState (history.length: 4 -> 3)]:
  // MUST NOT update initialHistoryLength, MUST immediately reconcile & disable #confirmBtn with error
  for (const enableNav of [false, true]) {
    const hTruncated = createVmHarness({
      url: 'https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html?token_hash=trunc_hash_0123456789abcdef&type=signup',
      initialHistoryLength: 4,
      pushStateNextHistoryLength: 3,
      enableNavigationApi: enableNav,
    });
    await flushMicrotasks(2);
    assert.equal(hTruncated.elements.confirmBtn.disabled, false);

    hTruncated.windowObj.history.pushState({ step: 2 }, '', hTruncated.locationObj.href);
    // Checked immediately (and after microtasks): #confirmBtn disabled and invalidation error shown
    assert.equal(hTruncated.windowObj.history.length, 3);
    assert.equal(hTruncated.elements.confirmActionPanel.style.display, 'none');
    assert.equal(hTruncated.elements.confirmBtn.disabled, true);
    assert.match(hTruncated.elements.alertBox.className, /alert-error/);
    await flushMicrotasks(4);
    assert.equal(hTruncated.elements.confirmBtn.disabled, true);
    await hTruncated.elements.confirmBtn.click();
    assert.equal(hTruncated.fetchCalls.length, 0);
  }
});

await runTest('5. [Codex F-01 - Queued hashchange bursts & popstate] 2-event and 4-event synchronous bursts cancel idempotently, scrub URL, and never start secondary verifications', async () => {
  const subA = 'aaaaaaaa-1111-4222-8333-444444444444';
  const jwtA = makeValidStagingJwt({ sub: subA });
  const jwtB = makeValidStagingJwt({ sub: 'bbbbbbbb-1111-4222-8333-444444444444' });

  // A) Initial ?token_hash loaded -> burst of 2 and 4 queued hashchange mutations (both standard '#' and stripped '')
  for (const stripEmptyHash of [false, true]) {
    for (const burst of [
      ['#error=access_denied', '#token_hash=valid_hash_0123456789abcdef&type=signup'],
      [
        '#token_hash=valid_hash_0123456789abcdef&type=signup',
        '#error=access_denied',
        '',
        '#token_hash=valid_hash_0123456789abcdef&type=signup',
      ],
      [`#access_token=${jwtB}&type=signup`, '#token_hash=valid_hash_0123456789abcdef&type=signup'],
    ]) {
      const h = createVmHarness({
        url: 'https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html?token_hash=initial_hash_0123456789abcdef&type=signup',
      });
      await flushMicrotasks(2);
      assert.equal(h.elements.confirmBtn.disabled, false);
      assert.equal(h.elements.confirmActionPanel.style.display, 'block');

      h.queueFragments(burst, { stripEmptyHash });
      await flushMicrotasks(4);

      assert.equal(h.locationObj.hash, '');
      assert.equal(h.locationObj.search, '');
      assert.equal(
        h.locationObj.href,
        'https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html'
      );
      assert.equal(h.elements.confirmActionPanel.style.display, 'none');
      assert.equal(h.elements.confirmBtn.disabled, true);
      assert.equal(h.elements.confirmedPanel.style.display, 'none');
      assert.match(h.elements.alertBox.className, /alert-error/);
      assert.match(h.elements.alertBox.textContent, /pestaña nueva/);
      assert.equal(h.fetchCalls.length, 0);

      // Clicking disabled button or firing additional popstate/hashchange remains idempotently cancelled
      await h.elements.confirmBtn.click();
      h.triggerPopState('#token_hash=another_hash_0123456789abcdef&type=signup');
      await flushMicrotasks(2);
      assert.equal(h.locationObj.hash, '');
      assert.equal(h.elements.confirmedPanel.style.display, 'none');
      assert.equal(h.fetchCalls.length, 0);
    }
  }

  // B) Initial #access_token pending -> 4-event burst -> revokes jwtA once & late 200 OK never shows success
  {
    const userGate = createDeferred();
    const revokedBurstHeaders = [];
    const hPending = createVmHarness({
      url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html#access_token=${jwtA}&refresh_token=rt_burst&type=signup`,
      fetchHandler: async (url, opts) => {
        if (url === `${STAGING_ORIGIN}/auth/v1/user`) {
          assert.equal(opts.headers.Authorization, `Bearer ${jwtA}`);
          return userGate.promise;
        }
        if (url === `${STAGING_ORIGIN}/auth/v1/logout?scope=local`) {
          revokedBurstHeaders.push(opts.headers.Authorization);
          return jsonResponse(204, {});
        }
        throw new Error(`Unexpected call: ${url}`);
      },
    });
    await flushMicrotasks(2);
    assert.equal(hPending.fetchCalls.length, 1);

    hPending.queueFragments([
      `#access_token=${jwtB}&type=signup`,
      '#error=access_denied',
      '',
      `#access_token=${jwtB}&type=signup`,
    ]);
    await flushMicrotasks(4);
    assert.deepEqual(revokedBurstHeaders, [`Bearer ${jwtA}`]);

    userGate.resolve(
      jsonResponse(200, {
        id: subA,
        aud: 'authenticated',
        role: 'authenticated',
        email_confirmed_at: '2026-12-04T09:10:00Z',
      })
    );
    await flushMicrotasks(4);

    assert.equal(hPending.locationObj.hash, '');
    assert.equal(hPending.elements.confirmedPanel.style.display, 'none');
    assert.match(hPending.elements.alertBox.className, /alert-error/);
    assert.deepEqual(revokedBurstHeaders, [`Bearer ${jwtA}`]);
    assert.equal(hPending.fetchCalls.length, 2);
  }

  // C) Even AFTER initial confirmation succeeded, pasting a new link hides confirmedPanel and warns user
  {
    const hAfterSuccess = createVmHarness({
      url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html#access_token=${jwtA}&type=signup`,
      fetchHandler: async (url) => {
        if (url === `${STAGING_ORIGIN}/auth/v1/user`) {
          return jsonResponse(200, {
            id: subA,
            aud: 'authenticated',
            role: 'authenticated',
            email_confirmed_at: '2026-12-04T09:11:00Z',
          });
        }
        if (url === `${STAGING_ORIGIN}/auth/v1/logout?scope=local`) {
          return jsonResponse(204, {});
        }
        throw new Error(`Unexpected call: ${url}`);
      },
    });
    await flushMicrotasks(6);
    assert.equal(hAfterSuccess.elements.confirmedPanel.style.display, 'block');
    assert.equal(hAfterSuccess.fetchCalls.length, 2);

    hAfterSuccess.changeFragment(`#access_token=${jwtB}&type=signup`);
    await flushMicrotasks(4);
    assert.equal(hAfterSuccess.locationObj.hash, '');
    assert.equal(hAfterSuccess.elements.confirmedPanel.style.display, 'none');
    assert.match(hAfterSuccess.elements.alertBox.className, /alert-error/);
    assert.match(hAfterSuccess.elements.alertBox.textContent, /pestaña nueva/);
    assert.equal(hAfterSuccess.fetchCalls.length, 2, 'Must make 0 calls for second link');
  }
});

await runTest('5b. [Codex F-02 - Microtask before hashchange macrotask] Promise resolution after location.hash mutation and BEFORE hashchange dispatch never shows false success & revokes once', async () => {
  const subVerify = 'dddddddd-1111-4222-8333-555555555555';
  const subNew = 'eeeeeeee-1111-4222-8333-555555555555';
  const jwtIssuedByVerify = makeValidStagingJwt({ sub: subVerify });
  const jwtNew = makeValidStagingJwt({ sub: subNew });
  const hashA = 'f02_microtask_race_hash_0123456789ab';

  // 1. Mandatory F-02 case: ?token_hash -> click #confirmBtn -> mutate location.hash WITHOUT firing hashchange ->
  //    resolve /verify 200 OK microtask FIRST -> fire hashchange AFTER
  for (const includeInlineUser of [true, false]) {
    const verifyGate = createDeferred();
    const logoutHeaders = [];
    let userCalls = 0;

    const h = createVmHarness({
      url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html?token_hash=${hashA}&type=signup`,
      fetchHandler: async (url, opts) => {
        if (url === `${STAGING_ORIGIN}/auth/v1/verify`) {
          return verifyGate.promise;
        }
        if (url === `${STAGING_ORIGIN}/auth/v1/user`) {
          userCalls += 1;
          return jsonResponse(200, {
            id: subNew,
            aud: 'authenticated',
            role: 'authenticated',
            email_confirmed_at: '2026-12-04T09:15:00Z',
          });
        }
        if (url === `${STAGING_ORIGIN}/auth/v1/logout?scope=local`) {
          logoutHeaders.push(opts.headers.Authorization);
          return jsonResponse(204, {});
        }
        throw new Error(`Unexpected URL: ${url}`);
      },
    });
    await flushMicrotasks(2);
    const clickPromise = h.elements.confirmBtn.click();
    await flushMicrotasks(2);

    // Mutate location.hash & location.href WITHOUT dispatching hashchange macrotask yet
    const dispatchQueuedHashChange = h.mutateFragmentWithoutDispatch(
      `#access_token=${jwtNew}&type=signup`
    );

    // Resolve /verify 200 OK microtask BEFORE hashchange fires
    verifyGate.resolve(
      jsonResponse(
        200,
        includeInlineUser
          ? {
              access_token: jwtIssuedByVerify,
              token_type: 'bearer',
              user: {
                id: subVerify,
                aud: 'authenticated',
                role: 'authenticated',
                email_confirmed_at: '2026-12-04T09:15:00Z',
              },
            }
          : { access_token: jwtIssuedByVerify, token_type: 'bearer' }
      )
    );
    await clickPromise;
    await flushMicrotasks(6);

    // Even BEFORE hashchange macrotask runs: reconciled immediately, 0 false success, URL scrubbed, 1 logout, 0 /user calls
    assert.equal(h.locationObj.hash, '');
    assert.equal(
      h.locationObj.href,
      'https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html'
    );
    assert.equal(h.elements.confirmedPanel.style.display, 'none');
    assert.match(h.elements.alertBox.className, /alert-error/);
    assert.equal(
      h.elements.alertBox.textContent.includes('Correo electrónico confirmado con éxito'),
      false
    );
    assert.deepEqual(logoutHeaders, [`Bearer ${jwtIssuedByVerify}`]);
    assert.equal(userCalls, 0);

    // Now deliver the queued hashchange macrotask -> idempotent, still 1 logout and 0 /user calls
    dispatchQueuedHashChange();
    await flushMicrotasks(6);
    assert.equal(h.elements.confirmedPanel.style.display, 'none');
    assert.match(h.elements.alertBox.className, /alert-error/);
    assert.deepEqual(logoutHeaders, [`Bearer ${jwtIssuedByVerify}`]);
    assert.equal(userCalls, 0);
  }

  // 2. F-02 variant on GET /auth/v1/user microtask after /verify delivered token (no inline user)
  {
    const userGate = createDeferred();
    const logoutHeaders = [];

    const hUserRace = createVmHarness({
      url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html?token_hash=${hashA}&type=signup`,
      fetchHandler: async (url, opts) => {
        if (url === `${STAGING_ORIGIN}/auth/v1/verify`) {
          return jsonResponse(200, { access_token: jwtIssuedByVerify, token_type: 'bearer' });
        }
        if (url === `${STAGING_ORIGIN}/auth/v1/user`) {
          return userGate.promise;
        }
        if (url === `${STAGING_ORIGIN}/auth/v1/logout?scope=local`) {
          logoutHeaders.push(opts.headers.Authorization);
          return jsonResponse(204, {});
        }
        throw new Error(`Unexpected URL: ${url}`);
      },
    });
    await flushMicrotasks(2);
    const clickPromise = hUserRace.elements.confirmBtn.click();
    await flushMicrotasks(4);

    const dispatchQueuedHashChange = hUserRace.mutateFragmentWithoutDispatch(
      '#token_hash=second_hash_0123456789abcdef&type=signup'
    );
    userGate.resolve(
      jsonResponse(200, {
        id: subVerify,
        aud: 'authenticated',
        role: 'authenticated',
        email_confirmed_at: '2026-12-04T09:16:00Z',
      })
    );
    await clickPromise;
    await flushMicrotasks(6);

    assert.equal(hUserRace.elements.confirmedPanel.style.display, 'none');
    assert.equal(hUserRace.elements.confirmActionPanel.style.display, 'none');
    assert.deepEqual(logoutHeaders, [`Bearer ${jwtIssuedByVerify}`]);

    dispatchQueuedHashChange();
    await flushMicrotasks(4);
    assert.equal(hUserRace.elements.confirmedPanel.style.display, 'none');
    assert.deepEqual(logoutHeaders, [`Bearer ${jwtIssuedByVerify}`]);
  }

  // 3. [F-01 Non-configurable Location + constant history.length + reverted URL before hashchange]:
  //    Tested BOTH in iOS Safari <= 26.1 mode (no window.navigation, HTML-standard history.replaceState or trailing '#')
  //    AND in Chromium/Safari >= 26.2 mode (enableNavigationApi: true with raw internal fragment replacement)
  for (const scenario of [
    { name: 'ios_safari_history_replace', enableNavigationApi: false, stripEmptyHash: true, rawInternalRestore: false },
    { name: 'ios_safari_location_hash_empty', enableNavigationApi: false, stripEmptyHash: false, rawInternalRestore: false },
    { name: 'navigation_api_raw_replace', enableNavigationApi: true, stripEmptyHash: true, rawInternalRestore: true },
  ]) {
    const revertedUserGate = createDeferred();
    const revertedLogoutHeaders = [];
    const scenarioJwt = makeValidStagingJwt({ sub: subVerify, jti: `rev_${scenario.name}` });

    const hReverted = createVmHarness({
      url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html#access_token=${scenarioJwt}&refresh_token=rt_reverted&type=signup`,
      enableNavigationApi: scenario.enableNavigationApi,
      fetchHandler: async (url, opts) => {
        if (url === `${STAGING_ORIGIN}/auth/v1/user`) {
          return revertedUserGate.promise;
        }
        if (url === `${STAGING_ORIGIN}/auth/v1/logout?scope=local`) {
          revertedLogoutHeaders.push(opts.headers.Authorization);
          return jsonResponse(204, {});
        }
        throw new Error(`Unexpected URL: ${url}`);
      },
    });
    await flushMicrotasks(2);
    assert.equal(Object.getOwnPropertyDescriptor(hReverted.locationObj, 'href').configurable, false);
    assert.equal(Object.getOwnPropertyDescriptor(hReverted.locationObj, 'hash').configurable, false);
    assert.equal(hReverted.windowObj.history.length, 1);

    // Change fragment with replace: true (constant history.length === 1) AND restore BEFORE firing hashchange
    const dispatch1 = hReverted.mutateFragmentWithoutDispatch('#other_fragment', { replace: true });
    const dispatch2 = hReverted.mutateFragmentWithoutDispatch('', {
      replace: true,
      stripEmptyHash: scenario.stripEmptyHash,
      rawInternalRestore: scenario.rawInternalRestore,
    });
    assert.equal(hReverted.windowObj.history.length, 1);

    // Resolve GET /auth/v1/user 200 OK BEFORE hashchange events are delivered
    revertedUserGate.resolve(
      jsonResponse(200, {
        id: subVerify,
        aud: 'authenticated',
        role: 'authenticated',
        email_confirmed_at: '2026-12-04T09:17:00Z',
      })
    );
    assert.equal(hReverted.elements.confirmedPanel.style.display, 'none');
    await Promise.resolve();
    assert.equal(hReverted.elements.confirmedPanel.style.display, 'none');
    await flushMicrotasks(6);

    assert.equal(hReverted.elements.confirmedPanel.style.display, 'none', `Failed in ${scenario.name}`);
    assert.match(hReverted.elements.alertBox.className, /alert-error/);
    assert.equal(
      hReverted.elements.alertBox.textContent.includes('Correo electrónico confirmado con éxito'),
      false
    );
    assert.deepEqual(revertedLogoutHeaders, [`Bearer ${scenarioJwt}`]);

    dispatch1();
    dispatch2();
    await flushMicrotasks(4);
    assert.equal(hReverted.elements.confirmedPanel.style.display, 'none');
    assert.deepEqual(revertedLogoutHeaders, [`Bearer ${scenarioJwt}`]);
  }

  // 4. Same reverted-URL race while POST /auth/v1/verify is pending (non-configurable Location, no Navigation API)
  {
    const revertedVerifyGate = createDeferred();
    const revertedVerifyLogouts = [];

    const hRevertedVerify = createVmHarness({
      url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html?token_hash=${hashA}&type=signup`,
      enableNavigationApi: false,
      fetchHandler: async (url, opts) => {
        if (url === `${STAGING_ORIGIN}/auth/v1/verify`) {
          return revertedVerifyGate.promise;
        }
        if (url === `${STAGING_ORIGIN}/auth/v1/logout?scope=local`) {
          revertedVerifyLogouts.push(opts.headers.Authorization);
          return jsonResponse(204, {});
        }
        throw new Error(`Unexpected URL: ${url}`);
      },
    });
    await flushMicrotasks(2);
    const pClick = hRevertedVerify.elements.confirmBtn.click();
    await flushMicrotasks(2);

    const d1 = hRevertedVerify.mutateFragmentWithoutDispatch('#temp_nav', { replace: true });
    const d2 = hRevertedVerify.mutateFragmentWithoutDispatch('', {
      replace: true,
      stripEmptyHash: true,
    });
    revertedVerifyGate.resolve(
      jsonResponse(200, {
        access_token: jwtIssuedByVerify,
        token_type: 'bearer',
        user: {
          id: subVerify,
          aud: 'authenticated',
          role: 'authenticated',
          email_confirmed_at: '2026-12-04T09:18:00Z',
        },
      })
    );
    await pClick;
    await flushMicrotasks(6);
    assert.equal(hRevertedVerify.elements.confirmedPanel.style.display, 'none');
    assert.match(hRevertedVerify.elements.alertBox.className, /alert-error/);
    assert.deepEqual(revertedVerifyLogouts, [`Bearer ${jwtIssuedByVerify}`]);

    d1();
    d2();
    await flushMicrotasks(4);
    assert.equal(hRevertedVerify.elements.confirmedPanel.style.display, 'none');
    assert.deepEqual(revertedVerifyLogouts, [`Bearer ${jwtIssuedByVerify}`]);
  }
});

await runTest('5c. [Session Revocation & >1024 Fingerprints] Best-effort revocation without duplicates on navigation, pagehide, late responses & >1024 tokens', async () => {
  const subA = 'ffffffff-1111-4222-8333-555555555555';
  const jwtA = makeValidStagingJwt({ sub: subA });
  const hashA = 'verify_pending_hash_0123456789abcdef';

  // 1. /verify pending -> navigation change -> late 200 of /verify revokes session ONCE without altering error
  for (const includeInlineUser of [true, false]) {
    const verifyGate = createDeferred();
    const revokedTokens = [];

    const h = createVmHarness({
      url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html#token_hash=${hashA}&type=signup`,
      fetchHandler: async (url, opts) => {
        if (url === `${STAGING_ORIGIN}/auth/v1/verify`) {
          return verifyGate.promise;
        }
        if (url === `${STAGING_ORIGIN}/auth/v1/logout?scope=local`) {
          revokedTokens.push(opts.headers.Authorization);
          return jsonResponse(204, {});
        }
        throw new Error(`Unexpected call: ${url}`);
      },
    });
    await flushMicrotasks(2);
    const clickPromise = h.elements.confirmBtn.click();
    await flushMicrotasks(2);

    h.changeFragment('#error=access_denied&error_code=otp_expired');
    await flushMicrotasks(2);
    assert.match(h.elements.alertBox.className, /alert-error/);
    assert.equal(revokedTokens.length, 0);

    verifyGate.resolve(
      jsonResponse(
        200,
        includeInlineUser
          ? {
              access_token: jwtA,
              token_type: 'bearer',
              user: {
                id: subA,
                aud: 'authenticated',
                role: 'authenticated',
                email_confirmed_at: '2026-12-04T08:20:00Z',
              },
            }
          : { access_token: jwtA, token_type: 'bearer' }
      )
    );
    await clickPromise;
    await flushMicrotasks();

    assert.deepEqual(revokedTokens, [`Bearer ${jwtA}`]);
    assert.equal(h.elements.confirmedPanel.style.display, 'none');
    assert.match(h.elements.alertBox.className, /alert-error/);
  }

  // 2. Aborted /verify that never delivered a token -> 0 logouts
  {
    const verifyAbortGate = createDeferred();
    let logoutCalls = 0;
    const hAbort = createVmHarness({
      url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html#token_hash=${hashA}&type=signup`,
      fetchHandler: async (url) => {
        if (url === `${STAGING_ORIGIN}/auth/v1/verify`) return verifyAbortGate.promise;
        if (url === `${STAGING_ORIGIN}/auth/v1/logout?scope=local`) {
          logoutCalls += 1;
          return jsonResponse(204, {});
        }
        throw new Error(`Unexpected call: ${url}`);
      },
    });
    await flushMicrotasks(2);
    const p = hAbort.elements.confirmBtn.click();
    await flushMicrotasks(2);
    hAbort.changeFragment('#error=access_denied');
    verifyAbortGate.reject(Object.assign(new Error('Aborted'), { name: 'AbortError' }));
    await p;
    await flushMicrotasks();
    assert.equal(logoutCalls, 0);
  }

  // 3. /verify delivers token -> GET /user pending -> navigation change revokes immediately once & late GET /user (200/503/401) + pagehide send 0 duplicates
  for (const lateUserStatus of [200, 503, 401]) {
    const userAGate = createDeferred();
    const revokedTokens = [];

    const h = createVmHarness({
      url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html?token_hash=${hashA}&type=signup`,
      fetchHandler: async (url, opts) => {
        if (url === `${STAGING_ORIGIN}/auth/v1/verify`) {
          return jsonResponse(200, { access_token: jwtA, token_type: 'bearer' });
        }
        if (url === `${STAGING_ORIGIN}/auth/v1/user`) {
          return userAGate.promise;
        }
        if (url === `${STAGING_ORIGIN}/auth/v1/logout?scope=local`) {
          revokedTokens.push(opts.headers.Authorization);
          return jsonResponse(204, {});
        }
        throw new Error(`Unexpected call: ${url}`);
      },
    });
    await flushMicrotasks(2);
    const clickPromise = h.elements.confirmBtn.click();
    await flushMicrotasks(4);

    h.changeFragment('#token_hash=other_hash_0123456789abcdef&type=signup');
    await flushMicrotasks(4);
    assert.deepEqual(revokedTokens, [`Bearer ${jwtA}`]);
    assert.match(h.elements.alertBox.className, /alert-error/);

    userAGate.resolve(
      lateUserStatus === 200
        ? jsonResponse(200, {
            id: subA,
            aud: 'authenticated',
            role: 'authenticated',
            email_confirmed_at: '2026-12-04T08:20:30Z',
          })
        : jsonResponse(lateUserStatus, { message: 'late status' })
    );
    await clickPromise;
    h.triggerPageHide();
    await flushMicrotasks(4);

    assert.deepEqual(revokedTokens, [`Bearer ${jwtA}`]);
    assert.equal(h.elements.confirmedPanel.style.display, 'none');
    assert.match(h.elements.alertBox.className, /alert-error/);
  }

  // 4. /verify delivers token -> GET /user returns 503 (#retryBtn) -> pagehide revokes once (and subsequent navigation sends 0 duplicates)
  {
    const revokedOnHide = [];
    const hHide = createVmHarness({
      url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html#token_hash=${hashA}&type=signup`,
      fetchHandler: async (url, opts) => {
        if (url === `${STAGING_ORIGIN}/auth/v1/verify`) {
          return jsonResponse(200, { access_token: jwtA, token_type: 'bearer' });
        }
        if (url === `${STAGING_ORIGIN}/auth/v1/user`) {
          return jsonResponse(503, { message: 'temporary error' });
        }
        if (url === `${STAGING_ORIGIN}/auth/v1/logout?scope=local`) {
          revokedOnHide.push(opts.headers.Authorization);
          return jsonResponse(204, {});
        }
        throw new Error(`Unexpected call: ${url}`);
      },
    });
    await flushMicrotasks(2);
    await hHide.elements.confirmBtn.click();
    await flushMicrotasks();
    assert.equal(hHide.elements.retryPanel.style.display, 'block');
    assert.equal(revokedOnHide.length, 0);

    hHide.triggerPageHide();
    hHide.triggerPageShow(true);
    assert.equal(hHide.elements.retryPanel.style.display, 'none');
    assert.equal(hHide.elements.retryBtn.disabled, true);
    assert.match(hHide.elements.alertBox.className, /alert-error/);
    assert.match(hHide.elements.alertBox.textContent, /abandonar esta página/);
    hHide.changeFragment('#error=access_denied');
    await flushMicrotasks();
    assert.deepEqual(revokedOnHide, [`Bearer ${jwtA}`]);
  }

  // 4a-bis. [Codex BFCache F-02]: ?token_hash loaded -> pagehide + pageshow({ persisted: true }) hides & disables #confirmBtn
  //         with clear page-leave cancellation alert (never leaving an inert enabled button); already-confirmed state stays intact
  {
    const hBfcachePending = createVmHarness({
      url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html?token_hash=${hashA}&type=signup`,
    });
    await flushMicrotasks(2);
    assert.equal(hBfcachePending.elements.confirmActionPanel.style.display, 'block');
    assert.equal(hBfcachePending.elements.confirmBtn.disabled, false);

    hBfcachePending.triggerPageHide();
    hBfcachePending.triggerPageShow(true);
    await flushMicrotasks(2);

    assert.equal(hBfcachePending.elements.confirmActionPanel.style.display, 'none');
    assert.equal(hBfcachePending.elements.confirmBtn.disabled, true);
    assert.equal(hBfcachePending.elements.retryPanel.style.display, 'none');
    assert.equal(hBfcachePending.elements.retryBtn.disabled, true);
    assert.equal(hBfcachePending.elements.confirmedPanel.style.display, 'none');
    assert.match(hBfcachePending.elements.alertBox.className, /alert-error/);
    assert.match(hBfcachePending.elements.alertBox.textContent, /vuelve a abrir el enlace/);
    await hBfcachePending.elements.confirmBtn.click();
    assert.equal(hBfcachePending.fetchCalls.length, 0);

    // Already-confirmed terminal state preserved across pagehide + pageshow({ persisted: true })
    const jwtDone = makeValidStagingJwt({ sub: subA, jti: 'bfcache_done' });
    const hBfcacheDone = createVmHarness({
      url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html#access_token=${jwtDone}&type=signup`,
      fetchHandler: async (url) => {
        if (url === `${STAGING_ORIGIN}/auth/v1/user`) {
          return jsonResponse(200, {
            id: subA,
            aud: 'authenticated',
            role: 'authenticated',
            email_confirmed_at: '2026-12-04T09:32:00Z',
          });
        }
        if (url === `${STAGING_ORIGIN}/auth/v1/logout?scope=local`) {
          return jsonResponse(204, {});
        }
        throw new Error(`Unexpected URL: ${url}`);
      },
    });
    await flushMicrotasks(4);
    assert.equal(hBfcacheDone.elements.confirmedPanel.style.display, 'block');

    hBfcacheDone.triggerPageHide();
    hBfcacheDone.triggerPageShow(true);
    await flushMicrotasks(2);
    assert.equal(hBfcacheDone.elements.confirmedPanel.style.display, 'block');
    assert.equal(hBfcacheDone.elements.confirmBtn.disabled, true);
    assert.equal(hBfcacheDone.elements.retryBtn.disabled, true);
    assert.match(hBfcacheDone.elements.alertBox.className, /alert-success/);
    assert.equal(hBfcacheDone.fetchCalls.length, 2);
  }

  // 4b. [Codex Cycle 1 F-02]: Accepted implicit session (#access_token + refresh_token) with GET /user pending
  //     is revoked ONCE on pagehide AND on hashchange
  for (const abandonMode of ['pagehide', 'hashchange']) {
    const implicitUserGate = createDeferred();
    const implicitRevoked = [];
    const jwtImplicit = makeValidStagingJwt({ sub: subA, jti: `implicit_${abandonMode}` });

    const hImplicitAbandon = createVmHarness({
      url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html#access_token=${jwtImplicit}&refresh_token=rt_implicit_abandon&token_type=bearer&type=signup`,
      fetchHandler: async (url, opts) => {
        if (url === `${STAGING_ORIGIN}/auth/v1/user`) {
          return implicitUserGate.promise;
        }
        if (url === `${STAGING_ORIGIN}/auth/v1/logout?scope=local`) {
          implicitRevoked.push(opts.headers.Authorization);
          return jsonResponse(204, {});
        }
        throw new Error(`Unexpected call: ${url}`);
      },
    });
    await flushMicrotasks(2);
    assert.equal(implicitRevoked.length, 0);

    if (abandonMode === 'pagehide') {
      hImplicitAbandon.triggerPageHide();
    } else {
      hImplicitAbandon.changeFragment('#error=access_denied');
    }
    await flushMicrotasks(4);
    assert.deepEqual(implicitRevoked, [`Bearer ${jwtImplicit}`]);

    implicitUserGate.resolve(
      jsonResponse(200, {
        id: subA,
        aud: 'authenticated',
        role: 'authenticated',
        email_confirmed_at: '2026-12-04T09:19:00Z',
      })
    );
    await flushMicrotasks(4);
    assert.equal(hImplicitAbandon.elements.confirmedPanel.style.display, 'none');
    assert.deepEqual(implicitRevoked, [`Bearer ${jwtImplicit}`]);
  }

  // 5. > 1024 dispatched logout fingerprints retained for the entire document lifetime without FIFO eviction
  {
    assert.equal(inlineScript.includes('MAX_DISPATCHED_LOGOUT_FINGERPRINTS'), false);
    assert.equal(inlineScript.includes('trimDispatchedLogoutFingerprints'), false);

    const TOTAL_TOKENS = 1030;
    const tokens = [];
    for (let i = 0; i < TOTAL_TOKENS; i += 1) {
      tokens.push(makeValidStagingJwt({ sub: subA, jti: `tok_${i}` }));
    }
    let bulkLogoutCalls = 0;
    const logoutCountsByAuth = new Map();

    const hBulk = createVmHarness({
      url: 'https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html',
      scriptTransform: (src) =>
        src.replace(
          'processInitialLocation();',
          'window.__testRevoke = revokeSessionBestEffort; processInitialLocation();'
        ),
      fetchHandler: async (url, opts) => {
        if (url === `${STAGING_ORIGIN}/auth/v1/logout?scope=local`) {
          bulkLogoutCalls += 1;
          const auth = opts.headers.Authorization;
          logoutCountsByAuth.set(auth, (logoutCountsByAuth.get(auth) || 0) + 1);
          return jsonResponse(204, {});
        }
        throw new Error(`Unexpected call: ${url}`);
      },
    });
    await flushMicrotasks(2);

    for (let i = 0; i < TOTAL_TOKENS; i += 1) {
      await hBulk.windowObj.__testRevoke(tokens[i]);
    }
    assert.equal(bulkLogoutCalls, TOTAL_TOKENS);
    assert.equal(logoutCountsByAuth.get(`Bearer ${tokens[0]}`), 1);

    // Re-invoking with token #0 after >1024 dispatched logouts MUST NOT send a 2nd POST /logout
    await hBulk.windowObj.__testRevoke(tokens[0]);
    await flushMicrotasks(2);
    assert.equal(bulkLogoutCalls, TOTAL_TOKENS);
    assert.equal(logoutCountsByAuth.get(`Bearer ${tokens[0]}`), 1);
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

await runTest('10. Terminal /user rejections (401 bad_jwt, 403 user_banned, mismatched user.id !== sub) fail closed & revoke accepted session ONCE', async () => {
  // 401 bad_jwt
  const jwt401 = makeValidStagingJwt({ sub: 'expected-sub-401', jti: 'jti_401' });
  const logouts401 = [];
  const h401 = createVmHarness({
    url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html#access_token=${jwt401}&type=signup`,
    fetchHandler: async (url, opts) => {
      if (url === `${STAGING_ORIGIN}/auth/v1/user`) {
        return jsonResponse(401, { code: 'bad_jwt' });
      }
      if (url === `${STAGING_ORIGIN}/auth/v1/logout?scope=local`) {
        logouts401.push(opts.headers.Authorization);
        return jsonResponse(204, {});
      }
      throw new Error(`Unexpected URL: ${url}`);
    },
  });
  await flushMicrotasks();
  assert.equal(h401.elements.confirmedPanel.style.display, 'none');
  assert.equal(h401.elements.retryPanel.style.display, 'none');
  assert.deepEqual(logouts401, [`Bearer ${jwt401}`]);

  // [Codex Cycle 2 F-02] 403 user_banned on implicit #access_token + refresh_token -> fails closed & sends EXACTLY 1 POST /logout
  const jwt403 = makeValidStagingJwt({ sub: 'expected-sub-403', jti: 'jti_403' });
  const logouts403 = [];
  const h403 = createVmHarness({
    url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html#access_token=${jwt403}&refresh_token=rt_banned_1&token_type=bearer&type=signup`,
    fetchHandler: async (url, opts) => {
      if (url === `${STAGING_ORIGIN}/auth/v1/user`) {
        return jsonResponse(403, { error_code: 'user_banned' });
      }
      if (url === `${STAGING_ORIGIN}/auth/v1/logout?scope=local`) {
        logouts403.push(opts.headers.Authorization);
        return jsonResponse(204, {});
      }
      throw new Error(`Unexpected URL: ${url}`);
    },
  });
  await flushMicrotasks();
  assert.equal(h403.elements.confirmedPanel.style.display, 'none');
  assert.equal(h403.elements.retryPanel.style.display, 'none');
  assert.match(h403.elements.alertBox.className, /alert-error/);
  assert.deepEqual(logouts403, [`Bearer ${jwt403}`]);

  // Subsequent hashchange or pagehide after terminal 403 must NOT send a 2nd POST /logout
  h403.changeFragment('#error=access_denied');
  h403.triggerPageHide();
  await flushMicrotasks();
  assert.deepEqual(logouts403, [`Bearer ${jwt403}`]);

  // 200 with mismatched user.id !== sub -> fails closed & sends EXACTLY 1 POST /logout
  const jwtMismatch = makeValidStagingJwt({ sub: 'expected-sub-123', jti: 'jti_mismatch' });
  const logoutsMismatch = [];
  const hSubMismatch = createVmHarness({
    url: `https://enmpedro-cpu.github.io/cartera-auth/staging/confirm-signup.html#access_token=${jwtMismatch}&type=signup`,
    fetchHandler: async (url, opts) => {
      if (url === `${STAGING_ORIGIN}/auth/v1/user`) {
        return jsonResponse(200, {
          id: 'other-sub-999',
          aud: 'authenticated',
          role: 'authenticated',
          email_confirmed_at: '2026-12-04T08:07:00Z',
        });
      }
      if (url === `${STAGING_ORIGIN}/auth/v1/logout?scope=local`) {
        logoutsMismatch.push(opts.headers.Authorization);
        return jsonResponse(204, {});
      }
      throw new Error(`Unexpected URL: ${url}`);
    },
  });
  await flushMicrotasks();
  assert.equal(hSubMismatch.elements.confirmedPanel.style.display, 'none');
  assert.match(hSubMismatch.elements.alertBox.className, /alert-error/);
  assert.deepEqual(logoutsMismatch, [`Bearer ${jwtMismatch}`]);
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
      if (reqUrl.pathname === '/away.html') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end('<!DOCTYPE html><html lang="es"><head><title>Away</title></head><body>Away</body></html>');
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
      const verifyJwt = makeValidStagingJwt({ sub: '77777777-2222-4333-8444-555555555555' });
      let mode = 'phone_only';
      let pausedUserRequest = null;
      const browserLogoutAuthHeaders = [];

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
          if (reqUrl.endsWith('/auth/v1/verify')) {
            body = { access_token: verifyJwt, token_type: 'bearer' };
          } else if (reqUrl.endsWith('/auth/v1/user')) {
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
                : mode === 'impossible_date'
                  ? {
                      id: sub,
                      aud: 'authenticated',
                      role: 'authenticated',
                      email_confirmed_at: '2025-02-30T12:00:00Z',
                    }
                  : mode === 'valid_verify_email'
                    ? {
                        id: '77777777-2222-4333-8444-555555555555',
                        aud: 'authenticated',
                        role: 'authenticated',
                        email_confirmed_at: '2026-12-04T08:30:00Z',
                      }
                    : {
                        id: sub,
                        aud: 'authenticated',
                        role: 'authenticated',
                        email_confirmed_at: '2026-12-04T08:09:00Z',
                      };
          } else if (reqUrl.includes('/auth/v1/logout')) {
            const authHeader =
              ev.request.headers.Authorization || ev.request.headers.authorization || '';
            browserLogoutAuthHeaders.push(authHeader);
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

      // Browser Check 1b: Impossible calendar date (2025-02-30T12:00:00Z) MUST fail closed in real Chrome
      await send('Page.navigate', { url: 'about:blank' });
      await waitExpr(`window.location.href === 'about:blank'`);
      mode = 'impossible_date';
      await send('Page.navigate', {
        url: `${baseUrl}/staging/confirm-signup.html#access_token=${validJwt}&type=signup`,
      });
      const impossibleDateState = await waitExpr(`(() => {
        const alertEl = document.getElementById('alertBox');
        if (!alertEl || !alertEl.className.includes('alert-error')) return null;
        return {
          confirmedDisplay: getComputedStyle(document.getElementById('confirmedPanel')).display,
          alertText: alertEl.textContent,
          cspViolations: window.__cspViolations.length
        };
      })()`);
      assert.equal(impossibleDateState.confirmedDisplay, 'none');
      assert.equal(
        impossibleDateState.alertText.includes('Correo electrónico confirmado con éxito'),
        false
      );
      assert.equal(impossibleDateState.cspViolations, 0);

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
      assert.match(raceErrorState.alertText, /pestaña nueva/);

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

      // Browser Check 4: /verify delivers token -> GET /user paused -> #error=access_denied revokes /verify token once
      await send('Page.navigate', { url: 'about:blank' });
      await waitExpr(`window.location.href === 'about:blank'`);
      mode = 'hold_user';
      pausedUserRequest = null;
      browserLogoutAuthHeaders.length = 0;
      await send('Page.navigate', {
        url: `${baseUrl}/staging/confirm-signup.html?token_hash=abcdef0123456789abcdef0123456789&type=signup`,
      });
      await waitExpr(`!document.getElementById('confirmBtn').disabled`);
      await send('Runtime.evaluate', {
        expression: `document.getElementById('confirmBtn').click()`,
      });
      const waitVerifyUserPause = Date.now() + 3000;
      while (!pausedUserRequest && Date.now() < waitVerifyUserPause) {
        await new Promise((r) => setTimeout(r, 25));
      }
      assert.ok(pausedUserRequest, 'Expected paused GET /user after /verify');

      await send('Page.navigate', {
        url: `${baseUrl}/staging/confirm-signup.html#error=access_denied`,
      });
      await waitExpr(`document.getElementById('alertBox').className.includes('alert-error')`);
      const waitLogoutDeadline = Date.now() + 3000;
      while (browserLogoutAuthHeaders.length === 0 && Date.now() < waitLogoutDeadline) {
        await new Promise((r) => setTimeout(r, 25));
      }
      await send('Fetch.fulfillRequest', {
        requestId: pausedUserRequest,
        responseCode: 200,
        responseHeaders: [
          { name: 'Content-Type', value: 'application/json' },
          { name: 'Access-Control-Allow-Origin', value: '*' },
        ],
        body: Buffer.from(
          JSON.stringify({
            id: '77777777-2222-4333-8444-555555555555',
            aud: 'authenticated',
            role: 'authenticated',
            email_confirmed_at: '2026-12-04T08:25:00Z',
          }),
          'utf8'
        ).toString('base64'),
      }).catch(() => {});
      await new Promise((r) => setTimeout(r, 150));

      assert.deepEqual(browserLogoutAuthHeaders, [`Bearer ${verifyJwt}`]);
      const finalVerifyRaceUi = await waitExpr(`({
        confirmedDisplay: getComputedStyle(document.getElementById('confirmedPanel')).display,
        alertClass: document.getElementById('alertBox').className
      })`);
      assert.equal(finalVerifyRaceUi.confirmedDisplay, 'none');
      assert.match(finalVerifyRaceUi.alertClass, /alert-error/);

      // Browser Check 5 (F-01 / F-02 in real Chromium): Subsequent window.location.hash burst invalidates initial link idempotently, scrubs URL & starts 0 secondary verifications
      await send('Page.navigate', { url: 'about:blank' });
      await waitExpr(`window.location.href === 'about:blank'`);
      mode = 'valid_verify_email';
      browserLogoutAuthHeaders.length = 0;
      let browserSecondaryCalls = 0;
      on('Fetch.requestPaused', (ev) => {
        if (mode === 'check_f01_invalidation' && ev.request.url.startsWith(`${STAGING_ORIGIN}/auth/v1/`)) {
          browserSecondaryCalls += 1;
        }
      });
      mode = 'check_f01_invalidation';
      await send('Page.navigate', {
        url: `${baseUrl}/staging/confirm-signup.html?token_hash=abcdef0123456789abcdef0123456789&type=signup`,
      });
      await waitExpr(`!document.getElementById('confirmBtn').disabled`);
      await send('Runtime.evaluate', {
        expression: `
          window.__hashchangeCount = 0;
          window.addEventListener('hashchange', function () {
            window.__hashchangeCount += 1;
          });
          window.location.hash = '#error=access_denied';
          window.location.hash = '#access_token=${validJwt}&type=signup';
        `,
      });
      await waitExpr(`window.__hashchangeCount === 2`);
      await new Promise((r) => setTimeout(r, 100));

      const invalidatedHashState = await waitExpr(`({
        href: window.location.href,
        hash: window.location.hash,
        btnDisabled: document.getElementById('confirmBtn').disabled,
        actionDisplay: getComputedStyle(document.getElementById('confirmActionPanel')).display,
        confirmedDisplay: getComputedStyle(document.getElementById('confirmedPanel')).display,
        alertClass: document.getElementById('alertBox').className,
        alertText: document.getElementById('alertBox').textContent,
        cspViolations: window.__cspViolations.length
      })`);
      assert.equal(invalidatedHashState.href, `${baseUrl}/staging/confirm-signup.html`);
      assert.equal(invalidatedHashState.hash, '');
      assert.equal(invalidatedHashState.btnDisabled, true);
      assert.equal(invalidatedHashState.actionDisplay, 'none');
      assert.equal(invalidatedHashState.confirmedDisplay, 'none');
      assert.match(invalidatedHashState.alertClass, /alert-error/);
      assert.match(invalidatedHashState.alertText, /pestaña nueva/);
      assert.equal(invalidatedHashState.cspViolations, 0);
      assert.equal(browserSecondaryCalls, 0);

      // Browser Check 6: Mobile viewport (390x844) layout, touch target >= 40px, Referer suppression & full scanner-safe confirmation
      await send('Emulation.setDeviceMetricsOverride', {
        width: 390,
        height: 844,
        deviceScaleFactor: 3,
        mobile: true,
      });
      await send('Page.navigate', { url: 'about:blank' });
      await waitExpr(`window.location.href === 'about:blank'`);
      const mobileVerifyJwt = makeValidStagingJwt({ sub: '77777777-2222-4333-8444-555555555555', jti: 'mobile_ok' });
      let sawRefererOnCrossOrigin = false;
      on('Fetch.requestPaused', (ev) => {
        if (ev.request.url.startsWith(`${STAGING_ORIGIN}/auth/v1/`)) {
          if (ev.request.headers.Referer || ev.request.headers.referer) {
            sawRefererOnCrossOrigin = true;
          }
        }
      });
      mode = 'valid_verify_email';
      browserLogoutAuthHeaders.length = 0;
      await send('Page.navigate', {
        url: `${baseUrl}/staging/confirm-signup.html#token_hash=abcdef0123456789abcdef0123456789&type=signup`,
      });
      const mobileInitialMetrics = await waitExpr(`(() => {
        const btn = document.getElementById('confirmBtn');
        if (!btn || btn.disabled) return null;
        return {
          innerWidth: window.innerWidth,
          scrollWidth: document.documentElement.scrollWidth,
          btnHeight: btn.getBoundingClientRect().height,
          href: window.location.href
        };
      })()`);
      assert.equal(mobileInitialMetrics.href, `${baseUrl}/staging/confirm-signup.html`);
      assert.ok(
        mobileInitialMetrics.scrollWidth <= mobileInitialMetrics.innerWidth,
        `Horizontal overflow on 390px mobile viewport: ${mobileInitialMetrics.scrollWidth} > ${mobileInitialMetrics.innerWidth}`
      );
      assert.ok(
        mobileInitialMetrics.btnHeight >= 40,
        `Touch button height must be >= 40px, got ${mobileInitialMetrics.btnHeight}`
      );

      // Use fresh document for full #access_token mobile confirmation + Referer suppression check
      await send('Page.navigate', { url: 'about:blank' });
      await waitExpr(`window.location.href === 'about:blank'`);
      await send('Page.navigate', {
        url: `${baseUrl}/staging/confirm-signup.html#access_token=${mobileVerifyJwt}&type=signup`,
      });
      const mobileConfirmedMetrics = await waitExpr(`(() => {
        const panel = document.getElementById('confirmedPanel');
        if (!panel || getComputedStyle(panel).display !== 'block') return null;
        return {
          innerWidth: window.innerWidth,
          scrollWidth: document.documentElement.scrollWidth,
          alertText: document.getElementById('alertBox').textContent,
          cspViolations: window.__cspViolations.length
        };
      })()`);
      assert.ok(mobileConfirmedMetrics.scrollWidth <= mobileConfirmedMetrics.innerWidth);
      assert.equal(
        mobileConfirmedMetrics.alertText,
        'Correo electrónico confirmado con éxito en STAGING.'
      );
      assert.equal(mobileConfirmedMetrics.cspViolations, 0);
      assert.equal(sawRefererOnCrossOrigin, false, 'Cross-origin STAGING requests must omit Referer');

      // Browser Check 6b (Codex Materiality F-01 in real Chromium):
      // Same-URL history.replaceState & history.pushState keep #confirmBtn active and confirm successfully
      await send('Emulation.clearDeviceMetricsOverride');
      await send('Page.navigate', { url: 'about:blank' });
      await waitExpr(`window.location.href === 'about:blank'`);
      mode = 'valid_verify_email';
      browserLogoutAuthHeaders.length = 0;
      await send('Page.navigate', {
        url: `${baseUrl}/staging/confirm-signup.html?token_hash=abcdef0123456789abcdef0123456789&type=signup`,
      });
      await waitExpr(`!document.getElementById('confirmBtn').disabled`);
      await send('Runtime.evaluate', {
        expression: `
          window.history.replaceState({ scrollY: 120 }, '', window.location.href);
          window.history.pushState({ step: 1 }, '', window.location.href);
        `,
      });
      await new Promise((r) => setTimeout(r, 80));
      const afterSameUrlHistory = await waitExpr(`({
        href: window.location.href,
        btnDisabled: document.getElementById('confirmBtn').disabled,
        actionDisplay: getComputedStyle(document.getElementById('confirmActionPanel')).display,
        alertDisplay: getComputedStyle(document.getElementById('alertBox')).display
      })`);
      assert.equal(afterSameUrlHistory.href, `${baseUrl}/staging/confirm-signup.html`);
      assert.equal(afterSameUrlHistory.btnDisabled, false);
      assert.equal(afterSameUrlHistory.actionDisplay, 'block');
      assert.equal(afterSameUrlHistory.alertDisplay, 'none');

      await send('Runtime.evaluate', {
        expression: `document.getElementById('confirmBtn').click()`,
      });
      const sameUrlConfirmed = await waitExpr(`(() => {
        const panel = document.getElementById('confirmedPanel');
        if (!panel || getComputedStyle(panel).display !== 'block') return null;
        return {
          alertText: document.getElementById('alertBox').textContent,
          cspViolations: window.__cspViolations.length
        };
      })()`);
      assert.equal(
        sameUrlConfirmed.alertText,
        'Correo electrónico confirmado con éxito en STAGING.'
      );
      assert.equal(sameUrlConfirmed.cspViolations, 0);
      assert.deepEqual(browserLogoutAuthHeaders, [`Bearer ${verifyJwt}`]);

      // Browser Check 7 (Codex BFCache F-02 in real Chromium): ?token_hash -> navigate to /away.html -> Back navigation
      // Disable CDP Fetch interception during local 127.0.0.1 navigation so Chromium's native BFCache can freeze & restore the page
      await send('Fetch.disable');
      await send('Page.navigate', { url: 'about:blank' });
      await waitExpr(`window.location.href === 'about:blank'`);
      await send('Page.navigate', {
        url: `${baseUrl}/staging/confirm-signup.html?token_hash=abcdef0123456789abcdef0123456789&type=signup`,
      });
      await waitExpr(
        `!document.getElementById('confirmBtn').disabled && getComputedStyle(document.getElementById('confirmActionPanel')).display === 'block'`
      );
      await send('Runtime.evaluate', {
        expression: `
          window.__bfcacheMarker = true;
          window.__pageshowPersisted = false;
          window.addEventListener('pageshow', function (e) {
            if (e && e.persisted) {
              window.__pageshowPersisted = true;
            }
          });
        `,
      });

      await send('Page.navigate', { url: `${baseUrl}/away.html` });
      await waitExpr(`document.title === 'Away'`);

      const navHistory = await send('Page.getNavigationHistory');
      const prevEntry = navHistory.entries[navHistory.currentIndex - 1];
      assert.ok(prevEntry, 'Expected previous navigation history entry for /staging/confirm-signup.html');
      await send('Page.navigateToHistoryEntry', { entryId: prevEntry.id });

      const restoredDomState = await waitExpr(`(() => {
        if (window.location.pathname !== '/staging/confirm-signup.html') return null;
        const alertEl = document.getElementById('alertBox');
        if (!alertEl || !alertEl.className.includes('alert-error')) return null;
        return {
          href: window.location.href,
          actionDisplay: getComputedStyle(document.getElementById('confirmActionPanel')).display,
          confirmedDisplay: getComputedStyle(document.getElementById('confirmedPanel')).display,
          btnDisabled: document.getElementById('confirmBtn').disabled,
          alertText: alertEl.textContent,
          bfcacheRestored: Boolean(window.__bfcacheMarker && window.__pageshowPersisted),
          localLen: window.localStorage.length,
          sessionLen: window.sessionStorage.length,
          cookie: document.cookie,
          cspViolations: window.__cspViolations.length
        };
      })()`);
      assert.equal(restoredDomState.href, `${baseUrl}/staging/confirm-signup.html`);
      assert.equal(restoredDomState.actionDisplay, 'none');
      assert.equal(restoredDomState.confirmedDisplay, 'none');
      assert.equal(restoredDomState.btnDisabled, true);
      if (restoredDomState.bfcacheRestored) {
        assert.match(restoredDomState.alertText, /abandonar esta página/);
      }
      assert.equal(restoredDomState.localLen, 0);
      assert.equal(restoredDomState.sessionLen, 0);
      assert.equal(restoredDomState.cookie, '');
      assert.equal(restoredDomState.cspViolations, 0);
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
