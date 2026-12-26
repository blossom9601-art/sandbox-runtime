(function () {
  'use strict';

  var SESSION_SCHEMA = 'sandbox.workspace-hub-session/v1';
  var DECISION_SCHEMA = 'sandbox.workspace-hub-launch-decision/v1';
  var CURRENT_PRODUCT = 'sandbox-runtime';
  var PRODUCT_ID = /^[a-z][a-z0-9-]{2,63}$/;
  var IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$/;
  var REVISION = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
  var SECRET_FIELD = /^(?:authorization|cookie|credential|password|privateKey|secret|token|accessToken|refreshToken)$/i;
  var SESSION_KEYS = ['schema', 'subjectRef', 'authorizationRevision', 'expiresAt', 'revokedAt', 'products'];
  var PRODUCT_KEYS = ['id', 'permission'];
  var DECISION_KEYS = ['schema', 'decisionId', 'productId', 'authorizationRevision', 'status', 'validUntil', 'launchUrl', 'correlationId'];
  var MAX_DECISION_LIFETIME_MS = 60 * 1000;
  var originalHost = window.SandboxWorkspaceHost || null;
  var activeSession = null;
  var state = 'INITIALIZING';
  var sessionUpdateSequence = 0;
  var liveSubscription = false;

  function ownKeys(value, expected, label) {
    if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(label + ' must be an object.');
    var actual = Object.keys(value).sort();
    var required = expected.slice().sort();
    if (actual.length !== required.length || actual.some(function (key, index) { return key !== required[index]; })) {
      throw new Error(label + ' has an unsupported shape.');
    }
  }

  function rejectSecrets(value, label) {
    if (Array.isArray(value)) {
      value.forEach(function (item, index) { rejectSecrets(item, label + '.' + index); });
      return;
    }
    if (!value || typeof value !== 'object') return;
    Object.keys(value).forEach(function (key) {
      if (SECRET_FIELD.test(key)) throw new Error(label + ' contains prohibited authentication material.');
      rejectSecrets(value[key], label + '.' + key);
    });
  }

  function timestamp(value, label) {
    if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/.test(value) || !Number.isFinite(Date.parse(value))) {
      throw new Error(label + ' must be an ISO-8601 UTC timestamp.');
    }
    return value;
  }

  function isSafeBoundary(value, requireSameOrigin) {
    if (!value) return false;
    try {
      var url = new URL(value, window.location.href);
      var safeTransport = url.protocol === 'https:' ||
        (url.protocol === 'http:' && (url.hostname === '127.0.0.1' || url.hostname === 'localhost'));
      if (!safeTransport) return false;
      return !requireSameOrigin || url.origin === window.location.origin;
    } catch (_) {
      return false;
    }
  }

  function normalizeSession(input) {
    rejectSecrets(input, 'session');
    ownKeys(input, SESSION_KEYS, 'session');
    if (input.schema !== SESSION_SCHEMA || !IDENTIFIER.test(input.subjectRef || '') || !REVISION.test(input.authorizationRevision || '')) {
      throw new Error('Workspace session identity is invalid.');
    }
    timestamp(input.expiresAt, 'session.expiresAt');
    if (input.revokedAt !== null) timestamp(input.revokedAt, 'session.revokedAt');
    if (!Array.isArray(input.products) || input.products.length > 64) throw new Error('Workspace session products are invalid.');
    var seen = new Set();
    var products = input.products.map(function (product) {
      ownKeys(product, PRODUCT_KEYS, 'session.products');
      if (!PRODUCT_ID.test(product.id || '') || !IDENTIFIER.test(product.permission || '') || seen.has(product.id)) {
        throw new Error('Workspace session product entitlement is invalid.');
      }
      seen.add(product.id);
      return Object.freeze({ id: product.id, permission: product.permission });
    });
    if (input.revokedAt !== null || Date.parse(input.expiresAt) <= Date.now()) throw new Error('Workspace session is revoked or expired.');
    return Object.freeze({
      schema: SESSION_SCHEMA,
      subjectRef: input.subjectRef,
      authorizationRevision: input.authorizationRevision,
      expiresAt: input.expiresAt,
      revokedAt: null,
      products: Object.freeze(products),
    });
  }

  function normalizeDecision(input, productId, expectedRevision) {
    rejectSecrets(input, 'decision');
    ownKeys(input, DECISION_KEYS, 'decision');
    if (input.schema !== DECISION_SCHEMA || !IDENTIFIER.test(input.decisionId || '') || input.productId !== productId ||
        !REVISION.test(input.authorizationRevision || '') || input.authorizationRevision !== expectedRevision ||
        !['AUTHORIZED', 'DENIED', 'REVOKED'].includes(input.status) || !IDENTIFIER.test(input.correlationId || '')) {
      throw new Error('Workspace launch decision is invalid or stale.');
    }
    timestamp(input.validUntil, 'decision.validUntil');
    var now = Date.now();
    var validUntil = Date.parse(input.validUntil);
    if (validUntil <= now) throw new Error('Workspace launch decision expired.');
    if (validUntil - now > MAX_DECISION_LIFETIME_MS) throw new Error('Workspace launch decision lifetime exceeds 60 seconds.');
    if (input.status === 'AUTHORIZED' && !isSafeBoundary(input.launchUrl, false)) throw new Error('Workspace launch boundary is unsafe.');
    if (input.status !== 'AUTHORIZED' && input.launchUrl !== null) throw new Error('Denied launch decision must not include a target.');
    return Object.freeze(Object.assign({}, input));
  }

  function configuredEndpoint(name) {
    var config = window.ADMIN_CONSOLE_CONFIG || {};
    var value = config[name];
    return isSafeBoundary(value, true) ? new URL(value, window.location.href).href : null;
  }

  async function fetchJson(url, options) {
    if (!url) throw new Error('Workspace Hub endpoint is not configured.');
    var response = await window.fetch(url, Object.assign({
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { 'Accept': 'application/json', 'Content-Type': 'application/json' },
    }, options || {}));
    if (!response.ok) throw new Error('Workspace Hub request was denied.');
    return response.json();
  }

  function closeSwitcher() {
    var dialog = document.getElementById('workspaceProductSwitcher');
    if (dialog && dialog.open && typeof dialog.close === 'function') dialog.close();
  }

  function applyFailClosed(nextState) {
    state = nextState;
    activeSession = null;
    window.ADMIN_CONSOLE_CONFIG = Object.assign({}, window.ADMIN_CONSOLE_CONFIG || {}, {
      product: CURRENT_PRODUCT,
      allowedProductIds: [CURRENT_PRODUCT],
    });
    closeSwitcher();
  }

  function applySession(session) {
    activeSession = session;
    state = 'ACTIVE';
    var allowed = [CURRENT_PRODUCT].concat(session.products.map(function (product) { return product.id; }));
    window.ADMIN_CONSOLE_CONFIG = Object.assign({}, window.ADMIN_CONSOLE_CONFIG || {}, {
      product: CURRENT_PRODUCT,
      allowedProductIds: Array.from(new Set(allowed)),
    });
    closeSwitcher();
  }

  async function readSession() {
    if (originalHost && typeof originalHost.getWorkspaceSession === 'function') {
      return originalHost.getWorkspaceSession(Object.freeze({ audience: CURRENT_PRODUCT }));
    }
    return fetchJson(configuredEndpoint('workspaceHubSessionEndpoint'), { method: 'GET' });
  }

  async function authorizeLaunch(productId, authorizationRevision) {
    var request = Object.freeze({
      schema: 'sandbox.workspace-hub-launch-request/v1',
      productId: productId,
      authorizationRevision: authorizationRevision,
      audience: CURRENT_PRODUCT,
    });
    if (originalHost && typeof originalHost.authorizeProductLaunch === 'function') {
      return originalHost.authorizeProductLaunch(request);
    }
    return fetchJson(configuredEndpoint('workspaceHubLaunchEndpoint'), { method: 'POST', body: JSON.stringify(request) });
  }

  async function bootstrap() {
    applyFailClosed('AUTHENTICATING');
    var updateSequenceAtStart = sessionUpdateSequence;
    try {
      var session = normalizeSession(await readSession());
      if (updateSequenceAtStart !== sessionUpdateSequence) return publicStatus();
      if (!liveSubscription) throw new Error('Workspace session revocation subscription is unavailable.');
      applySession(session);
    } catch (_) {
      if (updateSequenceAtStart === sessionUpdateSequence) applyFailClosed('UNAVAILABLE');
    }
    return publicStatus();
  }

  function applySessionUpdate(snapshot) {
    sessionUpdateSequence += 1;
    try {
      applySession(normalizeSession(snapshot));
    } catch (_) {
      applyFailClosed('REVOKED');
    }
  }

  function subscribeSessionUpdates() {
    var subscribe = originalHost && (
      (typeof originalHost.subscribeWorkspaceSession === 'function' && originalHost.subscribeWorkspaceSession) ||
      (typeof originalHost.subscribeAccess === 'function' && originalHost.subscribeAccess)
    );
    if (!subscribe) return false;
    try {
      var unsubscribe = subscribe.call(
        originalHost,
        Object.freeze({ audience: CURRENT_PRODUCT }),
        applySessionUpdate
      );
      if (unsubscribe !== undefined && typeof unsubscribe !== 'function') {
        throw new Error('Workspace session subscription returned an invalid disposer.');
      }
      liveSubscription = true;
      return true;
    } catch (_) {
      sessionUpdateSequence += 1;
      applyFailClosed('UNAVAILABLE');
      return false;
    }
  }

  async function openProduct(product) {
    if (!activeSession || state !== 'ACTIVE' || Date.parse(activeSession.expiresAt) <= Date.now()) {
      applyFailClosed('REVOKED');
      return false;
    }
    var entitlement = activeSession.products.find(function (item) { return item.id === product.id; });
    if (!entitlement) return false;
    try {
      var decision = normalizeDecision(await authorizeLaunch(product.id, activeSession.authorizationRevision), product.id, activeSession.authorizationRevision);
      if (decision.status === 'REVOKED') {
        applyFailClosed('REVOKED');
        return false;
      }
      if (decision.status !== 'AUTHORIZED') return false;
      if (originalHost && typeof originalHost.openAuthorizedProduct === 'function') {
        return (await originalHost.openAuthorizedProduct(Object.freeze({
          productId: decision.productId,
          launchUrl: decision.launchUrl,
          decisionId: decision.decisionId,
          correlationId: decision.correlationId,
        }))) !== false;
      }
      window.location.assign(new URL(decision.launchUrl, window.location.href).href);
      return true;
    } catch (_) {
      applyFailClosed('DENIED');
      return false;
    }
  }

  function publicStatus() {
    return Object.freeze({
      state: state,
      authorizedProductIds: Object.freeze(activeSession ? activeSession.products.map(function (product) { return product.id; }) : []),
      authorizationRevision: activeSession ? activeSession.authorizationRevision : null,
    });
  }

  window.SandboxWorkspaceHost = Object.freeze({ openProduct: openProduct });
  var ready = bootstrap();
  subscribeSessionUpdates();
  window.SandboxWorkspaceAuth = Object.freeze({
    ready: ready,
    refresh: bootstrap,
    status: publicStatus,
  });
}());
