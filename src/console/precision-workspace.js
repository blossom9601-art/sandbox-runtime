(function () {
  'use strict';

  var PRODUCT_ALIASES = {
    blossom: 'blossom-chat',
    dehlia: 'dehlia-fabric',
    fidelia: 'fidelia-access',
    virelia: 'virelia-security',
    lumetria: 'lumetria-observability',
    elowen: 'elowen-endpoint',
    calyx: 'calyx-systems',
    aurora: 'aurora-vdi',
    sandbox: 'sandbox-runtime'
  };

  var manifest = { brand: { name: 'Sandbox Workspace' }, products: [] };
  var confirmResolver = null;
  var runtimeScript = document.currentScript;
  var assetBase = runtimeScript && runtimeScript.dataset.swAssetBase ? runtimeScript.dataset.swAssetBase.replace(/\/$/, '') : '/assets';
  var manifestUrl = runtimeScript && runtimeScript.dataset.swManifest ? runtimeScript.dataset.swManifest : assetBase + '/sandbox-workspace-products.json';
  var PRODUCT_SWITCHER_COPY = {
    'en-US': { title: 'Products', scope: 'Products available to your current access', current: 'Current product', open: 'Open in Workspace Hub', unavailable: 'Product endpoint is not configured in this standalone console.', empty: 'No matching products' },
    'ko-KR': { title: '제품', scope: '현재 권한으로 이용 가능한 제품', current: '현재 제품', open: 'Workspace Hub에서 열기', unavailable: '이 독립 콘솔에는 제품 엔드포인트가 설정되지 않았습니다.', empty: '일치하는 제품이 없습니다' },
    'ja-JP': { title: '製品', scope: '現在の権限で利用可能な製品', current: '現在の製品', open: 'Workspace Hub で開く', unavailable: 'このスタンドアロンコンソールに製品エンドポイントが設定されていません。', empty: '一致する製品はありません' },
    'zh-CN': { title: '产品', scope: '当前权限可用的产品', current: '当前产品', open: '在 Workspace Hub 中打开', unavailable: '此独立控制台未配置产品端点。', empty: '没有匹配的产品' },
    'fr-FR': { title: 'Produits', scope: 'Produits disponibles avec vos accès actuels', current: 'Produit actuel', open: 'Ouvrir dans Workspace Hub', unavailable: "Le point d'accès du produit n'est pas configuré dans cette console autonome.", empty: 'Aucun produit correspondant' },
    'de-DE': { title: 'Produkte', scope: 'Produkte mit Ihrer aktuellen Berechtigung', current: 'Aktuelles Produkt', open: 'Im Workspace Hub öffnen', unavailable: 'Der Produktendpunkt ist in dieser eigenständigen Konsole nicht konfiguriert.', empty: 'Keine passenden Produkte' },
    'es-ES': { title: 'Productos', scope: 'Productos disponibles con su acceso actual', current: 'Producto actual', open: 'Abrir en Workspace Hub', unavailable: 'El endpoint del producto no está configurado en esta consola independiente.', empty: 'No hay productos coincidentes' }
  };

  function normalizeProduct(value) {
    var key = String(value || 'sandbox-workspace').toLowerCase().replace(/_/g, '-');
    return PRODUCT_ALIASES[key] || key;
  }

  function setProductContext() {
    var config = window.ADMIN_CONSOLE_CONFIG || {};
    var product = normalizeProduct(config.product || document.body.dataset.swProduct || document.documentElement.dataset.swProduct);
    document.documentElement.dataset.swProduct = product;
    document.body.dataset.swProduct = product;
    return product;
  }

  function loadManifest() {
    return fetch(manifestUrl, { credentials: 'same-origin', cache: 'no-store' })
      .then(function (response) { return response.ok ? response.json() : Promise.reject(new Error('manifest')); })
      .then(function (value) { manifest = value; return value; })
      .catch(function () { return manifest; });
  }

  function resolveLocale() {
    var locale = window.SandboxI18n && typeof window.SandboxI18n.resolveLocale === 'function'
      ? window.SandboxI18n.resolveLocale()
      : document.documentElement.lang;
    return PRODUCT_SWITCHER_COPY[locale] ? locale : 'en-US';
  }

  function productSwitcherCopy() {
    return PRODUCT_SWITCHER_COPY[resolveLocale()];
  }

  function currentProductId() {
    return normalizeProduct(document.body.dataset.swProduct || document.documentElement.dataset.swProduct);
  }

  function allowedProducts() {
    var config = window.ADMIN_CONSOLE_CONFIG || {};
    var allowedIds = Array.isArray(config.allowedProductIds) ? new Set(config.allowedProductIds.map(normalizeProduct)) : null;
    var permissions = Array.isArray(config.permissions) ? new Set(config.permissions.map(String)) : null;
    var current = currentProductId();
    return manifest.products.filter(function (product) {
      if (product.id === current) return true;
      if (allowedIds) return allowedIds.has(product.id);
      if (permissions) return (product.permissions || []).some(function (permission) { return permissions.has(permission); });
      return false;
    });
  }

  function openDialog(dialog) {
    if (!dialog) return;
    if (typeof dialog.showModal === 'function' && !dialog.open) dialog.showModal();
    var focusTarget = dialog.querySelector('input:not([disabled]), button:not([disabled])');
    if (focusTarget) window.setTimeout(function () { focusTarget.focus(); }, 0);
  }

  function closeDialog(dialog) {
    if (dialog && dialog.open) dialog.close();
  }

  function confirmAction(options) {
    var dialog = document.getElementById('workspaceConfirmDialog');
    if (!dialog) return Promise.resolve(false);
    dialog.querySelector('[data-sw-confirm-title]').textContent = options.title || 'Confirm action';
    dialog.querySelector('[data-sw-confirm-message]').textContent = options.message || '';
    var submit = dialog.querySelector('[data-sw-confirm-submit]');
    submit.textContent = options.confirmLabel || 'Confirm';
    submit.classList.toggle('btn-destructive', Boolean(options.destructive));
    submit.classList.toggle('btn-primary', !options.destructive);
    openDialog(dialog);
    return new Promise(function (resolve) { confirmResolver = resolve; });
  }

  function settleConfirm(result) {
    var dialog = document.getElementById('workspaceConfirmDialog');
    closeDialog(dialog);
    if (confirmResolver) confirmResolver(result);
    confirmResolver = null;
  }

  function commandItems() {
    var items = [];
    var seen = new Set();
    document.querySelectorAll('#primaryNavigation button, .sidebar nav button, .sidebar .nav, .global-header .nav-item').forEach(function (button) {
      var label = (button.textContent || '').trim();
      if (!label || seen.has(label)) return;
      seen.add(label);
      items.push({ label: label, action: function () { button.click(); } });
    });
    return items;
  }

  function renderCommandPalette(query) {
    var container = document.querySelector('[data-sw-command-results]');
    if (!container) return;
    var normalized = String(query || '').trim().toLocaleLowerCase();
    var items = commandItems().filter(function (item) { return !normalized || item.label.toLocaleLowerCase().includes(normalized); }).slice(0, 14);
    container.replaceChildren();
    items.forEach(function (item, index) {
      var button = document.createElement('button');
      button.type = 'button';
      button.className = 'sw-command-item';
      button.setAttribute('aria-selected', index === 0 ? 'true' : 'false');
      var icon = document.createElement('img');
      icon.src = assetBase + '/icons/arrow.svg';
      icon.alt = '';
      var label = document.createElement('span');
      label.textContent = item.label;
      var key = document.createElement('small');
      key.textContent = 'Enter';
      button.append(icon, label, key);
      button.addEventListener('click', function () { item.action(); closeDialog(document.getElementById('workspaceCommandPalette')); });
      container.appendChild(button);
    });
    if (!items.length) {
      var empty = document.createElement('p');
      empty.className = 'sw-empty';
      empty.textContent = 'No matching command';
      container.appendChild(empty);
    }
  }

  function setProductNotice(message) {
    var notice = document.querySelector('[data-sw-product-notice]');
    if (notice) notice.textContent = message || '';
  }

  function isSafeLaunchUrl(value) {
    if (!value) return false;
    try {
      var url = new URL(value, window.location.href);
      return url.protocol === 'https:' ||
        (url.protocol === 'http:' && (url.hostname === '127.0.0.1' || url.hostname === 'localhost'));
    } catch (_) {
      return false;
    }
  }

  function requestProductOpen(product) {
    var copyText = productSwitcherCopy();
    if (!product || product.id === currentProductId()) {
      setProductNotice(copyText.current);
      return;
    }
    var detail = Object.freeze({
      id: String(product.id || ''),
      name: String(product.name || ''),
      helpRoute: String(product.helpRoute || '')
    });
    var event = new CustomEvent('sandbox-workspace:product-select', {
      cancelable: true,
      detail: { product: detail }
    });
    if (!window.dispatchEvent(event)) {
      closeDialog(document.getElementById('workspaceProductSwitcher'));
      return;
    }
    if (window.SandboxWorkspaceHost && typeof window.SandboxWorkspaceHost.openProduct === 'function') {
      Promise.resolve(window.SandboxWorkspaceHost.openProduct(detail)).then(function (opened) {
        if (opened !== false) closeDialog(document.getElementById('workspaceProductSwitcher'));
        else setProductNotice(copyText.unavailable);
      }).catch(function () { setProductNotice(copyText.unavailable); });
      return;
    }
    if (isSafeLaunchUrl(product.launchUrl)) {
      window.location.assign(new URL(product.launchUrl, window.location.href).href);
      return;
    }
    setProductNotice(copyText.unavailable);
  }

  function renderProductSwitcher(query) {
    var container = document.querySelector('[data-sw-product-list]');
    if (!container) return;
    var copyText = productSwitcherCopy();
    var title = document.querySelector('[data-sw-products-title]');
    var scope = document.querySelector('[data-sw-products-scope]');
    if (title) title.textContent = copyText.title;
    if (scope) scope.textContent = copyText.scope;
    var normalized = String(query || '').trim().toLocaleLowerCase();
    var products = allowedProducts().filter(function (product) {
      var haystack = [product.name, product.shortName, product.id].join(' ').toLocaleLowerCase();
      return !normalized || haystack.includes(normalized);
    });
    container.replaceChildren();
    products.forEach(function (product) {
      var button = document.createElement('button');
      button.type = 'button';
      button.className = 'sw-product-item';
      button.dataset.productId = product.id;
      button.setAttribute('role', 'listitem');
      var isCurrent = product.id === currentProductId();
      button.classList.toggle('is-current', isCurrent);
      button.setAttribute('aria-current', isCurrent ? 'true' : 'false');
      var icon = document.createElement('img');
      icon.src = assetBase + '/favicons/candidate-3/' + product.icon;
      icon.alt = '';
      var copy = document.createElement('span');
      var strong = document.createElement('strong');
      strong.textContent = product.name;
      var small = document.createElement('small');
      small.textContent = 'by Sandbox Workspace';
      copy.append(strong, document.createElement('br'), small);
      var state = document.createElement('small');
      state.className = 'sw-product-state';
      state.textContent = isCurrent ? copyText.current : copyText.open;
      button.append(icon, copy, state);
      button.addEventListener('click', function () { requestProductOpen(product); });
      container.appendChild(button);
    });
    if (!products.length) {
      var empty = document.createElement('p');
      empty.className = 'sw-empty';
      empty.textContent = copyText.empty;
      container.appendChild(empty);
    }
  }

  function wireShell() {
    var commandDialog = document.getElementById('workspaceCommandPalette');
    var commandInput = document.querySelector('[data-sw-command-input]');
    var productInput = document.querySelector('[data-sw-product-input]');
    var productDialog = document.getElementById('workspaceProductSwitcher');
    document.querySelectorAll('[data-sw-open-command]').forEach(function (button) { button.addEventListener('click', function () { renderCommandPalette(''); openDialog(commandDialog); }); });
    document.querySelectorAll('[data-sw-open-products]').forEach(function (button) { button.addEventListener('click', function () { setProductNotice(''); if (productInput) productInput.value = ''; renderProductSwitcher(''); openDialog(productDialog); }); });
    document.querySelectorAll('[data-sw-dialog-close]').forEach(function (button) { button.addEventListener('click', function () { closeDialog(button.closest('dialog')); }); });
    var confirmCancel = document.querySelector('[data-sw-confirm-cancel]');
    var confirmSubmit = document.querySelector('[data-sw-confirm-submit]');
    if (confirmCancel) confirmCancel.addEventListener('click', function () { settleConfirm(false); });
    if (confirmSubmit) confirmSubmit.addEventListener('click', function () { settleConfirm(true); });
    if (commandInput) commandInput.addEventListener('input', function () { renderCommandPalette(commandInput.value); });
    if (productInput) productInput.addEventListener('input', function () { setProductNotice(''); renderProductSwitcher(productInput.value); });
    window.addEventListener('keydown', function (event) {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        renderCommandPalette('');
        openDialog(commandDialog);
      }
    });
  }

  document.addEventListener('DOMContentLoaded', function () {
    setProductContext();
    loadManifest().then(function () { renderProductSwitcher(''); });
    wireShell();
    document.addEventListener('sandbox:i18n-changed', function () { renderProductSwitcher(''); });
  });

  window.SandboxWorkspaceUI = Object.freeze({
    confirm: confirmAction,
    getManifest: function () { return manifest; },
    openCommandPalette: function () { renderCommandPalette(''); openDialog(document.getElementById('workspaceCommandPalette')); },
    openProductSwitcher: function () { setProductNotice(''); renderProductSwitcher(''); openDialog(document.getElementById('workspaceProductSwitcher')); }
  });
}());
