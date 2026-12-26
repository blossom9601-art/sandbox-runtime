/* Read-only presentation of the existing local runtime / Workspace boundary.
 * It does not enumerate OS accounts or convert product access into user rights. */
(function (global) {
  'use strict';
  const text = value => global.SandboxI18n?.translateText(value, document.documentElement.lang) || value;
  const query = value => document.querySelector(value);
  let refreshing = null;
  let failed = false;

  function connectionState() {
    if (refreshing) return 'CHECKING';
    if (failed) return 'UNAVAILABLE';
    try {
      const status = global.SandboxWorkspaceAuth?.status?.();
      if (status?.state === 'ACTIVE') return 'CONNECTED';
      if (status?.state === 'REVOKED' || status?.state === 'DENIED') return 'ACCESS_UNAVAILABLE';
      if (status?.state === 'AUTHENTICATING' || status?.state === 'INITIALIZING') return 'CHECKING';
    } catch (_) { /* Unavailable is explicit; there is no cached directory. */ }
    return 'UNAVAILABLE';
  }

  function render() {
    const status = connectionState();
    const labels = {CONNECTED:'Connected', ACCESS_UNAVAILABLE:'Access unavailable', CHECKING:'Checking connection', UNAVAILABLE:'Not connected'};
    query('#resource-workspace-state').textContent = text(labels[status]);
    query('#resource-workspace-state').dataset.state = status;
    query('#resources-surface').setAttribute('aria-busy', String(Boolean(refreshing)));
    query('.resource-tabs').setAttribute('aria-label', text('Resource management'));
    for (const node of document.querySelectorAll('[data-resource-copy]')) node.textContent = text(node.dataset.resourceCopy);
    for (const node of document.querySelectorAll('.nav-item[data-view="settings"], .nav-item[data-view="resources"]')) {
      const label = node.querySelector('span')?.textContent || text(node.dataset.view === 'resources' ? 'Resource management' : 'System settings');
      node.setAttribute('aria-label', label);
      if (document.documentElement.dataset.sidebar === 'collapsed') node.title = label;
    }
  }

  function refresh() {
    if (refreshing) return refreshing;
    failed = false;
    const authority = global.SandboxWorkspaceAuth;
    if (!authority || typeof authority.refresh !== 'function') { failed = true; render(); return Promise.resolve(); }
    refreshing = Promise.resolve(authority.ready).then(() => authority.refresh()).catch(() => { failed = true; }).finally(() => {
      refreshing = null;
      render();
    });
    render();
    return refreshing;
  }

  new MutationObserver(render).observe(document.documentElement, {attributes:true, attributeFilter:['lang']});
  global.SandboxResourceManagement = Object.freeze({render, refresh, connectionState});
  render();
})(globalThis);
