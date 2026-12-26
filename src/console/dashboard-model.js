/* Read-only projection of existing typed bridge observations. No host calls. */
(function (root) {
  function summarize(state, _legacy = {}, now = Date.now()) {
    const observed = state.lastObservedAt ? Date.parse(state.lastObservedAt) : NaN;
    const current = Boolean(state.usingHost && state.dataReady && !state.loadError && Number.isFinite(observed) && now - observed >= 0 && now - observed <= 90000);
    const containers = state.usingHost && state.dataReady && state.workloadReadReady ? state.workloads || [] : null;
    const receipts = state.usingHost && state.dataReady && !state.wasmEvidenceError ? state.wasmReceipts || [] : null;
    const images = state.usingHost && state.dataReady && state.imagesReadReady ? state.images || [] : null;
    const groups = new Map();
    for (const row of containers || []) groups.set(row.state || 'unknown', (groups.get(row.state || 'unknown') || 0) + 1);
    return {
      current, status: !state.usingHost ? 'unavailable' : state.loading && !state.dataReady ? 'loading' : current ? 'current' : state.dataReady ? 'stale' : 'unavailable',
      observedAt: Number.isFinite(observed) ? state.lastObservedAt : null,
      counts: {containers: containers?.length ?? null, receipts: receipts?.length ?? null, images: images?.length ?? null},
      states: [...groups].map(([name,count]) => ({name,count})).sort((a,b) => b.count-a.count || a.name.localeCompare(b.name)),
      runtimes: [
        {kind:'containers',view:'workloads',status: current ? state.runtimeReady ? 'ready' : 'unavailable' : 'unknown'},
        {kind:'wasm',view:'wasm',status: current ? state.wasmWorker?.available ? 'ready' : 'unavailable' : 'unknown'},
      ],
      attention: state.dataReady ? (state.notifications || []).filter(row => row.status === 'active').slice(0, 8) : []
    };
  }
  root.SandboxDashboardModel = Object.freeze({summarize});
})(globalThis);
