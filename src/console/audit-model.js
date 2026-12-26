/* Readiness audit: fixed, read-only native invocation; never execute user text. */
(() => {
  const groups = ['runtime', 'protection', 'vault'];
  const definitions = [
    ['native', 'runtime', 'nativeRuntime', 'available'],
    ['wasm', 'runtime', 'wasmWorker', 'available'],
    ['egress', 'protection', 'egressEnforcer', 'ok'],
    ['host', 'protection', 'windowsNative', 'available'],
    ['vault', 'vault', 'secretsVault', 'ok'],
  ];
  function parse(result, selected) {
    if (result?.timedOut) throw new Error('AUDIT_TIMEOUT');
    if (![0, 3].includes(result?.exitCode)) throw new Error('AUDIT_COMMAND_FAILED');
    if (typeof result.standardOutput !== 'string' || result.standardOutput.length > 1048576) throw new Error('AUDIT_INVALID_REPORT');
    let report;
    try { report = JSON.parse(result.standardOutput); } catch { throw new Error('AUDIT_INVALID_REPORT'); }
    if (!report || typeof report !== 'object' || Array.isArray(report) || typeof report.ok !== 'boolean' ||
        !definitions.some(([, , field]) => report[field] && typeof report[field] === 'object')) throw new Error('AUDIT_INVALID_REPORT');
    const rows = definitions.filter(([, group]) => selected.includes(group)).map(([id, group, field, property]) => {
      const value = report[field]?.[property];
      return { id, group, source: `${field}.${property}`, status: value === true ? 'confirmed' : value === false ? 'attention' : 'unknown' };
    });
    // Deliberately exclude raw output, stderr, paths and arbitrary provider messages.
    return { schema: 'sandbox.console.readiness-audit/v1', completedAt: new Date().toISOString(), exitCode: result.exitCode, rows };
  }
  function parseConformance(result, selected) {
    if (result?.timedOut) throw new Error('AUDIT_TIMEOUT');
    if (![0, 1].includes(result?.exitCode)) throw new Error('AUDIT_COMMAND_FAILED');
    if (typeof result.standardOutput !== 'string' || result.standardOutput.length > 1048576) throw new Error('AUDIT_INVALID_REPORT');
    let report;
    try { report = JSON.parse(result.standardOutput); } catch { throw new Error('AUDIT_INVALID_REPORT'); }
    if (report?.schema !== 'sandbox.conformance.runtime/v1' || typeof report.ok !== 'boolean' || !report.checks || typeof report.checks !== 'object' || Array.isArray(report.checks)) throw new Error('AUDIT_INVALID_REPORT');
    const rows = [['native','sandboxContainerRuntime'],['wasm','wasmtimeWorker']].filter(([id])=>selected.includes(id)).map(([id,key])=>({id,source:`checks.${key}`,status:report.checks[key]===true?'confirmed':report.checks[key]===false?'attention':'unknown'}));
    return {schema:report.schema,completedAt:new Date().toISOString(),exitCode:result.exitCode,rows};
  }
  function createRunner(invoke, available, mode = 'audit') {
    let pending;
    return function run(selected) {
      if (pending) return pending;
      if (!available()) return Promise.reject(new Error('AUDIT_NATIVE_REQUIRED'));
      if (!['audit','conformance'].includes(mode)) return Promise.reject(new Error('AUDIT_INVALID_SCOPE'));
      const allowed = mode === 'conformance' ? ['native','wasm'] : groups;
      if (!Array.isArray(selected) || !selected.length || selected.some(group => !allowed.includes(group))) return Promise.reject(new Error('AUDIT_INVALID_SCOPE'));
      const scope = [...new Set(selected)];
      pending = Promise.resolve().then(() => invoke('runDiagnostics', {kind: mode}))
        .then(result => mode==='conformance'?parseConformance(result,scope):parse(result, scope)).finally(() => { pending = null; });
      return pending;
    };
  }
  globalThis.SandboxAuditModel = Object.freeze({ groups, parse, parseConformance, createRunner });
})();
