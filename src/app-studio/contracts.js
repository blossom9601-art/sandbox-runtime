// Modified 2027-01-01 for the reviewed Community source build.
import { compatibilityConflict, compatibilityReason } from "../execution-constraints.js";
import { createHash, randomUUID } from 'node:crypto';

export const API_VERSION = 'app-studio/v1';
export const canonical = value => Array.isArray(value) ? value.map(canonical) : value && typeof value === 'object'
  ? Object.fromEntries(Object.keys(value).sort().map(k => [k, canonical(value[k])])) : value;
export const digest = value => `sha256:${createHash('sha256').update(typeof value === 'string' || Buffer.isBuffer(value) ? value : JSON.stringify(canonical(value))).digest('hex')}`;
export class AppError extends Error {
  constructor(code, problem, nextAction, status = 400, impact = 'The app has not been changed.') {
    super(problem); Object.assign(this, { code, problem, impact, nextAction, status, correlationId: randomUUID() });
  }
}
export const problem = (code, message, nextAction) => ({ code, problem: message, impact: 'The app cannot run with these settings.', nextAction });
export function scopeOf(headers = {}) {
  const scope = { organization: headers['x-stackliner-organization'] || 'local', project: headers['x-stackliner-project'] || 'default' };
  for (const value of Object.values(scope)) if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/.test(value)) throw new AppError('INVALID_SCOPE', 'The selected project is invalid.', 'Select an available project.');
  return scope;
}
export const inScope = (record, scope) => record?.scope?.organization === scope.organization && record?.scope?.project === scope.project;
export function normalizeIntent(input) {
  const conflict=compatibilityConflict(input);
  if(conflict)throw new AppError(conflict,compatibilityReason(conflict),'Select a compatible execution target.');
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new AppError('INVALID_INTENT', 'App settings are missing.', 'Choose an example and enter its name.');
  const allowed = ['name','templateId','inputs','execution','targetId','experimental','scope','storage','advanced','artifactId'];
  if (Object.keys(input).some(k => !allowed.includes(k))) throw new AppError('UNKNOWN_SETTING', 'An unsupported app setting was supplied.', 'Remove unsupported settings and review the plan.');
  const name = String(input.name ?? '').trim();
  if (!name || name.length > 80 || /[\x00-\x1f<>]/.test(name)) throw new AppError('INVALID_NAME', 'Use an app name from 1 to 80 characters.', 'Change the app name.');
  const execution = input.execution ?? 'auto';
  if (!['auto','container','wasm'].includes(execution)) throw new AppError('INVALID_EXECUTION', 'This execution method is unavailable.', 'Choose automatic, container or WebAssembly.');
  const database=input.templateId==='postgres-database';
  const storage=input.storage??(database?'persistent':'none');
  if ((input.scope ?? 'local') !== 'local' || storage!==(database?'persistent':'none')) throw new AppError('PERMISSION_NOT_SUPPORTED', 'Storage or network settings do not match this example.', 'Use private retained storage for the database and no storage for stateless examples.');
  const inputs = input.inputs ?? {};
  if (!inputs || typeof inputs !== 'object' || Array.isArray(inputs)) throw new AppError('INVALID_INPUT', 'Example content must be an object.', 'Enter the example content again.');
  if (Object.keys(inputs).some(k => !['title','message','text'].includes(k))) throw new AppError('INPUT_NOT_ALLOWED', 'The example does not accept this input.', 'Use only the fields shown for this example.');
  for (const [key,value] of Object.entries(inputs)) if (typeof value !== 'string' || Buffer.byteLength(value) > (key === 'text' ? 65536 : 4096)) throw new AppError('INPUT_TOO_LARGE', 'The example content exceeds its size limit.', 'Use at most 64 KiB of text or 4 KiB for a title or message.');
  const advanced = input.advanced ?? {};
  if (!advanced || typeof advanced !== 'object' || Array.isArray(advanced) || Object.keys(advanced).some(k => !['timeoutMs','memoryBytes','fuel','maxConcurrent'].includes(k))) throw new AppError('ADVANCED_SETTING_NOT_SUPPORTED', 'An advanced setting is not supported by this example.', 'Remove that setting; permissions are never widened automatically.');
  for (const [key,[min,max]] of Object.entries({ timeoutMs:[1,30000],memoryBytes:[16777216,268435456],fuel:[1000,100000000],maxConcurrent:[1,4] })) {
    if (advanced[key] !== undefined && (!Number.isSafeInteger(advanced[key]) || advanced[key] < min || advanced[key] > max)) throw new AppError('INVALID_LIMIT', `${key} is outside this example's allowed range.`, `Use an integer from ${min} to ${max}.`);
  }
  return { name, templateId: String(input.templateId ?? ''), inputs: structuredClone(inputs), execution, targetId: input.targetId ?? 'local', experimental: input.experimental === true, scope:'local', storage, advanced:structuredClone(advanced), ...(input.artifactId ? {artifactId:String(input.artifactId)} : {}) };
}
export function matchRequirements(requirements, capability) {
  const excluded = [];
  if (!capability?.available) excluded.push('PROFILE_UNAVAILABLE');
  if (requirements.profile && capability?.id !== requirements.profile) excluded.push('PROFILE_MISMATCH');
  for (const feature of requirements.features ?? []) if (!capability?.features?.includes(feature)) excluded.push(`FEATURE_UNSUPPORTED:${feature}`);
  for (const item of requirements.interfaces ?? []) if (!capability?.interfaces?.some(x => x.name === item.name && x.version === item.version && x.direction === item.direction)) excluded.push(`INTERFACE_UNSUPPORTED:${item.name}@${item.version}`);
  return { compatible: excluded.length === 0, excluded };
}
export function publicError(error) {
  return error instanceof AppError ? { code:error.code,problem:error.problem,impact:error.impact,nextAction:error.nextAction,correlationId:error.correlationId }
    : {code:'EXECUTION_FAILED',problem:'The app could not complete this operation.',impact:'The last confirmed state is retained.',nextAction:'Check the execution target and retry after reviewing the settings.',correlationId:randomUUID(),technicalCode:/^[A-Z0-9_]{1,80}$/.test(error?.code ?? '') ? error.code : 'INTERNAL_ERROR'};
}
