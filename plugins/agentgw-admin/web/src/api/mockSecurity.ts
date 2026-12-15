/**
 * Mock of the gateway's security-downgrade rules (contract A4), used by MockApi.
 * The real rules live in the gateway; this only has to be close enough for dev and tests.
 */
import { ApiError } from './client';
import type { JsonObject, SecurityWarning } from './types';
import { getIn, isObject } from '../lib/paths';

const RAISE_FACTOR = 10;

/** Same rules the gateway applies: settings that weaken protection need explicit confirmation. */
export function securityDowngrades(before: JsonObject, after: JsonObject): SecurityWarning[] {
  const out: SecurityWarning[] = [];
  const g = (c: JsonObject, p: string[]) => getIn(c, p);
  for (const p of [['authorization', 'require_dpop'], ['directory', 'require_signed_response'], ['agents', 'registered_only']]) {
    if (g(before, p) === true && g(after, p) === false) out.push({ code: 'flag_disabled', path: p.join('.'), message: `${p.join('.')}: true → false` });
  }
  const scopesB = g(before, ['authorization', 'scopes']);
  const scopesA = g(after, ['authorization', 'scopes']);
  if (isObject(scopesB) && isObject(scopesA)) {
    for (const [name, sb] of Object.entries(scopesB)) {
      const sa = scopesA[name];
      if (isObject(sb) && sb['step_up'] && isObject(sa) && !sa['step_up']) out.push({ code: 'step_up_removed', path: `scopes.${name}.step_up`, message: `scope '${name}' loses step_up` });
    }
  }
  const toolsB = g(before, ['tools']);
  const toolsA = g(after, ['tools']);
  if (isObject(toolsB) && isObject(toolsA)) {
    for (const [name, tb] of Object.entries(toolsB)) {
      const ta = toolsA[name];
      if (!isObject(tb) || !isObject(ta)) continue;
      if (tb['mutating'] === true && ta['mutating'] !== true) out.push({ code: 'mutating_removed', path: `tools.${name}.mutating`, message: `tool '${name}' is no longer mutating` });
      if (tb['amount'] && !ta['amount']) out.push({ code: 'amount_removed', path: `tools.${name}.amount`, message: `tool '${name}' loses amount` });
    }
  }
  for (const p of [['limits', 'rpm_per_agent'], ['limits', 'rpm_per_user'], ['limits', 'max_body_bytes'], ['idempotency', 'max_keys_per_user']]) {
    const b = g(before, p);
    const a = g(after, p);
    if (typeof b === 'number' && typeof a === 'number' && a > b * RAISE_FACTOR) out.push({ code: 'limit_raised', path: p.join('.'), message: `${p.join('.')} raised more than ${RAISE_FACTOR}x (${b} → ${a})` });
  }
  const dirsB = g(before, ['agents', 'allowed_directories']);
  const dirsA = g(after, ['agents', 'allowed_directories']);
  if (Array.isArray(dirsA)) {
    const known = new Set(Array.isArray(dirsB) ? dirsB : []);
    for (const d of dirsA) if (!known.has(d)) out.push({ code: 'directory_added', path: 'agents.allowed_directories', message: `new allowed directory ${String(d)}` });
  }
  return out;
}

export function confirmRequired(warnings: SecurityWarning[]): ApiError {
  return new ApiError(409, 'agentgw_config_confirm_required', 'change lowers security; resend with confirm_security_downgrade: true', {
    error: 'agentgw_config_confirm_required',
    message: 'change lowers security',
    security_warnings: warnings,
  });
}
