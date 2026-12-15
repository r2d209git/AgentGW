/**
 * Preview of a tool's `approval_message` (CIBA binding_message) template.
 * The gateway uses Python str.format with plain field names only, e.g.
 * "{service} {date} {party_size}명, 예약금 {deposit:,}원". The preview substitutes
 * sample values derived from the tool's input_schema; it never evaluates anything.
 */
import type { JsonObject, JsonValue } from '../api/types';
import { isObject } from './paths';

export interface TemplateField {
  name: string;
  spec: string;
}

const FIELD_RE = /\{([^{}]*)\}/g;
const PLAIN_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

export function templateFields(tpl: string): TemplateField[] {
  const out: TemplateField[] = [];
  const stripped = tpl.replace(/\{\{|\}\}/g, '');
  for (const m of stripped.matchAll(FIELD_RE)) {
    const inner = m[1] ?? '';
    const [name = '', spec = ''] = inner.split(':', 2) as [string?, string?];
    out.push({ name, spec });
  }
  return out;
}

/** Problems the gateway would reject: non-plain field names (attribute/index access). */
export function templateProblems(tpl: string, known: readonly string[]): string[] {
  const problems: string[] = [];
  const opens = (tpl.replace(/\{\{|\}\}/g, '').match(/[{}]/g) ?? []).length;
  if (opens % 2 !== 0) problems.push('중괄호 짝이 맞지 않습니다.');
  for (const f of templateFields(tpl)) {
    if (!PLAIN_NAME.test(f.name)) {
      problems.push(`필드 이름 "${f.name}"은(는) 허용되지 않습니다. 영문/숫자/_ 이름만 쓸 수 있습니다.`);
    } else if (!known.includes(f.name)) {
      problems.push(`"${f.name}"은(는) 입력 스키마에 없는 필드입니다.`);
    }
  }
  return problems;
}

function formatValue(v: JsonValue | undefined, spec: string): string {
  if (v === undefined || v === null) return '';
  if (typeof v === 'number' && spec.includes(',')) return v.toLocaleString('en-US');
  return typeof v === 'string' ? v : JSON.stringify(v);
}

export function renderTemplate(tpl: string, values: Record<string, JsonValue>): string {
  const OPEN = '\u0000';
  const CLOSE = '\u0001';
  return tpl
    .replace(/\{\{/g, OPEN)
    .replace(/\}\}/g, CLOSE)
    .replace(FIELD_RE, (_m, inner: string) => {
      const [name = '', spec = ''] = inner.split(':', 2) as [string?, string?];
      const v = values[name];
      return v === undefined ? `{${name}}` : formatValue(v, spec);
    })
    .replace(new RegExp(OPEN, 'g'), '{')
    .replace(new RegExp(CLOSE, 'g'), '}');
}

/** Sample values for each property of an object schema. */
export function sampleValues(schema: JsonValue | undefined, service = '서비스'): Record<string, JsonValue> {
  const out: Record<string, JsonValue> = { service };
  if (!isObject(schema)) return out;
  const props = schema['properties'];
  if (!isObject(props)) return out;
  for (const [name, raw] of Object.entries(props)) {
    const p: JsonObject = isObject(raw) ? raw : {};
    if (p['example'] !== undefined) {
      out[name] = p['example'];
      continue;
    }
    const enumVals = p['enum'];
    if (Array.isArray(enumVals) && enumVals.length > 0) {
      out[name] = enumVals[0] ?? null;
      continue;
    }
    const t = p['type'];
    const desc = typeof p['description'] === 'string' ? p['description'] : '';
    if (t === 'integer' || t === 'number') {
      const min = typeof p['minimum'] === 'number' ? p['minimum'] : 0;
      out[name] = Math.max(min, /krw|원|amount|deposit|price/i.test(`${name} ${desc}`) ? 30000 : 2);
    } else if (t === 'boolean') {
      out[name] = true;
    } else if (/YYYY-MM-DD/.test(desc) || /date/i.test(name)) {
      out[name] = '2026-12-24';
    } else if (/HH:MM/.test(desc) || /time/i.test(name)) {
      out[name] = '19:00';
    } else {
      out[name] = `<${name}>`;
    }
  }
  return out;
}
