import { describe, expect, it } from 'vitest';
import { csvCell, toCsv } from './csv';
import { hasChanges, lineDiff, parseUnifiedDiff, withContext } from './diff';
import { fmtDuration, fmtInt, fmtMs, fmtPct, fmtRelative, toDate } from './format';
import { checkValue, fieldKind, resolveSchema, schemaAt } from './jsonSchema';
import { deepEqual, deleteIn, getIn, isUnder, pickSections, renameKey, setIn, stableStringify, toPath } from './paths';
import { renderTemplate, sampleValues, templateFields, templateProblems } from './template';
import { mockSchema } from '../api/mock';
import type { JsonObject } from '../api/types';

describe('paths', () => {
  const obj: JsonObject = { a: { b: [1, { c: 'x' }] }, k: 1 };

  it('reads nested values by path', () => {
    expect(getIn(obj, ['a', 'b', 1, 'c'])).toBe('x');
    expect(getIn(obj, ['nope', 'x'])).toBeUndefined();
  });

  it('sets immutably and keeps the original untouched', () => {
    const next = setIn(obj, ['a', 'b', 1, 'c'], 'y') as JsonObject;
    expect(getIn(next, ['a', 'b', 1, 'c'])).toBe('y');
    expect(getIn(obj, ['a', 'b', 1, 'c'])).toBe('x');
    expect(next['k']).toBe(1);
  });

  it('creates intermediate objects', () => {
    expect(setIn({}, ['x', 'y'], 2)).toEqual({ x: { y: 2 } });
  });

  it('deletes keys and array items immutably', () => {
    expect(deleteIn(obj, ['k'])).toEqual({ a: { b: [1, { c: 'x' }] } });
    expect(deleteIn(obj, ['a', 'b', 0])).toEqual({ a: { b: [{ c: 'x' }] }, k: 1 });
    expect(obj['k']).toBe(1);
  });

  it('renames keys keeping order', () => {
    expect(Object.keys(renameKey({ a: 1, b: 2, c: 3 }, 'b', 'z'))).toEqual(['a', 'z', 'c']);
  });

  it('checks editable prefixes on segment boundaries', () => {
    expect(isUnder(['authorization', 'scopes', 'aci:read'], ['authorization.scopes'])).toBe(true);
    expect(isUnder(['authorization', 'scopesX'], ['authorization.scopes'])).toBe(false);
    expect(isUnder(['authorization'], ['authorization.scopes'])).toBe(false);
  });

  it('picks only editable sections', () => {
    const cfg: JsonObject = { a: { x: 1, y: 2 }, b: 3, c: 4 };
    expect(pickSections(cfg, ['a.x', 'b'])).toEqual({ a: { x: 1 }, b: 3 });
  });

  it('stable-stringifies with sorted keys', () => {
    expect(stableStringify({ b: 1, a: { d: 1, c: 2 } }, 0)).toBe('{"a":{"c":2,"d":1},"b":1}');
    expect(deepEqual({ a: 1, b: 2 }, { b: 2, a: 1 })).toBe(true);
    expect(toPath('a.b.0')).toEqual(['a', 'b', '0']);
  });
});

describe('diff', () => {
  it('computes added and removed lines', () => {
    const lines = lineDiff('a\nb\nc', 'a\nc\nd');
    expect(lines.filter((l) => l.kind === 'del').map((l) => l.text)).toEqual(['b']);
    expect(lines.filter((l) => l.kind === 'add').map((l) => l.text)).toEqual(['d']);
    expect(hasChanges(lineDiff('x', 'x'))).toBe(false);
  });

  it('collapses unchanged runs', () => {
    const a = Array.from({ length: 30 }, (_, i) => `l${i}`).join('\n');
    const b = a.replace('l15', 'L15');
    const ctx = withContext(lineDiff(a, b), 2);
    expect(ctx.some((l) => l.kind === 'hunk')).toBe(true);
    expect(ctx.length).toBeLessThan(15);
  });

  it('parses unified diff lines', () => {
    const parsed = parseUnifiedDiff('--- a\n+++ b\n@@ x @@\n-old\n+new\n same\n');
    expect(parsed.map((l) => l.kind)).toEqual(['meta', 'meta', 'hunk', 'del', 'add', 'same']);
    expect(parseUnifiedDiff('')).toEqual([]);
  });
});

describe('csv', () => {
  it('escapes quotes, commas and newlines', () => {
    expect(csvCell('a,b')).toBe('"a,b"');
    expect(csvCell('say "hi"')).toBe('"say ""hi"""');
    expect(csvCell(null)).toBe('');
  });

  it('neutralises spreadsheet formulas', () => {
    expect(csvCell('=HYPERLINK("x")')).toBe(`"'=HYPERLINK(""x"")"`);
    expect(csvCell('+1')).toBe("'+1");
    expect(csvCell(-5)).toBe('-5'); // numbers stay numbers
  });

  it('builds CRLF rows', () => {
    expect(toCsv(['k', 'v'], [['a', 1]])).toBe('k,v\r\na,1\r\n');
  });
});

describe('format', () => {
  it('accepts epoch seconds, ms and ISO strings', () => {
    expect(toDate(1_700_000_000)?.getTime()).toBe(1_700_000_000_000);
    expect(toDate(1_700_000_000_000)?.getTime()).toBe(1_700_000_000_000);
    expect(toDate('2026-12-14T00:00:00Z')?.toISOString()).toBe('2026-12-14T00:00:00.000Z');
    expect(toDate('garbage')).toBeNull();
    expect(toDate(null)).toBeNull();
  });

  it('formats numbers and durations', () => {
    expect(fmtInt(12345)).toBe('12,345');
    expect(fmtPct(1.234)).toBe('1.2%');
    expect(fmtMs(38)).toBe('38.0 ms');
    expect(fmtMs(1500)).toBe('1.50 s');
    expect(fmtMs(null)).toBe('—');
    expect(fmtDuration(90061)).toBe('1일 1시간');
    expect(fmtDuration(65)).toBe('1분 5초');
  });

  it('formats relative times in Korean', () => {
    const now = 1_700_000_000_000;
    expect(fmtRelative(now / 1000 - 120, now)).toBe('2분 전');
    expect(fmtRelative(now / 1000 + 7200, now)).toBe('2시간 후');
    expect(fmtRelative(now / 1000, now)).toBe('방금');
  });
});

describe('template (approval_message)', () => {
  const schema: JsonObject = {
    type: 'object',
    properties: {
      date: { type: 'string', description: 'YYYY-MM-DD' },
      party_size: { type: 'integer', minimum: 1 },
      deposit: { type: 'integer', description: 'KRW' },
    },
  };

  it('extracts fields with format specs', () => {
    expect(templateFields('{a} {b:,} {{x}}')).toEqual([
      { name: 'a', spec: '' },
      { name: 'b', spec: ',' },
    ]);
  });

  it('renders a preview with sample values', () => {
    const out = renderTemplate('{service} {date} {party_size}명, {deposit:,}원 {{literal}}', sampleValues(schema, '가게'));
    expect(out).toBe('가게 2026-12-24 2명, 30,000원 {literal}');
  });

  it('reports attribute access and unknown fields', () => {
    expect(templateProblems('{a.b}', ['a'])[0]).toMatch(/허용되지 않습니다/);
    expect(templateProblems('{zzz}', ['a'])[0]).toMatch(/스키마에 없는/);
    expect(templateProblems('{a', ['a'])[0]).toMatch(/짝이/);
    expect(templateProblems('{a} {service}', ['a', 'service'])).toEqual([]);
  });
});

describe('jsonSchema', () => {
  const root = mockSchema();

  it('resolves $ref and Optional anyOf', () => {
    const r = resolveSchema({ anyOf: [{ $ref: '#/$defs/AmountConfig' }, { type: 'null' }] }, root);
    expect(r.nullable).toBe(true);
    expect(r.schema.properties?.['value']).toBeDefined();
  });

  it('walks paths through additionalProperties', () => {
    const s = schemaAt(root, ['tools', 'x', 'mutating']);
    expect(s?.schema.type).toBe('boolean');
    const scope = schemaAt(root, ['scopes', 'aci:read', 'risk']);
    expect(fieldKind(scope!.schema, root)).toBe('enum');
    expect(fieldKind(schemaAt(root, ['agents', 'allowed_directories'])!.schema, root)).toBe('string-list');
    expect(fieldKind(schemaAt(root, ['methods'])!.schema, root)).toBe('map');
    expect(schemaAt(root, ['nope', 'x'])).toBeNull();
  });

  it('checks numeric bounds', () => {
    expect(checkValue({ type: 'integer', exclusiveMinimum: 0 }, 0)).toMatch(/커야/);
    expect(checkValue({ type: 'integer' }, 1.5)).toMatch(/정수/);
    expect(checkValue({ type: 'integer', minimum: 1 }, 2)).toBeNull();
  });
});
