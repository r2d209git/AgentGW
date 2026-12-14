/** Minimal helpers to drive forms from a pydantic-generated JSON Schema. */
import type { JsonSchema, JsonValue } from '../api/types';

export type FieldKind = 'boolean' | 'integer' | 'number' | 'string' | 'enum' | 'string-list' | 'number-list' | 'object' | 'map' | 'json';

export interface ResolvedSchema {
  schema: JsonSchema;
  nullable: boolean;
}

const MAX_DEPTH = 32;

/** Resolve `$ref` (local "#/$defs/X" or "#/definitions/X") and unwrap Optional (anyOf [X, null]). */
export function resolveSchema(s: JsonSchema | undefined, root: JsonSchema, depth = 0): ResolvedSchema {
  if (!s || depth > MAX_DEPTH) return { schema: {}, nullable: false };
  if (s.$ref) {
    const m = /^#\/(\$defs|definitions)\/(.+)$/.exec(s.$ref);
    const defs = m?.[1] === 'definitions' ? root.definitions : root.$defs;
    const target = m ? defs?.[decodeURIComponent(m[2]!)] : undefined;
    const r = resolveSchema(target, root, depth + 1);
    const { $ref: _ignored, ...rest } = s;
    return { schema: { ...r.schema, ...rest }, nullable: r.nullable };
  }
  const variants = s.anyOf ?? s.oneOf;
  if (variants && variants.length > 0) {
    const nonNull = variants.filter((v) => v.type !== 'null');
    const nullable = nonNull.length < variants.length;
    if (nonNull.length === 1) {
      const { anyOf: _a, oneOf: _o, ...rest } = s;
      const r = resolveSchema(nonNull[0], root, depth + 1);
      return { schema: { ...r.schema, ...stripUndefined(rest) }, nullable: nullable || r.nullable };
    }
    return { schema: s, nullable };
  }
  if (s.allOf && s.allOf.length === 1) {
    const { allOf: _a, ...rest } = s;
    const r = resolveSchema(s.allOf[0], root, depth + 1);
    return { schema: { ...r.schema, ...stripUndefined(rest) }, nullable: r.nullable };
  }
  if (Array.isArray(s.type)) {
    const types = s.type.filter((t) => t !== 'null');
    return { schema: { ...s, type: types.length === 1 ? types[0] : types }, nullable: types.length < s.type.length };
  }
  return { schema: s, nullable: false };
}

function stripUndefined<T extends object>(o: T): Partial<T> {
  return Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined)) as Partial<T>;
}

function itemType(items: JsonSchema | undefined, root: JsonSchema): string | undefined {
  if (!items) return undefined;
  const t = resolveSchema(items, root).schema.type;
  return typeof t === 'string' ? t : undefined;
}

export function fieldKind(s: JsonSchema, root: JsonSchema): FieldKind {
  if (s.enum && s.enum.length > 0) return 'enum';
  const t = s.type;
  if (t === 'boolean') return 'boolean';
  if (t === 'integer') return 'integer';
  if (t === 'number') return 'number';
  if (t === 'string') return 'string';
  if (t === 'array') {
    const it = itemType(s.items ?? s.prefixItems?.[0], root);
    if (it === 'string') return 'string-list';
    if (it === 'integer' || it === 'number') return 'number-list';
    return 'json';
  }
  if (t === 'object' || s.properties) {
    if (s.properties && Object.keys(s.properties).length > 0) return 'object';
    if (s.additionalProperties && typeof s.additionalProperties === 'object') return 'map';
    return 'json';
  }
  return 'json';
}

export function propertySchema(s: JsonSchema, key: string, root: JsonSchema): ResolvedSchema | null {
  const resolved = resolveSchema(s, root).schema;
  const p = resolved.properties?.[key];
  if (p) return resolveSchema(p, root);
  if (resolved.additionalProperties && typeof resolved.additionalProperties === 'object') {
    return resolveSchema(resolved.additionalProperties, root);
  }
  return null;
}

/** Schema for a dotted path from the root (walks properties / additionalProperties / items). */
export function schemaAt(root: JsonSchema, path: readonly (string | number)[]): ResolvedSchema | null {
  let cur: ResolvedSchema = resolveSchema(root, root);
  for (const seg of path) {
    const s = cur.schema;
    if (s.type === 'array' && s.items) {
      cur = resolveSchema(s.items, root);
      continue;
    }
    const next = propertySchema(s, String(seg), root);
    if (!next) return null;
    cur = next;
  }
  return cur;
}

export function schemaLabel(key: string, s: JsonSchema): string {
  // pydantic class names ("CibaEdit", "LimitsConfig") are noise next to the key
  const isClassName = !!s.title && /^[A-Z][A-Za-z0-9]*$/.test(s.title);
  return s.title && !isClassName && s.title.toLowerCase().replace(/\s+/g, '_') !== key.toLowerCase() ? `${s.title} (${key})` : key;
}

/** Client-side checks so obvious mistakes show before the server round-trip. */
export function checkValue(s: JsonSchema, v: JsonValue | undefined): string | null {
  if (v === undefined || v === null) return null;
  if (typeof v === 'number') {
    if (s.type === 'integer' && !Number.isInteger(v)) return '정수를 입력하세요.';
    if (s.minimum !== undefined && v < s.minimum) return `${s.minimum} 이상이어야 합니다.`;
    if (s.maximum !== undefined && v > s.maximum) return `${s.maximum} 이하여야 합니다.`;
    if (s.exclusiveMinimum !== undefined && v <= s.exclusiveMinimum) return `${s.exclusiveMinimum}보다 커야 합니다.`;
    if (s.exclusiveMaximum !== undefined && v >= s.exclusiveMaximum) return `${s.exclusiveMaximum}보다 작아야 합니다.`;
  }
  return null;
}
