import type { JsonObject, JsonValue } from '../api/types';

export type PathSeg = string | number;
export type Path = readonly PathSeg[];

export function isObject(v: unknown): v is JsonObject {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/** "a.b.0.c" -> ["a","b","0","c"]; arrays of segments are passed through. */
export function toPath(p: string | readonly PathSeg[]): PathSeg[] {
  if (Array.isArray(p)) return [...p];
  return (p as string).split('.').filter((s) => s !== '');
}

export function pathKey(p: string | readonly PathSeg[]): string {
  return toPath(p).map(String).join('.');
}

export function getIn(obj: JsonValue | undefined, path: Path): JsonValue | undefined {
  let cur: JsonValue | undefined = obj;
  for (const seg of path) {
    if (Array.isArray(cur)) cur = cur[Number(seg)];
    else if (isObject(cur)) cur = cur[String(seg)];
    else return undefined;
  }
  return cur;
}

/** Immutable set: returns a new tree with `value` at `path`; intermediate objects are created. */
export function setIn(obj: JsonValue | undefined, path: Path, value: JsonValue): JsonValue {
  if (path.length === 0) return value;
  const [head, ...rest] = path as [PathSeg, ...PathSeg[]];
  if (Array.isArray(obj)) {
    const idx = Number(head);
    const copy = [...obj];
    copy[idx] = setIn(obj[idx], rest, value);
    return copy;
  }
  const base: JsonObject = isObject(obj) ? obj : {};
  return { ...base, [String(head)]: setIn(base[String(head)], rest, value) };
}

/** Immutable delete of the key/index at `path`. */
export function deleteIn(obj: JsonValue | undefined, path: Path): JsonValue | undefined {
  if (path.length === 0) return undefined;
  const [head, ...rest] = path as [PathSeg, ...PathSeg[]];
  if (Array.isArray(obj)) {
    const idx = Number(head);
    if (rest.length === 0) return obj.filter((_, i) => i !== idx);
    const copy = [...obj];
    const child = deleteIn(obj[idx], rest);
    if (child !== undefined) copy[idx] = child;
    return copy;
  }
  if (!isObject(obj)) return obj;
  const key = String(head);
  if (!(key in obj)) return obj;
  if (rest.length === 0) {
    const copy: JsonObject = { ...obj };
    delete copy[key];
    return copy;
  }
  const child = deleteIn(obj[key], rest);
  return child === undefined ? obj : { ...obj, [key]: child };
}

/** Renames an object key, keeping insertion order. */
export function renameKey(obj: JsonObject, from: string, to: string): JsonObject {
  const out: JsonObject = {};
  for (const [k, v] of Object.entries(obj)) out[k === from ? to : k] = v;
  return out;
}

/** True when `path` is one of `sections` or below one of them. */
export function isUnder(path: Path, sections: readonly string[]): boolean {
  const key = pathKey(path);
  return sections.some((s) => key === s || key.startsWith(`${s}.`));
}

/** Pick only the editable sections out of a full config (immutable). */
export function pickSections(config: JsonObject, sections: readonly string[]): JsonObject {
  let out: JsonValue = {};
  for (const s of sections) {
    const p = toPath(s);
    const v = getIn(config, p);
    if (v !== undefined) out = setIn(out, p, v);
  }
  return out as JsonObject;
}

/** Stable JSON (sorted keys) for equality checks and diffs. */
export function stableStringify(v: JsonValue | undefined, indent = 2): string {
  const sort = (x: JsonValue | undefined): JsonValue | undefined => {
    if (Array.isArray(x)) return x.map((i) => sort(i) ?? null);
    if (isObject(x)) {
      const o: JsonObject = {};
      for (const k of Object.keys(x).sort()) o[k] = sort(x[k]) ?? null;
      return o;
    }
    return x;
  };
  return JSON.stringify(sort(v), null, indent) ?? '';
}

export function deepEqual(a: JsonValue | undefined, b: JsonValue | undefined): boolean {
  return stableStringify(a, 0) === stableStringify(b, 0);
}
