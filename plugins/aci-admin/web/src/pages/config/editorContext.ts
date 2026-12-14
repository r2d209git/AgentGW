import { useCallback, useMemo, useState } from 'react';
import type { ConfigSnapshot, FieldError, JsonObject, JsonSchema, JsonValue } from '../../api/types';
import { deepEqual, deleteIn, getIn, pathKey, pickSections, setIn, type Path } from '../../lib/paths';

/** Everything a section editor needs. Edits are immutable updates of `draft`. */
export interface EditorProps {
  draft: JsonObject;
  /** running config (redacted) — read-only values come from here */
  config: JsonObject;
  schema: JsonSchema;
  editable: readonly string[];
  readOnly: boolean;
  errors: ErrorIndex;
  setAt: (path: Path, value: JsonValue) => void;
  deleteAt: (path: Path) => void;
}

export type ErrorIndex = ReadonlyMap<string, string[]>;

export function indexErrors(errors: readonly FieldError[]): ErrorIndex {
  const m = new Map<string, string[]>();
  for (const e of errors) {
    const k = pathKey(e.path);
    m.set(k, [...(m.get(k) ?? []), e.message]);
  }
  return m;
}

export function errorsAt(idx: ErrorIndex, path: Path): string[] {
  return idx.get(pathKey(path)) ?? [];
}

/** Count of errors at or below `prefix`. */
export function errorsUnder(idx: ErrorIndex, prefix: Path): number {
  const p = pathKey(prefix);
  let n = 0;
  for (const [k, v] of idx) if (k === p || k.startsWith(`${p}.`) || p === '') n += v.length;
  return n;
}

interface DraftState {
  baseSha: string;
  base: JsonObject;
  draft: JsonObject;
}

function initial(s: ConfigSnapshot): DraftState {
  // the server's edit view is exactly what validate / PUT accept
  const base = s.editable ?? pickSections(s.config, s.editable_sections);
  return { baseSha: s.version_sha, base, draft: base };
}

/**
 * Draft of the editable sections. A clean draft follows the server snapshot;
 * a dirty draft stays pinned to the version it was based on (sent as If-Match).
 */
export function useConfigDraft(snapshot: ConfigSnapshot | undefined) {
  const [state, setState] = useState<DraftState | null>(null);
  const isDirty = state !== null && !deepEqual(state.draft, state.base);

  // Adopt a new server snapshot when we have no local changes (render-time sync).
  if (snapshot && (state === null || (state.baseSha !== snapshot.version_sha && !isDirty))) {
    setState(initial(snapshot));
  }

  const setAt = useCallback((path: Path, value: JsonValue) => {
    setState((s) => (s ? { ...s, draft: setIn(s.draft, path, value) as JsonObject } : s));
  }, []);

  const deleteAt = useCallback((path: Path) => {
    setState((s) => (s ? { ...s, draft: (deleteIn(s.draft, path) as JsonObject | undefined) ?? {} } : s));
  }, []);

  const discard = useCallback(() => {
    setState((s) => (s ? { ...s, draft: s.base } : s));
  }, []);

  /** Throw away local changes and adopt `next` (after a 412 reload). */
  const reset = useCallback((next: ConfigSnapshot) => setState(initial(next)), []);

  const changedPaths = useMemo(() => {
    if (!state) return new Set<string>();
    const out = new Set<string>();
    const walk = (a: JsonValue | undefined, b: JsonValue | undefined, path: string[]) => {
      if (deepEqual(a, b)) return;
      for (let i = 1; i <= path.length; i++) out.add(path.slice(0, i).join('.'));
      const isObj = (v: unknown): v is JsonObject => typeof v === 'object' && v !== null && !Array.isArray(v);
      if (isObj(a) && isObj(b)) {
        for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) walk(a[k], b[k], [...path, k]);
      }
    };
    walk(state.base, state.draft, []);
    return out;
  }, [state]);

  return {
    draft: state?.draft ?? null,
    base: state?.base ?? null,
    baseSha: state?.baseSha ?? null,
    isDirty,
    changedPaths,
    setAt,
    deleteAt,
    discard,
    reset,
    valueAt: (path: Path) => (state ? getIn(state.draft, path) : undefined),
  };
}

/** Where scopes live in the draft: a top-level "scopes" section (server edit model) or authorization.scopes. */
export function scopesPath(editable: readonly string[]): Path {
  return editable.includes('scopes') ? ['scopes'] : ['authorization', 'scopes'];
}

export const CONSENT_MODES = ['once', 'per-session', 'per-transaction', 'per-item'] as const;
export const RISKS = ['low', 'medium', 'high'] as const;
export const STEP_UPS = ['ciba'] as const;
export const HTTP_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'] as const;
export const TOOL_NAME_RE = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$/;
export const SCOPE_NAME_RE = /^[A-Za-z0-9_:.-]{1,64}$/;
