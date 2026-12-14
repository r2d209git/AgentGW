/**
 * Schema-driven form fields (from GET /config/schema), plus read-only value
 * rendering for restart-only settings. Values are always rendered as text.
 */
import { useEffect, useId, useState, type ReactNode } from 'react';
import type { JsonValue } from '../../api/types';
import { checkValue, fieldKind, propertySchema, resolveSchema, schemaAt, schemaLabel } from '../../lib/jsonSchema';
import { getIn, isObject, isUnder, pathKey, type Path } from '../../lib/paths';
import { errorsAt, type EditorProps } from './editorContext';

const REDACTED = '***';

/* ---------- read-only ---------- */

export function ReadOnlyValue({ value }: { value: JsonValue | undefined }) {
  if (value === REDACTED) return <span className="redacted">비밀값 (숨김)</span>;
  if (value === undefined || value === null) return <span className="muted">—</span>;
  if (typeof value === 'boolean') return <span>{value ? '예 (true)' : '아니오 (false)'}</span>;
  if (typeof value === 'number') return <span className="num">{value}</span>;
  if (typeof value === 'string') return <span className="mono break">{value}</span>;
  return <pre className="code-block code-block--inline">{JSON.stringify(value, null, 2)}</pre>;
}

/* ---------- field shell ---------- */

type ShellProps = {
  id: string;
  label: string;
  description?: string;
  errors: string[];
  changed?: boolean;
  children: ReactNode;
  as?: 'div' | 'fieldset';
};

export function FieldShell({ id, label, description, errors, changed, children, as = 'div' }: ShellProps) {
  const help = description ? `${id}-help` : undefined;
  const err = errors.length > 0 ? `${id}-err` : undefined;
  const cls = `field ${errors.length ? 'field--error' : ''} ${changed ? 'field--changed' : ''}`;
  const labelEl =
    as === 'fieldset' ? (
      <legend className="field__label">{label}</legend>
    ) : (
      <label className="field__label" htmlFor={id}>
        {label}
      </label>
    );
  const body = (
    <>
      {labelEl}
      {changed && <span className="field__changed">변경됨</span>}
      {children}
      {description && (
        <p id={help} className="field__help">
          {description}
        </p>
      )}
      {errors.map((e, i) => (
        <p key={i} id={i === 0 ? err : undefined} className="field__error" role="alert">
          {e}
        </p>
      ))}
    </>
  );
  return as === 'fieldset' ? <fieldset className={cls}>{body}</fieldset> : <div className={cls}>{body}</div>;
}

function describedBy(id: string, description: string | undefined, errors: string[]): string | undefined {
  const ids = [description ? `${id}-help` : '', errors.length ? `${id}-err` : ''].filter(Boolean);
  return ids.length ? ids.join(' ') : undefined;
}

/* ---------- primitive inputs ---------- */

type InputProps<T> = {
  id: string;
  value: T;
  onChange: (v: T) => void;
  disabled?: boolean;
  invalid?: boolean;
  describedBy?: string;
};

export function NumberInput({
  id,
  value,
  onChange,
  disabled,
  invalid,
  describedBy: db,
  integer,
  nullable,
}: InputProps<number | null> & { integer?: boolean; nullable?: boolean }) {
  const [text, setText] = useState(value === null ? '' : String(value));
  useEffect(() => {
    setText((t) => (Number(t) === value && t !== '' ? t : value === null ? '' : String(value)));
  }, [value]);
  const handleChange = (raw: string) => {
    setText(raw);
    if (raw.trim() === '') {
      if (nullable) onChange(null);
      return;
    }
    const n = Number(raw);
    if (Number.isFinite(n)) onChange(n);
  };
  const bad = text.trim() !== '' && (!Number.isFinite(Number(text)) || (integer && !Number.isInteger(Number(text))));
  return (
    <input
      id={id}
      className="input num"
      inputMode={integer ? 'numeric' : 'decimal'}
      value={text}
      disabled={disabled}
      aria-invalid={invalid || bad || undefined}
      aria-describedby={db}
      onChange={(e) => handleChange(e.target.value)}
    />
  );
}

export function TextInput({ id, value, onChange, disabled, invalid, describedBy: db, nullable, mono, placeholder }: InputProps<string | null> & {
  nullable?: boolean;
  mono?: boolean;
  placeholder?: string;
}) {
  return (
    <input
      id={id}
      className={`input ${mono ? 'mono' : ''}`}
      value={value ?? ''}
      disabled={disabled}
      placeholder={placeholder}
      aria-invalid={invalid || undefined}
      aria-describedby={db}
      spellCheck={false}
      onChange={(e) => onChange(nullable && e.target.value === '' ? null : e.target.value)}
    />
  );
}

/** JSON editor (textarea). Commits only valid JSON; shows the parse error otherwise. */
export function JsonEditor({ id, value, onChange, disabled, invalid, describedBy: db, rows = 10, requireObject }: InputProps<JsonValue> & {
  rows?: number;
  requireObject?: boolean;
}) {
  const [text, setText] = useState(() => JSON.stringify(value ?? null, null, 2));
  const [parseError, setParseError] = useState<string | null>(null);
  const serialized = JSON.stringify(value ?? null, null, 2);
  useEffect(() => {
    // follow external changes (discard / reload) unless the text already means the same value
    setText((t) => {
      try {
        return JSON.stringify(JSON.parse(t)) === JSON.stringify(JSON.parse(serialized)) ? t : serialized;
      } catch {
        return t;
      }
    });
  }, [serialized]);
  const handleChange = (raw: string) => {
    setText(raw);
    try {
      const parsed = JSON.parse(raw) as JsonValue;
      if (requireObject && !isObject(parsed)) {
        setParseError('JSON 객체({ … })여야 합니다.');
        return;
      }
      setParseError(null);
      onChange(parsed);
    } catch (e) {
      setParseError(`JSON 형식 오류: ${e instanceof Error ? e.message : String(e)}`);
    }
  };
  const errId = `${id}-json`;
  return (
    <>
      <textarea
        id={id}
        className="input textarea mono"
        rows={rows}
        value={text}
        disabled={disabled}
        spellCheck={false}
        aria-invalid={invalid || parseError ? true : undefined}
        aria-describedby={[db, parseError ? errId : ''].filter(Boolean).join(' ') || undefined}
        onChange={(e) => handleChange(e.target.value)}
      />
      {parseError && (
        <p id={errId} className="field__error" role="alert">
          {parseError} — 올바른 JSON이 될 때까지 이전 값이 유지됩니다.
        </p>
      )}
    </>
  );
}

/** Editable list of strings / numbers. */
export function ListEditor({ id, value, onChange, disabled, numeric, label }: {
  id: string;
  value: JsonValue[];
  onChange: (v: JsonValue[]) => void;
  disabled?: boolean;
  numeric?: boolean;
  label: string;
}) {
  const [adding, setAdding] = useState('');
  const handleAdd = () => {
    const v = adding.trim();
    if (!v) return;
    if (numeric && !Number.isFinite(Number(v))) return;
    onChange([...value, numeric ? Number(v) : v]);
    setAdding('');
  };
  return (
    <div className="list-editor" id={id}>
      <ul className="list-editor__items">
        {value.map((item, i) => (
          <li key={`${i}-${String(item)}`} className="list-editor__item">
            <input
              className={`input ${numeric ? 'num' : 'mono'}`}
              aria-label={`${label} ${i + 1}번째 항목`}
              value={String(item ?? '')}
              disabled={disabled}
              onChange={(e) => {
                const raw = e.target.value;
                const next = [...value];
                next[i] = numeric ? (Number.isFinite(Number(raw)) ? Number(raw) : raw) : raw;
                onChange(next);
              }}
            />
            {!disabled && (
              <button
                type="button"
                className="btn btn--ghost btn--sm"
                onClick={() => onChange(value.filter((_, j) => j !== i))}
                aria-label={`${label} ${i + 1}번째 항목 삭제`}
              >
                삭제
              </button>
            )}
          </li>
        ))}
      </ul>
      {!disabled && (
        <div className="list-editor__add">
          <input
            className={`input ${numeric ? 'num' : 'mono'}`}
            aria-label={`${label}에 추가할 값`}
            value={adding}
            placeholder={numeric ? '숫자' : '새 항목'}
            onChange={(e) => setAdding(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') {
                e.preventDefault();
                handleAdd();
              }
            }}
          />
          <button type="button" className="btn btn--sm" onClick={handleAdd}>
            추가
          </button>
        </div>
      )}
    </div>
  );
}

/** Map of string -> string (e.g. `methods`). */
export function MapEditor({ id, value, onChange, disabled, label }: {
  id: string;
  value: Record<string, JsonValue>;
  onChange: (v: Record<string, JsonValue>) => void;
  disabled?: boolean;
  label: string;
}) {
  const [k, setK] = useState('');
  const [v, setV] = useState('');
  const entries = Object.entries(value);
  return (
    <div className="list-editor" id={id}>
      {entries.length === 0 && <p className="muted">항목 없음</p>}
      <ul className="list-editor__items">
        {entries.map(([key, val]) => (
          <li key={key} className="list-editor__item list-editor__item--pair">
            <span className="mono">{key}</span>
            <input
              className="input mono"
              aria-label={`${label} ${key} 값`}
              value={String(val ?? '')}
              disabled={disabled}
              onChange={(e) => onChange({ ...value, [key]: e.target.value })}
            />
            {!disabled && (
              <button
                type="button"
                className="btn btn--ghost btn--sm"
                aria-label={`${label} ${key} 삭제`}
                onClick={() => onChange(Object.fromEntries(entries.filter(([x]) => x !== key)))}
              >
                삭제
              </button>
            )}
          </li>
        ))}
      </ul>
      {!disabled && (
        <div className="list-editor__add">
          <input className="input mono" aria-label={`${label} 새 키`} placeholder="키" value={k} onChange={(e) => setK(e.target.value)} />
          <input className="input mono" aria-label={`${label} 새 값`} placeholder="값" value={v} onChange={(e) => setV(e.target.value)} />
          <button
            type="button"
            className="btn btn--sm"
            disabled={!k.trim() || k.trim() in value}
            onClick={() => {
              onChange({ ...value, [k.trim()]: v });
              setK('');
              setV('');
            }}
          >
            추가
          </button>
        </div>
      )}
    </div>
  );
}

/* ---------- schema field ---------- */

type SchemaFieldProps = EditorProps & {
  path: Path;
  label?: string;
  changedPaths: ReadonlySet<string>;
};

/** One editable value at `path`, rendered according to its schema. Recurses into objects. */
export function SchemaField(props: SchemaFieldProps) {
  const { path, schema: root, draft, readOnly, errors, setAt, changedPaths } = props;
  const id = useId();
  const resolved = schemaAt(root, path) ?? { schema: {}, nullable: false };
  const s = resolved.schema;
  const key = String(path[path.length - 1] ?? '');
  const label = props.label ?? schemaLabel(key, s);
  const value = getIn(draft, path);
  const errs = [...errorsAt(errors, path)];
  const clientErr = checkValue(s, value);
  if (clientErr) errs.push(clientErr);
  const changed = changedPaths.has(pathKey(path));
  const db = describedBy(id, s.description, errs);
  const kind = fieldKind(s, root);
  const invalid = errs.length > 0;

  if (kind === 'object') {
    const props2 = resolveSchema(s, root).schema.properties ?? {};
    const keys = [...new Set([...Object.keys(props2), ...(isObject(value) ? Object.keys(value) : [])])];
    return (
      <FieldShell id={id} label={label} description={s.description} errors={errs} changed={false} as="fieldset">
        <div className="field-group">
          {keys.map((k) => (
            <SchemaField key={k} {...props} path={[...path, k]} label={undefined} />
          ))}
        </div>
      </FieldShell>
    );
  }

  let control: ReactNode;
  switch (kind) {
    case 'boolean':
      return (
        <div className={`field field--check ${invalid ? 'field--error' : ''} ${changed ? 'field--changed' : ''}`}>
          <label className="check" htmlFor={id}>
            <input id={id} type="checkbox" checked={value === true} disabled={readOnly} aria-describedby={db} onChange={(e) => setAt(path, e.target.checked)} />
            <span>{label}</span>
          </label>
          {changed && <span className="field__changed">변경됨</span>}
          {s.description && (
            <p id={`${id}-help`} className="field__help">
              {s.description}
            </p>
          )}
          {errs.map((e, i) => (
            <p key={i} id={i === 0 ? `${id}-err` : undefined} className="field__error" role="alert">
              {e}
            </p>
          ))}
        </div>
      );
    case 'integer':
    case 'number':
      control = (
        <NumberInput
          id={id}
          value={typeof value === 'number' ? value : null}
          onChange={(v) => setAt(path, v)}
          disabled={readOnly}
          invalid={invalid}
          describedBy={db}
          integer={kind === 'integer'}
          nullable={resolved.nullable}
        />
      );
      break;
    case 'enum':
      control = (
        <select id={id} className="input" value={value === null || value === undefined ? '' : String(value)} disabled={readOnly} aria-invalid={invalid || undefined} aria-describedby={db} onChange={(e) => setAt(path, e.target.value === '' ? null : e.target.value)}>
          {(resolved.nullable || value === undefined || value === null) && <option value="">(없음)</option>}
          {(s.enum ?? []).map((o) => (
            <option key={String(o)} value={String(o)}>
              {String(o)}
            </option>
          ))}
        </select>
      );
      break;
    case 'string':
      control = <TextInput id={id} value={typeof value === 'string' ? value : null} onChange={(v) => setAt(path, v)} disabled={readOnly} invalid={invalid} describedBy={db} nullable={resolved.nullable} mono />;
      break;
    case 'string-list':
    case 'number-list':
      control = <ListEditor id={id} label={label} value={Array.isArray(value) ? value : []} onChange={(v) => setAt(path, v)} disabled={readOnly} numeric={kind === 'number-list'} />;
      return (
        <FieldShell id={id} label={label} description={s.description} errors={errs} changed={changed} as="fieldset">
          {control}
        </FieldShell>
      );
    case 'map': {
      const ap = propertySchema(s, '__any__', root);
      const primitive = ap && ['string', 'integer', 'number'].includes(String(ap.schema.type));
      if (primitive) {
        control = <MapEditor id={id} label={label} value={isObject(value) ? value : {}} onChange={(v) => setAt(path, v)} disabled={readOnly} />;
        return (
          <FieldShell id={id} label={label} description={s.description} errors={errs} changed={changed} as="fieldset">
            {control}
          </FieldShell>
        );
      }
      control = <JsonEditor id={id} value={value ?? {}} onChange={(v) => setAt(path, v)} disabled={readOnly} invalid={invalid} describedBy={db} requireObject />;
      break;
    }
    default:
      control = <JsonEditor id={id} value={value ?? null} onChange={(v) => setAt(path, v)} disabled={readOnly} invalid={invalid} describedBy={db} rows={6} />;
  }
  return (
    <FieldShell id={id} label={label} description={s.description} errors={errs} changed={changed}>
      {control}
    </FieldShell>
  );
}

/* ---------- generic section tree (editable + restart-only mixed) ---------- */

type TreeProps = EditorProps & {
  path: Path;
  changedPaths: ReadonlySet<string>;
  /** custom editors for specific dotted paths (e.g. "tools", "authorization.scopes") */
  custom?: Record<string, () => ReactNode>;
};

function hasEditableBelow(path: Path, editable: readonly string[]): boolean {
  const p = pathKey(path);
  return editable.some((e) => e.startsWith(`${p}.`));
}

/**
 * Walks the running config under `path`. Editable sub-paths get schema fields;
 * everything else is shown read-only with a restart-only lock note.
 */
export function SectionTree(props: TreeProps) {
  const { path, config, editable, custom } = props;
  const k = pathKey(path);
  const customRender = custom?.[k];
  if (customRender) return <>{customRender()}</>;

  if (isUnder(path, editable)) return <SchemaField {...props} />;

  const value = getIn(config, path);
  if (hasEditableBelow(path, editable) && isObject(value)) {
    const keys = Object.keys(value);
    for (const e of editable) {
      const seg = e.split('.');
      if (e.startsWith(`${k}.`) && seg.length > path.length) {
        const child = seg[path.length]!;
        if (!keys.includes(child)) keys.push(child);
      }
    }
    return (
      <div className="tree">
        {keys.map((child) => (
          <SectionTree key={child} {...props} path={[...path, child]} />
        ))}
      </div>
    );
  }

  // restart-only: show objects field by field so redacted secrets stay visibly masked
  if (isObject(value) && Object.keys(value).length > 0) {
    return (
      <fieldset className="field field--readonly-group">
        <legend className="field__label">{String(path[path.length - 1] ?? k)}</legend>
        <div className="tree">
          {Object.keys(value).map((child) => (
            <SectionTree key={child} {...props} path={[...path, child]} />
          ))}
        </div>
      </fieldset>
    );
  }

  return (
    <div className="field field--readonly">
      <span className="field__label">
        {String(path[path.length - 1] ?? k)}
        <span className="lock-tag" title="재시작 필요 — 콘솔에서 바꿀 수 없습니다.">
          <span aria-hidden="true">⊘ </span>재시작 필요
        </span>
      </span>
      <ReadOnlyValue value={value} />
    </div>
  );
}
