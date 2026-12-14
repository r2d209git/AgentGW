import { useId, useMemo, useState } from 'react';
import type { JsonObject, JsonValue } from '../../api/types';
import { Badge } from '../../components/ui';
import { getIn, isObject, renameKey, type Path } from '../../lib/paths';
import { renderTemplate, sampleValues, templateProblems } from '../../lib/template';
import { errorsAt, errorsUnder, HTTP_METHODS, scopesPath, TOOL_NAME_RE, type EditorProps } from './editorContext';
import { FieldShell, JsonEditor, TextInput } from './SchemaForm';

const TOOLS: Path = ['tools'];

type Props = EditorProps & { changedPaths: ReadonlySet<string> };

function str(v: JsonValue | undefined): string | null {
  return typeof v === 'string' ? v : null;
}

function newTool(scope: string, restMode: boolean): JsonObject {
  const t: JsonObject = {
    scope,
    title: null,
    description: '',
    input_schema: { type: 'object', properties: {}, additionalProperties: false },
    mutating: false,
    amount: null,
    result: null,
    action: null,
    approval_message: null,
  };
  if (restMode) t['rest'] = { method: 'GET', path: '/' };
  return t;
}

function ToolForm({ name, props, onRename, onDelete }: {
  name: string;
  props: Props;
  onRename: (to: string) => string | null;
  onDelete: () => void;
}) {
  const { draft, config, readOnly, errors, setAt, changedPaths } = props;
  const base = useId();
  const p = (...rest: string[]): Path => [...TOOLS, name, ...rest];
  const tool: JsonObject = (() => {
    const t = getIn(draft, p());
    return isObject(t) ? t : {};
  })();
  const scopes = Object.keys((getIn(draft, scopesPath(props.editable)) ?? getIn(config, ['authorization', 'scopes']) ?? {}) as JsonObject);
  const restMode = getIn(config, ['upstream', 'type']) === 'rest';
  const amount = isObject(tool['amount']) ? tool['amount'] : null;
  const rest = isObject(tool['rest']) ? tool['rest'] : null;
  const fieldErr = (...rest: string[]) => errorsAt(errors, p(...rest));
  const changed = (...rest: string[]) => changedPaths.has([...TOOLS, name, ...rest].join('.'));
  const id = (s: string) => `${base}-${s}`;

  const [nameText, setNameText] = useState(name);
  const [renameError, setRenameError] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);

  const serviceName = str(getIn(draft, ['service', 'name'])) ?? str(getIn(config, ['service', 'name'])) ?? '서비스';
  const schemaProps = isObject(tool['input_schema']) && isObject(tool['input_schema']['properties']) ? Object.keys(tool['input_schema']['properties']) : [];
  const tpl = str(tool['approval_message']) ?? '';
  const preview = tpl ? renderTemplate(tpl, sampleValues(tool['input_schema'], serviceName)) : '';
  const problems = tpl ? templateProblems(tpl, ['service', ...schemaProps]) : [];

  const commitRename = () => {
    if (nameText === name) return;
    const err = onRename(nameText);
    setRenameError(err);
    if (err) return;
  };

  return (
    <div className="tool-form">
      <div className="tool-form__head">
        <h3 className="tool-form__title mono">{name}</h3>
        {!readOnly &&
          (confirmDelete ? (
            <div className="confirm" role="group" aria-label="삭제 확인">
              <span>"{name}" 도구를 삭제할까요?</span>
              <button type="button" className="btn btn--danger btn--sm" onClick={onDelete}>
                삭제
              </button>
              <button type="button" className="btn btn--ghost btn--sm" onClick={() => setConfirmDelete(false)}>
                취소
              </button>
            </div>
          ) : (
            <button type="button" className="btn btn--ghost btn--sm btn--danger" onClick={() => setConfirmDelete(true)}>
              도구 삭제
            </button>
          ))}
      </div>

      <div className="form-grid">
        <FieldShell id={id('name')} label="도구 이름" description="MCP tools/list에 나오는 이름. 영문·숫자·. _ - (최대 64자)" errors={renameError ? [renameError, ...errorsAt(errors, p())] : errorsAt(errors, p())}>
          <input
            id={id('name')}
            className="input mono"
            value={nameText}
            disabled={readOnly}
            onChange={(e) => setNameText(e.target.value.trim())}
            onBlur={commitRename}
            onKeyDown={(e) => {
              if (e.key === 'Enter') {
                e.preventDefault();
                commitRename();
              }
            }}
          />
        </FieldShell>
        <FieldShell id={id('title')} label="제목 (title)" errors={fieldErr('title')} changed={changed('title')}>
          <TextInput id={id('title')} value={str(tool['title'])} nullable disabled={readOnly} onChange={(v) => setAt(p('title'), v)} />
        </FieldShell>
        <FieldShell id={id('scope')} label="스코프 (scope)" description="이 도구를 부를 때 토큰에 있어야 하는 스코프" errors={fieldErr('scope')} changed={changed('scope')}>
          <select id={id('scope')} className="input mono" value={str(tool['scope']) ?? ''} disabled={readOnly} aria-invalid={fieldErr('scope').length > 0 || undefined} onChange={(e) => setAt(p('scope'), e.target.value)}>
            {!scopes.includes(str(tool['scope']) ?? '') && <option value={str(tool['scope']) ?? ''}>{str(tool['scope']) ?? '(선택)'}</option>}
            {scopes.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </FieldShell>
        <div className={`field field--check ${fieldErr('mutating').length ? 'field--error' : ''} ${changed('mutating') ? 'field--changed' : ''}`}>
          <label className="check">
            <input type="checkbox" checked={tool['mutating'] === true} disabled={readOnly} onChange={(e) => setAt(p('mutating'), e.target.checked)} />
            <span>상태를 바꾸는 도구 (mutating)</span>
          </label>
          <p className="field__help">결제·예약처럼 되돌릴 수 없는 작업. 멱등 키, 한도, 영수증, 추가 인증이 적용됩니다.</p>
          {fieldErr('mutating').map((e, i) => (
            <p key={i} className="field__error" role="alert">
              {e}
            </p>
          ))}
        </div>
        <FieldShell id={id('desc')} label="설명 (description)" errors={fieldErr('description')} changed={changed('description')}>
          <textarea id={id('desc')} className="input textarea" rows={2} value={str(tool['description']) ?? ''} disabled={readOnly} onChange={(e) => setAt(p('description'), e.target.value)} />
        </FieldShell>
        <FieldShell id={id('action')} label="RAR 액션 (action)" description="authorization_details[].actions와 맞춰 볼 이름" errors={fieldErr('action')} changed={changed('action')}>
          <TextInput id={id('action')} value={str(tool['action'])} nullable mono disabled={readOnly} onChange={(v) => setAt(p('action'), v)} />
        </FieldShell>
      </div>

      <fieldset className={`field ${fieldErr('amount').length ? 'field--error' : ''}`}>
        <legend className="field__label">금액 (amount)</legend>
        <label className="check">
          <input
            type="checkbox"
            checked={amount !== null}
            disabled={readOnly}
            onChange={(e) => setAt(p('amount'), e.target.checked ? { value: '/amount', currency_const: 'KRW', currency: null } : null)}
          />
          <span>이 도구는 금액을 다룹니다</span>
        </label>
        {amount && (
          <div className="form-grid">
            <FieldShell id={id('amount-v')} label="금액 위치 (JSON Pointer)" description="입력 인자 안의 금액 위치. 예: /deposit" errors={fieldErr('amount', 'value')} changed={changed('amount', 'value')}>
              <TextInput id={id('amount-v')} value={str(amount['value'])} mono disabled={readOnly} placeholder="/deposit" onChange={(v) => setAt(p('amount', 'value'), v ?? '')} />
            </FieldShell>
            <FieldShell id={id('amount-c')} label="통화 (고정)" errors={fieldErr('amount', 'currency_const')} changed={changed('amount', 'currency_const')}>
              <TextInput id={id('amount-c')} value={str(amount['currency_const'])} nullable mono disabled={readOnly} placeholder="KRW" onChange={(v) => setAt(p('amount', 'currency_const'), v)} />
            </FieldShell>
          </div>
        )}
        {fieldErr('amount').map((e, i) => (
          <p key={i} className="field__error" role="alert">
            {e}
          </p>
        ))}
      </fieldset>

      <div className="form-grid">
        <FieldShell id={id('result')} label="영수증 결과 위치 (result)" description="업스트림 응답에서 영수증 result로 쓸 JSON Pointer. 예: /status" errors={fieldErr('result')} changed={changed('result')}>
          <TextInput id={id('result')} value={str(tool['result'])} nullable mono disabled={readOnly} placeholder="/status" onChange={(v) => setAt(p('result'), v)} />
        </FieldShell>
        {(restMode || rest) && (
          <fieldset className={`field ${fieldErr('rest').length ? 'field--error' : ''}`}>
            <legend className="field__label">REST 연결</legend>
            <div className="rest-row">
              <select className="input" aria-label="HTTP 메서드" value={str(rest?.['method']) ?? 'GET'} disabled={readOnly} onChange={(e) => setAt(p('rest', 'method'), e.target.value)}>
                {HTTP_METHODS.map((m) => (
                  <option key={m} value={m}>
                    {m}
                  </option>
                ))}
              </select>
              <input className="input mono" aria-label="경로" value={str(rest?.['path']) ?? ''} disabled={readOnly} placeholder="/reservations/{id}" onChange={(e) => setAt(p('rest', 'path'), e.target.value)} />
            </div>
            {[...fieldErr('rest'), ...fieldErr('rest', 'method'), ...fieldErr('rest', 'path')].map((e, i) => (
              <p key={i} className="field__error" role="alert">
                {e}
              </p>
            ))}
          </fieldset>
        )}
      </div>

      <FieldShell
        id={id('schema')}
        label="입력 스키마 (input_schema, JSON)"
        description="JSON Schema draft 2020-12. 게이트웨이가 열어 두지 않은 객체는 모두 닫습니다(additionalProperties: false)."
        errors={fieldErr('input_schema')}
        changed={changed('input_schema')}
      >
        <JsonEditor id={id('schema')} value={tool['input_schema'] ?? { type: 'object' }} requireObject rows={12} disabled={readOnly} invalid={fieldErr('input_schema').length > 0} onChange={(v) => setAt(p('input_schema'), v)} />
      </FieldShell>

      <FieldShell
        id={id('approval')}
        label="승인 문구 (approval_message)"
        description="CIBA 승인 요청 때 사용자 휴대폰에 보이는 문구. {필드} 자리에 검증된 인자가 들어갑니다. {deposit:,}처럼 쓰면 천 단위 구분."
        errors={fieldErr('approval_message')}
        changed={changed('approval_message')}
      >
        <TextInput id={id('approval')} value={tpl || null} nullable disabled={readOnly} onChange={(v) => setAt(p('approval_message'), v)} />
      </FieldShell>
      {tpl && (
        <div className="preview" aria-live="polite">
          <p className="preview__label">미리보기 (예시 값)</p>
          <p className="preview__phone">{preview}</p>
          {problems.map((m, i) => (
            <p key={i} className="field__error">
              {m}
            </p>
          ))}
        </div>
      )}
    </div>
  );
}

export function ToolsEditor(props: Props) {
  const { draft, config, readOnly, errors, setAt, deleteAt } = props;
  const toolsVal = getIn(draft, TOOLS);
  const tools: JsonObject = isObject(toolsVal) ? toolsVal : {};
  const names = Object.keys(tools);
  const [selected, setSelected] = useState<string | null>(names[0] ?? null);
  const current = selected !== null && selected in tools ? selected : (names[0] ?? null);
  const scopes = Object.keys((getIn(draft, scopesPath(props.editable)) ?? getIn(config, ['authorization', 'scopes']) ?? {}) as JsonObject);
  const restMode = getIn(config, ['upstream', 'type']) === 'rest';

  const errorCounts = useMemo(() => Object.fromEntries(names.map((n) => [n, errorsUnder(errors, [...TOOLS, n])])), [names, errors]);

  const handleAdd = () => {
    let i = names.length + 1;
    let n = `new.tool${i}`;
    while (n in tools) n = `new.tool${++i}`;
    setAt([...TOOLS, n], newTool(scopes[0] ?? '', restMode));
    setSelected(n);
  };

  const handleRename = (from: string) => (to: string) => {
    if (!TOOL_NAME_RE.test(to)) return '이름은 영문·숫자로 시작하고 영문·숫자·. _ - 만 쓸 수 있습니다 (최대 64자).';
    if (to !== from && to in tools) return '같은 이름의 도구가 이미 있습니다.';
    setAt(TOOLS, renameKey(tools, from, to));
    setSelected(to);
    return null;
  };

  return (
    <div className="tools">
      <div className="tools__list">
        <table className="table table--select">
          <caption className="sr-only">도구 목록</caption>
          <thead>
            <tr>
              <th scope="col">도구</th>
              <th scope="col">스코프</th>
            </tr>
          </thead>
          <tbody>
            {names.map((n) => {
              const t = tools[n];
              const scope = isObject(t) ? str(t['scope']) : null;
              const mut = isObject(t) && t['mutating'] === true;
              return (
                <tr key={n} className={n === current ? 'is-selected' : undefined}>
                  <th scope="row">
                    <button type="button" className="link-btn mono" aria-current={n === current ? 'true' : undefined} onClick={() => setSelected(n)}>
                      {n}
                    </button>
                    <span className="tools__badges">
                      {mut && <Badge tone="warn">상태 변경형</Badge>}
                      {(errorCounts[n] ?? 0) > 0 && <Badge tone="danger">오류 {errorCounts[n]}</Badge>}
                    </span>
                  </th>
                  <td className="mono small">{scope ?? '—'}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {names.length === 0 && <p className="state state--empty">도구가 없습니다.</p>}
        {!readOnly && (
          <button type="button" className="btn btn--sm tools__add" onClick={handleAdd}>
            + 도구 추가
          </button>
        )}
      </div>
      <div className="tools__detail">
        {current ? (
          <ToolForm
            key={current}
            name={current}
            props={props}
            onRename={handleRename(current)}
            onDelete={() => {
              deleteAt([...TOOLS, current]);
              setSelected(null);
            }}
          />
        ) : (
          <p className="state state--empty">왼쪽에서 도구를 고르세요.</p>
        )}
      </div>
    </div>
  );
}
