import { useState } from 'react';
import type { JsonObject, JsonValue } from '../../api/types';
import { getIn, isObject } from '../../lib/paths';
import { CONSENT_MODES, errorsAt, errorsUnder, RISKS, SCOPE_NAME_RE, scopesPath, STEP_UPS, type EditorProps } from './editorContext';

const RISK_LABEL: Record<string, string> = { low: '낮음', medium: '중간', high: '높음' };
const CONSENT_LABEL: Record<string, string> = {
  once: '한 번 (once)',
  'per-session': '세션마다 (per-session)',
  'per-transaction': '거래마다 (per-transaction)',
  'per-item': '항목마다 (per-item)',
};

function usage(tools: JsonValue | undefined, scope: string): string[] {
  if (!isObject(tools)) return [];
  return Object.entries(tools)
    .filter(([, t]) => isObject(t) && t['scope'] === scope)
    .map(([n]) => n);
}

export function ScopesEditor(props: EditorProps) {
  const { draft, readOnly, errors, setAt, deleteAt, editable } = props;
  const PATH = scopesPath(editable);
  const scopesVal = getIn(draft, PATH);
  const scopes: JsonObject = isObject(scopesVal) ? scopesVal : {};
  const tools = getIn(draft, ['tools']) ?? getIn(props.config, ['tools']);
  const [newName, setNewName] = useState('');
  const nameError =
    newName === ''
      ? null
      : !SCOPE_NAME_RE.test(newName)
        ? '영문, 숫자, : . _ - 만 쓸 수 있습니다.'
        : newName in scopes
          ? '이미 있는 스코프입니다.'
          : null;

  const setField = (scope: string, field: string, v: string) => setAt([...PATH, scope, field], v === '' ? null : v);

  return (
    <div className="scopes">
      <div className="table-wrap">
        <table className="table table--form">
          <caption className="sr-only">스코프 편집</caption>
          <thead>
            <tr>
              <th scope="col">스코프</th>
              <th scope="col">위험도</th>
              <th scope="col">동의 방식</th>
              <th scope="col">추가 인증(step-up)</th>
              <th scope="col">사용 도구</th>
              {!readOnly && (
                <th scope="col">
                  <span className="sr-only">삭제</span>
                </th>
              )}
            </tr>
          </thead>
          <tbody>
            {Object.entries(scopes).map(([name, raw]) => {
              const s: JsonObject = isObject(raw) ? raw : {};
              const used = usage(tools, name);
              const errs = errorsUnder(errors, [...PATH, name]) > 0 ? errorsAt(errors, [...PATH, name]) : [];
              const consent = typeof s['consent'] === 'string' ? s['consent'] : '';
              const stepUp = typeof s['step_up'] === 'string' ? s['step_up'] : '';
              return (
                <tr key={name}>
                  <th scope="row" className="mono">
                    {name}
                    {errs.map((e, i) => (
                      <p key={i} className="field__error" role="alert">
                        {e}
                      </p>
                    ))}
                  </th>
                  <td>
                    <select className="input" aria-label={`${name} 위험도`} value={String(s['risk'] ?? 'low')} disabled={readOnly} onChange={(e) => setField(name, 'risk', e.target.value)}>
                      {RISKS.map((r) => (
                        <option key={r} value={r}>
                          {RISK_LABEL[r]} ({r})
                        </option>
                      ))}
                    </select>
                  </td>
                  <td>
                    <select className="input" aria-label={`${name} 동의 방식`} value={consent} disabled={readOnly} onChange={(e) => setField(name, 'consent', e.target.value)}>
                      <option value="">(지정 안 함)</option>
                      {CONSENT_MODES.map((c) => (
                        <option key={c} value={c}>
                          {CONSENT_LABEL[c]}
                        </option>
                      ))}
                      {consent && !(CONSENT_MODES as readonly string[]).includes(consent) && <option value={consent}>{consent}</option>}
                    </select>
                  </td>
                  <td>
                    <select className="input" aria-label={`${name} 추가 인증`} value={stepUp} disabled={readOnly} onChange={(e) => setField(name, 'step_up', e.target.value)}>
                      <option value="">없음</option>
                      {STEP_UPS.map((c) => (
                        <option key={c} value={c}>
                          CIBA (휴대폰 승인)
                        </option>
                      ))}
                      {stepUp && !(STEP_UPS as readonly string[]).includes(stepUp) && <option value={stepUp}>{stepUp}</option>}
                    </select>
                  </td>
                  <td className="mono small">{used.length ? used.join(', ') : <span className="muted">없음</span>}</td>
                  {!readOnly && (
                    <td>
                      <button
                        type="button"
                        className="btn btn--ghost btn--sm btn--danger"
                        disabled={used.length > 0}
                        title={used.length > 0 ? `도구 ${used.length}개가 사용 중이라 삭제할 수 없습니다.` : undefined}
                        aria-label={`${name} 스코프 삭제`}
                        onClick={() => deleteAt([...PATH, name])}
                      >
                        삭제
                      </button>
                    </td>
                  )}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {!readOnly && (
        <form
          className="inline-add"
          onSubmit={(e) => {
            e.preventDefault();
            if (!newName || nameError) return;
            setAt([...PATH, newName], { risk: 'low', consent: null, step_up: null });
            setNewName('');
          }}
        >
          <label className="inline-field">
            <span>새 스코프</span>
            <input
              className="input mono"
              value={newName}
              placeholder="aci:example"
              aria-invalid={nameError ? true : undefined}
              aria-describedby={nameError ? 'new-scope-err' : undefined}
              onChange={(e) => setNewName(e.target.value.trim())}
            />
          </label>
          <button type="submit" className="btn btn--sm" disabled={!newName || nameError !== null}>
            스코프 추가
          </button>
          {nameError && (
            <p id="new-scope-err" className="field__error" role="alert">
              {nameError}
            </p>
          )}
        </form>
      )}
    </div>
  );
}
