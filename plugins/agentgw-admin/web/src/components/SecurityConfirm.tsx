import { useId } from 'react';
import type { SecurityWarning } from '../api/types';

/** List of security downgrades (contract A4). Server strings are rendered as text only. */
export function SecurityWarningList({ warnings, title }: { warnings: SecurityWarning[]; title?: string }) {
  if (warnings.length === 0) return null;
  return (
    <div className="note note--danger security-warnings">
      <p>
        <strong>{title ?? `보안 수준이 낮아지는 변경 ${warnings.length}건`}</strong>
      </p>
      <ul className="error-list">
        {warnings.map((w, i) => (
          <li key={i}>
            {w.path && <span className="mono">{w.path}</span>}
            {w.path && ' — '}
            {w.message}
            {w.code && <span className="mono security-warnings__code"> ({w.code})</span>}
          </li>
        ))}
      </ul>
    </div>
  );
}

type ConfirmProps = {
  warnings: SecurityWarning[];
  checked: boolean;
  onChange: (checked: boolean) => void;
  /** set when the server refused with 409 agentgw_config_confirm_required */
  isServerDemand?: boolean;
};

/** Warning list plus an explicit, unchecked-by-default acknowledgement checkbox. */
export function SecurityConfirm({ warnings, checked, onChange, isServerDemand = false }: ConfirmProps) {
  const id = useId();
  if (warnings.length === 0) return null;
  return (
    <section className="security-confirm" aria-label="보안 하향 확인" role={isServerDemand ? 'alert' : undefined}>
      {isServerDemand && <p className="note note--warn">서버가 적용을 보류했습니다(409). 아래 보안 하향을 확인해야 적용할 수 있습니다.</p>}
      <SecurityWarningList warnings={warnings} />
      <div className="field field--check">
        <label className="check" htmlFor={id}>
          <input id={id} type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} />
          <span>위 보안 하향을 이해했고, 의도한 변경입니다. (확인 사실이 감사 기록에 남습니다)</span>
        </label>
      </div>
    </section>
  );
}
