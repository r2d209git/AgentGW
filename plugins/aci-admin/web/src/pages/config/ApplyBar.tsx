import { useEffect, useId, useState, type FormEvent } from 'react';
import { ApiError } from '../../api/client';
import type { SecurityWarning, ValidateResult } from '../../api/types';
import { DiffView } from '../../components/DiffView';
import { Drawer } from '../../components/Drawer';
import { SecurityConfirm, SecurityWarningList } from '../../components/SecurityConfirm';
import { ErrorNote } from '../../components/ui';
import { parseUnifiedDiff } from '../../lib/diff';
import { pathKey } from '../../lib/paths';

const MIN_COMMENT = 3;

type ValidationProps = {
  result: ValidateResult | null;
  isStale: boolean;
  onJump?: (section: string) => void;
  /** the apply dialog shows security warnings itself, with the confirmation checkbox */
  hideSecurity?: boolean;
};

/** Fallback when the server demands confirmation but sends no list. */
const UNSPECIFIED_DOWNGRADE: SecurityWarning[] = [{ message: '서버가 이 변경을 보안 하향으로 판단했습니다(세부 목록 없음).' }];

/** Warnings that gate apply: the 409 list when the server refused, otherwise the validate result's. */
export function downgradeWarnings(error: unknown, validation: ValidateResult | null): { warnings: SecurityWarning[]; fromServer: boolean } {
  if (error instanceof ApiError && error.isConfirmRequired) {
    const list = error.securityWarnings;
    return { warnings: list.length > 0 ? list : UNSPECIFIED_DOWNGRADE, fromServer: true };
  }
  return { warnings: validation?.security_warnings ?? [], fromServer: false };
}

export function ValidationSummary({ result, isStale, onJump, hideSecurity = false }: ValidationProps) {
  if (!result) return null;
  return (
    <div className="validation" aria-live="polite">
      {isStale && <p className="note note--warn">검증 이후 내용이 바뀌었습니다. 다시 검증하세요.</p>}
      {result.ok ? (
        <p className="note note--ok">검증 통과 — 적용할 수 있습니다.</p>
      ) : (
        <div className="note note--danger" role="alert">
          <p>검증 실패: 오류 {result.errors.length}건</p>
          <ul className="error-list">
            {result.errors.map((e, i) => {
              const k = pathKey(e.path);
              return (
                <li key={i}>
                  {onJump ? (
                    <button type="button" className="link-btn mono" onClick={() => onJump(k.split('.')[0] ?? '')}>
                      {k || '(전체)'}
                    </button>
                  ) : (
                    <span className="mono">{k}</span>
                  )}
                  : {e.message}
                </li>
              );
            })}
          </ul>
        </div>
      )}
      {!hideSecurity && <SecurityWarningList warnings={result.security_warnings} />}
      {result.warnings.length > 0 && (
        <div className="note note--warn">
          <p>경고 {result.warnings.length}건</p>
          <ul className="error-list">
            {result.warnings.map((w, i) => (
              <li key={i}>{w}</li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

type ApplyDialogProps = {
  open: boolean;
  onClose: () => void;
  validation: ValidateResult | null;
  isValidationStale: boolean;
  isValidating: boolean;
  onValidate: () => void;
  onApply: (comment: string, confirmSecurityDowngrade: boolean) => Promise<void>;
  onReload: () => Promise<void>;
};

export function ApplyDialog({ open, onClose, validation, isValidationStale, isValidating, onValidate, onApply, onReload }: ApplyDialogProps) {
  const [comment, setComment] = useState('');
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [confirmed, setConfirmed] = useState(false);
  const commentId = useId();

  // Always apply what was validated: re-validate when opening with a stale/missing result.
  useEffect(() => {
    if (open && (validation === null || isValidationStale) && !isValidating) onValidate();
    // eslint-disable-next-line react-hooks/exhaustive-deps -- run on open only
  }, [open]);

  useEffect(() => {
    if (!open) {
      setError(null);
      setBusy(false);
      setConfirmed(false);
    }
  }, [open]);

  // a new validation result is a new set of warnings: ask again
  useEffect(() => setConfirmed(false), [validation]);

  const stale412 = error instanceof ApiError && error.isStale;
  const ready = validation !== null && !isValidationStale && validation.ok && !isValidating;
  const commentOk = comment.trim().length >= MIN_COMMENT;
  const downgrade = downgradeWarnings(error, validation);
  const needsConfirm = downgrade.warnings.length > 0;
  const confirmOk = !needsConfirm || confirmed;

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!ready || !commentOk || !confirmOk) return;
    setBusy(true);
    setError(null);
    try {
      await onApply(comment.trim(), needsConfirm && confirmed);
      setComment('');
      onClose();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  const lines = validation ? parseUnifiedDiff(validation.diff) : [];

  return (
    <Drawer open={open} title="설정 적용" onClose={onClose} variant="dialog">
      {isValidating && (
        <p className="state state--loading" role="status">
          검증 중…
        </p>
      )}
      {!isValidating && <ValidationSummary result={validation} isStale={isValidationStale} hideSecurity />}
      {validation && !isValidating && <DiffView lines={lines} label="실행 중 설정 대비 변경 (YAML)" />}

      {stale412 ? (
        <div className="note note--warn" role="alert">
          <p>
            다른 사람이 먼저 설정을 바꿨습니다(412). 지금 편집 내용은 예전 버전을 기준으로 하고 있어 적용할 수 없습니다.
          </p>
          <button
            type="button"
            className="btn btn--sm"
            onClick={async () => {
              await onReload();
              onClose();
            }}
          >
            최신 설정 다시 불러오기 (내 변경은 버려짐)
          </button>
        </div>
      ) : error instanceof ApiError && error.isConfirmRequired ? null : error instanceof ApiError && error.fieldErrors.length > 0 ? (
        <div className="note note--danger" role="alert">
          <p>서버가 적용을 거부했습니다(422). 아래 오류를 고친 뒤 다시 검증하세요.</p>
          <ul className="error-list">
            {error.fieldErrors.map((fe, i) => (
              <li key={i}>
                <span className="mono">{fe.path || '(전체)'}</span> — {fe.message}
              </li>
            ))}
          </ul>
        </div>
      ) : (
        <ErrorNote error={error} />
      )}

      {!isValidating && (
        <SecurityConfirm warnings={downgrade.warnings} checked={confirmed} onChange={setConfirmed} isServerDemand={downgrade.fromServer} />
      )}

      <form className="form" onSubmit={handleSubmit}>
        <div className="field">
          <label htmlFor={commentId} className="field__label">
            변경 사유 (감사 기록에 남습니다)
          </label>
          <textarea
            id={commentId}
            className="input textarea"
            rows={2}
            value={comment}
            required
            minLength={MIN_COMMENT}
            onChange={(e) => setComment(e.target.value)}
            placeholder="예: 예약 생성 도구 예약금 한도 조정"
          />
          {!commentOk && comment.length > 0 && <p className="field__help">{MIN_COMMENT}자 이상 써 주세요.</p>}
        </div>
        <div className="form__actions">
          <button type="button" className="btn btn--ghost" onClick={onClose}>
            취소
          </button>
          <button type="submit" className="btn btn--primary" disabled={!ready || !commentOk || !confirmOk || busy || stale412}>
            {busy ? '적용 중…' : needsConfirm ? '확인하고 적용' : '적용'}
          </button>
        </div>
      </form>
    </Drawer>
  );
}

type BarProps = {
  isDirty: boolean;
  changedCount: number;
  isValidating: boolean;
  onValidate: () => void;
  onDiscard: () => void;
  onOpenApply: () => void;
  lastApplied: string | null;
};

export function ApplyBar({ isDirty, changedCount, isValidating, onValidate, onDiscard, onOpenApply, lastApplied }: BarProps) {
  const [confirmDiscard, setConfirmDiscard] = useState(false);
  return (
    <div className={`apply-bar ${isDirty ? 'is-dirty' : ''}`} role="region" aria-label="변경 적용">
      <p className="apply-bar__status" aria-live="polite">
        {isDirty ? (
          <>
            <strong>저장하지 않은 변경</strong> · 섹션 {changedCount}개
          </>
        ) : lastApplied ? (
          <>
            적용됨 · <span className="mono">{lastApplied.slice(0, 12)}</span>
          </>
        ) : (
          '변경 없음'
        )}
      </p>
      <div className="apply-bar__actions">
        {confirmDiscard ? (
          <span className="confirm" role="group" aria-label="변경 취소 확인">
            <span>모든 변경을 버릴까요?</span>
            <button
              type="button"
              className="btn btn--danger btn--sm"
              onClick={() => {
                onDiscard();
                setConfirmDiscard(false);
              }}
            >
              버리기
            </button>
            <button type="button" className="btn btn--ghost btn--sm" onClick={() => setConfirmDiscard(false)}>
              아니오
            </button>
          </span>
        ) : (
          <button type="button" className="btn btn--ghost" disabled={!isDirty} onClick={() => setConfirmDiscard(true)}>
            되돌리기
          </button>
        )}
        <button type="button" className="btn" disabled={!isDirty || isValidating} onClick={onValidate}>
          {isValidating ? '검증 중…' : '검증'}
        </button>
        <button type="button" className="btn btn--primary" disabled={!isDirty} onClick={onOpenApply}>
          적용…
        </button>
      </div>
    </div>
  );
}
