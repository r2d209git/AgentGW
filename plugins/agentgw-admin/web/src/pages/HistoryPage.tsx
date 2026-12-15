import { useMemo, useState, type FormEvent } from 'react';
import { ApiError } from '../api/client';
import { useIsEditor } from '../api/context';
import { parseSecurityAck } from '../api/normalize';
import { useAudit, useConfig, useHistory, useHistoryVersion, useRollback, useVerifyAudit } from '../api/queries';
import type { AuditRow, ConfigVersion } from '../api/types';
import { DiffView } from '../components/DiffView';
import { Drawer } from '../components/Drawer';
import { SecurityConfirm } from '../components/SecurityConfirm';
import { downgradeWarnings } from './config/ApplyBar';
import { Badge, ErrorNote, PageHeader, QueryState, Section } from '../components/ui';
import { hasChanges, lineDiff, withContext } from '../lib/diff';
import { fmtDateTime, shortHash } from '../lib/format';
import { stableStringify } from '../lib/paths';

function VersionDiff({ from, to }: { from: string; to: string }) {
  const a = useHistoryVersion(from);
  const b = useHistoryVersion(to);
  const lines = useMemo(() => {
    if (!a.data || !b.data) return null;
    return withContext(lineDiff(stableStringify(a.data.config), stableStringify(b.data.config)), 3);
  }, [a.data, b.data]);
  if (!lines) return <QueryState isLoading={a.isLoading || b.isLoading} error={a.error ?? b.error} />;
  return (
    <DiffView
      lines={hasChanges(lines) ? lines : []}
      label={`${shortHash(from, 10)} → ${shortHash(to, 10)} (비밀값은 *** 로 가려짐)`}
    />
  );
}

function RollbackDialog({ target, currentSha, onClose }: { target: ConfigVersion | null; currentSha: string; onClose: () => void }) {
  const rollback = useRollback();
  const config = useConfig();
  const [comment, setComment] = useState('');
  const [confirmed, setConfirmed] = useState(false);
  // rollback has no validate step: the downgrade list arrives with a 409 agentgw_config_confirm_required
  const downgrade = downgradeWarnings(rollback.error, null);
  const needsConfirm = downgrade.warnings.length > 0;
  const close = () => {
    rollback.reset();
    setConfirmed(false);
    onClose();
  };
  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!target || comment.trim().length < 3 || (needsConfirm && !confirmed)) return;
    try {
      await rollback.mutateAsync({ sha: target.sha, comment: comment.trim(), ifMatch: currentSha, confirmSecurityDowngrade: needsConfirm && confirmed });
      setComment('');
      close();
    } catch {
      /* shown below */
    }
  };
  const stale = rollback.error instanceof ApiError && rollback.error.isStale;
  return (
    <Drawer open={target !== null} title="이 버전으로 되돌리기" onClose={close} variant="dialog">
      {target && (
        <>
          <p>
            현재 <span className="mono">{shortHash(currentSha, 12)}</span> 설정을{' '}
            <span className="mono">{shortHash(target.sha, 12)}</span> ({fmtDateTime(target.ts)}, {target.author}) 버전으로 되돌립니다.
            되돌리기도 새 버전으로 기록됩니다.
          </p>
          <VersionDiff from={currentSha} to={target.sha} />
          {stale ? (
            <div className="note note--warn" role="alert">
              <p>그 사이 설정이 바뀌었습니다(412). 최신 상태를 불러온 뒤 다시 시도하세요.</p>
              <button
                type="button"
                className="btn btn--sm"
                onClick={() => {
                  rollback.reset();
                  void config.refetch();
                }}
              >
                다시 불러오기
              </button>
            </div>
          ) : needsConfirm ? (
            <SecurityConfirm warnings={downgrade.warnings} checked={confirmed} onChange={setConfirmed} isServerDemand />
          ) : (
            <ErrorNote error={rollback.error} />
          )}
          <form className="form" onSubmit={handleSubmit}>
            <div className="field">
              <label htmlFor="rollback-comment" className="field__label">
                되돌리는 사유
              </label>
              <textarea id="rollback-comment" className="input textarea" rows={2} required minLength={3} value={comment} onChange={(e) => setComment(e.target.value)} />
            </div>
            <div className="form__actions">
              <button type="button" className="btn btn--ghost" onClick={close}>
                취소
              </button>
              <button type="submit" className="btn btn--danger" disabled={comment.trim().length < 3 || rollback.isPending || (needsConfirm && !confirmed)}>
                {rollback.isPending ? '되돌리는 중…' : needsConfirm ? '확인하고 되돌리기' : '되돌리기'}
              </button>
            </div>
          </form>
        </>
      )}
    </Drawer>
  );
}

/** Marks audit rows whose author confirmed a security downgrade (A4); the list is in a disclosure. */
export function SecurityAck({ raw }: { raw: unknown }) {
  const items = parseSecurityAck(raw);
  if (items.length === 0) return null;
  return (
    <details className="security-ack">
      <summary>
        <Badge tone="danger">보안 하향 확인 {items.length}건</Badge>
      </summary>
      <ul className="error-list">
        {items.map((m, i) => (
          <li key={i}>{m}</li>
        ))}
      </ul>
    </details>
  );
}

/** Each row's prev_hash must equal the hash of the row before it (list is newest first). */
export function chainBreaks(rows: AuditRow[]): Set<string> {
  const broken = new Set<string>();
  for (let i = 0; i < rows.length - 1; i++) {
    const row = rows[i]!;
    const older = rows[i + 1]!;
    if (row.prev_hash !== older.hash) broken.add(String(row.id));
  }
  return broken;
}

const AUDIT_REASON: Record<string, string> = {
  'hash mismatch': '행 내용이 해시와 맞지 않습니다(변조 가능성).',
  'prev_hash mismatch': '이전 행과의 연결이 끊어졌습니다.',
  'signature invalid': '행 서명이 올바르지 않습니다.',
  'chain head mismatch (rows removed or rewritten)': '체인 끝이 맞지 않습니다(행 삭제 또는 재작성).',
  'unsigned row after signed rows': '서명이 시작된 뒤에 서명 없는 행이 있습니다(끼워 넣기 가능성).',
};

/** Server-side verification of the whole audit chain (hashes, signatures, head). */
export function AuditVerifyPanel() {
  const verify = useVerifyAudit();
  const r = verify.data;
  return (
    <div className="verify" aria-live="polite">
      <button type="button" className="btn btn--sm" onClick={() => verify.mutate()} disabled={verify.isPending}>
        {verify.isPending ? '검증 중…' : '전체 감사 체인 검증'}
      </button>
      <ErrorNote error={verify.error} />
      {r && r.ok && (
        <p className="note note--ok">
          감사 체인 정상 — {r.checked}건 확인
          {(r.legacy_unsigned ?? 0) > 0
            ? ` (서명까지 확인 ${Math.max(0, r.checked - (r.legacy_unsigned ?? 0))}건, 서명 없는 오래된 행 ${r.legacy_unsigned}건은 해시만).`
            : ' (해시·서명 모두 확인).'}
          {r.head && (
            <>
              {' '}
              체인 끝: #{String(r.head.id)} <span className="mono" title={r.head.hash}>{shortHash(r.head.hash, 12)}</span> (외부에 보관한 값과 비교하면 잘림을 알 수 있습니다)
            </>
          )}
        </p>
      )}
      {r && ((r.legacy_unsigned ?? 0) > 0 || (r.warnings?.length ?? 0) > 0) && (
        <div className="note note--warn">
          {(r.legacy_unsigned ?? 0) > 0 && (
            <p>
              서명 도입 전에 만든 오래된 행 {r.legacy_unsigned}건은 서명이 없어 해시 연결만 확인했습니다. 이 구간은 서명으로 위조를 막지 못하므로, 필요하면 외부에 보관한 기록과 대조하세요.
            </p>
          )}
          {(r.warnings?.length ?? 0) > 0 && (
            <ul className="error-list">
              {r.warnings!.map((w, i) => (
                <li key={i}>{w}</li>
              ))}
            </ul>
          )}
        </div>
      )}
      {r && !r.ok && (
        <div className="note note--danger" role="alert">
          <p>
            감사 체인 이상 — {r.checked}건 확인 중 {r.first_bad ? `#${String(r.first_bad.id)}` : '알 수 없는 위치'}에서 문제를 찾았습니다.
          </p>
          {r.first_bad && (
            <p>
              {AUDIT_REASON[r.first_bad.reason] ?? '검증 실패'} <span className="mono">({r.first_bad.reason})</span>
            </p>
          )}
        </div>
      )}
    </div>
  );
}

function AuditTable() {
  const [cursors, setCursors] = useState<string[]>([]);
  const cursor = cursors[cursors.length - 1];
  const { data, isLoading, error, refetch } = useAudit(cursor);
  const rows = data?.items ?? [];
  const broken = chainBreaks(rows);
  return (
    <Section title="감사 기록 (해시 체인)" aside={broken.size === 0 && rows.length > 0 ? <Badge tone="ok">이 페이지 연결 정상</Badge> : broken.size > 0 ? <Badge tone="danger">연결 끊김 {broken.size}</Badge> : undefined}>
      <AuditVerifyPanel />
      <QueryState isLoading={isLoading} error={error} isEmpty={rows.length === 0} emptyText="감사 기록이 없습니다." onRetry={() => void refetch()} />
      {rows.length > 0 && (
        <div className="table-wrap">
          <table className="table">
            <caption className="sr-only">설정 감사 기록, 최신순</caption>
            <thead>
              <tr>
                <th scope="col" className="num">
                  #
                </th>
                <th scope="col">시각</th>
                <th scope="col">작성자</th>
                <th scope="col">동작</th>
                <th scope="col">이전 → 이후</th>
                <th scope="col">사유</th>
                <th scope="col">해시 / prev</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={String(r.id)} className={broken.has(String(r.id)) ? 'sev-row sev-row--danger' : undefined}>
                  <td className="num">{String(r.id)}</td>
                  <td className="num">{fmtDateTime(r.ts)}</td>
                  <td>{r.author}</td>
                  <td>
                    <Badge tone={r.action === 'rollback' ? 'warn' : 'info'}>{r.action}</Badge>
                    <SecurityAck raw={r.security_ack} />
                  </td>
                  <td className="mono small">
                    {shortHash(r.before_sha, 8)} → {shortHash(r.after_sha, 8)}
                  </td>
                  <td className="cell-wrap">{r.comment}</td>
                  <td className="mono small" title={`hash ${r.hash}\nprev ${r.prev_hash}`}>
                    {shortHash(r.hash, 8)} / {shortHash(r.prev_hash, 8)}
                    {broken.has(String(r.id)) && <span className="field__error"> 이전 행과 연결되지 않음</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <nav className="pager" aria-label="감사 기록 페이지">
        <button type="button" className="btn btn--ghost btn--sm" disabled={cursors.length === 0} onClick={() => setCursors((c) => c.slice(0, -1))}>
          ← 최신 쪽
        </button>
        <span className="pager__pos">{cursors.length + 1} 페이지</span>
        <button type="button" className="btn btn--ghost btn--sm" disabled={!data?.next_cursor} onClick={() => data?.next_cursor && setCursors((c) => [...c, data.next_cursor as string])}>
          과거 쪽 →
        </button>
      </nav>
    </Section>
  );
}

export function HistoryPage() {
  const history = useHistory();
  const config = useConfig();
  const isEditor = useIsEditor();
  const versions = history.data ?? [];
  const currentSha = config.data?.version_sha ?? versions[0]?.sha ?? '';
  const [compareFrom, setCompareFrom] = useState<string | null>(null);
  const [rollbackTarget, setRollbackTarget] = useState<ConfigVersion | null>(null);
  // the running version only shows up in history after the first console change
  const compareTo = versions.some((v) => v.sha === currentSha) ? currentSha : null;

  return (
    <>
      <PageHeader index="07" title="변경 이력·감사" lede="최근 50개 설정 버전. 현재 설정과 비교하거나(editor) 이전 버전으로 되돌릴 수 있습니다." />
      <Section title="설정 버전">
        <QueryState isLoading={history.isLoading} error={history.error} isEmpty={versions.length === 0} emptyText="기록된 버전이 없습니다." onRetry={() => void history.refetch()} />
        {versions.length > 0 && (
          <div className="table-wrap">
            <table className="table">
              <caption className="sr-only">설정 버전 목록, 최신순</caption>
              <thead>
                <tr>
                  <th scope="col">버전</th>
                  <th scope="col">시각</th>
                  <th scope="col">작성자</th>
                  <th scope="col">사유</th>
                  <th scope="col">
                    <span className="sr-only">동작</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {versions.map((v) => {
                  const isCurrent = v.sha === currentSha;
                  return (
                    <tr key={v.sha} className={compareFrom === v.sha ? 'is-selected' : undefined}>
                      <td className="mono" title={v.sha}>
                        {shortHash(v.sha, 12)} {isCurrent && <Badge tone="ok">현재</Badge>}
                      </td>
                      <td className="num">{fmtDateTime(v.ts)}</td>
                      <td>{v.author}</td>
                      <td className="cell-wrap">{v.comment}</td>
                      <td>
                        <div className="row-actions">
                          {!isCurrent && compareTo && (
                            <button type="button" className="btn btn--ghost btn--sm" aria-pressed={compareFrom === v.sha} onClick={() => setCompareFrom(compareFrom === v.sha ? null : v.sha)}>
                              현재와 비교
                            </button>
                          )}
                          {!isCurrent && isEditor && (
                            <button type="button" className="btn btn--ghost btn--sm btn--danger" onClick={() => setRollbackTarget(v)}>
                              되돌리기…
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        {compareFrom && compareTo && (
          <div className="compare">
            <VersionDiff from={compareFrom} to={compareTo} />
          </div>
        )}
      </Section>
      <AuditTable />
      {isEditor && <RollbackDialog target={rollbackTarget} currentSha={currentSha} onClose={() => setRollbackTarget(null)} />}
    </>
  );
}
