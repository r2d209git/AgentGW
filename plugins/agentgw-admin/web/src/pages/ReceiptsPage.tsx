import { useState, type FormEvent } from 'react';
import { useIsEditor } from '../api/context';
import { useReceipt, useReceipts, useVerifyReceipts } from '../api/queries';
import { Drawer } from '../components/Drawer';
import { Badge, CopyButton, ErrorNote, PageHeader, QueryState, resultTone, Section } from '../components/ui';
import { fmtDateTime, fmtInt,
  fmtKrw, shortHash } from '../lib/format';

const PAGE_SIZE = 25;
const RESULTS = ['ok', 'tool_error', 'upstream_error', 'denied', 'unknown'];

function ReceiptDetailView({ id }: { id: string }) {
  const { data, isLoading, error } = useReceipt(id);
  if (!data) return <QueryState isLoading={isLoading} error={error} />;
  const claimsText = JSON.stringify(data.claims, null, 2);
  return (
    <>
      <dl className="kv kv--wide">
        <div className="kv__row">
          <dt>ID</dt>
          <dd className="mono">{data.id}</dd>
        </div>
        <div className="kv__row">
          <dt>시각</dt>
          <dd>{fmtDateTime(data.ts)}</dd>
        </div>
        <div className="kv__row">
          <dt>결과</dt>
          <dd>
            <Badge tone={resultTone(data.result)}>{data.result ?? '—'}</Badge>
          </dd>
        </div>
        <div className="kv__row">
          <dt>사용자 (sub 해시)</dt>
          <dd className="mono break">{data.user_hash ?? '—'}</dd>
        </div>
        {data.hash && (
          <div className="kv__row">
            <dt>해시</dt>
            <dd className="mono break">{data.hash}</dd>
          </div>
        )}
        {data.prev !== undefined && (
          <div className="kv__row">
            <dt>이전(prev)</dt>
            <dd className="mono break">{data.prev ?? '(체인 시작)'}</dd>
          </div>
        )}
      </dl>
      <div className="block-head">
        <h3 className="sub">클레임 (디코딩)</h3>
        <CopyButton text={claimsText} label="클레임 복사" />
      </div>
      <pre className="code-block">{claimsText}</pre>
      <RawJws jws={data.jws} />
    </>
  );
}

/** Raw receipt JWS: carries the unhashed sub (personal data), so editors only and clearly flagged (A8). */
export function RawJws({ jws }: { jws: string }) {
  const isEditor = useIsEditor();
  if (!isEditor || !jws) {
    const why = isEditor
      ? '서버가 이 영수증의 원본 JWS를 내보내지 않았습니다. 원본에는 개인정보(sub 원문)가 들어 있습니다.'
      : '원본 JWS에는 개인정보(sub 원문)가 들어 있어 editor 역할만 볼 수 있습니다.';
    return (
      <div className="block-head">
        <h3 className="sub">원본 JWS</h3>
        <p className="field__help">{why}</p>
      </div>
    );
  }
  return (
    <section aria-label="원본 JWS (개인정보 포함)">
      <div className="block-head">
        <h3 className="sub">
          원본 JWS <span className="badge badge--danger">개인정보 포함</span>
        </h3>
        <CopyButton text={jws} label="JWS 복사" />
      </div>
      <p className="note note--warn">
        이 원본에는 사용자 식별자(sub) 원문이 들어 있습니다. 외부로 공유하거나 티켓·채팅에 붙여 넣지 마세요. 표와 클레임에는 해시만 보입니다.
      </p>
      <pre className="code-block code-block--wrap">{jws}</pre>
    </section>
  );
}

function VerifyPanel() {
  const verify = useVerifyReceipts();
  const [fromId, setFromId] = useState('');
  const [toId, setToId] = useState('');
  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    verify.mutate({ from_id: fromId.trim() || undefined, to_id: toId.trim() || undefined });
  };
  const r = verify.data;
  return (
    <Section title="체인 검증">
      <form className="toolbar" onSubmit={handleSubmit}>
        <label className="inline-field">
          <span>시작 ID</span>
          <input className="input mono" value={fromId} onChange={(e) => setFromId(e.target.value)} placeholder="처음부터" />
        </label>
        <label className="inline-field">
          <span>끝 ID</span>
          <input className="input mono" value={toId} onChange={(e) => setToId(e.target.value)} placeholder="끝까지" />
        </label>
        <button type="submit" className="btn btn--primary" disabled={verify.isPending}>
          {verify.isPending ? '검증 중…' : '체인 검증'}
        </button>
      </form>
      <div aria-live="polite">
        {r && r.ok && (
          <p className="note note--ok">
            정상: 영수증 {fmtInt(r.checked)}건의 해시, prev 연결, 서명을 확인했습니다.
          </p>
        )}
        {r && !r.ok && (
          <p className="note note--danger" role="alert">
            이상 발견: {fmtInt(r.checked)}건 확인 중 <span className="mono">{r.first_bad?.id ?? '?'}</span>에서 실패 —{' '}
            {r.first_bad?.reason ?? '사유 없음'}
          </p>
        )}
      </div>
      <ErrorNote error={verify.error} />
    </Section>
  );
}

export function ReceiptsPage() {
  const [tool, setTool] = useState('');
  const [result, setResult] = useState('');
  const [cursors, setCursors] = useState<string[]>([]); // stack of cursors for previous pages
  const cursor = cursors[cursors.length - 1];
  const { data, isLoading, error, refetch, isPlaceholderData } = useReceipts({
    cursor,
    limit: PAGE_SIZE,
    tool: tool.trim() || undefined,
    result: result || undefined,
  });
  const [selected, setSelected] = useState<string | null>(null);
  const items = data?.items ?? [];

  const resetPaging = () => setCursors([]);

  return (
    <>
      <PageHeader index="04" title="영수증" lede="서명된 영수증(JWS)의 해시 체인. 상세에서 클레임과 원본을 확인하고 범위를 정해 체인을 검증합니다." />
      <VerifyPanel />
      <Section title="영수증 목록">
        <div className="toolbar" role="group" aria-label="필터">
          <label className="inline-field">
            <span>도구</span>
            <input
              className="input mono"
              value={tool}
              onChange={(e) => {
                setTool(e.target.value);
                resetPaging();
              }}
              placeholder="전체"
            />
          </label>
          <label className="inline-field">
            <span>결과</span>
            <select
              className="input"
              value={result}
              onChange={(e) => {
                setResult(e.target.value);
                resetPaging();
              }}
            >
              <option value="">전체</option>
              {RESULTS.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
          </label>
        </div>
        <QueryState isLoading={isLoading} error={error} isEmpty={items.length === 0} emptyText="영수증이 없습니다." onRetry={() => void refetch()} />
        {items.length > 0 && (
          <div className={`table-wrap ${isPlaceholderData ? 'is-stale' : ''}`}>
            <table className="table">
              <caption className="sr-only">영수증 목록, 최신순</caption>
              <thead>
                <tr>
                  <th scope="col">ID</th>
                  <th scope="col">시각</th>
                  <th scope="col">도구</th>
                  <th scope="col">결과</th>
                  <th scope="col" className="num">
                    금액
                  </th>
                  <th scope="col" title="sub를 설치별 salt로 HMAC한 값. 원래 sub는 보이지 않습니다.">사용자 (sub 해시)</th>
                  <th scope="col">해시</th>
                </tr>
              </thead>
              <tbody>
                {items.map((r) => (
                  <tr key={r.id}>
                    <td>
                      <button type="button" className="link-btn mono" onClick={() => setSelected(r.id)}>
                        {r.id}
                      </button>
                    </td>
                    <td className="num">{fmtDateTime(r.ts)}</td>
                    <td className="mono">{r.tool ?? '—'}</td>
                    <td>
                      <Badge tone={resultTone(r.result)}>{r.result ?? '—'}</Badge>
                    </td>
                    <td className="num">{r.price_krw === null || r.price_krw === undefined ? '—' : fmtKrw(r.price_krw)}</td>
                    <td className="mono">{r.user_hash ?? '—'}</td>
                    <td className="mono" title={r.hash}>
                      {shortHash(r.hash)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <nav className="pager" aria-label="영수증 페이지">
          <button type="button" className="btn btn--ghost btn--sm" disabled={cursors.length === 0} onClick={() => setCursors((c) => c.slice(0, -1))}>
            ← 이전
          </button>
          <span className="pager__pos">{cursors.length + 1} 페이지</span>
          <button
            type="button"
            className="btn btn--ghost btn--sm"
            disabled={!data?.next_cursor}
            onClick={() => data?.next_cursor && setCursors((c) => [...c, data.next_cursor as string])}
          >
            다음 →
          </button>
        </nav>
      </Section>
      <Drawer open={selected !== null} title={selected ? `영수증 ${selected}` : ''} onClose={() => setSelected(null)}>
        {selected && <ReceiptDetailView id={selected} />}
      </Drawer>
    </>
  );
}
