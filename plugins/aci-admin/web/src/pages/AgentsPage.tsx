import { useAgents, useDirectories } from '../api/queries';
import { Badge, PageHeader, QueryState, Section } from '../components/ui';
import { fmtDateTime, fmtInt, fmtRelative } from '../lib/format';

function keyList(keys: string[] | number) {
  if (typeof keys === 'number') return <span className="num">{fmtInt(keys)}개</span>;
  if (keys.length === 0) return <span className="muted">없음</span>;
  return (
    <ul className="plain-list">
      {keys.map((k) => (
        <li key={k} className="mono break">
          {k}
        </li>
      ))}
    </ul>
  );
}

export function AgentsPage() {
  const agents = useAgents();
  const dirs = useDirectories();
  const agentRows = agents.data ?? [];
  const dirRows = dirs.data ?? [];
  return (
    <>
      <PageHeader index="05" title="에이전트·디렉터리" lede="요청을 보낸 에이전트와 키 디렉터리 캐시. 디렉터리 키는 서명된 응답으로 확인된 것만 신뢰합니다." />
      <Section title="에이전트">
        <QueryState isLoading={agents.isLoading} error={agents.error} isEmpty={agentRows.length === 0} emptyText="아직 요청한 에이전트가 없습니다." onRetry={() => void agents.refetch()} />
        {agentRows.length > 0 && (
          <div className="table-wrap">
            <table className="table">
              <caption className="sr-only">알려진 에이전트</caption>
              <thead>
                <tr>
                  <th scope="col">에이전트</th>
                  <th scope="col">디렉터리 URL</th>
                  <th scope="col">키 지문</th>
                  <th scope="col">마지막 요청</th>
                  <th scope="col" className="num">
                    24시간 서명 요청
                  </th>
                  <th scope="col" className="num">
                    24시간 도구 호출
                  </th>
                </tr>
              </thead>
              <tbody>
                {agentRows.map((a) => (
                  <tr key={a.agent}>
                    <td className="mono nowrap">{a.agent}</td>
                    <td className="mono break">{a.directory_url ?? '—'}</td>
                    <td>{keyList(a.key_thumbprints)}</td>
                    <td className="num" title={fmtDateTime(a.last_seen)}>
                      {fmtRelative(a.last_seen)}
                    </td>
                    <td className="num">{fmtInt(a.requests_24h)}</td>
                    <td className="num">{fmtInt(a.tool_calls_24h ?? null)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Section>
      <Section title="디렉터리 캐시">
        <QueryState isLoading={dirs.isLoading} error={dirs.error} isEmpty={dirRows.length === 0} emptyText="캐시된 디렉터리가 없습니다." onRetry={() => void dirs.refetch()} />
        {dirRows.length > 0 && (
          <div className="table-wrap">
            <table className="table">
              <caption className="sr-only">키 디렉터리 캐시 상태</caption>
              <thead>
                <tr>
                  <th scope="col">URL</th>
                  <th scope="col">상태</th>
                  <th scope="col">서명 확인된 키</th>
                  <th scope="col">만료</th>
                  <th scope="col">마지막 조회</th>
                  <th scope="col">마지막 오류</th>
                </tr>
              </thead>
              <tbody>
                {dirRows.map((d) => (
                  <tr key={d.url}>
                    <td className="mono break">{d.url}</td>
                    <td>
                      <div className="stack-xs">
                        {d.stale === null || d.stale === undefined ? <Badge tone="neutral">미확보</Badge> : d.stale ? <Badge tone="warn">만료(stale)</Badge> : <Badge tone="ok">유효</Badge>}
                        {d.last_error && <Badge tone="danger">오류</Badge>}
                        {d.refresh_privileged && <Badge tone="info">우선 갱신</Badge>}
                      </div>
                    </td>
                    <td>{keyList(d.verified_keys)}</td>
                    <td className="num" title={fmtDateTime(d.expires_at)}>
                      {fmtRelative(d.expires_at)}
                    </td>
                    <td className="num" title={fmtDateTime(d.last_fetch)}>
                      {fmtRelative(d.last_fetch)}
                    </td>
                    <td className="cell-wrap">{d.last_error ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Section>
    </>
  );
}
