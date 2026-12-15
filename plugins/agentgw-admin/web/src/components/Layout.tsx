import { useState } from 'react';
import { NavLink, Outlet } from 'react-router';
import { useAuth } from '../api/context';
import { useOverview } from '../api/queries';
import { applyThemePref, nextThemePref, readThemePref, THEME_LABEL, type ThemePref } from '../lib/theme';
import { shortHash } from '../lib/format';
import { AutoRefresh } from './AutoRefresh';
import { Badge } from './ui';

export const NAV = [
  { to: '/', label: '개요', index: '01', end: true },
  { to: '/traffic', label: '트래픽·사용량', index: '02' },
  { to: '/events', label: '이벤트·경보', index: '03' },
  { to: '/receipts', label: '영수증', index: '04' },
  { to: '/agents', label: '에이전트·디렉터리', index: '05' },
  { to: '/config', label: '설정', index: '06' },
  { to: '/history', label: '변경 이력·감사', index: '07' },
] as const;

function ThemeToggle() {
  const [pref, setPref] = useState<ThemePref>(() => readThemePref());
  const handleClick = () => {
    const next = nextThemePref(pref);
    applyThemePref(next);
    setPref(next);
  };
  return (
    <button type="button" className="btn btn--ghost btn--sm" onClick={handleClick} aria-label={`테마: ${THEME_LABEL[pref]} (바꾸기)`}>
      테마 · {THEME_LABEL[pref]}
    </button>
  );
}

function BuildStamp() {
  const { data } = useOverview();
  if (!data) return null;
  return (
    <p className="rail__stamp">
      <span>v{data.version}</span>
      <span className="mono" title={data.config_sha}>
        cfg {shortHash(data.config_sha, 8)}
      </span>
    </p>
  );
}

export function Layout() {
  const { session, logout } = useAuth();
  return (
    <div className="shell">
      <a className="skip-link" href="#main">
        본문으로 건너뛰기
      </a>
      <aside className="rail">
        <div className="rail__brand">
          <span className="rail__mark" aria-hidden="true">
            AgentGW
          </span>
          <span className="rail__title">관리 콘솔</span>
        </div>
        <nav aria-label="주 메뉴">
          <ol className="rail__nav">
            {NAV.map((n) => (
              <li key={n.to}>
                <NavLink to={n.to} end={'end' in n ? n.end : false} className="rail__link">
                  <span className="rail__index" aria-hidden="true">
                    {n.index}
                  </span>
                  {n.label}
                </NavLink>
              </li>
            ))}
          </ol>
        </nav>
        <BuildStamp />
      </aside>
      <div className="shell__main">
        <header className="topbar">
          <div className="topbar__who">
            <span className="topbar__name">{session?.name}</span>
            <Badge tone={session?.role === 'editor' ? 'info' : 'neutral'}>
              {session?.role === 'editor' ? 'editor · 편집 가능' : 'viewer · 읽기 전용'}
            </Badge>
          </div>
          <div className="topbar__actions">
            <AutoRefresh />
            <ThemeToggle />
            <button type="button" className="btn btn--ghost btn--sm" onClick={() => logout()}>
              로그아웃
            </button>
          </div>
        </header>
        <main id="main" className="content" tabIndex={-1}>
          <Outlet />
        </main>
      </div>
    </div>
  );
}
