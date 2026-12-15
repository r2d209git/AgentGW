import { useState, type FormEvent } from 'react';
import { describeError } from '../api/client';
import { useAuth } from '../api/context';

export function LoginPage() {
  const { login, notice } = useAuth();
  const [token, setToken] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await login(token);
    } catch (err) {
      setError(describeError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="login" id="main">
      <div className="login__panel">
        <p className="login__mark" aria-hidden="true">
          AgentGW
        </p>
        <h1>관리 콘솔</h1>
        <p className="login__lede">게이트웨이 관측과 설정 관리. 관리자 토큰으로 로그인하세요.</p>
        {notice && (
          <p className="note note--warn" role="status">
            {notice}
          </p>
        )}
        <form className="form" onSubmit={handleSubmit} noValidate>
          <div className="field">
            <label htmlFor="token" className="field__label">
              관리자 토큰
            </label>
            <input
              id="token"
              name="token"
              type="password"
              className="input mono"
              autoComplete="off"
              spellCheck={false}
              value={token}
              onChange={(e) => setToken(e.target.value)}
              aria-invalid={error ? true : undefined}
              aria-describedby={error ? 'token-error token-help' : 'token-help'}
              required
            />
            <p id="token-help" className="field__help">
              발급: <code>.venv/bin/python -m agentgw_admin token --name 이름 --role editor</code>. 토큰은 이 탭의 sessionStorage에만
              보관되며 탭을 닫으면 지워집니다.
            </p>
            {error && (
              <p id="token-error" className="field__error" role="alert">
                {error}
              </p>
            )}
          </div>
          <button type="submit" className="btn btn--primary" disabled={busy || token.trim() === ''}>
            {busy ? '확인 중…' : '로그인'}
          </button>
        </form>
      </div>
    </main>
  );
}
