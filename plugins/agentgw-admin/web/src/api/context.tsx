import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { ApiError, HttpApi } from './client';
import type { AdminApi, Session } from './types';

const TOKEN_KEY = 'agentgw-admin-token';

/** Builds the API client for a token. `onUnauthorized` must be called on any 401. */
export type ApiFactory = (token: string, onUnauthorized: () => void) => AdminApi;

export const httpApiFactory: ApiFactory = (token, onUnauthorized) =>
  new HttpApi({ getToken: () => token, onUnauthorized });

export type AuthStatus = 'anonymous' | 'checking' | 'authenticated';

interface AuthContextValue {
  status: AuthStatus;
  session: Session | null;
  api: AdminApi | null;
  /** message shown on the login screen after an expired/invalid session */
  notice: string | null;
  login: (token: string) => Promise<void>;
  logout: (notice?: string) => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

function readStoredToken(): string | null {
  try {
    return sessionStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

function storeToken(token: string | null): void {
  try {
    if (token) sessionStorage.setItem(TOKEN_KEY, token);
    else sessionStorage.removeItem(TOKEN_KEY);
  } catch {
    /* storage unavailable: token lives only in memory */
  }
}

export function AuthProvider({ factory, children }: { factory: ApiFactory; children: ReactNode }) {
  const queryClient = useQueryClient();
  const [token, setToken] = useState<string | null>(() => readStoredToken());
  const [session, setSession] = useState<Session | null>(null);
  const [status, setStatus] = useState<AuthStatus>(() => (readStoredToken() ? 'checking' : 'anonymous'));
  const [notice, setNotice] = useState<string | null>(null);
  const logoutRef = useRef<(n?: string) => void>(() => {});

  const logout = useCallback(
    (n?: string) => {
      storeToken(null);
      setToken(null);
      setSession(null);
      setStatus('anonymous');
      setNotice(n ?? null);
      queryClient.clear();
    },
    [queryClient],
  );
  logoutRef.current = logout;

  const api = useMemo(
    () => (token ? factory(token, () => logoutRef.current('세션이 만료되었거나 토큰이 유효하지 않습니다.')) : null),
    [factory, token],
  );

  // Restore a session from sessionStorage on first load.
  useEffect(() => {
    if (status !== 'checking' || !api) return;
    let cancelled = false;
    api
      .session()
      .then((s) => {
        if (!cancelled) {
          setSession(s);
          setStatus('authenticated');
        }
      })
      .catch(() => {
        if (!cancelled) logoutRef.current('저장된 세션을 확인하지 못했습니다. 다시 로그인하세요.');
      });
    return () => {
      cancelled = true;
    };
  }, [api, status]);

  const login = useCallback(
    async (raw: string) => {
      const t = raw.trim();
      if (!t) throw new Error('토큰을 입력하세요.');
      // Check the token without wiring the global 401 handler (a bad token is just a form error).
      const probe = factory(t, () => {});
      try {
        const s = await probe.session();
        storeToken(t);
        setNotice(null);
        setSession(s);
        setToken(t);
        setStatus('authenticated');
      } catch (e) {
        if (e instanceof ApiError && e.status === 401) throw new Error('토큰이 유효하지 않습니다.');
        throw e;
      }
    },
    [factory],
  );

  const value = useMemo<AuthContextValue>(
    () => ({ status, session, api, notice, login, logout }),
    [status, session, api, notice, login, logout],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside <AuthProvider>');
  return ctx;
}

/** The API client of the authenticated session (only valid under the auth guard). */
export function useApi(): AdminApi {
  const { api } = useAuth();
  if (!api) throw new Error('useApi called without an authenticated session');
  return api;
}

export function useIsEditor(): boolean {
  return useAuth().session?.role === 'editor';
}
