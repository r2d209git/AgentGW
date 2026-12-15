export type ThemePref = 'system' | 'light' | 'dark';

const KEY = 'agentgw-admin-theme';

export function readThemePref(): ThemePref {
  try {
    const v = localStorage.getItem(KEY);
    return v === 'light' || v === 'dark' ? v : 'system';
  } catch {
    return 'system';
  }
}

export function applyThemePref(pref: ThemePref): void {
  const root = document.documentElement;
  if (pref === 'system') root.removeAttribute('data-theme');
  else root.setAttribute('data-theme', pref);
  try {
    if (pref === 'system') localStorage.removeItem(KEY);
    else localStorage.setItem(KEY, pref);
  } catch {
    /* ignore: preference is then per-page only */
  }
  window.dispatchEvent(new Event('agentgw-theme-change'));
}

export function nextThemePref(p: ThemePref): ThemePref {
  return p === 'system' ? 'light' : p === 'light' ? 'dark' : 'system';
}

export const THEME_LABEL: Record<ThemePref, string> = {
  system: '시스템',
  light: '라이트',
  dark: '다크',
};

/** Resolve a CSS custom property to its current value (for canvas charts). */
export function cssVar(name: string, fallback = '#888'): string {
  if (typeof window === 'undefined') return fallback;
  const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  return v || fallback;
}
