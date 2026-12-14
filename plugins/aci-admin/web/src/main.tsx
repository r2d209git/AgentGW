import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App';
import { httpApiFactory, type ApiFactory } from './api/context';
import { applyThemePref, readThemePref } from './lib/theme';
import 'pretendard/dist/web/variable/pretendardvariable-dynamic-subset.css';
import '@fontsource-variable/jetbrains-mono';
import './styles/tokens.css';
import './styles/base.css';
import './styles/components.css';

applyThemePref(readThemePref());

async function pickFactory(): Promise<ApiFactory> {
  // Dev-only mock backend; the branch (and mock.ts) is dropped from production builds.
  if (import.meta.env.DEV && import.meta.env.VITE_ACI_MOCK === '1') {
    const { MockApi } = await import('./api/mock');
    const instances = new Map<string, InstanceType<typeof MockApi>>();
    return (token) => {
      const role = token === 'viewer' ? 'viewer' : 'editor';
      const existing = instances.get(role);
      if (existing) return existing;
      const api = new MockApi({ role, latencyMs: 250 });
      instances.set(role, api);
      return api;
    };
  }
  return httpApiFactory;
}

const root = document.getElementById('root');
if (root) {
  void pickFactory().then((factory) => {
    createRoot(root).render(
      <StrictMode>
        <App factory={factory} />
      </StrictMode>,
    );
  });
}
