import { render } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { App, makeQueryClient } from '../App';
import type { ApiFactory } from '../api/context';
import { MockApi } from '../api/mock';
import type { AdminApi } from '../api/types';

/** Renders the app at `path` with a stored session token, backed by `api` (default: editor mock). */
export function renderApp(path: string, api: AdminApi = new MockApi()) {
  sessionStorage.setItem('agentgw-admin-token', 'test-token');
  const factory: ApiFactory = () => api;
  const user = userEvent.setup();
  const utils = render(<App factory={factory} initialPath={path} queryClient={makeQueryClient()} />);
  return { ...utils, user, api };
}
