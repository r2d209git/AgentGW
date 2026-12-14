import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { useState, type ReactNode } from 'react';
import { createBrowserRouter, createMemoryRouter, Navigate, RouterProvider, type RouteObject } from 'react-router';
import { ApiError } from './api/client';
import { AuthProvider, useAuth, type ApiFactory } from './api/context';
import { Layout } from './components/Layout';
import { AgentsPage } from './pages/AgentsPage';
import { ConfigPage } from './pages/config/ConfigPage';
import { EventsPage } from './pages/EventsPage';
import { HistoryPage } from './pages/HistoryPage';
import { LoginPage } from './pages/LoginPage';
import { OverviewPage } from './pages/OverviewPage';
import { ReceiptsPage } from './pages/ReceiptsPage';
import { TrafficPage } from './pages/TrafficPage';

export const BASENAME = '/admin';

function Guard({ children }: { children: ReactNode }) {
  const { status } = useAuth();
  if (status === 'checking') {
    return (
      <p className="state state--loading boot" role="status">
        세션 확인 중…
      </p>
    );
  }
  if (status !== 'authenticated') return <LoginPage />;
  return <>{children}</>;
}

export const routes: RouteObject[] = [
  {
    path: '/',
    element: (
      <Guard>
        <Layout />
      </Guard>
    ),
    children: [
      { index: true, element: <OverviewPage /> },
      { path: 'traffic', element: <TrafficPage /> },
      { path: 'events', element: <EventsPage /> },
      { path: 'receipts', element: <ReceiptsPage /> },
      { path: 'agents', element: <AgentsPage /> },
      { path: 'config', element: <ConfigPage /> },
      { path: 'history', element: <HistoryPage /> },
      { path: '*', element: <Navigate to="/" replace /> },
    ],
  },
];

export function makeQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: {
        retry: (count, err) => {
          if (err instanceof ApiError && err.status >= 400 && err.status < 500) return false;
          return count < 2;
        },
        refetchOnWindowFocus: false,
        staleTime: 5_000,
      },
      mutations: { retry: false },
    },
  });
}

type AppProps = { factory: ApiFactory; initialPath?: string; queryClient?: QueryClient };

/** `initialPath` switches to an in-memory router (tests). */
export function App({ factory, initialPath, queryClient }: AppProps) {
  const [qc] = useState(() => queryClient ?? makeQueryClient());
  const [router] = useState(() =>
    initialPath !== undefined
      ? createMemoryRouter(routes, { initialEntries: [initialPath] })
      : createBrowserRouter(routes, { basename: BASENAME }),
  );
  return (
    <QueryClientProvider client={qc}>
      <AuthProvider factory={factory}>
        <RouterProvider router={router} />
      </AuthProvider>
    </QueryClientProvider>
  );
}
