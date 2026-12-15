import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { App, makeQueryClient } from './App';
import { ApiError } from './api/client';
import type { ApiFactory } from './api/context';
import { MockApi } from './api/mock';
import { renderApp } from './test/renderApp';

describe('login', () => {
  it('rejects a bad token and accepts a good one, showing the role badge', async () => {
    const factory: ApiFactory = (token) => {
      const api = new MockApi({ role: 'viewer' });
      if (token !== 'good') {
        return Object.assign(Object.create(api) as MockApi, {
          session: () => Promise.reject(new ApiError(401, 'unauthorized', 'bad token')),
        });
      }
      return api;
    };
    const user = userEvent.setup();
    render(<App factory={factory} initialPath="/" queryClient={makeQueryClient()} />);

    const input = await screen.findByLabelText('관리자 토큰');
    await user.type(input, 'nope');
    await user.click(screen.getByRole('button', { name: '로그인' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('토큰이 유효하지 않습니다');
    expect(sessionStorage.getItem('agentgw-admin-token')).toBeNull();

    await user.clear(input);
    await user.type(input, 'good');
    await user.click(screen.getByRole('button', { name: '로그인' }));
    expect(await screen.findByText(/viewer · 읽기 전용/)).toBeInTheDocument();
    expect(sessionStorage.getItem('agentgw-admin-token')).toBe('good');
  });

  it('logs out and clears the stored token', async () => {
    const { user } = renderApp('/');
    await user.click(await screen.findByRole('button', { name: '로그아웃' }));
    expect(await screen.findByLabelText('관리자 토큰')).toBeInTheDocument();
    expect(sessionStorage.getItem('agentgw-admin-token')).toBeNull();
  });
});

describe('overview', () => {
  it('shows KPIs, health and a text alternative for charts', async () => {
    renderApp('/');
    expect(await screen.findByRole('heading', { level: 1, name: '개요' })).toBeInTheDocument();
    expect(await screen.findByText('요청/초 (1분)')).toBeInTheDocument();
    expect(screen.getByText('2.35')).toBeInTheDocument();
    expect(screen.getByText('경보 (24시간)')).toBeInTheDocument();
    expect(screen.getByRole('table', { name: '거부 사유별 건수' })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: '업스트림' })).toBeInTheDocument();
    await waitFor(() => expect(screen.getAllByText('데이터 표로 보기').length).toBeGreaterThan(0));
    expect(screen.getByRole('navigation', { name: '주 메뉴' })).toBeInTheDocument();
  });
});

describe('events', () => {
  it('renders server strings as text, never HTML, and opens the detail drawer', async () => {
    const { user, container } = renderApp('/events');
    const cell = await screen.findByText('directory response is not signed: <script>alert(1)</script>');
    expect(cell).toBeInTheDocument();
    expect(container.querySelector('script')).toBeNull();

    const row = cell.closest('tr') as HTMLElement;
    await user.click(within(row).getByRole('button', { name: /상세/ }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText('unsigned')).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: '닫기' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  });

  it('filters by kind', async () => {
    const { user } = renderApp('/events');
    await screen.findByText('aci_signature_invalid');
    await user.selectOptions(screen.getByLabelText('종류'), 'alarm');
    await waitFor(() => expect(screen.queryByText('aci_signature_invalid')).toBeNull());
    expect(screen.getByText('receipt_failed')).toBeInTheDocument();
  });
});

describe('receipts', () => {
  it('shows a receipt with claims and raw JWS and verifies the chain', async () => {
    const { user } = renderApp('/receipts');
    await user.click(await screen.findByRole('button', { name: 'rcpt_1059' }));
    const dialog = await screen.findByRole('dialog');
    expect(await within(dialog).findByText('클레임 (디코딩)')).toBeInTheDocument();
    expect(within(dialog).getByText(/eyJhbGciOiJFZERTQSIs/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: '닫기' }));

    await user.click(screen.getByRole('button', { name: '체인 검증' }));
    expect(await screen.findByText(/정상: 영수증 60건/)).toBeInTheDocument();
  });

  it('pages with the cursor', async () => {
    const { user } = renderApp('/receipts');
    await screen.findByRole('button', { name: 'rcpt_1059' });
    await user.click(screen.getByRole('button', { name: '다음 →' }));
    expect(await screen.findByRole('button', { name: 'rcpt_1034' })).toBeInTheDocument();
    expect(screen.getByText('2 페이지')).toBeInTheDocument();
  });
});

describe('agents & traffic', () => {
  it('lists agents and directory cache status', async () => {
    renderApp('/agents');
    expect(await screen.findByRole('table', { name: '키 디렉터리 캐시 상태' })).toBeInTheDocument();
    expect(screen.getAllByText('만료(stale)').length).toBe(2);
    expect(screen.getByText(/no directory key has a valid signature/)).toBeInTheDocument();
  });

  it('aggregates usage with totals and switches group-by', async () => {
    const { user } = renderApp('/traffic');
    expect(await screen.findByRole('table', { name: '도구별 사용량 집계' })).toBeInTheDocument();
    expect(screen.getByRole('rowheader', { name: '합계' })).toBeInTheDocument();
    await user.click(screen.getByLabelText('결과'));
    expect(await screen.findByRole('table', { name: '결과별 사용량 집계' })).toBeInTheDocument();
  });
});
