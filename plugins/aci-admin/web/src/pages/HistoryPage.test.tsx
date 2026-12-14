import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { MockApi, mockConfig } from '../api/mock';
import type { AuditRow } from '../api/types';
import { renderApp } from '../test/renderApp';
import { chainBreaks } from './HistoryPage';

async function seedVersion(api: MockApi) {
  const cfg = await api.config();
  const limits = { ...(mockConfig()['limits'] as Record<string, number>), rpm_per_user: 99 };
  await api.applyConfig({ limits }, '두 번째 버전', cfg.version_sha);
}

describe('history & audit', () => {
  it('compares a version with the current one and rolls back', async () => {
    const api = new MockApi();
    await seedVersion(api);
    const { user } = renderApp('/history', api);

    const table = await screen.findByRole('table', { name: '설정 버전 목록, 최신순' });
    const row = within(table).getByText('초기 설정').closest('tr') as HTMLElement;
    await user.click(within(row).getByRole('button', { name: '현재와 비교' }));
    expect(await screen.findByText(/"rpm_per_user": 99/)).toBeInTheDocument();

    await user.click(within(row).getByRole('button', { name: '되돌리기…' }));
    const dialog = await screen.findByRole('dialog', { name: '이 버전으로 되돌리기' });
    await user.type(within(dialog).getByLabelText('되돌리는 사유'), '롤백 테스트');
    await user.click(within(dialog).getByRole('button', { name: '되돌리기' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());

    const versions = await api.history();
    expect(versions[0]?.comment).toBe('롤백 테스트');
    const updated = await screen.findByRole('table', { name: '설정 버전 목록, 최신순' });
    expect(await within(updated).findByText('롤백 테스트')).toBeInTheDocument();
  });

  it('shows the audit chain as connected', async () => {
    const api = new MockApi();
    await seedVersion(api);
    renderApp('/history', api);
    expect(await screen.findByText('이 페이지 연결 정상')).toBeInTheDocument();
  });

  it('hides rollback for viewers', async () => {
    renderApp('/history', new MockApi({ role: 'viewer' }));
    await screen.findByRole('table', { name: '설정 버전 목록, 최신순' });
    expect(screen.queryByRole('button', { name: '되돌리기…' })).toBeNull();
  });

  it('detects a broken hash chain', () => {
    const row = (id: number, hash: string, prev: string): AuditRow => ({
      id, ts: 0, author: 'a', action: 'apply', before_sha: null, after_sha: null, comment: '', hash, prev_hash: prev,
    });
    expect(chainBreaks([row(3, 'h3', 'h2'), row(2, 'h2', 'h1'), row(1, 'h1', '0')]).size).toBe(0);
    expect([...chainBreaks([row(3, 'h3', 'XX'), row(2, 'h2', 'h1')])]).toEqual(['3']);
  });
});
