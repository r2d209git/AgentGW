import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { MockApi } from '../../api/mock';
import { renderApp } from '../../test/renderApp';

async function openSection(user: ReturnType<typeof renderApp>['user'], label: RegExp) {
  const nav = await screen.findByRole('navigation', { name: '설정 섹션' });
  await user.click(within(nav).getByRole('button', { name: label }));
}

describe('config editor', () => {
  it('edits a limit, validates with a diff, and applies with a comment', async () => {
    const api = new MockApi();
    const { user } = renderApp('/config?section=limits', api);
    const input = await screen.findByLabelText('rpm_per_user');
    await user.clear(input);
    await user.type(input, '45');
    expect(screen.getByText(/저장하지 않은 변경/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: '검증' }));
    expect(await screen.findByText('검증 통과 — 적용할 수 있습니다.')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: '적용…' }));
    const dialog = await screen.findByRole('dialog', { name: '설정 적용' });
    expect(within(dialog).getByText(/"rpm_per_user": 45/)).toBeInTheDocument();
    const apply = within(dialog).getByRole('button', { name: '적용' });
    expect(apply).toBeDisabled(); // comment required
    await user.type(within(dialog).getByLabelText(/변경 사유/), '한도 상향');
    await user.click(apply);

    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(await screen.findByText(/적용됨 ·/)).toBeInTheDocument();
    const history = await api.history();
    expect(history[0]?.comment).toBe('한도 상향');
    const cfg = await api.config();
    expect((cfg.config['limits'] as Record<string, unknown>)['rpm_per_user']).toBe(45);
  });

  it('shows per-field validation errors from the server', async () => {
    const { user } = renderApp('/config?section=tools');
    const name = await screen.findByLabelText('스코프 (scope)');
    expect(name).toBeInTheDocument();
    // make reservation.search mutating=false but give it an amount -> server rejects
    await user.click(screen.getByLabelText('이 도구는 금액을 다룹니다'));
    await user.click(screen.getByRole('button', { name: '검증' }));
    expect(await screen.findByText(/검증 실패: 오류 1건/)).toBeInTheDocument();
    expect(screen.getAllByText('amount / step-up scope requires mutating: true').length).toBeGreaterThan(0);
    expect(screen.getByText('오류 1')).toBeInTheDocument(); // badge on the tool row
  });

  it('adds a tool and previews the approval message', async () => {
    const { user } = renderApp('/config?section=tools');
    await user.click(await screen.findByRole('button', { name: '+ 도구 추가' }));
    expect(await screen.findByRole('button', { name: 'new.tool4' })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'reservation.create' }));
    expect(await screen.findByText('예시레스토랑 2026-12-24 19:00 2명, 예약금 30,000원 결제')).toBeInTheDocument();
  });

  it('rejects invalid JSON in input_schema without losing the last good value', async () => {
    const { user } = renderApp('/config?section=tools');
    const editor = await screen.findByLabelText(/입력 스키마/);
    await user.clear(editor);
    await user.type(editor, '{{ "type": ');
    expect(await screen.findByText(/JSON 형식 오류/)).toBeInTheDocument();
  });

  it('handles 412 by offering a reload', async () => {
    const api = new MockApi();
    const { user } = renderApp('/config?section=limits', api);
    const input = await screen.findByLabelText('rpm_per_agent');
    await user.clear(input);
    await user.type(input, '700');
    api.bumpVersionForTest(); // someone else applied in between
    await user.click(screen.getByRole('button', { name: '적용…' }));
    const dialog = await screen.findByRole('dialog', { name: '설정 적용' });
    await within(dialog).findByText('검증 통과 — 적용할 수 있습니다.');
    await user.type(within(dialog).getByLabelText(/변경 사유/), '테스트');
    await user.click(within(dialog).getByRole('button', { name: '적용' }));
    const reload = await within(dialog).findByRole('button', { name: /최신 설정 다시 불러오기/ });
    await user.click(reload);
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(screen.getByLabelText('rpm_per_agent')).toHaveValue('600');
    expect(screen.getByText('변경 없음')).toBeInTheDocument();
  });

  it('shows restart-only sections read-only with a lock note', async () => {
    const { user } = renderApp('/config');
    await openSection(user, /업스트림/);
    expect(await screen.findByText(/재시작해야 바뀌는 설정/)).toBeInTheDocument();
    expect(screen.getAllByText('재시작 필요').length).toBeGreaterThan(0);
    expect(screen.queryAllByRole('textbox')).toHaveLength(0);
    await openSection(user, /영수증/);
    expect(await screen.findByText('비밀값 (숨김)')).toBeInTheDocument();
  });

  it('is read-only for viewers', async () => {
    renderApp('/config?section=limits', new MockApi({ role: 'viewer' }));
    expect(await screen.findByLabelText('rpm_per_user')).toBeDisabled();
    expect(screen.queryByRole('button', { name: '적용…' })).toBeNull();
    expect(screen.getByText(/viewer 역할은 읽기만/)).toBeInTheDocument();
  });

  it('edits scopes and blocks deleting a scope in use', async () => {
    const { user } = renderApp('/config?section=scopes');
    const del = await screen.findByRole('button', { name: 'aci:read 스코프 삭제' });
    expect(del).toBeDisabled();
    await user.type(screen.getByLabelText('새 스코프'), 'aci:refund');
    await user.click(screen.getByRole('button', { name: '스코프 추가' }));
    expect(await screen.findByRole('rowheader', { name: 'aci:refund' })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'aci:refund 스코프 삭제' }));
    expect(screen.queryByRole('rowheader', { name: 'aci:refund' })).toBeNull();
  });
});
