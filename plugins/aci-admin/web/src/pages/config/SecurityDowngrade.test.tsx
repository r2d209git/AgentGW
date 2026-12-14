import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { MockApi } from '../../api/mock';
import type { JsonObject, ValidateResult } from '../../api/types';
import { renderApp } from '../../test/renderApp';

/** Validate says nothing about downgrades, so only the server's 409 reveals them. */
class SilentValidateApi extends MockApi {
  override async validateConfig(config: JsonObject): Promise<ValidateResult> {
    const r = await super.validateConfig(config);
    return { ...r, security_warnings: [] };
  }
}

const CONFIRM_LABEL = /보안 하향을 이해했고/;

async function disableDpopAndOpenApply(user: ReturnType<typeof renderApp>['user']) {
  await user.click(await screen.findByLabelText('require_dpop'));
  await user.click(screen.getByRole('button', { name: '검증' }));
  await screen.findByText('검증 통과 — 적용할 수 있습니다.');
  await user.click(screen.getByRole('button', { name: '적용…' }));
  const dialog = await screen.findByRole('dialog', { name: '설정 적용' });
  await user.type(within(dialog).getByLabelText(/변경 사유/), 'DPoP 임시 해제');
  return dialog;
}

describe('security downgrade confirmation (A4)', () => {
  it('lists validate security_warnings and requires explicit confirmation before apply', async () => {
    const api = new MockApi();
    const { user } = renderApp('/config?section=authorization', api);
    const dialog = await disableDpopAndOpenApply(user);

    expect(within(dialog).getByText('보안 수준이 낮아지는 변경 1건')).toBeInTheDocument();
    expect(within(dialog).getByText('authorization.require_dpop')).toBeInTheDocument();
    const apply = within(dialog).getByRole('button', { name: '확인하고 적용' });
    expect(apply).toBeDisabled();
    const box = within(dialog).getByLabelText(CONFIRM_LABEL);
    expect(box).not.toBeChecked();

    await user.click(box);
    expect(apply).toBeEnabled();
    await user.click(apply);
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(api.lastConfirm).toBe(true);
    const cfg = await api.config();
    expect((cfg.config['authorization'] as JsonObject)['require_dpop']).toBe(false);
  });

  it('shows the 409 list and resends with confirm_security_downgrade when the server demands it', async () => {
    const api = new SilentValidateApi();
    const { user } = renderApp('/config?section=authorization', api);
    const dialog = await disableDpopAndOpenApply(user);

    // nothing to confirm yet: the first attempt goes out without the flag and is refused
    await user.click(within(dialog).getByRole('button', { name: '적용' }));
    expect(await within(dialog).findByText(/서버가 적용을 보류했습니다\(409\)/)).toBeInTheDocument();
    expect(within(dialog).getByText('authorization.require_dpop')).toBeInTheDocument();
    const retry = within(dialog).getByRole('button', { name: '확인하고 적용' });
    expect(retry).toBeDisabled();

    await user.click(within(dialog).getByLabelText(CONFIRM_LABEL));
    await user.click(retry);
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(api.lastConfirm).toBe(true);
  });

  it('asks for confirmation when a rollback lowers security', async () => {
    const api = new MockApi();
    const v1 = await api.config();
    await api.applyConfig({ authorization: { require_dpop: false } }, 'dpop 끔', v1.version_sha, { confirmSecurityDowngrade: true });
    const v2 = await api.config();
    await api.applyConfig({ authorization: { require_dpop: true } }, 'dpop 켬', v2.version_sha);
    api.lastConfirm = false;

    const { user } = renderApp('/history', api);
    const table = await screen.findByRole('table', { name: '설정 버전 목록, 최신순' });
    const row = within(table).getByText('dpop 끔').closest('tr') as HTMLElement;
    await user.click(within(row).getByRole('button', { name: '되돌리기…' }));
    const dialog = await screen.findByRole('dialog', { name: '이 버전으로 되돌리기' });
    await user.type(within(dialog).getByLabelText('되돌리는 사유'), 'dpop 다시 끔');
    await user.click(within(dialog).getByRole('button', { name: '되돌리기' }));

    expect(await within(dialog).findByText('authorization.require_dpop')).toBeInTheDocument();
    const retry = within(dialog).getByRole('button', { name: '확인하고 되돌리기' });
    expect(retry).toBeDisabled();
    await user.click(within(dialog).getByLabelText(CONFIRM_LABEL));
    await user.click(retry);
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(api.lastConfirm).toBe(true);
  });
});

describe('raw receipt JWS (A8)', () => {
  it('flags the raw JWS as personal data for editors', async () => {
    const { user } = renderApp('/receipts');
    await user.click((await screen.findAllByRole('button', { name: /^rcpt_/ }))[0]!);
    const dialog = await screen.findByRole('dialog');
    const raw = within(dialog).getByRole('region', { name: '원본 JWS (개인정보 포함)' });
    expect(within(raw).getByText('개인정보 포함')).toBeInTheDocument();
    expect(within(raw).getByRole('button', { name: 'JWS 복사' })).toBeInTheDocument();
    expect(within(dialog).getByText('사용자 (sub 해시)')).toBeInTheDocument();
  });

  it('does not show the raw JWS to viewers', async () => {
    const { user } = renderApp('/receipts', new MockApi({ role: 'viewer' }));
    await user.click((await screen.findAllByRole('button', { name: /^rcpt_/ }))[0]!);
    const dialog = await screen.findByRole('dialog');
    expect(await within(dialog).findByText(/editor 역할만 볼 수 있습니다/)).toBeInTheDocument();
    expect(within(dialog).queryByRole('button', { name: 'JWS 복사' })).toBeNull();
    expect(within(dialog).queryByText(/^eyJ/)).toBeNull();
  });
});

describe('audit security_ack (A4)', () => {
  it('marks audit rows that confirmed a downgrade', async () => {
    const api = new MockApi();
    const v1 = await api.config();
    await api.applyConfig({ authorization: { require_dpop: false } }, 'dpop 끔', v1.version_sha, { confirmSecurityDowngrade: true });
    const { user } = renderApp('/history', api);
    const ack = await screen.findByText('보안 하향 확인 1건');
    await user.click(ack);
    expect(screen.getByText(/authorization\.require_dpop/)).toBeInTheDocument();
  });

  it('parses the stored JSON list and tolerates other forms', async () => {
    const { parseSecurityAck } = await import('../../api/normalize');
    expect(parseSecurityAck('["a","b"]')).toEqual(['a', 'b']);
    expect(parseSecurityAck('not json')).toEqual(['not json']);
    expect(parseSecurityAck(['x'])).toEqual(['x']);
    expect(parseSecurityAck(null)).toEqual([]);
  });
});

describe('audit chain verification (A3/A4)', () => {
  it('verifies the whole chain and shows the head', async () => {
    const { user } = renderApp('/history');
    await user.click(await screen.findByRole('button', { name: '전체 감사 체인 검증' }));
    expect(await screen.findByText(/감사 체인 정상 — 1건/)).toBeInTheDocument();
    expect(screen.getByText(/체인 끝: #1/)).toBeInTheDocument();
  });

  it('explains a broken chain in Korean, keeping the server reason as text', async () => {
    class BrokenAudit extends MockApi {
      override verifyAudit() {
        return Promise.resolve({ ok: false, checked: 3, first_bad: { id: 2, reason: 'signature invalid' }, head: null });
      }
    }
    const { user } = renderApp('/history', new BrokenAudit());
    await user.click(await screen.findByRole('button', { name: '전체 감사 체인 검증' }));
    expect(await screen.findByText(/#2에서 문제를 찾았습니다/)).toBeInTheDocument();
    expect(screen.getByText('행 서명이 올바르지 않습니다.', { exact: false })).toBeInTheDocument();
    expect(screen.getByText('(signature invalid)')).toBeInTheDocument();
  });
});

describe('raw receipt JWS withheld by the server (A8)', () => {
  it('tells an editor the server did not send it, instead of blaming the role', async () => {
    class NoJws extends MockApi {
      override async receipt(id: string) {
        return { ...(await super.receipt(id)), jws: '' };
      }
    }
    const { user } = renderApp('/receipts', new NoJws());
    await user.click((await screen.findAllByRole('button', { name: /^rcpt_/ }))[0]!);
    const dialog = await screen.findByRole('dialog');
    expect(await within(dialog).findByText(/서버가 이 영수증의 원본 JWS를 내보내지 않았습니다/)).toBeInTheDocument();
  });
});

describe('audit verify legacy_unsigned (A3)', () => {
  it('warns about pre-signature rows accepted on hash chain only', async () => {
    class LegacyAudit extends MockApi {
      override verifyAudit() {
        return Promise.resolve({ ok: true, checked: 9, first_bad: null, head: { id: 9, hash: 'abcdef0123456789' }, legacy_unsigned: 7, warnings: ['7 legacy rows <b>unsigned</b>'] });
      }
    }
    const { user } = renderApp('/history', new LegacyAudit());
    await user.click(await screen.findByRole('button', { name: '전체 감사 체인 검증' }));
    expect(await screen.findByText(/감사 체인 정상 — 9건 확인 \(서명까지 확인 2건, 서명 없는 오래된 행 7건은 해시만\)/)).toBeInTheDocument();
    expect(screen.getByText(/오래된 행 7건은 서명이 없어 해시 연결만 확인했습니다/)).toBeInTheDocument();
    // server sentence rendered verbatim as text, never as HTML
    expect(screen.getByText('7 legacy rows <b>unsigned</b>')).toBeInTheDocument();
  });

  it('shows no legacy note when every row is signed', async () => {
    const { user } = renderApp('/history');
    await user.click(await screen.findByRole('button', { name: '전체 감사 체인 검증' }));
    await screen.findByText(/감사 체인 정상/);
    expect(screen.queryByText(/오래된 행/)).toBeNull();
  });
});

describe('audit verify failure reasons', () => {
  it('explains unsigned rows after signed rows', async () => {
    class Inserted extends MockApi {
      override verifyAudit() {
        return Promise.resolve({ ok: false, checked: 5, first_bad: { id: 5, reason: 'unsigned row after signed rows' }, head: { id: 6, hash: 'ffff' }, legacy_unsigned: 0, warnings: [] });
      }
    }
    const { user } = renderApp('/history', new Inserted());
    await user.click(await screen.findByRole('button', { name: '전체 감사 체인 검증' }));
    expect(await screen.findByText(/서명이 시작된 뒤에 서명 없는 행이 있습니다/)).toBeInTheDocument();
    expect(screen.queryByText(/오래된 행/)).toBeNull();
  });
});
