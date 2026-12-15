import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { DEFAULT_REFRESH_MS, isAutoRefreshable, readRefreshMs, writeRefreshMs } from '../lib/autoRefresh';
import { AutoRefresh } from './AutoRefresh';

describe('autoRefresh store', () => {
  beforeEach(() => localStorage.clear());

  it('defaults to 10 s and persists an allowed choice', () => {
    expect(readRefreshMs()).toBe(DEFAULT_REFRESH_MS);
    writeRefreshMs(30_000);
    expect(readRefreshMs()).toBe(30_000);
  });

  it('ignores values outside the offered options', () => {
    writeRefreshMs(1234);
    expect(readRefreshMs()).toBe(DEFAULT_REFRESH_MS);
    localStorage.setItem('agentgw-admin-auto-refresh', 'nonsense');
    expect(readRefreshMs()).toBe(DEFAULT_REFRESH_MS);
  });

  it('never refreshes the config being edited or immutable snapshots', () => {
    expect(isAutoRefreshable({ queryKey: ['overview'] })).toBe(true);
    expect(isAutoRefreshable({ queryKey: ['events', { limit: 200 }] })).toBe(true);
    expect(isAutoRefreshable({ queryKey: ['config-history'] })).toBe(true);
    expect(isAutoRefreshable({ queryKey: ['config'] })).toBe(false);
    expect(isAutoRefreshable({ queryKey: ['config-schema'] })).toBe(false);
    expect(isAutoRefreshable({ queryKey: ['config-history', 'abc123'] })).toBe(false);
  });
});

describe('<AutoRefresh>', () => {
  beforeEach(() => {
    localStorage.clear();
    vi.useFakeTimers();
  });
  afterEach(() => vi.useRealTimers());

  function setup() {
    const qc = new QueryClient();
    const spy = vi.spyOn(qc, 'invalidateQueries').mockResolvedValue(undefined);
    render(
      <QueryClientProvider client={qc}>
        <AutoRefresh />
      </QueryClientProvider>,
    );
    return spy;
  }

  it('re-fetches on the chosen interval and stops when turned off', async () => {
    const spy = setup();
    await act(async () => {
      vi.advanceTimersByTime(DEFAULT_REFRESH_MS);
    });
    expect(spy).toHaveBeenCalledTimes(1);
    expect(spy.mock.calls[0]?.[0]).toMatchObject({ refetchType: 'active' });

    fireEvent.change(screen.getByRole('combobox'), { target: { value: '0' } });
    await act(async () => {
      vi.advanceTimersByTime(DEFAULT_REFRESH_MS * 5);
    });
    expect(spy).toHaveBeenCalledTimes(1);
    expect(readRefreshMs()).toBe(0);
  });

  it('refreshes immediately with the button', async () => {
    const spy = setup();
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: '지금 새로고침' }));
    });
    expect(spy).toHaveBeenCalledTimes(1);
  });
});
