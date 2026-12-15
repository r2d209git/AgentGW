import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useApi } from './context';
import type {
  EventQuery,
  JsonObject,
  ReceiptQuery,
  ReceiptVerifyRequest,
  TimeseriesMetric,
  TimeWindow,
  UsageQuery,
} from './types';

export const OVERVIEW_REFRESH_MS = 15_000;
export const EVENTS_POLL_MS = 5_000;

export const qk = {
  overview: ['overview'] as const,
  timeseries: (m: TimeseriesMetric, w: TimeWindow) => ['timeseries', m, w] as const,
  usage: (q: UsageQuery) => ['usage', q] as const,
  receipts: (q: ReceiptQuery) => ['receipts', q] as const,
  receipt: (id: string) => ['receipt', id] as const,
  events: (q: EventQuery) => ['events', q] as const,
  agents: ['agents'] as const,
  directories: ['directories'] as const,
  config: ['config'] as const,
  schema: ['config-schema'] as const,
  history: ['config-history'] as const,
  historyVersion: (sha: string) => ['config-history', sha] as const,
  audit: (cursor?: string) => ['audit', cursor ?? ''] as const,
};

export function useOverview() {
  const api = useApi();
  return useQuery({ queryKey: qk.overview, queryFn: () => api.overview(), refetchInterval: OVERVIEW_REFRESH_MS });
}

export function useTimeseries(metric: TimeseriesMetric, window: TimeWindow, refetch = false) {
  const api = useApi();
  return useQuery({
    queryKey: qk.timeseries(metric, window),
    queryFn: () => api.timeseries(metric, window),
    refetchInterval: refetch ? 60_000 : false,
    placeholderData: keepPreviousData,
  });
}

export function useUsage(q: UsageQuery) {
  const api = useApi();
  return useQuery({ queryKey: qk.usage(q), queryFn: () => api.usage(q), placeholderData: keepPreviousData });
}

export function useReceipts(q: ReceiptQuery) {
  const api = useApi();
  return useQuery({ queryKey: qk.receipts(q), queryFn: () => api.receipts(q), placeholderData: keepPreviousData });
}

export function useReceipt(id: string | null) {
  const api = useApi();
  return useQuery({ queryKey: qk.receipt(id ?? ''), queryFn: () => api.receipt(id ?? ''), enabled: id !== null });
}

export function useVerifyReceipts() {
  const api = useApi();
  return useMutation({ mutationFn: (req: ReceiptVerifyRequest) => api.verifyReceipts(req) });
}

export function useEvents(q: EventQuery, live: boolean) {
  const api = useApi();
  return useQuery({
    queryKey: qk.events(q),
    queryFn: () => api.events(q),
    refetchInterval: live ? EVENTS_POLL_MS : false,
    placeholderData: keepPreviousData,
  });
}

export function useAgents() {
  const api = useApi();
  return useQuery({ queryKey: qk.agents, queryFn: () => api.agents(), refetchInterval: 30_000 });
}

export function useDirectories() {
  const api = useApi();
  return useQuery({ queryKey: qk.directories, queryFn: () => api.directories(), refetchInterval: 30_000 });
}

export function useConfig() {
  const api = useApi();
  return useQuery({ queryKey: qk.config, queryFn: () => api.config(), staleTime: Infinity });
}

export function useConfigSchema() {
  const api = useApi();
  return useQuery({ queryKey: qk.schema, queryFn: () => api.configSchema(), staleTime: Infinity });
}

export function useValidateConfig() {
  const api = useApi();
  return useMutation({ mutationFn: (config: JsonObject) => api.validateConfig(config) });
}

function useInvalidateConfig() {
  const qc = useQueryClient();
  return () =>
    Promise.all([
      qc.invalidateQueries({ queryKey: qk.config }),
      qc.invalidateQueries({ queryKey: qk.history }),
      qc.invalidateQueries({ queryKey: ['audit'] }),
      qc.invalidateQueries({ queryKey: qk.overview }),
    ]);
}

export function useApplyConfig() {
  const api = useApi();
  const invalidate = useInvalidateConfig();
  return useMutation({
    mutationFn: (v: { config: JsonObject; comment: string; ifMatch: string; confirmSecurityDowngrade?: boolean }) =>
      api.applyConfig(v.config, v.comment, v.ifMatch, { confirmSecurityDowngrade: v.confirmSecurityDowngrade }),
    onSuccess: () => invalidate(),
  });
}

export function useRollback() {
  const api = useApi();
  const invalidate = useInvalidateConfig();
  return useMutation({
    mutationFn: (v: { sha: string; comment: string; ifMatch: string; confirmSecurityDowngrade?: boolean }) =>
      api.rollback(v.sha, v.comment, v.ifMatch, { confirmSecurityDowngrade: v.confirmSecurityDowngrade }),
    onSuccess: () => invalidate(),
  });
}

export function useHistory() {
  const api = useApi();
  return useQuery({ queryKey: qk.history, queryFn: () => api.history() });
}

export function useHistoryVersion(sha: string | null) {
  const api = useApi();
  return useQuery({
    queryKey: qk.historyVersion(sha ?? ''),
    queryFn: () => api.historyVersion(sha ?? ''),
    enabled: sha !== null,
    staleTime: Infinity,
  });
}

/** On demand: walks the whole audit chain server-side (hashes + signatures). */
export function useVerifyAudit() {
  const api = useApi();
  return useMutation({ mutationFn: () => api.verifyAudit() });
}

export function useAudit(cursor?: string) {
  const api = useApi();
  return useQuery({ queryKey: qk.audit(cursor), queryFn: () => api.audit(cursor), placeholderData: keepPreviousData });
}
