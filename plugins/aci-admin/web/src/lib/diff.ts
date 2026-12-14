/** Line diff (LCS) for comparing two config versions client-side, plus unified-diff parsing. */

export type DiffKind = 'same' | 'add' | 'del' | 'hunk' | 'meta';

export interface DiffLine {
  kind: DiffKind;
  text: string;
}

const MAX_CELLS = 4_000_000; // guard against pathological inputs

export function lineDiff(a: string, b: string): DiffLine[] {
  const x = a.split('\n');
  const y = b.split('\n');
  const n = x.length;
  const m = y.length;
  if (n * m > MAX_CELLS) {
    return [
      { kind: 'meta', text: '비교 대상이 너무 커서 전체 교체로 표시합니다.' },
      ...x.map((t) => ({ kind: 'del' as const, text: t })),
      ...y.map((t) => ({ kind: 'add' as const, text: t })),
    ];
  }
  // lcs[i][j] = LCS length of x[i..], y[j..]
  const lcs: Uint32Array[] = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1));
  for (let i = n - 1; i >= 0; i--) {
    const row = lcs[i]!;
    const next = lcs[i + 1]!;
    for (let j = m - 1; j >= 0; j--) {
      row[j] = x[i] === y[j] ? next[j + 1]! + 1 : Math.max(next[j]!, row[j + 1]!);
    }
  }
  const out: DiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (x[i] === y[j]) {
      out.push({ kind: 'same', text: x[i]! });
      i++;
      j++;
    } else if (lcs[i + 1]![j]! >= lcs[i]![j + 1]!) {
      out.push({ kind: 'del', text: x[i]! });
      i++;
    } else {
      out.push({ kind: 'add', text: y[j]! });
      j++;
    }
  }
  while (i < n) out.push({ kind: 'del', text: x[i++]! });
  while (j < m) out.push({ kind: 'add', text: y[j++]! });
  return out;
}

/** Collapse long runs of unchanged lines, keeping `context` lines around changes. */
export function withContext(lines: DiffLine[], context = 3): DiffLine[] {
  const keep = new Array<boolean>(lines.length).fill(false);
  lines.forEach((l, idx) => {
    if (l.kind !== 'same') {
      for (let k = Math.max(0, idx - context); k <= Math.min(lines.length - 1, idx + context); k++) keep[k] = true;
    }
  });
  const out: DiffLine[] = [];
  let skipped = 0;
  lines.forEach((l, idx) => {
    if (keep[idx]) {
      if (skipped > 0) out.push({ kind: 'hunk', text: `… 변경 없는 ${skipped}줄 …` });
      skipped = 0;
      out.push(l);
    } else {
      skipped++;
    }
  });
  if (skipped > 0 && out.length > 0) out.push({ kind: 'hunk', text: `… 변경 없는 ${skipped}줄 …` });
  return out;
}

export function hasChanges(lines: DiffLine[]): boolean {
  return lines.some((l) => l.kind === 'add' || l.kind === 'del');
}

/** Classify the lines of a server-produced unified diff. */
export function parseUnifiedDiff(diff: string): DiffLine[] {
  if (!diff) return [];
  return diff
    .replace(/\n$/, '')
    .split('\n')
    .map((text): DiffLine => {
      if (text.startsWith('+++') || text.startsWith('---')) return { kind: 'meta', text };
      if (text.startsWith('@@')) return { kind: 'hunk', text };
      if (text.startsWith('+')) return { kind: 'add', text };
      if (text.startsWith('-')) return { kind: 'del', text };
      return { kind: 'same', text };
    });
}
