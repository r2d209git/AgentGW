import type { DiffLine } from '../lib/diff';

const SIGN: Record<DiffLine['kind'], string> = { add: '추가', del: '삭제', same: '', hunk: '', meta: '' };

/** Renders diff lines as text (never HTML). Additions/deletions are labelled for screen readers. */
export function DiffView({ lines, label }: { lines: DiffLine[]; label: string }) {
  if (lines.length === 0) return <p className="state state--empty">변경 사항이 없습니다.</p>;
  const adds = lines.filter((l) => l.kind === 'add').length;
  const dels = lines.filter((l) => l.kind === 'del').length;
  return (
    <figure className="diff">
      <figcaption className="diff__caption">
        {label} <span className="diff__stat diff__stat--add">+{adds}</span>{' '}
        <span className="diff__stat diff__stat--del">−{dels}</span>
      </figcaption>
      <pre className="diff__body" tabIndex={0}>
        {lines.map((l, i) => (
          <span key={i} className={`diff__line diff__line--${l.kind}`}>
            {SIGN[l.kind] && <span className="sr-only">{SIGN[l.kind]}: </span>}
            {l.text}
            {'\n'}
          </span>
        ))}
      </pre>
    </figure>
  );
}
