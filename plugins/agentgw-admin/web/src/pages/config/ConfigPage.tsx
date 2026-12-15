import { useMemo, useState } from 'react';
import { useBlocker, useSearchParams } from 'react-router';
import { useIsEditor } from '../../api/context';
import { useApplyConfig, useConfig, useConfigSchema, useValidateConfig } from '../../api/queries';
import type { JsonObject } from '../../api/types';
import { Badge, ErrorNote, LockNote, PageHeader, QueryState, Section } from '../../components/ui';
import { fmtDateTime } from '../../lib/format';
import { isObject } from '../../lib/paths';
import { ApplyBar, ApplyDialog, ValidationSummary } from './ApplyBar';
import { errorsUnder, indexErrors, useConfigDraft, type EditorProps } from './editorContext';
import { SectionTree } from './SchemaForm';
import { ScopesEditor } from './ScopesEditor';
import { ToolsEditor } from './ToolsEditor';

const GENERAL = '_general';

export const SECTION_LABEL: Record<string, string> = {
  [GENERAL]: '기본',
  service: '서비스 정보',
  tools: '도구',
  authorization: '권한',
  scopes: '스코프',
  methods: 'MCP 메서드',
  idempotency: '멱등성',
  limits: '요청 한도',
  ratelimit: '속도 제한',
  directory: '키 디렉터리',
  agents: '에이전트 허용 목록',
  metering: '과금',
  upstream: '업스트림',
  state: '상태 저장소',
  receipts: '영수증',
  signature: '요청 서명',
  observability: '관측',
  dev: '개발 옵션',
  plugins: '플러그인',
  config_history: '설정 이력 저장',
};

type Editability = 'full' | 'partial' | 'locked';

/** Restart-only keys of a section: present in the running config but not in the edit view. */
function lockedKeys(key: string, config: JsonObject, draft: JsonObject, editable: readonly string[]): string[] {
  const running = config[key];
  if (!isObject(running)) return [];
  const edited = draft[key];
  return Object.keys(running).filter((k) => !editable.includes(k) && !(isObject(edited) && k in edited));
}

function editability(key: string, editable: readonly string[], config: JsonObject, draft: JsonObject): Editability {
  if (!editable.includes(key)) return 'locked';
  return lockedKeys(key, config, draft, editable).length > 0 ? 'partial' : 'full';
}

const EDIT_BADGE: Record<Editability, { tone: 'ok' | 'info' | 'neutral'; text: string }> = {
  full: { tone: 'ok', text: '편집 가능' },
  partial: { tone: 'info', text: '일부 편집' },
  locked: { tone: 'neutral', text: '재시작 필요' },
};

export function ConfigPage() {
  const cfg = useConfig();
  const schema = useConfigSchema();
  const isEditor = useIsEditor();
  const d = useConfigDraft(cfg.data);
  const validate = useValidateConfig();
  const apply = useApplyConfig();
  const [validatedDraft, setValidatedDraft] = useState<JsonObject | null>(null);
  const [applyOpen, setApplyOpen] = useState(false);
  const [lastApplied, setLastApplied] = useState<string | null>(null);
  const [params, setParams] = useSearchParams();

  const blocker = useBlocker(({ currentLocation, nextLocation }) => d.isDirty && currentLocation.pathname !== nextLocation.pathname);

  const config = cfg.data?.config;
  const editable = cfg.data?.editable_sections ?? [];
  const validation = validate.data ?? null;
  const isValidationStale = validation !== null && validatedDraft !== d.draft;
  const errors = useMemo(() => indexErrors(validation?.errors ?? []), [validation]);

  const sections = useMemo(() => {
    if (!config) return [];
    const locked = Object.keys(config).filter((k) => !editable.includes(k) && isObject(config[k]));
    const hasGeneral = Object.keys(config).some((k) => !editable.includes(k) && !isObject(config[k]));
    return [...editable, ...locked, ...(hasGeneral ? [GENERAL] : [])];
  }, [config, editable]);

  const current = params.get('section') && sections.includes(params.get('section') ?? '') ? (params.get('section') as string) : (sections[0] ?? null);
  const selectSection = (s: string) => setParams((p) => {
    const next = new URLSearchParams(p);
    next.set('section', s);
    return next;
  });

  const handleValidate = () => {
    if (!d.draft) return;
    const snapshot = d.draft;
    setValidatedDraft(snapshot);
    validate.mutate(snapshot);
  };

  const handleApply = async (comment: string, confirmSecurityDowngrade: boolean) => {
    if (!d.draft || !d.baseSha) return;
    const res = await apply.mutateAsync({ config: d.draft, comment, ifMatch: d.baseSha, confirmSecurityDowngrade });
    const fresh = await cfg.refetch();
    if (fresh.data) d.reset(fresh.data);
    validate.reset();
    setValidatedDraft(null);
    setLastApplied(res.version_sha);
  };

  const handleReload = async () => {
    const fresh = await cfg.refetch();
    if (fresh.data) d.reset(fresh.data);
    validate.reset();
    setValidatedDraft(null);
  };

  const loading = cfg.isLoading || schema.isLoading;
  const loadError = cfg.error ?? schema.error;

  if (!cfg.data || !schema.data || !d.draft || !config) {
    return (
      <>
        <PageHeader index="06" title="설정" />
        <QueryState isLoading={loading} error={loadError} onRetry={() => void (cfg.refetch(), schema.refetch())} />
      </>
    );
  }

  const writable = cfg.data.writable !== false;
  const draft = d.draft;
  const editorProps: EditorProps = {
    draft,
    config,
    schema: schema.data,
    editable,
    readOnly: !isEditor || !writable,
    errors,
    setAt: d.setAt,
    deleteAt: d.deleteAt,
  };

  const readOnlyProps: EditorProps = { ...editorProps, editable: [] };

  const renderEditable = (key: string) => {
    if (key === 'tools') return <ToolsEditor {...editorProps} changedPaths={d.changedPaths} />;
    if (key === 'scopes') return <ScopesEditor {...editorProps} />;
    const value = draft[key];
    if (isObject(value)) {
      // one field per editable key, without an extra wrapping fieldset
      return Object.keys(value).map((k) => <SectionTree key={k} {...editorProps} path={[key, k]} changedPaths={d.changedPaths} />);
    }
    return <SectionTree {...editorProps} path={[key]} changedPaths={d.changedPaths} />;
  };

  const renderSection = (key: string) => {
    if (key === GENERAL) {
      return Object.keys(config)
        .filter((k) => !editable.includes(k) && !isObject(config[k]))
        .map((k) => <SectionTree key={k} {...readOnlyProps} path={[k]} changedPaths={d.changedPaths} />);
    }
    if (!editable.includes(key)) {
      return <SectionTree {...readOnlyProps} path={[key]} changedPaths={d.changedPaths} />;
    }
    const extras = lockedKeys(key, config, draft, editable);
    return (
      <>
        {renderEditable(key)}
        {extras.length > 0 && (
          <fieldset className="field field--readonly-group">
            <legend className="field__label">재시작해야 바뀌는 항목</legend>
            <div className="tree">
              {extras.map((k) => (
                <SectionTree key={k} {...readOnlyProps} path={[key, k]} changedPaths={d.changedPaths} />
              ))}
            </div>
          </fieldset>
        )}
      </>
    );
  };

  const meta = (
    <>
      출처 <span className="mono">{cfg.data.source_path}</span> · 버전{' '}
      <span className="mono" title={cfg.data.version_sha}>
        {cfg.data.version_sha.slice(0, 12)}
      </span>{' '}
      · <span className="nowrap">로드 {fmtDateTime(cfg.data.loaded_at)}</span>
    </>
  );

  return (
    <>
      <PageHeader index="06" title="설정" lede={meta} />
      {!isEditor && <LockNote>viewer 역할은 읽기만 할 수 있습니다. 바꾸려면 editor 토큰으로 로그인하세요.</LockNote>}
      {isEditor && !writable && <LockNote>설정 파일 경로가 없어(writable: false) 콘솔에서 저장할 수 없습니다.</LockNote>}
      {blocker.state === 'blocked' && (
        <div className="note note--warn" role="alertdialog" aria-label="저장하지 않은 변경">
          <p>저장하지 않은 변경이 있습니다. 이 페이지를 떠나면 사라집니다.</p>
          <div className="form__actions">
            <button type="button" className="btn btn--sm" onClick={() => blocker.reset?.()}>
              머무르기
            </button>
            <button type="button" className="btn btn--danger btn--sm" onClick={() => blocker.proceed?.()}>
              버리고 떠나기
            </button>
          </div>
        </div>
      )}
      <div className="config">
        <nav className="config__nav" aria-label="설정 섹션">
          <ul>
            {sections.map((s) => {
              const e = s === GENERAL ? 'locked' : editability(s, editable, config, draft);
              const errCount = s === GENERAL ? 0 : errorsUnder(errors, [s]);
              const dirty = d.changedPaths.has(s);
              return (
                <li key={s}>
                  <button type="button" className={`config__navbtn ${s === current ? 'is-on' : ''}`} aria-current={s === current ? 'true' : undefined} onClick={() => selectSection(s)}>
                    <span className="config__navlabel">{SECTION_LABEL[s] ?? s}</span>
                    <span className="config__navmeta">
                      {s !== GENERAL && <span className="mono">{s}</span>}
                      {e !== 'full' && <span className="sr-only">{EDIT_BADGE[e].text}</span>}
                      {e === 'locked' && <span aria-hidden="true">⊘</span>}
                      {dirty && <span className="dot dot--signal" title="변경됨" />}
                      {errCount > 0 && <Badge tone="danger">{errCount}</Badge>}
                    </span>
                  </button>
                </li>
              );
            })}
          </ul>
        </nav>
        <div className="config__body">
          {isEditor && <ValidationSummary result={validation} isStale={isValidationStale} onJump={selectSection} />}
          {isEditor && <ErrorNote error={validate.error} />}
          {current && (
            <Section
              title={SECTION_LABEL[current] ?? current}
              aside={current !== GENERAL ? <Badge tone={EDIT_BADGE[editability(current, editable, config, draft)].tone}>{EDIT_BADGE[editability(current, editable, config, draft)].text}</Badge> : undefined}
            >
              {current !== GENERAL && editability(current, editable, config, draft) === 'locked' && (
                <LockNote>이 섹션은 재시작해야 바뀌는 설정입니다(리스너, 업스트림, 상태 저장소, 키·비밀값, 플러그인, 저장 경로). 읽기 전용으로만 보여 줍니다.</LockNote>
              )}
              <form className="form form--config" onSubmit={(e) => e.preventDefault()} aria-label={`${SECTION_LABEL[current] ?? current} 설정`}>
                {renderSection(current)}
              </form>
            </Section>
          )}
        </div>
      </div>
      {isEditor && writable && (
        <>
          <ApplyBar
            isDirty={d.isDirty}
            changedCount={[...d.changedPaths].filter((p) => !p.includes('.')).length}
            isValidating={validate.isPending}
            onValidate={handleValidate}
            onDiscard={() => {
              d.discard();
              validate.reset();
            }}
            onOpenApply={() => setApplyOpen(true)}
            lastApplied={lastApplied}
          />
          <ApplyDialog
            open={applyOpen}
            onClose={() => setApplyOpen(false)}
            validation={validation}
            isValidationStale={isValidationStale}
            isValidating={validate.isPending}
            onValidate={handleValidate}
            onApply={handleApply}
            onReload={handleReload}
          />
        </>
      )}
    </>
  );
}

