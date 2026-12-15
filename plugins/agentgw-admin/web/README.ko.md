[English](README.md) | **한국어**

# agentgw-admin web (관리 콘솔 SPA)

AgentGW 관리 콘솔의 프런트엔드입니다. React 19, TypeScript strict, Vite, TanStack Query, React Router로 만들었습니다.
빌드 결과는 `../src/agentgw_admin/static/`에 나가고, admin 플러그인이 이를 `/admin/`에서 서빙합니다.

## 명령

| 명령 | 내용 |
|---|---|
| `pnpm install` | 의존성 설치 |
| `pnpm dev` | 개발 서버. `/admin/api`와 `/metrics`를 `AGENTGW_ADMIN_TARGET`(기본 `http://127.0.0.1:9101`)으로 프록시 |
| `pnpm dev:mock` | 백엔드 없이 메모리 mock으로 실행. 토큰 `viewer`는 viewer 역할, 그 밖의 값은 editor 역할 |
| `pnpm test` | Vitest + Testing Library (`pnpm test -- --coverage`로 커버리지 확인) |
| `pnpm typecheck` | `tsc -b` |
| `pnpm build` | 타입 검사 후 `../src/agentgw_admin/static/`로 빌드 (mock은 번들에서 빠짐) |

## 실제 API로 확인하기

```sh
cd examples/restaurant && ./run_demo.sh --admin
# http://127.0.0.1:9101/admin/ 접속, 토큰은 examples/restaurant/var/admin-tokens.txt
```

콘솔에서 저장한 설정은 `examples/restaurant/gateway.admin.yaml`(생성된 사본)에 기록됩니다.

## 구조

- `src/api/`: 타입(`types.ts`), HTTP 클라이언트(`client.ts`), 서버 응답 정규화(`normalize.ts`), mock(`mock.ts`), 쿼리 훅
- `src/pages/`: 개요, 트래픽, 이벤트, 영수증, 에이전트, 설정(`config/`), 이력·감사
- `src/lib/`: 경로 조작, 포맷, diff, CSV, JSON Schema 해석, 테마

## 보안 원칙

- 토큰은 sessionStorage에만 두고, 쿠키를 쓰지 않습니다(`credentials: 'omit'`).
- 서버 문자열은 텍스트로만 렌더링합니다. `dangerouslySetInnerHTML`을 쓰지 않습니다.
- CSP가 `'self'`만 허용하므로 인라인 스크립트, 외부 폰트, CDN을 쓰지 않습니다.
- CSV 내보내기는 수식 주입(`=`, `+`, `-`, `@`)을 막습니다.
