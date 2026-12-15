# ACI — Agent Connect Interface

ACI는 AI 에이전트가 사용자를 대신해 서비스를 이용할 때 필요한 인증·권한·과금(AAA) 규약입니다.
MCP 위의 확장 프로필로 정의하며, 이 저장소에는 다음이 함께 들어 있습니다.

- 규격 제안서
- 기존 서비스 앞에 두는 레퍼런스 게이트웨이
- 선택 설치형 관리 콘솔

| 문서 | 내용 |
|---|---|
| [`agent-connect-interface.html`](https://raw.githack.com/r2d209git/ACI/main/agent-connect-interface.html) ([소스](agent-connect-interface.html)) | 기술 제안서 v0.3 (링크를 누르면 웹페이지로 열림) |
| [`gateway/README.md`](gateway/README.md) | 게이트웨이 설정 항목 전체, 엔드포인트, 관측, 플러그인 규격 |
| [`plugins/aci-admin/README.md`](plugins/aci-admin/README.md) | 관리 콘솔 플러그인: 설치, 토큰, 보안 |
| [`docs/design/`](docs/design) | 구현 계약서: 게이트웨이 아키텍처, 관리 콘솔 |
| [`docs/reviews/`](docs/reviews) | 보안 리뷰 보고서와 수정 확인 기록 |

제안서에서 처음 읽을 곳:

- 17장: SW 스택·흐름 도식
- 18장: 설치 가이드
- 19장: 연동 가이드

## 구성

```
core/                 Rust 핵심 엔진 aci_core (PyO3): 서명·JWS·DPoP·디렉터리 서명·JCS·요청량·nonce
gateway/              aci-gateway (Python · FastAPI): 파이프라인, 정책, 트랜잭션, 기록, 설정 관리자, 관측, 플러그인 규격
plugins/aci-admin/    aci-admin (선택): 관리 API + 콘솔 SPA(web/, React · TypeScript) + /metrics
examples/restaurant/  종단 데모: 가짜 서비스·키 디렉터리·인가 서버 + 15단계 시나리오
tools/                개발 보조 스크립트
```

게이트웨이만 설치해도 모든 기능(L1~L3)이 동작합니다. 관리 콘솔은 `plugins:`에 이름을 적었을 때만 불러옵니다.

## 빠른 시작

```bash
python3.12 -m venv .venv && .venv/bin/pip install maturin
(cd core/aci-core-py && VIRTUAL_ENV=$PWD/../../.venv ../../.venv/bin/maturin develop --release)
.venv/bin/pip install -e gateway
bash examples/restaurant/run_demo.sh                 # 게이트웨이만
.venv/bin/pip install -e plugins/aci-admin
bash examples/restaurant/run_demo.sh --admin         # 콘솔 http://127.0.0.1:9101/admin/
bash examples/restaurant/run_sim.sh                  # 실시간 시뮬레이션: 콘솔 :8010, 시뮬레이터 :8007
./start.sh   /   ./stop.sh                           # 위 시뮬레이션 전체를 백그라운드로 켜고 끄기 (--local: 내부 전용)
```

`run_sim.sh` 는 에이전트 목업 2개(A 컨시어지, B 바겐헌터)가 실제 게이트웨이를 계속 호출하게 둡니다.
시뮬레이터 화면(:8007)에는 시나리오마다 기대한 응답과 실제 응답이 나란히 나오고, 사용자 폰의 CIBA 승인·거부 문구와 보완사항 메모 칸이 있습니다.
메모는 `var/sim-notes.md` 에 저장됩니다. 원격에서는 `ssh -L 8010:127.0.0.1:8010 -L 8007:127.0.0.1:8007 <host>` 로 접속합니다.

## 테스트

```bash
(cd core && cargo test)                               # Rust 핵심 엔진
.venv/bin/pytest gateway/tests core/aci-core-py/tests --cov=aci_gateway
(cd plugins/aci-admin && ../../.venv/bin/pytest tests --cov=aci_admin)
(cd plugins/aci-admin/web && pnpm install && pnpm test && pnpm build)   # 콘솔 화면(빌드 결과는 aci_admin/static)
```

게이트웨이 테스트에는 `aci_admin`을 설치하지 않은 상태에서도 core 스위트가 통과하는지 확인하는 테스트가 들어 있습니다.
