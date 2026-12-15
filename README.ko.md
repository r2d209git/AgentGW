[English](README.md) | **한국어**

# AgentGW — Agent Gateway

**AI 에이전트가 사용자를 대신해 서비스를 쓸 때 필요한 인증·권한·과금(AAA)을 하나로 공통화해, 실제로 동작하는 게이트웨이를 소스로 제공합니다.**

AgentGW는 MCP 위의 에이전트 AAA 인터페이스 규격인 **ACI(Agent Connect Interface)**를 구현합니다. ACI는 에이전트와 서비스가 *무엇을* 주고받는지 정의하고, AgentGW는 그 규칙을 실제로 강제하는 코드입니다. Rust 코어를 쓰는 FastAPI 게이트웨이, 선택 설치형 관리 콘솔, 실시간 시뮬레이터로 이루어져 있습니다.

📄 제안서 보기(ACI 규격 + AgentGW 설계): **[agent-connect-interface.ko.html](https://r2d209git.github.io/AgentGW/agent-connect-interface.ko.html?lang=ko)** ([소스](agent-connect-interface.ko.html) · [English](https://r2d209git.github.io/AgentGW/agent-connect-interface.html?lang=en)) · 📚 [위키](https://github.com/r2d209git/AgentGW/wiki/Home-ko)

---

## 왜 AgentGW인가

AI 에이전트가 사람 대신 실제 일을 하기 시작했습니다. 식당 예약, 표 구매, 주문 취소 같은 일입니다.
그런데 지금의 서비스는 사람이 버튼을 누르는 것을 전제로 만들어져서, 에이전트가 찾아오면 기본적인 세 가지 질문에 답하지 못합니다.

| 질문 | 지금은 | AgentGW를 두면 |
|---|---|---|
| **누가 호출했나?** | API 키뿐이라 키를 베낀 누구라도 될 수 있음 | 모든 요청에 에이전트의 서명이 붙고, 그 공개키는 서명된 키 디렉터리에 공개됨 |
| **무엇까지 해도 되나?** | 전부 되거나 전부 안 되거나 | 사용자가 범위를 정한 토큰을 줌: *"조회는 자유롭게, 예약은 5만 원까지 3번"* |
| **사용자가 정말 동의했나?** | 알 방법이 없음 | 결제 같은 위험한 작업은 먼저 사용자 폰에 승인 요청이 뜸 |

그리고 **무슨 일이 있었나?** AgentGW는 허용된 호출이든 거부된 호출이든 모두 서명된 영수증을 발급합니다. 그래서 서비스, 사용자, 에이전트가 똑같은 검증 가능한 기록을 갖게 됩니다.

어떤 에이전트, 어떤 서비스든 같은 방식으로 이 검사를 거치므로, 서비스마다 에이전트 대응을 따로 만들 필요가 없습니다. 규칙은 에이전트가 이미 도구를 호출할 때 쓰는 [MCP](https://modelcontextprotocol.io) 위의 확장 프로필인 ACI에서 옵니다. 새 기술을 만들지 않고 이미 있는 표준을 조합했습니다: HTTP 메시지 서명(RFC 9421), Web Bot Auth 키 디렉터리, OAuth DPoP(RFC 9449), 세부 권한 요청(RFC 9396), CIBA.

## 동작 방식

서비스를 다시 만들 필요가 없습니다. 기존 서비스 앞에 **AgentGW**를 두기만 하면 됩니다.

```
  AI 에이전트 ──서명된 MCP 요청──▶  AgentGW  ──일반 REST 호출──▶  기존 서비스
                                       │  1. 누구?    에이전트 키 디렉터리로 서명 확인
                                       │  2. 허용?    사용자 토큰 확인: 권한 범위, 금액 한도, 호출 횟수
                                       │  3. 동의?    위험한 작업이면 사용자 폰에 승인 요청
                                       │  4. 기록     서명된 영수증 발급, 과금용 사용량 집계
                                       ▼
                                   관리 콘솔(선택): 트래픽, 거부 내역, 영수증, 설정 실시간 변경
```

## 사용 방법

### 서비스를 운영한다면

1. 게이트웨이를 설치합니다([빠른 시작](#빠른-시작) 참고).
2. YAML 파일 하나에 API를 "도구"로 적습니다. 어느 주소를 부를지, 어떤 권한이 필요한지, 무엇에 사용자 승인이 필요한지를 적으면 됩니다.

   ```yaml
   upstream: { type: rest, base_url: "http://127.0.0.1:9000" }   # 기존 서비스
   tools:
     reservation.create:
       scope: "aci:purchase"            # 사용자가 허락해야 하는 권한
       mutating: true
       amount: { value: "/deposit", currency_const: "KRW" }   # 사용자 한도와 비교할 금액
       approval_message: "{service} {date} {time}, 예약금 {deposit:,}원 결제"  # 폰에 표시
       rest: { method: POST, path: "/reservations" }
   ```
   전체 예시는 [`examples/restaurant/gateway.yaml`](examples/restaurant/gateway.yaml), 모든 설정 항목은 [`gateway/README.md`](gateway/README.md)에 있습니다.
3. 게이트웨이를 띄우고 에이전트에게 MCP 주소를 알려 줍니다. 필요하면 관리 콘솔을 붙여 트래픽을 보고 설정을 바로 바꿀 수 있습니다.

### 에이전트를 만든다면

1. 서명된 키 디렉터리(`/.well-known/http-message-signatures-directory`)에 공개키를 올리고, 서비스에 그 주소를 등록해 달라고 요청합니다.
2. 서비스의 인가 서버를 통해 사용자에게서 필요한 권한과 한도가 담긴 토큰을 받습니다.
3. 모든 MCP 요청에 서명해서 보내고, 돌려받은 영수증을 보관합니다.

약 100줄짜리 파이썬 클라이언트 예제가 [`examples/restaurant/aci_client.py`](examples/restaurant/aci_client.py)에 있습니다. 단계별 안내는 제안서 19장에 있습니다.

## 직접 보기 (시뮬레이터)

```bash
./start.sh     # 전체를 백그라운드로 켜기
./stop.sh      # 전체 끄기
```

에이전트 목업 2개가 몇 초마다 실제 게이트웨이를 호출합니다.
- **A**: 정상적으로 동작하는 컨시어지
- **B**: 위조 서명, 탈취 토큰, 재전송, 한도 초과 결제, 요청 폭주를 시도하는 바겐헌터

**무엇이 돌고 있나** (게이트웨이만 실제 코드이고 나머지는 가짜입니다):

```mermaid
flowchart LR
  subgraph SIM["시뮬레이터 :8007"]
    A["에이전트 A<br/>컨시어지"]
    B["에이전트 B<br/>바겐헌터"]
    UI["시뮬레이터 화면<br/>기대값 vs 실제"]
  end
  GW["AgentGW :8000<br/>(실제 코드)"]
  UP["가짜 레스토랑 API :9000"]
  DA["키 디렉터리 A :9100"]
  DB["키 디렉터리 B :9110"]
  PH["가짜 폰·인증 서버 :9200<br/>결제 승인·거부"]
  CON["관리 콘솔 :8010"]

  A -- "서명된 MCP 요청" --> GW
  B -- "서명된 MCP 요청<br/>(일부러 위조하기도 함)" --> GW
  GW -- "에이전트 공개키 조회" --> DA
  GW -- "에이전트 공개키 조회" --> DB
  GW -- "결제 승인 요청" --> PH
  GW -- "일반 REST 호출" --> UP
  GW -- "응답 + 서명된 영수증" --> SIM
  GW -. "지표, 이벤트, 영수증" .-> CON
  SIM --> UI
```

**결제 호출 한 번의 흐름:**

```mermaid
sequenceDiagram
  autonumber
  participant Ag as 에이전트 A
  participant GW as AgentGW
  participant Dir as 키 디렉터리
  participant Ph as 사용자 폰(가짜)
  participant Svc as 레스토랑 API
  participant Sim as 시뮬레이터 화면

  Ag->>Ag: 사용자 토큰 받기(권한, 5만 원 한도) 후 요청 서명
  Ag->>GW: tools/call reservation.create
  GW->>Dir: 누구인가? (서명된 공개키 조회)
  Dir-->>GW: 공개키
  GW->>GW: 서명, 재전송, 토큰, 권한 범위, 한도 확인
  GW->>Ph: "예시레스토랑 18:00 2명, 예약금 30,000원 결제?"
  Ph-->>GW: 승인
  GW->>Svc: POST /reservations
  Svc-->>GW: 예약 완료
  GW-->>Ag: 결과 + 서명된 영수증
  Ag->>Sim: 기대 200 / 실제 200 → 기대대로
```

B가 위조하거나 한도를 넘는 요청을 보내면 게이트웨이는 확인 단계에서 막고(401/403/429) 레스토랑 API를 아예 부르지 않습니다. 막는 것이 기대한 응답이므로, 시뮬레이터는 이것을 **기대대로**로 표시합니다.

시뮬레이터 화면(`:8007`)에는 호출마다 AgentGW가 *해야 하는* 응답과 *실제로 한* 응답이 나란히 나오고, 결제를 승인·거부하는 가짜 폰 화면도 있습니다.
관리 콘솔(`:8010`)에서는 같은 트래픽을 운영자 입장에서 봅니다.
`./start.sh --local`은 서버 내부에서만 열립니다. 출력되는 접속 주소를 바꾸려면 git에 올라가지 않는 `.env.local` 파일에 `AGENTGW_PUBLIC_HOST`를 적습니다.

### 관리 콘솔·시뮬레이터 접속

`./start.sh`가 준비되면 두 주소를 출력합니다.

```
admin console : http://<host>:8010/admin/
simulator     : http://<host>:8007/#t=<시뮬레이터 토큰>
```

**관리 콘솔 (`:8010/admin/`)**: 관리자 토큰으로 로그인합니다. 토큰은 `editor`(설정 변경 가능)와 `viewer`(보기만 가능) 두 가지입니다.

- **개인 토큰 (권장)**: 한 번 만들면 재시작해도 계속 쓸 수 있습니다.

  ```bash
  cd examples/restaurant
  ../../.venv/bin/python admin_config.py add-token --name alice --role editor   # 또는 --role viewer
  ```
  - 토큰(`agentgw_adm_…`)은 **딱 한 번만** 화면에 나옵니다. 비밀번호 관리자 같은 안전한 곳에 저장해 두세요.
  - 서버에는 토큰의 SHA-256 해시만 `examples/restaurant/keys/admin-tokens.yaml`(git 제외)에 저장되고, 켤 때마다 불러옵니다.
  - 만든 뒤 `./stop.sh && ./start.sh`로 한 번 재시작하면 적용됩니다.
  - 토큰을 잃어버렸거나 바꾸고 싶으면 같은 `--name`으로 다시 실행합니다. 이전 토큰은 더 이상 쓸 수 없고 새 토큰이 출력됩니다.
  - 토큰을 없애려면 `keys/admin-tokens.yaml`에서 해당 줄을 지우고 재시작합니다.
- **데모 토큰**: `start.sh`는 `demo-editor`, `demo-viewer` 토큰도 만들어 `examples/restaurant/var/admin-tokens.txt`에 적어 둡니다. **켤 때마다 바뀌므로** 잠깐 둘러볼 때만 쓰세요.

로그인 상태는 브라우저 탭을 닫을 때까지 유지됩니다(세션 저장소).

**시뮬레이터 (`:8007`)**: `start.sh`가 출력한 주소를 `#t=…`까지 그대로 엽니다. `#t=` 뒤가 접속 토큰입니다.

- 토큰은 처음 켤 때 만들어져 `examples/restaurant/var/sim-token.txt`(소유자만 읽기 가능)에 저장됩니다. 이후에는 켤 때마다 같은 토큰, 즉 같은 주소를 씁니다.
- 새 토큰이 필요하면 이 파일을 지우고 재시작합니다. 이전 주소는 더 이상 열리지 않습니다.
- `#t=` 부분은 브라우저 밖으로 나가지 않습니다(브라우저는 주소의 `#` 뒷부분을 서버로 보내지 않습니다). 그래도 전체 주소는 비밀번호처럼 다루세요.
- `./start.sh --local`로 켜면 토큰 없이 열립니다. 이때는 SSH 터널로 접속합니다: `ssh -L 8010:127.0.0.1:8010 -L 8007:127.0.0.1:8007 <host>` 후 `http://127.0.0.1:8007/`을 엽니다.

평문 토큰과 키는 모두 git에서 제외된 폴더(`keys/`, `var/`)에만 저장되므로 커밋되지 않습니다.

## 구성

| 구성 요소 | 하는 일 | 사용 기술 |
|---|---|---|
| [`core/`](core) | 보안 엔진: 서명, 토큰, DPoP, nonce·호출량 검사 | Rust (PyO3로 파이썬에서 호출) |
| [`gateway/`](gateway) | 게이트웨이: 요청 처리 흐름, 정책, 영수증, 사용량 집계, 설정 | Python 3.12 · FastAPI |
| [`plugins/agentgw-admin/`](plugins/agentgw-admin) | 선택 설치형 관리 콘솔과 `/metrics` | Python API + React · TypeScript 화면 |
| [`examples/restaurant/`](examples/restaurant) | 종단 데모: 가짜 레스토랑 API, 에이전트 키 디렉터리, 가짜 폰 승인 서버, 시뮬레이터 | Python |
| [`docs/`](docs) | 설계 계약서와 보안 리뷰 보고서 | — |

게이트웨이만 설치해도 규격의 모든 기능이 동작합니다. 관리 콘솔은 설정의 `plugins:`에 적었을 때만 불러옵니다.

## 빠른 시작

Python 3.12와 Rust 툴체인이 필요합니다.

```bash
python3.12 -m venv .venv && .venv/bin/pip install maturin
(cd core/agentgw-core-py && VIRTUAL_ENV=$PWD/../../.venv ../../.venv/bin/maturin develop --release)
.venv/bin/pip install -e gateway -e plugins/agentgw-admin

bash examples/restaurant/run_demo.sh            # 정해진 시나리오 한 번 실행 (게이트웨이만)
bash examples/restaurant/run_demo.sh --admin    # 같은 시나리오 + 콘솔 http://127.0.0.1:9101/admin/
./start.sh                                      # 실시간 시뮬레이션: 콘솔 :8010, 시뮬레이터 :8007
```

## 테스트

```bash
(cd core && cargo test)
.venv/bin/pytest gateway/tests core/agentgw-core-py/tests --cov=agentgw
(cd plugins/agentgw-admin && ../../.venv/bin/pytest tests --cov=agentgw_admin)
(cd plugins/agentgw-admin/web && pnpm install && pnpm test && pnpm build)   # 콘솔 화면 (빌드 결과는 agentgw_admin/static)
```

## 문서

| 문서 | 내용 |
|---|---|
| [제안서 v0.4](https://r2d209git.github.io/AgentGW/agent-connect-interface.ko.html?lang=ko) ([English](https://r2d209git.github.io/AgentGW/agent-connect-interface.html?lang=en)) | 규격 본문. 17장(SW 스택·흐름), 18장(설치), 19장(연동)부터 읽기를 권함 |
| [`gateway/README.md`](gateway/README.md) | 게이트웨이 설정 항목 전체, 엔드포인트, 관측, 플러그인 규격 |
| [`plugins/agentgw-admin/README.md`](plugins/agentgw-admin/README.md) | 관리 콘솔: 설치, 토큰, 보안 |
| [모니터링 연동 가이드](docs/monitoring.ko.md) | Prometheus·Grafana·Kibana 연동: 지표, 경보 규칙, 대시보드, 이벤트·사용 기록 전송 |
| [`docs/design/`](docs/design) | 구현 계약서: 게이트웨이 아키텍처, 관리 콘솔 |
| [`docs/reviews/`](docs/reviews) | 보안 리뷰 보고서와 수정 확인 기록 |

제안서, 모니터링 가이드, 모든 README는 영어·한국어판이 있고, `docs/` 아래 설계·리뷰 문서는 한국어입니다.

## 라이선스

[MIT](LICENSE). 제안서의 ACI 규격 문서와 AgentGW 소스 코드 모두에 적용됩니다.
