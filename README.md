**English** | [한국어](README.ko.md)

# AgentGW — Agent Gateway

**A working, open-source gateway that gives AI agents one common way to be authenticated, authorized and billed (AAA) when they use your service on a user's behalf.**

AgentGW implements **ACI (Agent Connect Interface)**, an interface specification for agent AAA on top of MCP. ACI defines *what* agents and services exchange; AgentGW is the running code that enforces it: a FastAPI gateway with a Rust core, an optional admin console, and a live simulator.

📄 Read the proposal (ACI spec + AgentGW design): **[agent-connect-interface.html](https://r2d209git.github.io/AgentGW/agent-connect-interface.html?lang=en)** ([source](agent-connect-interface.html) · [한국어](https://r2d209git.github.io/AgentGW/agent-connect-interface.ko.html?lang=ko)) · 📚 [Wiki](https://github.com/r2d209git/AgentGW/wiki)

---

## Why AgentGW?

AI agents are starting to do real things for people: book a table, buy a ticket, cancel an order.
Today's services were built for humans clicking buttons, so when an agent shows up the service can't answer three basic questions:

| Question | Today | With AgentGW |
|---|---|---|
| **Who is calling?** | Just an API key — could be anyone who copied it | Every request is signed by the agent's key, published in a signed key directory |
| **What is it allowed to do?** | All or nothing | The user grants a scoped token: *"search freely, book up to ₩50,000, 3 times"* |
| **Did the user really agree?** | No way to tell | Risky actions (payments) pop up on the user's phone for approval first |

And afterwards, **what happened?** AgentGW issues a signed receipt for every call, allowed or denied, so the service, the user and the agent all hold the same verifiable record.

Every agent and every service gets these checks the same way, so each service no longer has to build its own agent handling. The rules come from ACI, an extension profile on top of [MCP](https://modelcontextprotocol.io), the protocol agents already use to call tools. It invents no new cryptography; it combines existing standards: HTTP Message Signatures (RFC 9421), Web Bot Auth key directories, OAuth DPoP (RFC 9449), Rich Authorization Requests (RFC 9396) and CIBA.

## How it works

You don't rewrite your service. You put the **AgentGW** in front of it:

```
  AI agent ──signed MCP request──▶  AgentGW  ──plain REST call──▶  your existing service
                                       │  1. who?     check the signature against the agent's key directory
                                       │  2. allowed? check the user's token: scope, amount limit, rate limit
                                       │  3. agreed?  ask the user's phone for approval on risky actions
                                       │  4. record   sign a receipt, count usage for billing
                                       ▼
                                   admin console (optional): traffic, denials, receipts, live config
```

## How to use it

### If you run a service

1. Install the gateway (see [Quick start](#quick-start)).
2. Describe your API as tools in one YAML file: which endpoint to call, which permission it needs, what needs the user's approval.

   ```yaml
   upstream: { type: rest, base_url: "http://127.0.0.1:9000" }   # your existing service
   tools:
     reservation.create:
       scope: "aci:purchase"            # permission the user must grant
       mutating: true
       amount: { value: "/deposit", currency_const: "KRW" }   # checked against the user's limit
       approval_message: "{service} {date} {time}, deposit {deposit:,} KRW"  # shown on the phone
       rest: { method: POST, path: "/reservations" }
   ```
   A complete example: [`examples/restaurant/gateway.yaml`](examples/restaurant/gateway.yaml). Every option: [`gateway/README.md`](gateway/README.md).
3. Run the gateway and give agents its MCP URL. Optionally add the admin console to watch traffic and change settings live.

### If you build an agent

1. Publish your public key in a signed key directory (`/.well-known/http-message-signatures-directory`) and ask the service to list it.
2. Get a token from the user, through the service's authorization server, with the scopes and limits you need.
3. Sign every MCP request with your key, and keep the receipts you get back.

A working Python client in about 100 lines: [`examples/restaurant/aci_client.py`](examples/restaurant/aci_client.py). Step-by-step guide: chapter 19 of the proposal.

## See it live (simulator)

```bash
./start.sh     # start everything in the background
./stop.sh      # stop everything
```

Two mock agents call a real gateway every few seconds:
- **A**, a well-behaved concierge
- **B**, a bargain hunter that tries forged signatures, stolen tokens, replays, over-limit payments and request floods

**What is running** (everything except the gateway is a mock):

```mermaid
flowchart LR
  subgraph SIM["Simulator :8007"]
    A["Agent A<br/>concierge"]
    B["Agent B<br/>bargain hunter"]
    UI["Simulator page<br/>expected vs actual"]
  end
  GW["AgentGW :8000<br/>(real code)"]
  UP["Fake restaurant API :9000"]
  DA["Key directory A :9100"]
  DB["Key directory B :9110"]
  PH["Mock phone / auth server :9200<br/>approve or deny payments"]
  CON["Admin console :8010"]

  A -- "signed MCP request" --> GW
  B -- "signed MCP request<br/>(often forged on purpose)" --> GW
  GW -- "fetch agent public key" --> DA
  GW -- "fetch agent public key" --> DB
  GW -- "ask user to approve payment" --> PH
  GW -- "plain REST call" --> UP
  GW -- "response + signed receipt" --> SIM
  GW -. "metrics, events, receipts" .-> CON
  SIM --> UI
```

**One payment call, step by step:**

```mermaid
sequenceDiagram
  autonumber
  participant Ag as Agent A
  participant GW as AgentGW
  participant Dir as Key directory
  participant Ph as User's phone (mock)
  participant Svc as Restaurant API
  participant Sim as Simulator page

  Ag->>Ag: get user token (scope, 50,000 KRW limit) and sign request
  Ag->>GW: tools/call reservation.create
  GW->>Dir: who is this? (fetch signed public key)
  Dir-->>GW: key
  GW->>GW: check signature, replay, token, scope, limit
  GW->>Ph: "Example Restaurant 18:00, 2 people, deposit 30,000 KRW?"
  Ph-->>GW: approved
  GW->>Svc: POST /reservations
  Svc-->>GW: confirmed
  GW-->>Ag: result + signed receipt
  Ag->>Sim: expected 200 / actual 200 → match
```

If B sends a forged or over-limit request, the gateway stops it at the check step (401/403/429) and never calls the restaurant API. The simulator marks that as a **match**, because blocking was the expected answer.

The simulator page (`:8007`) shows, for each call, what AgentGW *should* answer next to what it *did* answer, plus a mock phone where you approve or deny payments.
The admin console (`:8010`) shows the same traffic from the operator's side.
`./start.sh --local` binds to localhost only. To change the address it prints, set `AGENTGW_PUBLIC_HOST` in a git-ignored `.env.local` file.

### Opening the console and the simulator

`./start.sh` prints both addresses when it is ready:

```
admin console : http://<host>:8010/admin/
simulator     : http://<host>:8007/#t=<simulator token>
```

**Admin console (`:8010/admin/`)**: log in with an admin token. A token is either `editor` (can change settings) or `viewer` (read only).

- **Your own token (recommended)**: create it once and it keeps working across restarts.

  ```bash
  cd examples/restaurant
  ../../.venv/bin/python admin_config.py add-token --name alice --role editor   # or --role viewer
  ```
  - The token (`agentgw_adm_…`) is printed **only once**. Save it somewhere safe, such as a password manager.
  - Only its SHA-256 digest is stored, in `examples/restaurant/keys/admin-tokens.yaml` (git-ignored), and it is loaded on every start.
  - Run `./stop.sh && ./start.sh` once after adding it.
  - Lost it, or want a new one? Run the same command with the same `--name`. The old token stops working and a new one is printed.
  - To remove a token, delete its line from `keys/admin-tokens.yaml` and restart.
- **Demo tokens**: `start.sh` also creates `demo-editor` and `demo-viewer` tokens in `examples/restaurant/var/admin-tokens.txt`. They change on **every start**, so use them only for a quick look.

The browser keeps you logged in until the tab is closed (session storage).

**Simulator (`:8007`)**: open the full URL that `start.sh` printed. The `#t=…` part is the access token.

- The token is created on first start and saved in `examples/restaurant/var/sim-token.txt` (owner-only). The same token, and so the same URL, is reused on every start.
- To issue a new one, delete that file and restart. The old URL then stops working.
- The `#t=` part never leaves your browser (browsers don't send URL fragments to the server). Still, treat the full URL like a password.
- With `./start.sh --local`, no token is needed. Reach it through an SSH tunnel: `ssh -L 8010:127.0.0.1:8010 -L 8007:127.0.0.1:8007 <host>`, then open `http://127.0.0.1:8007/`.

All plaintext tokens and keys stay in git-ignored folders (`keys/`, `var/`) and are never committed.

## Stack

| Part | What it does | Built with |
|---|---|---|
| [`core/`](core) | Security engine: signatures, tokens, DPoP, nonce and rate checks | Rust (called from Python via PyO3) |
| [`gateway/`](gateway) | The gateway: request pipeline, policies, receipts, usage metering, config | Python 3.12 · FastAPI |
| [`plugins/agentgw-admin/`](plugins/agentgw-admin) | Optional admin console and `/metrics` | Python API + React · TypeScript UI |
| [`examples/restaurant/`](examples/restaurant) | End-to-end demo: fake restaurant API, agent key directories, mock phone-approval server, simulator | Python |
| [`docs/`](docs) | Design contracts and security review reports | — |

The gateway alone delivers every protocol feature. The console loads only when listed under `plugins:` in the config.

## Quick start

Requires Python 3.12 and a Rust toolchain.

```bash
python3.12 -m venv .venv && .venv/bin/pip install maturin
(cd core/agentgw-core-py && VIRTUAL_ENV=$PWD/../../.venv ../../.venv/bin/maturin develop --release)
.venv/bin/pip install -e gateway -e plugins/agentgw-admin

bash examples/restaurant/run_demo.sh            # one scripted walk-through, gateway only
bash examples/restaurant/run_demo.sh --admin    # same, with the console at http://127.0.0.1:9101/admin/
./start.sh                                      # live simulation: console :8010, simulator :8007
```

## Tests

```bash
(cd core && cargo test)
.venv/bin/pytest gateway/tests core/agentgw-core-py/tests --cov=agentgw
(cd plugins/agentgw-admin && ../../.venv/bin/pytest tests --cov=agentgw_admin)
(cd plugins/agentgw-admin/web && pnpm install && pnpm test && pnpm build)   # console UI (build goes to agentgw_admin/static)
```

## Documents

| Document | Contents |
|---|---|
| [Proposal v0.4](https://r2d209git.github.io/AgentGW/agent-connect-interface.html?lang=en) ([한국어](https://r2d209git.github.io/AgentGW/agent-connect-interface.ko.html?lang=ko)) | The specification. Start with ch. 17 (stack & flows), 18 (install), 19 (integration) |
| [`gateway/README.md`](gateway/README.md) | All gateway settings, endpoints, observability, plugin interface |
| [`plugins/agentgw-admin/README.md`](plugins/agentgw-admin/README.md) | Admin console: install, tokens, security |
| [Monitoring guide](docs/monitoring.md) | Connect Prometheus, Grafana and Kibana: metrics, alert rules, dashboards, event and usage shipping |
| [`docs/design/`](docs/design) | Implementation contracts: gateway architecture, admin console |
| [`docs/reviews/`](docs/reviews) | Security review reports and fix verification |

The proposal, the monitoring guide and all READMEs have English and Korean versions; design and review documents under `docs/` are in Korean.

## License

[MIT](LICENSE). The ACI specification text in the proposal and the AgentGW source code are both covered.
