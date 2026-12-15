**English** | [한국어](README.ko.md)

# agentgw-admin web (admin console SPA)

Front end of the AgentGW admin console, built with React 19, strict TypeScript, Vite, TanStack Query and React Router.
The build goes to `../src/agentgw_admin/static/`, and the admin plugin serves it at `/admin/`.

## Commands

| Command | What it does |
|---|---|
| `pnpm install` | Install dependencies |
| `pnpm dev` | Dev server. Proxies `/admin/api` and `/metrics` to `AGENTGW_ADMIN_TARGET` (default `http://127.0.0.1:9101`) |
| `pnpm dev:mock` | Runs on an in-memory mock with no backend. Token `viewer` gets the viewer role; any other value gets editor |
| `pnpm test` | Vitest + Testing Library (`pnpm test -- --coverage` for coverage) |
| `pnpm typecheck` | `tsc -b` |
| `pnpm build` | Type-checks, then builds into `../src/agentgw_admin/static/` (the mock is left out of the bundle) |

## Trying it against the real API

```sh
cd examples/restaurant && ./run_demo.sh --admin
# open http://127.0.0.1:9101/admin/; tokens are in examples/restaurant/var/admin-tokens.txt
```

Settings saved in the console are written to `examples/restaurant/gateway.admin.yaml` (a generated copy).

## Layout

- `src/api/`: types (`types.ts`), HTTP client (`client.ts`), server response normalization (`normalize.ts`), mock (`mock.ts`), query hooks
- `src/pages/`: overview, traffic, events, receipts, agents, config (`config/`), history and audit
- `src/lib/`: path helpers, formatting, diff, CSV, JSON Schema resolution, theme, auto refresh

## Security rules

- The token lives only in sessionStorage; no cookies are used (`credentials: 'omit'`).
- Server strings are rendered as text only. `dangerouslySetInnerHTML` is never used.
- The CSP allows only `'self'`, so there are no inline scripts, external fonts or CDNs (fonts are bundled).
- CSV export guards against formula injection (`=`, `+`, `-`, `@`).
