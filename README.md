# Blockchain Mempool Monitor

Catch suspicious Ethereum transactions **while they are still pending**, explain why they look dangerous,
record every alert in an on-chain audit trail, and ban the sender only after an **M-of-N multisig** agrees.

**Live demo: https://blockchain.porchezhian.in**. Click *Try the live demo*, launch an attack and
watch it go from the mempool to a ban in about 10 seconds. It runs on a private test chain, so no real
funds are involved. The free instance sleeps when idle, so the first load can take up to a minute.

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/Peppo250/Blockchain-Mempool-Monitor)

---

## Contents

- [How it works](#how-it-works)
- [Quick start](#quick-start)
- [Components](#components)
- [Security model](#security-model)
- [API](#api)
- [Configuration](#configuration)
- [Deployment](#deployment)
- [Limitations](#limitations)
- [Tests](#tests)

## How it works

```mermaid
flowchart LR
    subgraph chain["Ethereum node"]
        MP[("Mempool<br/>pending txs")]
        MS["MultiSigWallet<br/>M-of-N owners"]
        AM["AlertManager<br/>audit log + ban list"]
    end

    subgraph backend["Backend · FastAPI"]
        MON["Mempool monitor"]
        W["Chain writer<br/>single thread, nonce-safe"]
        DB[("SQLite<br/>alerts, users")]
        SSE["SSE broadcaster"]
    end

    INF["Inference service<br/>ML model + rules"]
    UI["Dashboard<br/>React"]
    OWN(["Multisig owners<br/>wallets"])

    MP -- "new pending tx" --> MON
    MON -- "features" --> INF
    INF -- "score + reasons" --> MON
    MON -- "score ≥ threshold" --> DB
    MON --> W
    W -- "recordAlert" --> AM
    W -- "submit + confirm ban" --> MS
    MS -- "execute: ban(sender)" --> AM
    MON & W --> SSE
    SSE -- "live events" --> UI
    DB -- "REST" --> UI
    OWN -- "confirm / execute" --> MS
```

1. **Watch.** The monitor polls the node's pending-transaction filter (falling back to the pending
   block) and picks up each transaction before it is mined.
2. **Score.** Each transaction goes to the inference service, which returns a risk score in 0-1 and
   the reasons behind it.
3. **Record.** If the score is at or above the threshold (default `0.8`), the alert is saved, pushed
   live to the dashboard and appended to the on-chain `AlertManager` log.
4. **Govern.** The backend proposes `ban(sender)` to the multisig and adds its own vote. The ban only
   takes effect once `M` owners have confirmed and someone executes it.

### Detection to ban, step by step

```mermaid
sequenceDiagram
    autonumber
    participant A as Attacker
    participant N as Node (mempool)
    participant M as Monitor
    participant I as Inference
    participant AM as AlertManager
    participant MS as MultiSigWallet
    participant O as Other owner(s)
    participant UI as Dashboard

    A->>N: broadcast transaction
    M->>N: poll pending filter
    N-->>M: tx hash
    M->>I: POST /predict (value, calldata, gas, gas price, to)
    I-->>M: score 0.999, reasons [ml_model, high_value]
    M-->>UI: SSE "alert"
    M->>AM: recordAlert(txHash, sender, reasons, score)
    M-->>UI: SSE "alert_recorded"
    M->>MS: submitTransaction(AlertManager, ban(sender))
    M->>MS: confirmTransaction(id) (the backend's vote, 1 of M)
    M-->>UI: SSE "proposal_submitted", "proposal_confirmed"
    O->>MS: confirmTransaction(id), from the dashboard via wallet
    O->>MS: executeTransaction(id)
    MS->>AM: ban(sender)
    M-->>UI: SSE "proposal_executed" (status: banned)
```

In the public demo, a second test key signs automatically (`DEV_AUTO_CONFIRM_PKS`), so steps 12-14
happen without a human. In production those signatures come from owners' wallets in the dashboard.

### How a score is computed

```mermaid
flowchart TB
    TX["Pending transaction"] --> F["features.py<br/>log value in ETH, log calldata bytes,<br/>log gas, log gas price, is contract creation"]
    TX --> R["rules.py<br/>deterministic checks"]
    F --> ML["MLP 32-16-1<br/>numpy forward pass"]
    ML --> MS1["model score"]
    R --> NOR["noisy-OR of rule weights"]
    NOR --> RS["rule score"]
    MS1 & RS --> MAX{"final score =<br/>max(model, rules)"}
    MAX -- "≥ threshold" --> FLAG["Flag + reasons"]
    MAX -- "< threshold" --> PASS["Allow"]
```

| Rule | Weight | Fires when |
|---|---|---|
| `unlimited_approval` | 0.85 | ERC-20 `approve(spender, 2^256-1)` |
| `approval_for_all` | 0.85 | `setApprovalForAll(operator, true)` |
| `high_value` | 0.70 | value ≥ `RULE_HIGH_VALUE_ETH` (default 50 ETH) |
| `permit_signature` | 0.50 | EIP-2612 `permit(...)` submitted on-chain |
| `gas_price_outlier` | 0.45 | gas price ≥ `RULE_HIGH_GAS_PRICE_GWEI` (default 500) |
| `transfer_from` | 0.40 | `transferFrom` moving third-party tokens |
| `contract_creation` | 0.20 | contract deployment |

Taking the maximum means a confident rule can flag something the model misses. Every flag carries
human-readable reasons, which the dashboard shows when you open an alert.

### Ban proposal lifecycle

```mermaid
stateDiagram-v2
    [*] --> Submitted: submitTransaction (owner)
    Submitted --> Pending: confirmTransaction
    Pending --> Pending: confirm / revoke (count changes)
    Pending --> Ready: confirmations ≥ required
    Ready --> Pending: revokeConfirmation
    Ready --> Executed: executeTransaction
    Executed --> [*]
    note right of Executed
        executed flag is set before the call.
        A reverted call (e.g. "already banned")
        rolls back and can be retried.
        Confirm/revoke after execution is rejected.
    end note
```

## Quick start

### Option A: one container (same image as the live demo)

```bash
docker build -f Dockerfile.render -t mempool-demo .
docker run --rm -p 10000:10000 -e JWT_SECRET=$(openssl rand -hex 32) mempool-demo
# open http://localhost:10000 and click "Try the live demo"
```

### Option B: full Docker Compose stack

```bash
DEMO_ADMIN_PASSWORD='pick-a-long-password' docker compose up --build
# open http://localhost:8080 and sign in as admin with that password
```

### Option C: run each part yourself

Requires Node 22+ and Python 3.12.

```bash
npm install
npm run node                    # terminal 1: Hardhat node with interval mining
npm run deploy:localhost        # writes backend/artifacts/contracts.json

python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r backend/requirements.txt -r inference_service/requirements-train.txt pytest

cd inference_service && python train.py && uvicorn server:app --port 9000      # terminal 2
cd backend && cp .env.example .env   # set OPERATOR_PK, BOOTSTRAP_ADMIN_*, (dev) SIM_PKS
uvicorn app.main:get_app --factory --port 8000                                 # terminal 3
cd frontend && npm install && npm run dev                                      # terminal 4: http://127.0.0.1:5173
```

For local runs, `OPERATOR_PK` is Hardhat account #0 (the deployer). Set Hardhat account #1 as
`DEV_AUTO_CONFIRM_PKS` to make bans execute automatically, or leave it empty and confirm from MetaMask.

> **Why interval mining?** Hardhat mines every transaction instantly by default, so the mempool is
> always empty and there is nothing to catch. `hardhat node` in this repo mines a block every few
> seconds instead (`HARDHAT_MINING_INTERVAL_MS`). The deploy script switches to instant mining while
> deploying, then switches back.

## Components

| Component | Path | Stack | Role |
|---|---|---|---|
| Contracts | `contracts/` | Solidity 0.8.24, Hardhat | `MultiSigWallet` (M-of-N governance), `AlertManager` (audit log + ban list) |
| Inference | `inference_service/` | FastAPI, numpy | Scores transactions. The model is trained with scikit-learn and exported to JSON, so no pickle and no ML framework at runtime |
| Backend | `backend/` | FastAPI, web3.py 7, SQLite (WAL) | Mempool monitor, chain writer, auth, REST + SSE API, optionally serves the UI |
| Dashboard | `frontend/` | Vite, React 18, TypeScript, ethers v6 | Landing page, attack lab with live pipeline tracker, alerts, multisig governance |

<details>
<summary>Repository layout</summary>

```
contracts/            MultiSigWallet.sol, AlertManager.sol
test/                 Hardhat contract tests
scripts/              deploy_all.js, render-entrypoint.sh, healthcheck.js
inference_service/    features.py, rules.py, model.py, server.py, train.py, model.json, tests/
backend/app/          main.py (API), monitor.py, chain.py, scoring.py, security.py, db.py, events.py, config.py, cli.py
backend/tests/        API, auth, monitor and broadcaster tests
frontend/src/         App.tsx, components/, pipeline.ts, api.ts, wallet.ts
Dockerfile.render     single-container demo image
docker-compose.yml    multi-container local stack
render.yaml           Render blueprint (free plan)
```
</details>

## Security model

```mermaid
flowchart LR
    OP["Backend operator key<br/>(hot key)"]
    OWN["Human owners<br/>(cold wallets)"]
    MS["MultiSigWallet"]
    AM["AlertManager"]

    OP -- "recordAlert ✔ (reporter role)" --> AM
    OP -- "submit + 1 confirmation" --> MS
    OWN -- "remaining confirmations + execute" --> MS
    MS -- "ban / unban / setReporter / transferOwnership<br/>(only owner)" --> AM
    OP -. "ban ✘ not allowed" .-> AM
```

- **Separation of powers.** The backend's hot key is a *reporter* on `AlertManager`, so it can append
  alerts but cannot ban. It is also one multisig owner, so its vote counts as only 1 of `M`. A stolen
  backend key can add noise to the log but cannot ban anyone alone.
- **Contracts.** Proposals are checked to exist and not be executed already. `executed` is set before
  the external call. Callee revert reasons are passed through. Bans are idempotent-safe (`already
  banned` / `not banned` reverts).
- **API.** bcrypt passwords (12+ chars), JWTs that expire, role checks on every data route, a login
  rate limiter, CORS allow-list, and security headers. There are no default users: the first admin
  comes from `BOOTSTRAP_ADMIN_*` or `python -m app.cli create-user`.
- **Production guards.** With `APP_ENV=production` the app refuses a missing or short `JWT_SECRET` and
  a wildcard CORS setting, and hides `/docs`. Simulation and dev auto-confirm keys are refused on any
  chain other than a local dev chain (31337/1337).
- **Fail loudly.** If the inference service is down, the monitor reports an error instead of treating
  transactions as safe.

## API

Every route except `/health`, `/ready`, `/auth/login`, `/auth/options` and `/auth/demo` needs a
`Bearer` token. Roles are ordered: `viewer` < `operator` < `admin`.

| Route | Role | Purpose |
|---|---|---|
| `POST /auth/login` | none | username/password → JWT |
| `GET /auth/options`, `POST /auth/demo` | none | demo discovery and one-click demo session (only when `DEMO_MODE=true`) |
| `GET /auth/me` | viewer | current user |
| `GET /api/alerts`, `/api/stats`, `/api/proposals`, `/api/config` | viewer | dashboard data, chain info and ABIs |
| `GET /sse/alerts` | viewer | live event stream (`tx_scored`, `alert`, `alert_recorded`, `proposal_*`, …) |
| `POST /api/score` | viewer | score an arbitrary transaction |
| `POST /api/proposals` | operator | propose `ban` / `unban` for an address |
| `POST /api/simulate` | admin (operator in demo mode) | send a test attack on a local chain; rate-limited |
| `GET/POST /api/users` | admin | user management |
| `GET /health`, `GET /ready` | none | liveness and readiness (checks chain, inference and monitor) |

## Configuration

Full lists with comments are in [`backend/.env.example`](backend/.env.example) and [`.env.example`](.env.example).

| Variable | Default | Notes |
|---|---|---|
| `APP_ENV` | `development` | `production` enforces the secret and CORS rules above |
| `RPC_URL` | `http://127.0.0.1:8545` | node that exposes its mempool |
| `OPERATOR_PK` | none | backend hot key: multisig owner + AlertManager reporter. Without it the backend is read-only |
| `THRESH` | `0.8` | flag threshold |
| `MEMPOOL_SOURCE` | `pending_filter` | or `pending_block` |
| `AUTO_PROPOSE_BAN` / `RECORD_ALERTS_ONCHAIN` / `AUTO_CONFIRM_OWN_PROPOSALS` | `true` | chain actions on each alert |
| `INFERENCE_URL`, `INFERENCE_API_KEY` | local, none | inference endpoint and optional shared key |
| `JWT_SECRET`, `JWT_TTL_MINUTES` | none, `60` | 32+ chars in production |
| `CORS_ORIGINS` | Vite dev origins | comma-separated |
| `DEMO_MODE`, `STATIC_DIR` | `false`, none | public demo login, and serve the built UI from the backend |
| `ENABLE_SIMULATION`, `SIM_PKS`, `DEV_AUTO_CONFIRM_PKS` | off | local dev chains only |

## Deployment

### Public demo: one container on Render's free plan

```mermaid
flowchart LR
    V(["Visitor"]) -- "HTTPS<br/>blockchain.porchezhian.in" --> R
    subgraph R["Render free plan · one container"]
        direction TB
        BE["Backend :$PORT<br/>API + SSE + built UI"]
        IN["Inference :9000"]
        HH["Hardhat node :8545<br/>2 s blocks"]
        BE --> IN
        BE --> HH
    end
```

`scripts/render-entrypoint.sh` starts the chain, deploys the contracts (about 4 s), then starts the
inference service and the backend. If any process exits, the container exits and Render restarts it.

- Boots in about 10 s and uses about 170 MB (measured under a 512 MB cap).
- Free instances sleep after about 15 minutes idle. The next visit starts a fresh chain and an empty
  database, which is the intended behaviour for a demo.
- Render generates `JWT_SECRET` and `BOOTSTRAP_ADMIN_PASSWORD`. Sign in as `admin` with the generated
  password (Dashboard → service → Environment) for full access.
- Each simulation uses a fresh, funded attacker account, so every click shows the full flow.

### Production: real network

```mermaid
flowchart LR
    U(["Operators"]) --> FE["frontend<br/>nginx: static UI + proxy"]
    FE -- "/api /auth /sse" --> BE["backend"]
    BE --> INF["inference"]
    BE -- "RPC + pending txs" --> NODE["Your Ethereum node<br/>or mempool provider"]
    NODE --- C[("MultiSigWallet + AlertManager<br/>on mainnet / testnet")]
    OW(["Multisig owners"]) -- "wallet" --> C
```

1. **Deploy the contracts.** Set `DEPLOYER_PK`, `SEPOLIA_RPC_URL`, `MULTISIG_OWNERS`,
   `MULTISIG_REQUIRED` and `REPORTER_ADDRESS`, then run `npm run deploy:sepolia`. On live networks
   the script only *submits* the `setReporter` proposal; the owners must confirm and execute it.
2. **Run `backend` and `inference_service`** (Dockerfiles included) with `APP_ENV=production`, a
   32+ character `JWT_SECRET`, `CORS_ORIGINS` set to your UI origin, `OPERATOR_PK` from a secret
   manager, and the simulation and dev-key variables unset.
3. **Serve `frontend`.** Its Dockerfile builds an nginx image that proxies `/api`, `/auth` and `/sse`
   to the backend.
4. **Create users** with `python -m app.cli create-user <name> <viewer|operator|admin>`, then remove
   the `BOOTSTRAP_ADMIN_*` variables.

This needs a container host (Render, Fly.io, Railway, a VM). Serverless platforms such as Vercel
can't run the always-on monitor, long-lived SSE streams or the SQLite file.

## Limitations

- **The model is trained on synthetic data.** Its 0.9997 ROC-AUC on held-out synthetic data only shows
  the pipeline works. It says nothing about catching real attacks. Retrain `train.py` on labelled
  historical transactions before relying on the ML score. The rules don't depend on it.
- **A ban is a registry entry.** It doesn't stop a banned address from sending transactions. Contracts
  and dApps have to check `AlertManager.banned(addr)` themselves.
- **Mempool visibility depends on your node.** Many hosted RPCs don't expose pending transactions.
  Use your own node or a mempool-streaming provider.
- **Single replica.** The login rate limiter and SSE broadcaster live in-process. Run one backend
  instance, or move both to Redis before scaling out.
- **Alert status after external execution.** The backend updates an alert to `banned` when it
  executes the proposal itself. If owners execute it directly from their wallets, the proposal shows
  as executed but the alert row stays `proposed`.
- **Bans are processed one at a time.** All chain writes go through one key in order, which keeps
  nonces safe. Several alerts at once therefore queue (about 10 s each on the demo chain).

## Tests

```bash
npx hardhat test                                   # contracts (13)
cd inference_service && python -m pytest -q tests  # inference (11)
cd backend && python -m pytest -q tests            # API, auth, demo mode, monitor, SSE (29)
cd frontend && npm run build                       # strict TypeScript + production build
```

CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs all of the above and builds every
Docker image, including the demo image.

## License

MIT, see [LICENSE](LICENSE).
