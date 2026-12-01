# Blockchain Mempool Monitor

Catch suspicious Ethereum transactions **while they are still pending**, score them with an ML model plus
explainable rules, record every alert in an on-chain audit trail, and ban the sender only after an
**M-of-N multisig** of humans agrees.

```
 pending tx ──► monitor ──► inference (MLP + rules) ──► score ≥ threshold?
                  │                                          │ yes
                  │                       ┌──────────────────┴───────────────────┐
                  │                       ▼                                      ▼
                  │          AlertManager.recordAlert()          MultiSigWallet.submitTransaction(ban)
                  │          (reporter key, audit trail)         backend votes 1 of M ──► owners confirm
                  ▼                                              in the dashboard with their wallets ──► ban
          SSE live feed ──► React dashboard
```

| Component | Path | Stack |
|---|---|---|
| Smart contracts | `contracts/` | Solidity 0.8.24, Hardhat |
| Inference service | `inference_service/` | FastAPI + numpy (model trained with scikit-learn, exported as JSON) |
| Backend / monitor | `backend/` | FastAPI, web3.py 7, SQLite (WAL), JWT auth, SSE |
| Dashboard | `frontend/` | Vite, React 18, TypeScript, ethers v6 |

## Quick start (Docker, everything local)

```bash
DEMO_ADMIN_PASSWORD='pick-a-long-password' docker compose up --build
```

Open http://localhost:8080 and sign in as `admin` with that password. Use **Simulate attack** to send a
high-value drain, an unlimited `approve()` or an exploit-style call from a test account, and watch it
get scored, recorded on-chain, proposed and banned in the live feed.
The demo stack runs a Hardhat chain with interval mining (blocks every 4 s), so transactions really sit
in the mempool long enough to be caught.

## Quick start (without Docker)

Requires Node 22+, Python 3.12.

```bash
npm install
npm test                                   # 13 contract tests
npm run node                               # terminal 1: local chain with interval mining
npm run deploy:localhost                   # writes backend/artifacts/contracts.json

python -m venv .venv && . .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r backend/requirements.txt -r inference_service/requirements-train.txt pytest

cd inference_service && python train.py && uvicorn server:app --port 9000   # terminal 2
cd backend && cp .env.example .env    # set OPERATOR_PK, BOOTSTRAP_ADMIN_*, (dev) SIM_PKS
uvicorn app.main:get_app --factory --port 8000                              # terminal 3
cd frontend && npm install && npm run dev                                   # terminal 4 -> http://127.0.0.1:5173
```

For local demos, `OPERATOR_PK` is Hardhat account #0 (the deployer). Add Hardhat account #1 as
`DEV_AUTO_CONFIRM_PKS` to make bans execute automatically, or leave it empty and confirm from MetaMask.

## How it works

**Contracts**
- `MultiSigWallet`: M-of-N owners submit, confirm, revoke and execute calls. It guards against acting on
  unknown or already-executed transactions, passes the callee's revert reason through, and sets
  `executed` before the external call.
- `AlertManager`: owned by the multisig. Only the owner can `ban`, `unban`, `setReporter` and
  `transferOwnership`. **Reporters** can only append alerts, so a stolen backend key can add noise to the
  log but cannot ban anyone.

**Scoring.** `features.py` is shared by training and serving so the two can't drift apart (the old code
sent wei to a model trained on ETH). Each score is `max(model, noisy-OR(rules))` and comes back with
reasons such as `high_value`, `unlimited_approval`, `approval_for_all`, `permit_signature` and `gas_price_outlier`.

**Monitor.** Reads pending transactions through `eth_newPendingTransactionFilter`, falling back to the
pending block. It skips its own traffic and the contracts it controls, deduplicates with a bounded LRU,
and runs all chain writes on a single worker thread with local nonce tracking. If the inference service
is down, the monitor records an error instead of quietly treating every transaction as safe.

**API** (all routes except `/health`, `/ready` and `/auth/login` need a bearer token)

| Route | Role |
|---|---|
| `POST /auth/login`, `GET /auth/me` | - |
| `GET /api/alerts`, `/api/stats`, `/api/proposals`, `/api/config`, `GET /sse/alerts`, `POST /api/score` | viewer |
| `POST /api/proposals` (ban / unban) | operator |
| `GET/POST /api/users`, `POST /api/simulate` (local chain only) | admin |

## Deploying to a real network

1. Deploy the contracts: set `DEPLOYER_PK`, `SEPOLIA_RPC_URL`, `MULTISIG_OWNERS`, `MULTISIG_REQUIRED` and
   `REPORTER_ADDRESS` (see `.env.example`), then run `npm run deploy:sepolia`. On live networks the
   script *submits* the `setReporter` proposal, and the owners must confirm and execute it.
2. Run `backend` and `inference_service` (Dockerfiles included) with `APP_ENV=production`, a 32+ character
   `JWT_SECRET`, `CORS_ORIGINS` set to your UI origin, `OPERATOR_PK` from a secret manager, and the
   `ENABLE_SIMULATION`/`DEV_AUTO_CONFIRM_PKS`/`SIM_PKS` keys **unset** (the app refuses them on non-local chains anyway).
3. Serve `frontend` (its Dockerfile builds an nginx image that proxies `/api`, `/auth` and `/sse`).
4. Create users with `python -m app.cli create-user <name> <viewer|operator|admin>` and remove the `BOOTSTRAP_ADMIN_*` vars.

**Hosting note:** this needs a container host (Fly.io, Render, Railway, a VM). Serverless platforms such
as Vercel can't run the always-on monitor thread, long-lived SSE streams or the SQLite file. You could
put the static frontend on Vercel, but the backend still needs a container host.

## Limitations (read before trusting it)

- **The model is trained on synthetic data.** Its 0.9997 ROC-AUC on held-out synthetic data only shows the
  pipeline works. It says nothing about catching real attacks. Retrain `train.py` on labelled historical
  transactions before relying on the ML score. The rules layer is deterministic and does not depend on this.
- **A ban is a registry entry.** Nothing stops a banned address from sending transactions on-chain.
  Contracts and dApps have to check `AlertManager.banned(addr)` themselves.
- **Mempool visibility depends on your node.** Many hosted RPCs don't expose pending transactions.
  Use your own node or a mempool-streaming provider.
- The login rate limiter and the SSE broadcaster are in-process, so run one backend replica (or move both to Redis).
- Alert status is updated when the backend executes a proposal itself. A ban that owners execute
  directly shows as executed under proposals, but the matching alert row stays `proposed`.

## Tests

```bash
npx hardhat test                                   # contracts (13)
cd inference_service && python -m pytest -q tests  # inference (11)
cd backend && python -m pytest -q tests            # API, auth, monitor, SSE broadcaster (26)
cd frontend && npm run build                       # strict TypeScript + production build
```

CI (`.github/workflows/ci.yml`) runs all of the above and builds the Docker images.

## License

MIT
