# Blockchain Mempool Monitor

Catch suspicious Ethereum transactions **while they are still pending**, explain why they look dangerous,
record every alert in an on-chain audit trail, and ban the sender only after an **M-of-N multisig** agrees.

**Live demo: https://blockchain.porchezhian.in** (mirror: https://mempool-monitor-demo.onrender.com).
Click *Try the live demo*, launch an attack and watch it go from the mempool to a ban in about 10 seconds.
It runs on a private test chain, so no real funds are involved. The free instance sleeps when idle, so
the first load can take up to a minute.

![Dashboard after all six demo scenarios](docs/screenshots/dashboard.png)

## Results at a glance

The risk model is trained on **real labelled phishing transactions** (PTXPhish, NDSS 2025) plus random
mainnet traffic, and evaluated on scammers it never saw in training:

| | v1 (synthetic data) | **v2 (real data)** |
|---|---|---|
| ROC-AUC on real transactions | 0.41 (worse than chance) | **0.982** (95% CI 0.957 – 0.998) |
| PR-AUC | 0.17 | **0.950** (0.903 – 0.984) |
| Phishing caught, **review tier** (1% false alarms on mainnet traffic) | n/a | **90%** (82 – 96%) |
| Phishing caught, **act tier** (0.1% false alarms) | 4.5% at 7.8% false alarms | **49%** (33 – 71%) |
| Rules that fire on real phishing | 0 of 7 | measured; only low-false-alarm rules may alert alone |

The same six scenarios run on the live demo, replaying the median profile of each real category:

| Demo scenario | Real category | Score | Outcome |
|---|---|---|---|
| Approval drain | PTXPhish *Approve* drains | 0.996 | **Banned** (the scammer) |
| Fake `claim()` airdrop | *Airdrop / Wallet function* | 0.999 | **Banned** (the scam contract, not the victim) |
| Free NFT order fill | *Free buy order* | 0.987 | Needs review |
| Address poisoning | *Zero value transfer* | 0.62 | Needs review |
| Normal payment | random mainnet traffic | 0.001 | Allowed |
| Token transfer | random mainnet traffic | 0.059 | Allowed |

Details, per-category recall and how to reproduce: [Detection model](#detection-model).

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/Peppo250/Blockchain-Mempool-Monitor)

---

## Contents

- [Results at a glance](#results-at-a-glance)
- [Screenshots](#screenshots)
- [How it works](#how-it-works)
- [Detection model](#detection-model)
- [Quick start](#quick-start)
- [Components](#components)
- [Security model](#security-model)
- [API](#api)
- [Configuration](#configuration)
- [Deployment](#deployment)
- [Limitations](#limitations)
- [Tests](#tests)

## Screenshots

| Landing page | Attack lab with the live pipeline tracker |
|---|---|
| ![Landing page](docs/screenshots/landing.png) | ![Attack lab](docs/screenshots/attack-lab.png) |

| Why an alert fired | Mobile, dark mode |
|---|---|
| ![Alert detail: score breakdown, reasons and suspect](docs/screenshots/alert-detail.png) | ![Mobile dark mode](docs/screenshots/mobile-dark.png) |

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
    MON -- "score ≥ review threshold" --> DB
    MON -- "score ≥ act threshold" --> W
    W -- "recordAlert" --> AM
    W -- "submit + confirm ban" --> MS
    MS -- "execute: ban(suspect)" --> AM
    MON & W --> SSE
    SSE -- "live events" --> UI
    DB -- "REST" --> UI
    OWN -- "confirm / execute" --> MS
```

1. **Watch.** The monitor polls the node's pending-transaction filter (falling back to the pending
   block) and picks up each transaction before it is mined.
2. **Score.** The backend adds cheap on-chain context (base fee, whether the callee is a contract and how
   big it is, how busy it is in the latest block, and for approvals/transfers who receives the rights or
   assets). The inference service returns a risk score in 0-1, the reasons, and the **suspect**: the
   likely bad actor, which is not always the signer.
3. **Two tiers.** Thresholds ship with the model and are set from measured false-positive rates on random
   mainnet traffic:
   - **act** (~0.1% false positives): the alert is saved, logged on-chain in `AlertManager`, and a ban is proposed;
   - **review** (~1% false positives): the alert is saved and shown for a human; nothing is written on-chain.
4. **Govern.** The backend proposes `ban(suspect)` to the multisig and adds its own vote. The ban only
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
    M->>N: context: code at `to` and spender, base fee, latest block
    M->>I: POST /predict (tx fields + context)
    I-->>M: score 0.996, reasons [ml_model, third_party_pull], suspect, thresholds
    M-->>UI: SSE "alert" (score ≥ act threshold)
    M->>AM: recordAlert(txHash, suspect, reasons, score)
    M-->>UI: SSE "alert_recorded"
    M->>MS: submitTransaction(AlertManager, ban(suspect))
    M->>MS: confirmTransaction(id) (the backend's vote, 1 of M)
    M-->>UI: SSE "proposal_submitted", "proposal_confirmed"
    O->>MS: confirmTransaction(id), from the dashboard via wallet
    O->>MS: executeTransaction(id)
    MS->>AM: ban(suspect)
    M-->>UI: SSE "proposal_executed" (status: banned)
```

In the public demo, a second test key signs automatically (`DEV_AUTO_CONFIRM_PKS`), so steps 12-14
happen without a human. In production those signatures come from owners' wallets in the dashboard.

### How a score is computed

```mermaid
flowchart TB
    TX["Pending transaction<br/>+ on-chain context"] --> F["features.py · 30 features<br/>call type, third-party pull, zero-amount transfer,<br/>fee premium over base fee, sender nonce,<br/>callee/spender code size and nonce, callee popularity"]
    TX --> R["rules.py<br/>measured signals + known-malicious list"]
    F --> ML["Gradient-boosted trees<br/>600 trees, depth 4 · pure-Python inference"]
    ML --> MS1["model score"]
    R --> NOR["noisy-OR of rule weights"]
    NOR --> RS["rule score"]
    MS1 & RS --> MAX{"final score =<br/>max(model, rules)"}
    MAX -- "≥ act (0.989)" --> ACT["Alert · log on-chain · propose ban"]
    MAX -- "≥ review (0.16)" --> REV["Needs review (human)"]
    MAX -- "below" --> PASS["Allow"]
```

Every rule was **measured** on the evaluation data. A rule may trigger an alert on its own only if it
fires on ≤ 0.1% of random mainnet traffic; the rest are signals that explain a score but cannot cross
the act threshold alone.

| Rule | Weight | Recall on phishing | Fires on random traffic | Role |
|---|---|---|---|---|
| `known_malicious_address` | 0.999 | 1.3%* | 0.01% | can alert alone |
| `third_party_pull` (transferFrom of someone else's assets) | 0.6 | 48% | 0.47% | signal |
| `payable_argless_call` (ETH to `claim()`-style function) | 0.5 | 27% | 0.80% | signal |
| `zero_value_transfer` (address poisoning) | 0.6 | 0% | 0.03% | signal |
| `unlimited_approval_to_eoa` | 0.5 | n/a** | 0.12% | signal |
| `high_value`, `proxy_upgrade` | 0.3 | < 3% | ≤ 0.14% | signal |

\* Partly circular: both the address list and PTXPhish come from Etherscan labels.
\*\* PTXPhish labels the drain transaction, not the victim's approval, so this rule cannot be measured on it.

The v1 rules (unlimited approval 0.85, approval-for-all 0.85, high value 0.7, gas outliers) were removed as
triggers: on real data they fired on **0 phishing transactions** and on thousands of ordinary DEX
approvals and NFT listings.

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

## Detection model

Trained and evaluated on **real Ethereum mainnet transactions**. Full numbers:
[`inference_service/research/REPORT.md`](inference_service/research/REPORT.md) and
[`CONFIDENCE.md`](inference_service/research/CONFIDENCE.md).

**Data** (37,422 transactions, blocks 12.98M to 20.41M, August 2021 to mid 2024)
- 4,998 ground-truth **phishing** transactions in 11 categories from
  [PTXPhish](https://github.com/HypoopyH/PTXPhish) (Chen et al., *Dissecting Payload-based Transaction
  Phishing on Ethereum*, NDSS 2025). These are mostly the *execution* of a scam (the drain after a phishing
  approval, ETH sent to a fake `claim()`, a free NFT order fill, address-poisoning transfers).
- 8,664 benign transactions from PTXPhish (influencer and developer wallets).
- 23,760 **random transactions from the same blocks** as the phishing ones, which is what the monitor sees
  all day. They also cancel out gas-price eras.
- Context for each transaction fetched from archive nodes **at the block before it**, so nothing from the
  future leaks into training.

**Evaluation**: grouped 5-fold cross-validation where test folds only contain scam counterparties the
model never saw in training, plus a time split (train on older blocks, test on newer ones). The model
and both thresholds were chosen by a rule fixed in advance: maximise recall at a 0.1% false-positive rate
on random traffic.

| Metric (unseen scammers) | Estimate | 95% CI |
|---|---|---|
| ROC-AUC | 0.982 | 0.957 – 0.998 |
| PR-AUC | 0.950 | 0.903 – 0.984 |
| **Review tier**: recall at 1% false positives on random traffic | **0.90** | 0.82 – 0.96 |
| **Act tier**: recall at 0.1% false positives on random traffic | **0.49** | 0.33 – 0.71 |
| Act tier, time split (newer blocks) | 0.59 | |

Intervals come from a cluster bootstrap over 18,824 counterparty groups. At mainnet volume
(~1.2M transactions/day), 0.1% and 1% correspond to roughly 1,200 and 12,000 alerts a day if every
transaction were scored, which is why acting automatically is reserved for the strict tier.

**What it replaced.** The v1 model was trained on synthetic data. On this real data it scored
**ROC-AUC 0.41 (worse than chance)**, caught 4.5% of phishing at its 0.8 threshold and flagged 7.8% of
random traffic; with the v1 rules added the false-positive rate reached 14%.

| Phishing category (count) | Act | Review or act |
|---|---|---|
| Wallet function (806) | 0.77 | 1.00 |
| Approve drains (1,247) | 0.64 | 0.99 |
| Permit drains (814) | 0.62 | 0.81 |
| Proxy upgrade (108) | 0.55 | 1.00 |
| SetApprovalForAll drains (508) | 0.50 | 0.95 |
| Airdrop function (788) | 0.25 | 0.94 |
| Free buy order (464) | 0.08 | 0.66 |
| Fake token / zero-value / dust transfers (226) | 0.00 | 0.64 – 0.76 |
| Bulk transfer (37) | 0.00 | 0.00 |

Address poisoning and order-fill scams look almost identical to normal traffic at the single-transaction
level, so they reach the review tier at best. The demo includes them on purpose.

**Reproduce**

```bash
cd inference_service
pip install -r requirements-train.txt pandas openpyxl
python research/build_dataset.py      # ~90k archive RPC calls, cached and resumable (~1 h on free endpoints)
python research/train_real.py         # trains, evaluates, writes model.json + research/REPORT.md
python research/experiments.py && python research/confidence.py   # ensembles + confidence intervals
python research/build_denylist.py     # data/known_malicious.txt from Forta's MIT-licensed labels
```

PTXPhish has no license file, so it is downloaded at build time and never committed (`research/data/` is
git-ignored). The known-malicious list comes from
[Forta labelled-datasets](https://github.com/forta-network/labelled-datasets) (MIT).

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
| Inference | `inference_service/` | FastAPI, numpy | Scores transactions with gradient-boosted trees trained on real phishing data (scikit-learn), exported to JSON: no pickle and no ML framework at runtime |
| Backend | `backend/` | FastAPI, web3.py 7, SQLite (WAL) | Mempool monitor, chain writer, auth, REST + SSE API, optionally serves the UI |
| Dashboard | `frontend/` | Vite, React 18, TypeScript, ethers v6 | Landing page, attack lab with live pipeline tracker, alerts, multisig governance |

<details>
<summary>Repository layout</summary>

```
contracts/            MultiSigWallet.sol, AlertManager.sol
test/                 Hardhat contract tests
scripts/              deploy_all.js, render-entrypoint.sh, healthcheck.js
inference_service/    features.py, rules.py, model.py, server.py, model.json, data/known_malicious.txt, tests/
inference_service/research/   build_dataset.py, train_real.py, experiments.py, confidence.py, REPORT.md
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
| `THRESH` / `REVIEW_THRESH` | from the model | act and review thresholds; leave unset to use the measured ones shipped in `model.json` |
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

- **Detection is strong for drains and fake-claim scams, weak for address poisoning and order fills.**
  See the per-category table. The training data ends mid 2024 and scams evolve: retrain periodically
  (the pipeline is scripted) and watch the act-tier alert rate.
- **Labels describe executions, not approvals.** PTXPhish mostly labels the drain transaction, so the
  model is not trained to catch the victim's original approval. `unlimited_approval_to_eoa` covers that
  heuristically.
- **Next step for the strict tier: account history.** Account age, first interaction between sender and
  recipient, and contract age or verification need an indexer (Etherscan/Blockscout API or your own).
  That is the most promising way to raise recall at 0.1% false positives beyond ~0.5.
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
cd inference_service && python -m pytest -q tests  # features, model formats, rules, API (19)
cd backend && python -m pytest -q tests            # API, auth, demo, monitor tiers, suspects, SSE (34)
cd frontend && npm run build                       # strict TypeScript + production build
```

CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs all of the above and builds every
Docker image, including the demo image.

## License

MIT, see [LICENSE](LICENSE).
