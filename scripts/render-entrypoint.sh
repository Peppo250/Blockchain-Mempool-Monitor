#!/usr/bin/env bash
# Boots the whole demo inside one container. If any process dies, the container exits and the
# platform restarts it (fresh chain + fresh deploy), which is the intended recovery for a demo.
set -euo pipefail

PORT="${PORT:-10000}"
RPC="http://127.0.0.1:8545"

# Hardhat's PUBLIC test keys (accounts 0, 1, 5, 6). They only work on the private chain started below;
# the backend refuses simulation / dev auto-confirm keys on any non-local chain.
: "${OPERATOR_PK:=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80}"
: "${DEV_AUTO_CONFIRM_PKS:=0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d}"
: "${SIM_PKS:=0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba,0x92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e}"
export OPERATOR_PK DEV_AUTO_CONFIRM_PKS SIM_PKS

echo "[boot] starting hardhat node"
cd /app/chain
NODE_OPTIONS="--max-old-space-size=${HARDHAT_HEAP_MB:-192}" \
HARDHAT_MINING_INTERVAL_MS="${HARDHAT_MINING_INTERVAL_MS:-2000}" \
  node_modules/.bin/hardhat node --hostname 127.0.0.1 --port 8545 > /tmp/hardhat.log 2>&1 &

python - <<'PY'
import json, time, urllib.request
body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []}).encode()
for _ in range(120):
    try:
        urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:8545", body, {"content-type": "application/json"}), timeout=2)
        break
    except Exception:
        time.sleep(0.5)
else:
    raise SystemExit("hardhat node did not start")
PY

node scripts/basefee-keeper.js > /tmp/basefee.log 2>&1 &

echo "[boot] deploying contracts"
ARTIFACTS_OUT_DIR=/app/backend/artifacts node_modules/.bin/hardhat run scripts/deploy_all.js --network localhost

echo "[boot] starting inference service"
cd /app/inference
python -m uvicorn server:app --host 127.0.0.1 --port 9000 --log-level warning &

echo "[boot] starting backend on :$PORT"
cd /app/backend
export RPC_URL="$RPC" INFERENCE_URL="http://127.0.0.1:9000/predict" STATIC_DIR=/app/ui \
       DB_PATH=/app/backend/data/db.sqlite ENABLE_SIMULATION="${ENABLE_SIMULATION:-true}" \
       DEMO_MODE="${DEMO_MODE:-true}" APP_ENV="${APP_ENV:-production}" \
       BOOTSTRAP_ADMIN_USERNAME="${BOOTSTRAP_ADMIN_USERNAME:-admin}" POLL_INTERVAL="${POLL_INTERVAL:-0.5}"
python -m uvicorn app.main:get_app --factory --host 0.0.0.0 --port "$PORT" \
  --proxy-headers --forwarded-allow-ips '*' &

wait -n
echo "[boot] a process exited; stopping container"
exit 1
