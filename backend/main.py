# backend/main.py
"""
Backend main for Mempool DApp
- FastAPI app with:
  - /auth/login (simple SQLite users + JWT)
  - /api/predict (proxy to inference service)
  - /api/simulate_attack (send simulated malicious txs using ACC0..ACC3 keys)
  - /api/submit_ban_proposal (admin-only) - submit an AlertManager.ban(...) via multisig
  - /sse/alerts - Server Sent Events streaming flagged txs & multisig lifecycle events
Background:
  - mempool monitor polls pending block (fallback) and uses inference service to score txs,
    then triggers multisig proposals and confirmations on flagged txs (local dev).
"""
import os
import json
import time
import sqlite3
import queue
import threading
import requests
import asyncio
from typing import Dict, Any, List, Optional

from dotenv import load_dotenv
load_dotenv()

from fastapi import FastAPI, HTTPException, Depends, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from web3 import Web3, HTTPProvider, WebsocketProvider
from eth_account import Account
from eth_account.signers.local import LocalAccount

# authentication libraries
from passlib.context import CryptContext
from jose import jwt, JWTError

# ---- Configuration from .env ----
RPC_HTTP = os.getenv("RPC_HTTP", "http://127.0.0.1:8545")
RPC_WS = os.getenv("RPC_WS", RPC_HTTP.replace("http", "ws"))
ARTIFACTS_PATH = os.path.join(os.path.dirname(__file__), "artifacts", "contracts.json")
ADMIN_PK = os.getenv("ADMIN_PK")  # private key for admin (multisig owner operator in dev)
INFERENCE_URL = os.getenv("INFERENCE_URL", "http://127.0.0.1:9000/predict")
CHAIN_ID = int(os.getenv("CHAIN_ID", "1337"))
THRESH = float(os.getenv("THRESH", "0.6"))
POLL_INTERVAL = float(os.getenv("POLL_INTERVAL", "0.8"))  # mempool polling interval

# accounts used for test auto-confirm (local dev only)
SIM_OWNER_PKS = [os.getenv("ACC0"), os.getenv("ACC1"), os.getenv("ACC2")]  # used to auto-confirm multisig proposals in dev

DB_PATH = os.path.join(os.path.dirname(__file__), "db.sqlite")
JWT_SECRET = os.getenv("JWT_SECRET", "devsecret")
JWT_ALGO = "HS256"

# ---- Web3 Setup ----
w3_http = Web3(HTTPProvider(RPC_HTTP))
w3_ws = Web3(WebsocketProvider(RPC_WS)) if RPC_WS else None
assert w3_http.is_connected(), f"HTTP RPC not connected at {RPC_HTTP}"

admin: LocalAccount = None
if ADMIN_PK:
    admin = Account.from_key(ADMIN_PK)

# ---- Load artifacts (Hardhat) ----
if not os.path.exists(ARTIFACTS_PATH):
    raise FileNotFoundError(f"Missing artifacts file: {ARTIFACTS_PATH}. Run the deploy script to produce it.")

with open(ARTIFACTS_PATH, "r") as f:
    artifacts = json.load(f)

ALERT_ADDR = Web3.to_checksum_address(artifacts["AlertManager"]["address"])
ALERT_ABI = artifacts["AlertManager"]["abi"]
MULTI_ADDR = Web3.to_checksum_address(artifacts["MultiSigWallet"]["address"])
MULTI_ABI = artifacts["MultiSigWallet"]["abi"]

alert_contract = w3_http.eth.contract(address=ALERT_ADDR, abi=ALERT_ABI)
multi_contract = w3_http.eth.contract(address=MULTI_ADDR, abi=MULTI_ABI)

# ---- DB setup (sqlite) ----
def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password_hash TEXT,
        role TEXT
    )""")
    c.execute("""CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        txhash TEXT,
        who TEXT,
        reason TEXT,
        score REAL,
        ipfs TEXT,
        timestamp INTEGER
    )""")
    conn.commit()
    conn.close()

init_db()

# ---- Auth helpers (very simple) ----
pwd_ctx = CryptContext(schemes=["bcrypt"], deprecated="auto")

def hash_password(pw: str) -> str:
    # bcrypt max input length = 72 bytes
    pw = pw.encode("utf-8")[:72]  # truncate safely
    return pwd_ctx.hash(pw)


def verify_password(pw: str, hashed: str) -> bool:
    pw = pw.encode("utf-8")[:72]
    return pwd_ctx.verify(pw, hashed)

def create_default_users():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    # create three demo users if missing
    def maybe_add(username, pw, role):
        c.execute("SELECT id FROM users WHERE username=?", (username,))
        if not c.fetchone():
            c.execute("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)", (username, hash_password(pw), role))
    maybe_add("admin", "adminpass", "admin")
    maybe_add("operator", "operpass", "operator")
    maybe_add("viewer", "viewerpass", "viewer")
    conn.commit()
    conn.close()

create_default_users()

# JWT helpers
def create_jwt(username: str, role: str) -> str:
    payload = {"sub": username, "role": role, "iat": int(time.time())}
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGO)

def decode_jwt(token: str) -> Dict[str, Any]:
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGO])
    except JWTError as e:
        raise HTTPException(status_code=401, detail="Invalid token")

def get_user_from_db(username: str):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT username, role FROM users WHERE username=?", (username,))
    r = c.fetchone()
    conn.close()
    return r

# FastAPI app
app = FastAPI(title="Mempool DApp Backend (Full)")

# ---- SSE broadcaster ----
listeners: List[queue.Queue] = []

def push_sse(msg: str):
    for q in listeners[:]:
        try:
            q.put(msg, block=False)
        except Exception:
            # if can't push, we'll drop
            pass

# ---- Utility: save alert to sqlite ----
def save_alert(txhash: str, who: str, reason: str, score: float, ipfs: str = ""):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("INSERT INTO alerts (txhash, who, reason, score, ipfs, timestamp) VALUES (?, ?, ?, ?, ?, ?)",
              (txhash, who, reason, float(score), ipfs, int(time.time())))
    conn.commit()
    conn.close()

# ---- Pydantic models ----
class LoginReq(BaseModel):
    username: str
    password: str

class PredictReq(BaseModel):
    value: int
    input: Optional[str] = ""
    gas: int
    to: Optional[str] = None

class SimAttackReq(BaseModel):
    victim: Optional[str] = None
    type: Optional[str] = "high_value"
    count: Optional[int] = 1

# ---- Endpoints ----
@app.post("/auth/login")
def login(req: LoginReq):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT password_hash, role FROM users WHERE username=?", (req.username,))
    r = c.fetchone()
    conn.close()
    if not r:
        raise HTTPException(status_code=401, detail="invalid credentials")
    ph, role = r
    if not verify_password(req.password, ph):
        raise HTTPException(status_code=401, detail="invalid credentials")
    token = create_jwt(req.username, role)
    return {"token": token, "role": role}

def get_current_user(request: Request):
    auth = request.headers.get("authorization")
    if not auth:
        raise HTTPException(status_code=401, detail="missing auth")
    if auth.startswith("Bearer "):
        token = auth.split(" ", 1)[1]
    else:
        token = auth
    payload = decode_jwt(token)
    return payload

# Proxy to inference microservice
@app.post("/api/predict")
def predict(req: PredictReq):
    body = {"value": int(req.value), "input": req.input or "", "gas": int(req.gas), "to": req.to}
    try:
        resp = requests.post(INFERENCE_URL, json=body, timeout=4)
        return resp.json()
    except Exception as e:
        return {"score": 0.0, "error": str(e)}

# Simulation endpoint using local keys (dev only)
@app.post("/api/simulate_attack")
def simulate_attack(req: SimAttackReq):
    # load PKs from environment
    PKS = [os.getenv("ACC0"), os.getenv("ACC1"), os.getenv("ACC2"), os.getenv("ACC3")]
    if not any(PKS):
        raise HTTPException(status_code=400, detail="No ACC* keys in env (set ACC0..ACC3)")
    accounts = [Account.from_key(pk) for pk in PKS if pk]
    victim = req.victim or "0x1111111111111111111111111111111111111111"
    results = []
    if req.type == "high_value":
        for i in range(min(req.count or 1, len(accounts))):
            acct = accounts[i]
            txh = send_tx_from_account(acct, victim, w3_http.to_wei(5, "ether"))
            results.append(txh)
            time.sleep(0.6)
        return {"sent": results}
    elif req.type == "nonce_collision":
        acct = accounts[0]
        # send first tx
        txh1 = send_tx_from_account(acct, victim, w3_http.to_wei(1, "ether"))
        time.sleep(0.4)
        # reuse nonce - craft a replacement with same nonce (may or may not be accepted)
        nonce = w3_http.eth.get_transaction_count(acct.address) - 1
        try:
            txh2 = send_tx_from_account(acct, victim, w3_http.to_wei(10, "ether"), nonce=nonce)
            results = [txh1, txh2]
        except Exception as e:
            results = [{"tx1": txh1, "error": str(e)}]
        return {"result": results}
    else:
        raise HTTPException(status_code=400, detail="unknown type")

# helper: send signed tx from a LocalAccount
def send_tx_from_account(acct: LocalAccount, to: str, value_wei: int, gas: int = 300000, nonce: Optional[int] = None) -> str:
    nonce_local = nonce if nonce is not None else w3_http.eth.get_transaction_count(acct.address)
    tx = {
        "to": Web3.to_checksum_address(to),
        "value": int(value_wei),
        "gas": int(gas),
        "gasPrice": w3_http.to_wei("1", "gwei"),
        "nonce": int(nonce_local),
        "chainId": w3_http.eth.chain_id
    }
    signed = acct.sign_transaction(tx)
    txh = w3_http.eth.send_raw_transaction(signed.rawTransaction)
    return txh.hex()

# Endpoint for admin to manually submit a ban proposal (auth required)
class BanProposalReq(BaseModel):
    who: str
    reason: Optional[str] = "manual"

@app.post("/api/submit_ban_proposal")
def submit_ban(req: BanProposalReq, request: Request):
    # must be admin
    payload = get_current_user(request)
    role = payload.get("role")
    if role != "admin":
        raise HTTPException(status_code=403, detail="admin role required")

    who_addr = Web3.to_checksum_address(req.who)
    # create calldata for AlertManager.ban(who)
    # encode using the alert_contract (robust)
    ban_abi_hex: str = alert_contract.encodeABI(fn_name="ban", args=[who_addr])
    # convert hex -> bytes
    ban_calldata = bytes.fromhex(ban_abi_hex[2:] if ban_abi_hex.startswith("0x") else ban_abi_hex)

    # submit to multisig
    txh_submit, txid = submit_multisig_transaction(admin, ALERT_ADDR, 0, ban_calldata)
    save_alert("manual:" + txh_submit, who_addr, req.reason, 0.0, "")
    push_sse(f"manual_proposal_submitted:{txh_submit}:{txid}:{who_addr}")
    return {"txh_submit": txh_submit, "txId": txid}

# SSE streaming endpoint
@app.get("/sse/alerts")
def sse_stream():
    q = queue.Queue()
    listeners.append(q)

    def event_generator():
        try:
            while True:
                msg = q.get()
                yield f"data: {msg}\n\n"
        except GeneratorExit:
            # cleanup
            try:
                listeners.remove(q)
            except Exception:
                pass

    return StreamingResponse(event_generator(), media_type="text/event-stream")

# ---- Core multisig helper functions ----

def submit_multisig_transaction(submitter_acct: LocalAccount, to: str, value: int, data: bytes, wait_receipt: bool = True):
    """
    Submits a transaction to the MultiSigWallet via submitTransaction(to, value, data)
    then waits for the transaction receipt and parses the SubmitTx event to obtain txId.
    Returns (submit_tx_hash_hex, txId_int)
    """
    assert submitter_acct is not None, "submitter account required"
    # build transaction
    nonce = w3_http.eth.get_transaction_count(submitter_acct.address)
    tx = multi_contract.functions.submitTransaction(Web3.to_checksum_address(to), int(value), data).build_transaction({
        "from": submitter_acct.address,
        "nonce": nonce,
        "gas": 700000,
        "gasPrice": w3_http.to_wei("1", "gwei"),
        "chainId": w3_http.eth.chain_id
    })
    signed = submitter_acct.sign_transaction(tx)
    txh = w3_http.eth.send_raw_transaction(signed.rawTransaction)
    txh_hex = txh.hex()
    push_sse(f"multisig_submitted:{txh_hex}")
    if not wait_receipt:
        return txh_hex, None
    # wait for receipt
    receipt = w3_http.eth.wait_for_transaction_receipt(txh)
    # process SubmitTx event from the receipt
    # web3.py event processing:
    events = multi_contract.events.SubmitTx().process_receipt(receipt)
    txId = None
    if events and len(events) > 0:
        # event args: (txId, to, value, data) per contract event def earlier
        try:
            txId = events[0]["args"]["txId"]
        except Exception:
            # try alternative field names
            txId = events[0]["args"].get("txId") or events[0]["args"].get("0")
    push_sse(f"multisig_event_submit:{txh_hex}:{txId}")
    return txh_hex, txId

def confirm_multisig_transaction(signer_acct: LocalAccount, txId: int):
    """
    Calls confirmTransaction(txId) on multisig from signer_acct.
    Returns tx hash hex.
    """
    nonce = w3_http.eth.get_transaction_count(signer_acct.address)
    tx = multi_contract.functions.confirmTransaction(int(txId)).build_transaction({
        "from": signer_acct.address,
        "nonce": nonce,
        "gas": 250000,
        "gasPrice": w3_http.to_wei("1", "gwei"),
        "chainId": w3_http.eth.chain_id
    })
    signed = signer_acct.sign_transaction(tx)
    txh = w3_http.eth.send_raw_transaction(signed.rawTransaction).hex()
    push_sse(f"multisig_confirmed:{txh}:{signer_acct.address}:{txId}")
    return txh

def execute_multisig_transaction(executor_acct: LocalAccount, txId: int):
    """
    Calls executeTransaction(txId) on multisig.
    Returns transaction hash hex and execution receipt.
    """
    nonce = w3_http.eth.get_transaction_count(executor_acct.address)
    tx = multi_contract.functions.executeTransaction(int(txId)).build_transaction({
        "from": executor_acct.address,
        "nonce": nonce,
        "gas": 800000,
        "gasPrice": w3_http.to_wei("1", "gwei"),
        "chainId": w3_http.eth.chain_id
    })
    signed = executor_acct.sign_transaction(tx)
    txh = w3_http.eth.send_raw_transaction(signed.rawTransaction)
    txh_hex = txh.hex()
    push_sse(f"multisig_executed:{txh_hex}:{executor_acct.address}:{txId}")
    receipt = w3_http.eth.wait_for_transaction_receipt(txh)
    return txh_hex, receipt

# ---- Auto-confirm flow (dev) ----
def auto_confirm_and_execute(submit_txh: str, txId: int, required_confirmations: int = None):
    """
    For local development/testing only:
      - uses SIM_OWNER_PKS keys to call confirmTransaction(txId)
      - attempts executeTransaction(txId) once confirmations >= required
    """
    try:
        # if multisig has public required variable, attempt to get it
        try:
            required_local = multi_contract.functions.required().call()
        except Exception:
            required_local = required_confirmations or 2

        confirmations_done = 0
        # iterate over configured PKs
        for pk in SIM_OWNER_PKS:
            if not pk:
                continue
            acct = Account.from_key(pk)
            try:
                h = confirm_multisig_transaction(acct, txId)
                confirmations_done += 1
                time.sleep(0.4)  # small pause
            except Exception as e:
                push_sse(f"confirm_err:{acct.address}:{str(e)}")
        # try execute if enough
        # re-read confirmations: naive check - assume we have enough if confirmations_done >= required_local
        if confirmations_done >= required_local:
            # use admin (or first owner) to execute
            exec_acc = admin if admin else Account.from_key(SIM_OWNER_PKS[0])
            try:
                ex_h, receipt = execute_multisig_transaction(exec_acc, txId)
                push_sse(f"executed:{ex_h}:{txId}")
                # after execute, the AlertManager.ban should have been called; record on chain if needed
            except Exception as e:
                push_sse(f"execute_err:{str(e)}")
        else:
            push_sse(f"not_enough_confirms:{confirmations_done}/{required_local}:{txId}")
    except Exception as e:
        push_sse(f"auto_confirm_flow_err:{str(e)}")

# ---- Mempool monitor (background) ----
def call_inference_api(tx: Dict[str, Any]) -> Dict[str, Any]:
    body = {"value": int(tx.get("value", 0)), "input": tx.get("input", "") or "", "gas": int(tx.get("gas", 0)), "to": tx.get("to", None)}
    try:
        r = requests.post(INFERENCE_URL, json=body, timeout=4)
        return r.json()
    except Exception as e:
        return {"score": 0.0, "error": str(e)}

def mempool_monitor_loop():
    """
    Poll pending block with full transactions (works on many dev nodes).
    For each tx not seen before:
      - build features -> call inference microservice
      - if score > THRESH: submit ban proposal via multisig
    """
    seen = set()
    push_sse("mempool_monitor_started")
    while True:
        try:
            block = w3_http.eth.get_block("pending", full_transactions=True)
            txs = getattr(block, "transactions", []) or []
            for tx in txs:
                txh = tx.hash.hex()
                if txh in seen:
                    continue
                seen.add(txh)
                # normalize fields
                txdict = {
                    "hash": txh,
                    "value": int(tx.value),
                    "input": (tx.input if hasattr(tx, "input") else getattr(tx, "data", "")) or "",
                    "gas": int(tx.gas),
                    "from": tx["from"],
                    "to": tx.to
                }
                # call inference service
                inf = call_inference_api(txdict)
                score = float(inf.get("score", 0.0))
                push_sse(f"tx_scored:{txh}:{txdict['from']}:{score:.4f}")
                if score > THRESH:
                    push_sse(f"flagged:{txh}:{txdict['from']}:{score:.4f}")
                    save_alert(txh, txdict["from"], "auto-flag", score, "")
                    # encode AlertManager.ban(who)
                    try:
                        who_addr = Web3.to_checksum_address(txdict["from"])
                        ban_abi_hex = alert_contract.encodeABI(fn_name="ban", args=[who_addr])
                        ban_bytes = bytes.fromhex(ban_abi_hex[2:] if ban_abi_hex.startswith("0x") else ban_abi_hex)

                        # submit to multisig
                        submit_txh, txId = submit_multisig_transaction(admin, ALERT_ADDR, 0, ban_bytes)
                        push_sse(f"proposal_submitted:{submit_txh}:{txId}:{txh}")
                        # auto-confirm (local dev only)
                        # run auto_confirm_and_execute in a separate thread so monitor loop doesn't block
                        t = threading.Thread(target=auto_confirm_and_execute, args=(submit_txh, txId), daemon=True)
                        t.start()
                    except Exception as e:
                        push_sse(f"proposal_err:{str(e)}")
            time.sleep(POLL_INTERVAL)
        except Exception as e:
            push_sse(f"mempool_err:{str(e)}")
            time.sleep(1.0)

# startup background thread
def start_background_monitor():
    t = threading.Thread(target=mempool_monitor_loop, daemon=True)
    t.start()

# run on startup
@app.on_event("startup")
def on_startup():
    push_sse("backend_starting")
    start_background_monitor()

# ---- Small admin endpoints to read alerts (demo) ----
@app.get("/api/alerts")
def list_alerts(request: Request):
    # public endpoint for demo
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT id, txhash, who, reason, score, ipfs, timestamp FROM alerts ORDER BY timestamp DESC LIMIT 200")
    rows = c.fetchall()
    conn.close()
    return [{"id": r[0], "txhash": r[1], "who": r[2], "reason": r[3], "score": r[4], "ipfs": r[5], "timestamp": r[6]} for r in rows]

# ---- Main entry only for direct run (uvicorn recommended) ----
if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
