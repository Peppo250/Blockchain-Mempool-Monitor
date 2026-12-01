"""FastAPI application for the Blockchain Mempool Monitor."""

import asyncio
import itertools
import logging
import random
import secrets
from pathlib import Path
from contextlib import asynccontextmanager
from dataclasses import asdict
from typing import Annotated, Literal, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator
from web3 import Web3

from . import security
from .chain import ChainError, ChainGateway
from .config import LOCAL_CHAIN_IDS, ConfigError, Settings
from .db import Database
from .events import Broadcaster, format_sse
from .monitor import MempoolMonitor
from .scoring import InferenceClient, InferenceError

log = logging.getLogger("api")


# ---------------------------------------------------------------- schemas
def _checksum(v: str) -> str:
    if not Web3.is_address(v):
        raise ValueError("invalid address")
    return Web3.to_checksum_address(v)


class LoginReq(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class ProposalReq(BaseModel):
    action: Literal["ban", "unban"] = "ban"
    address: str
    reason: str = Field("manual", max_length=256)

    @field_validator("address")
    @classmethod
    def _addr(cls, v: str) -> str:
        return _checksum(v)


class ScoreReq(BaseModel):
    value: str = "0"
    input: str = Field("", max_length=262_144)
    gas: int = Field(21000, ge=0, le=30_000_000)
    gasPrice: str = "0"
    to: Optional[str] = None


class SimulateReq(BaseModel):
    type: Literal["high_value", "unlimited_approval", "exploit_like", "benign"] = "high_value"
    count: int = Field(1, ge=1, le=5)


class CreateUserReq(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=security.MIN_PASSWORD_LEN, max_length=72)
    role: Literal["viewer", "operator", "admin"] = "viewer"


# ---------------------------------------------------------------- app factory
def create_app(settings: Optional[Settings] = None, *, chain: Optional[ChainGateway] = None,
               scorer: Optional[InferenceClient] = None, start_monitor: Optional[bool] = None) -> FastAPI:
    s = settings or Settings()
    s.validate()
    logging.basicConfig(level=s.log_level, format="%(asctime)s %(levelname)s %(name)s %(message)s")

    db = Database(s.db_path)
    bus = Broadcaster()
    chain = chain or ChainGateway(s.rpc_url, s.artifacts_path, s.operator_pk, s.gas_price_gwei, s.tx_receipt_timeout)
    scorer = scorer or InferenceClient(s.inference_url, s.inference_api_key, s.inference_timeout)
    monitor = MempoolMonitor(s, chain, scorer, db, bus)
    login_limiter = security.RateLimiter(s.login_max_attempts, s.login_window_seconds)
    run_monitor = s.monitor_enabled if start_monitor is None else start_monitor
    sim_counter = itertools.count()
    demo_limiter = security.RateLimiter(30, 300)
    sim_limiter = security.RateLimiter(s.sim_rate_per_minute, 60)

    _bootstrap_admin(s, db)
    if s.demo_mode and not db.get_user(DEMO_USER):
        # random password nobody knows: the account is only reachable through /auth/demo
        db.create_user(DEMO_USER, security.hash_password(secrets.token_urlsafe(32)), "operator")

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        bus.bind_loop(asyncio.get_running_loop())
        if s.dev_confirm_pks or s.enable_simulation:
            try:
                cid = chain.chain_id
                if cid not in LOCAL_CHAIN_IDS:
                    raise ConfigError(f"dev keys / simulation configured but chain {cid} is not a local dev chain")
            except ConfigError:
                raise
            except Exception as e:  # chain unreachable at boot: dev features are re-checked per request
                log.warning("could not verify chain id at startup: %s", e)
        if run_monitor:
            monitor.start()
        yield
        monitor.stop()
        scorer.close()

    app = FastAPI(title="Blockchain Mempool Monitor", version="1.0.0", lifespan=lifespan,
                  docs_url="/docs" if s.is_dev else None, redoc_url=None)
    app.state.settings, app.state.db, app.state.bus = s, db, bus
    app.state.chain, app.state.monitor = chain, monitor

    app.add_middleware(
        CORSMiddleware, allow_origins=s.cors_origins, allow_credentials=False,
        allow_methods=["GET", "POST"], allow_headers=["Authorization", "Content-Type"],
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        resp = await call_next(request)
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        return resp

    # ------------------------------------------------------------ auth deps
    def current_user(request: Request) -> dict:
        auth = request.headers.get("authorization", "")
        if not auth.lower().startswith("bearer "):
            raise HTTPException(401, "missing bearer token", headers={"WWW-Authenticate": "Bearer"})
        try:
            claims = security.decode_token(s.jwt_secret, auth[7:].strip())
        except Exception:
            raise HTTPException(401, "invalid or expired token", headers={"WWW-Authenticate": "Bearer"})
        row = db.get_user(claims["sub"])
        if not row:  # deleted users lose access immediately
            raise HTTPException(401, "user no longer exists")
        return {"username": row["username"], "role": row["role"]}

    def require(role: str):
        def dep(user: Annotated[dict, Depends(current_user)]) -> dict:
            if not security.has_role(user["role"], role):
                raise HTTPException(403, f"{role} role required")
            return user
        return dep

    Viewer = Annotated[dict, Depends(require("viewer"))]
    Operator = Annotated[dict, Depends(require("operator"))]
    Admin = Annotated[dict, Depends(require("admin"))]

    # ------------------------------------------------------------ health
    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.get("/ready")
    def ready():
        checks = {"chain": chain.is_connected(), "inference": scorer.healthy(),
                  "monitor": monitor.running or not run_monitor}
        ok = all(checks.values())
        if not ok:
            raise HTTPException(503, {"status": "not_ready", "checks": checks})
        return {"status": "ready", "checks": checks}

    # ------------------------------------------------------------ auth
    @app.post("/auth/login")
    def login(req: LoginReq, request: Request):
        key = f"{request.client.host if request.client else '?'}:{req.username.lower()}"
        if not login_limiter.hit(key):
            raise HTTPException(429, "too many login attempts; try again later")
        row = db.get_user(req.username)
        if not security.verify_password(req.password, row["password_hash"] if row else None):
            raise HTTPException(401, "invalid credentials")
        login_limiter.reset(key)
        token, exp = security.create_token(s.jwt_secret, row["username"], row["role"], s.jwt_ttl_minutes)
        return {"token": token, "role": row["role"], "username": row["username"], "expires_at": exp}

    @app.get("/auth/me")
    def me(user: Viewer):
        return user

    @app.get("/auth/options")
    def auth_options():
        return {"demo": s.demo_mode}

    @app.post("/auth/demo")
    def demo_login(request: Request):
        if not s.demo_mode:
            raise HTTPException(404, "not found")
        if not demo_limiter.hit(request.client.host if request.client else "?"):
            raise HTTPException(429, "too many demo sessions; try again later")
        token, exp = security.create_token(s.jwt_secret, DEMO_USER, "operator", min(s.jwt_ttl_minutes, 120))
        return {"token": token, "role": "operator", "username": DEMO_USER, "expires_at": exp, "demo": True}

    # ------------------------------------------------------------ users (admin)
    @app.get("/api/users")
    def list_users(_: Admin):
        return db.list_users()

    @app.post("/api/users", status_code=201)
    def create_user(req: CreateUserReq, _: Admin):
        if db.get_user(req.username):
            raise HTTPException(409, "username taken")
        try:
            uid = db.create_user(req.username, security.hash_password(req.password), req.role)
        except ValueError as e:
            raise HTTPException(422, str(e))
        return {"id": uid, "username": req.username, "role": req.role}

    # ------------------------------------------------------------ data
    @app.get("/api/config")
    def config(_: Viewer):
        try:
            info = chain.info()
        except Exception as e:
            raise HTTPException(503, f"chain unavailable: {e}")
        return {**info, "threshold": s.threshold, "simulationEnabled": _simulation_allowed(), "demo": s.demo_mode,
                "autoProposeBan": s.auto_propose_ban}

    @app.get("/api/alerts")
    def alerts(_: Viewer, limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0), sender: Optional[str] = None):
        return db.list_alerts(limit, offset, sender)

    @app.get("/api/stats")
    def stats(_: Viewer):
        return {**db.stats(), "monitor": {**monitor.stats, "running": monitor.running}, "subscribers": bus.subscriber_count}

    @app.get("/api/proposals")
    def proposals(_: Viewer, limit: int = Query(50, ge=1, le=200)):
        try:
            return [asdict(p) for p in chain.list_proposals(limit)]
        except Exception as e:
            raise HTTPException(503, f"chain unavailable: {e}")

    @app.post("/api/proposals")
    async def create_proposal(req: ProposalReq, user: Operator):
        if not chain.operator:
            raise HTTPException(409, "backend has no operator key (read-only mode)")
        try:
            result = await run_in_threadpool(monitor.submit_proposal, req.action, req.address)
        except ChainError as e:
            raise HTTPException(400, str(e))
        if req.action == "ban" and result.get("status") == "submitted":
            db.insert_alert(tx_hash=f"manual:{random.getrandbits(64):016x}", sender=req.address, score=1.0,
                            reasons=[{"rule": "manual", "score": 1.0, "detail": req.reason}], source="manual",
                            status="proposed", proposal_id=result.get("proposal_id"), created_by=user["username"])
        log.info("user=%s proposal %s %s -> %s", user["username"], req.action, req.address, result)
        return result

    @app.post("/api/score")
    def score(req: ScoreReq, _: Viewer):
        try:
            return scorer.score(value=int(req.value, 0), input=req.input, gas=req.gas, gas_price=int(req.gasPrice, 0), to=req.to)
        except ValueError:
            raise HTTPException(422, "value/gasPrice must be integers")
        except InferenceError as e:
            raise HTTPException(502, f"inference unavailable: {e}")

    # ------------------------------------------------------------ simulation (dev only)
    def _simulation_allowed() -> bool:
        if not (s.enable_simulation and s.sim_pks):
            return False
        try:
            return chain.chain_id in LOCAL_CHAIN_IDS
        except Exception:
            return False

    @app.post("/api/simulate")
    def simulate(req: SimulateReq, user: Operator):
        if user["role"] != "admin" and not s.demo_mode:
            raise HTTPException(403, "admin role required")
        if not sim_limiter.hit("global"):
            raise HTTPException(429, "simulation rate limit reached; wait a minute")
        if not _simulation_allowed():
            raise HTTPException(403, "simulation disabled (requires ENABLE_SIMULATION=true, SIM_PKS and a local chain)")
        victim = Web3.to_checksum_address("0x" + "11" * 20)
        senders = [chain.sender_cached(pk) for pk in s.sim_pks]
        sent = []
        for _ in range(req.count):
            snd = _fresh_attacker() or senders[next(sim_counter) % len(senders)]
            if req.type == "benign":  # control case: an ordinary small payment that should NOT be flagged
                tx = {"to": victim, "value": Web3.to_wei(0.05, "ether"), "data": b"", "gas": 21000,
                      "gasPrice": Web3.to_wei(20, "gwei")}
            elif req.type == "high_value":
                tx = {"to": victim, "value": Web3.to_wei(75, "ether"), "data": b""}
            elif req.type == "unlimited_approval":
                spender = victim[2:].lower().rjust(64, "0")
                tx = {"to": victim, "value": 0, "data": bytes.fromhex("095ea7b3" + spender + "f" * 64)}
            else:
                # exploit profile: heavy calldata, high gas limit, aggressive priority bid
                tx = {"to": victim, "value": Web3.to_wei(2, "ether"), "data": random.randbytes(2048), "gas": 2_000_000,
                      "gasPrice": Web3.to_wei(300, "gwei")}
            sent.append(_send_raw(snd, tx))
        log.warning("user=%s ran simulation %s x%d", user["username"], req.type, req.count)
        return {"sent": sent}

    def _fresh_attacker():
        """On a Hardhat chain, mint a brand-new funded account per simulation so every click shows the
        full catch -> propose -> ban flow instead of 'already banned'. Returns None on other dev chains."""
        try:
            snd = chain.sender_for("0x" + secrets.token_hex(32))
            chain.w3.provider.make_request("hardhat_setBalance", [snd.address, hex(Web3.to_wei(1000, "ether"))])
            return snd
        except Exception:
            return None

    def _send_raw(snd, tx: dict) -> str:
        w3 = chain.w3
        with snd._lock:
            nonce = w3.eth.get_transaction_count(snd.address, "pending")
            full = {"chainId": w3.eth.chain_id, "nonce": nonce, "gas": tx.get("gas", 300_000),
                    "gasPrice": tx.get("gasPrice", w3.eth.gas_price), "to": tx["to"], "value": tx["value"], "data": tx["data"]}
            h = w3.eth.send_raw_transaction(snd.acct.sign_transaction(full).raw_transaction)
        return "0x" + h.hex().removeprefix("0x")

    # ------------------------------------------------------------ SSE
    @app.get("/sse/alerts")
    async def sse(request: Request, _: Viewer):
        q = bus.subscribe()

        async def gen():
            try:
                yield "retry: 3000\n\n"
                for msg in list(bus.history)[-20:]:
                    yield format_sse(msg)
                while not await request.is_disconnected():
                    try:
                        msg = await asyncio.wait_for(q.get(), timeout=15)
                        yield format_sse(msg)
                    except asyncio.TimeoutError:
                        yield ": keep-alive\n\n"
            finally:
                bus.unsubscribe(q)

        return StreamingResponse(gen(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    # ------------------------------------------------------------ built UI (single-container deploys)
    if s.static_dir and Path(s.static_dir, "index.html").is_file():
        app.mount("/", StaticFiles(directory=s.static_dir, html=True), name="ui")

    return app


DEMO_USER = "demo"


def _bootstrap_admin(s: Settings, db: Database) -> None:
    if db.count_users() > 0:
        return
    if not (s.bootstrap_admin_user and s.bootstrap_admin_password):
        log.warning("no users exist; set BOOTSTRAP_ADMIN_USERNAME/BOOTSTRAP_ADMIN_PASSWORD or run "
                    "`python -m app.cli create-user <name> admin`")
        return
    db.create_user(s.bootstrap_admin_user, security.hash_password(s.bootstrap_admin_password), "admin")
    log.info("bootstrap admin %r created", s.bootstrap_admin_user)


def get_app() -> FastAPI:  # uvicorn --factory app.main:get_app
    return create_app()
