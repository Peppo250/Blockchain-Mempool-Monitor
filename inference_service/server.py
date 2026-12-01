"""Inference microservice: scores a pending transaction for risk.

POST /predict  -> {score, model_score, rule_score, reasons[], model_version}
GET  /health   -> liveness
GET  /ready    -> readiness (model loaded)

score = max(model_score, noisy_or(rule scores)) so a confident rule can flag a tx the model
misses, and every flag carries human-readable reasons.
"""
from __future__ import annotations

import hmac
import logging
import os
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional, Union

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field, field_validator

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rules  # noqa: E402
from features import TxInput, extract  # noqa: E402
from model import load_model  # noqa: E402

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("inference")

MODEL_PATH = os.getenv("MODEL_PATH", str(Path(__file__).resolve().parent / "model.json"))
API_KEY = os.getenv("INFERENCE_API_KEY", "")

_model = None


def get_model():
    global _model
    if _model is None:
        _model = load_model(MODEL_PATH)
        log.info("loaded model %s from %s metrics=%s", _model.version, MODEL_PATH, _model.metrics)
    return _model


def require_api_key(x_api_key: str = Header(default="")) -> None:
    if API_KEY and not hmac.compare_digest(x_api_key, API_KEY):
        raise HTTPException(status_code=401, detail="invalid api key")


HexStr = str
IntLike = Union[int, str]  # big wei values may arrive as decimal or 0x strings


def _to_int(v: IntLike) -> int:
    if isinstance(v, int):
        return v
    s = str(v).strip().lower()
    return int(s, 16) if s.startswith("0x") else int(s or "0")


def _non_negative(v: IntLike) -> int:
    try:
        n = _to_int(v)
    except ValueError as e:
        raise ValueError("must be an integer or 0x-hex string") from e
    if n < 0:
        raise ValueError("must be >= 0")
    return n


class PredictReq(BaseModel):
    value: IntLike = Field(0, description="wei")
    input: HexStr = Field("", max_length=262_144)
    gas: IntLike = 0
    gasPrice: IntLike = Field(0, description="wei; for EIP-1559 send maxFeePerGas")
    to: Optional[str] = None
    # optional context the monitor looks up for a pending tx (improves the model; all may be omitted)
    nonce: Optional[IntLike] = Field(None, description="sender nonce")
    baseFee: Optional[IntLike] = Field(None, description="current block base fee, wei")
    maxPriorityFeePerGas: Optional[IntLike] = None
    toIsContract: Optional[bool] = None
    targetIsContract: Optional[bool] = Field(None, description="is the decoded spender/recipient a contract")
    targetNonce: Optional[IntLike] = Field(None, description="nonce of the decoded spender/recipient")
    sender: Optional[str] = Field(None, alias="from", description="tx sender")
    toCodeSize: Optional[IntLike] = Field(None, description="bytes of code at `to`")
    targetCodeSize: Optional[IntLike] = Field(None, description="bytes of code at the decoded spender/recipient")
    toBlockCount: Optional[IntLike] = Field(None, description="other txs to the same `to` in the latest block")

    model_config = {"populate_by_name": True}

    @field_validator("nonce", "baseFee", "maxPriorityFeePerGas", "targetNonce", "toCodeSize", "targetCodeSize", "toBlockCount")
    @classmethod
    def _opt_int(cls, v):
        return None if v is None else _non_negative(v)

    @field_validator("value", "gas", "gasPrice")
    @classmethod
    def _non_negative_int(cls, v):
        return _non_negative(v)

    @field_validator("input")
    @classmethod
    def _hex(cls, v: str):
        body = v[2:] if v.lower().startswith("0x") else v
        if body and any(c not in "0123456789abcdefABCDEF" for c in body):
            raise ValueError("input must be hex")
        return v


class Reason(BaseModel):
    rule: str
    score: float
    detail: str


class PredictResp(BaseModel):
    score: float
    suspect_role: str = Field(description="sender | to | target: who would be banned if this is malicious")
    suspect: Optional[str] = None
    thresholds: dict[str, float] = Field(description="act: alert + ban proposal; review: human triage")
    model_score: float
    rule_score: float
    reasons: list[Reason]
    model_version: str


def explain(tx: TxInput) -> str:
    """Plain-language summary of the pattern the model reacted to."""
    cat = tx.category.replace("_", " ")
    parts = [f"{cat} transaction" if cat not in ("other call", "eth transfer") else
             ("call with ETH attached" if tx.value_wei and tx.calldata_bytes else "plain ETH transfer" if not tx.calldata_bytes else "contract call")]
    if tx.target:
        kind = {True: "a contract", False: "an externally owned account", None: "an unknown account"}[tx.target_is_contract]
        parts.append(f"granting/sending to {kind}" + (f" with {tx.target_nonce} prior txs" if tx.target_nonce is not None else ""))
    if tx.calldata_bytes == 4 and tx.value_wei:
        parts.append("ETH sent to an argument-less function (claim/airdrop-style)")
    return "matches real phishing patterns: " + "; ".join(parts)


def score_tx(tx: TxInput) -> PredictResp:
    model = get_model()
    model_score = float(model.predict_proba(extract(tx)))
    hits = rules.evaluate(tx)
    miss = 1.0
    for h in hits:
        miss *= 1.0 - h.score
    rule_score = 1.0 - miss
    reasons = [Reason(rule=h.rule, score=h.score, detail=h.detail) for h in hits]
    if model_score >= 0.5:
        reasons.insert(0, Reason(rule="ml_model", score=round(model_score, 4), detail=explain(tx)))
    role, who = tx.suspect
    return PredictResp(
        suspect_role=role,
        suspect=who,
        thresholds={"act": model.act_threshold, "review": model.review_threshold},
        score=round(max(model_score, rule_score), 6),
        model_score=round(model_score, 6),
        rule_score=round(rule_score, 6),
        reasons=reasons,
        model_version=model.version,
    )


@asynccontextmanager
async def lifespan(_app: FastAPI):
    get_model()  # fail fast if the model is missing or malformed
    yield


app = FastAPI(title="Mempool Monitor Inference", version="1.0.0", lifespan=lifespan)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/ready")
def ready():
    m = get_model()
    return {"status": "ready", "model_version": m.version, "algorithm": m.algorithm, "metrics": m.metrics,
            "thresholds": {"act": m.act_threshold, "review": m.review_threshold}}


@app.post("/predict", response_model=PredictResp, dependencies=[Depends(require_api_key)])
def predict(req: PredictReq) -> PredictResp:
    tx = TxInput(value_wei=req.value, input_hex=req.input, gas=req.gas, gas_price_wei=req.gasPrice, to=req.to,
                 nonce=req.nonce, base_fee_wei=req.baseFee, priority_fee_wei=req.maxPriorityFeePerGas,
                 to_is_contract=req.toIsContract, target_is_contract=req.targetIsContract, target_nonce=req.targetNonce,
                 sender=req.sender, to_code_size=req.toCodeSize, target_code_size=req.targetCodeSize,
                 to_block_count=req.toBlockCount)
    return score_tx(tx)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host=os.getenv("HOST", "0.0.0.0"), port=int(os.getenv("PORT", "9000")))
