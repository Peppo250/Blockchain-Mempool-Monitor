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
from model import MLPModel  # noqa: E402

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("inference")

MODEL_PATH = os.getenv("MODEL_PATH", str(Path(__file__).resolve().parent / "model.json"))
API_KEY = os.getenv("INFERENCE_API_KEY", "")

_model: Optional[MLPModel] = None


def get_model() -> MLPModel:
    global _model
    if _model is None:
        _model = MLPModel.load(MODEL_PATH)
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


class PredictReq(BaseModel):
    value: IntLike = Field(0, description="wei")
    input: HexStr = Field("", max_length=262_144)
    gas: IntLike = 0
    gasPrice: IntLike = Field(0, description="wei; for EIP-1559 send maxFeePerGas")
    to: Optional[str] = None

    @field_validator("value", "gas", "gasPrice")
    @classmethod
    def _non_negative_int(cls, v):
        try:
            n = _to_int(v)
        except ValueError as e:
            raise ValueError("must be an integer or 0x-hex string") from e
        if n < 0:
            raise ValueError("must be >= 0")
        return n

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
    model_score: float
    rule_score: float
    reasons: list[Reason]
    model_version: str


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
        reasons.insert(0, Reason(rule="ml_model", score=round(model_score, 4), detail="anomalous value/gas/calldata profile"))
    return PredictResp(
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
    return {"status": "ready", "model_version": m.version, "metrics": m.metrics}


@app.post("/predict", response_model=PredictResp, dependencies=[Depends(require_api_key)])
def predict(req: PredictReq) -> PredictResp:
    tx = TxInput(value_wei=req.value, input_hex=req.input, gas=req.gas, gas_price_wei=req.gasPrice, to=req.to)
    return score_tx(tx)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host=os.getenv("HOST", "0.0.0.0"), port=int(os.getenv("PORT", "9000")))
