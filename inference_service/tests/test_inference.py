import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import rules  # noqa: E402
import server  # noqa: E402
from features import CATEGORIES, FEATURE_NAMES, TxInput, decode_target, extract  # noqa: E402
from model import GBDTModel, MLPModel, load_spec  # noqa: E402

ETH = 10**18
GWEI = 10**9
EOA = "0x" + "11" * 20
TOKEN = "0x" + "22" * 20
SPENDER = "33" * 20
MAX = "f" * 64
APPROVE_MAX = "0x095ea7b3" + "00" * 12 + SPENDER + MAX


@pytest.fixture(scope="module")
def client():
    if not (ROOT / "model.json").exists():
        pytest.skip("model.json missing; run research/train_real.py")
    with TestClient(server.app) as c:
        yield c


# ---------------------------------------------------------------- features
def test_feature_vector_shape_and_units():
    v = extract(TxInput(value_wei=ETH, input_hex="0x", gas=21000, gas_price_wei=30 * GWEI, to=EOA,
                        nonce=5, base_fee_wei=20 * GWEI, to_is_contract=False))
    f = dict(zip(FEATURE_NAMES, v))
    assert len(v) == len(FEATURE_NAMES)
    assert f["log_value_eth"] == pytest.approx(0.6931, abs=1e-3)   # wei converted to ETH
    assert f["log_fee_premium"] == pytest.approx(0.4055, abs=1e-3)  # log(30/20): relative, not absolute gwei
    assert f["sel_eth_transfer"] == 1.0 and sum(f[f"sel_{c}"] for c in CATEGORIES) == 1.0


def test_unknown_context_is_neutral_not_false():
    f = dict(zip(FEATURE_NAMES, extract(TxInput(0, APPROVE_MAX, 60000, to=TOKEN))))
    assert f["to_is_contract"] == 0.5 and f["target_is_contract"] == 0.5


def test_approve_decoding():
    tx = TxInput(0, APPROVE_MAX, 60000, to=TOKEN, target_is_contract=False, target_nonce=3)
    f = dict(zip(FEATURE_NAMES, extract(tx)))
    assert tx.category == "approve" and decode_target(APPROVE_MAX) == "0x" + SPENDER
    assert f["unlimited_amount"] == 1.0 and f["target_present"] == 1.0 and f["target_is_contract"] == 0.0


def test_bare_payable_call_flagged_as_feature():
    f = dict(zip(FEATURE_NAMES, extract(TxInput(ETH, "0x4e71d92d", 50000, to=TOKEN))))  # claim()
    assert f["bare_call"] == 1.0 and f["sel_other_call"] == 1.0


# ---------------------------------------------------------------- model formats
def test_gbdt_and_mlp_specs_evaluate():
    n = len(FEATURE_NAMES)
    tree = {"left": [1, -1, -1], "right": [2, -1, -1], "feature": [0, -2, -2], "threshold": [0.5, -2, -2], "value": [0, -1.0, 3.0]}
    g = load_spec({"type": "gbdt", "features": FEATURE_NAMES, "init": 0.0, "learning_rate": 1.0, "trees": [tree]})
    assert isinstance(g, GBDTModel)
    assert g.predict_proba([0.0] * n) == pytest.approx(1 / (1 + 2.718281828 ** 1.0), abs=1e-6)
    assert g.predict_proba([1.0] + [0.0] * (n - 1)) == pytest.approx(1 / (1 + 2.718281828 ** -3.0), abs=1e-6)
    m = load_spec({"type": "mlp", "features": FEATURE_NAMES, "scaler": {"mean": [0] * n, "scale": [1] * n},
                   "weights": [[[0.0]] * n], "biases": [[0.0]]})
    assert isinstance(m, MLPModel) and m.predict_proba([1.0] * n) == pytest.approx(0.5)


def test_model_feature_mismatch_rejected():
    with pytest.raises(ValueError):
        load_spec({"type": "mlp", "features": ["x"], "scaler": {"mean": [0], "scale": [1]}, "weights": [[[1]]], "biases": [[0]]})


def test_shipped_model_matches_features():
    spec = json.loads((ROOT / "model.json").read_text())
    assert spec["features"] == FEATURE_NAMES
    assert "synthetic" not in json.dumps(spec.get("metrics", {})).lower()


# ---------------------------------------------------------------- rules
def test_approval_rules_need_an_eoa_spender():
    to_eoa = TxInput(0, "0xa22cb465" + "00" * 12 + SPENDER + "0" * 63 + "1", 60000, to=TOKEN, target_is_contract=False)
    to_contract = TxInput(0, "0xa22cb465" + "00" * 12 + SPENDER + "0" * 63 + "1", 60000, to=TOKEN, target_is_contract=True)
    assert "unlimited_approval_to_eoa" in {h.rule for h in rules.evaluate(to_eoa)}
    assert not rules.evaluate(to_contract)  # approving a marketplace/router contract is normal


def test_only_low_fpr_rules_can_alert_alone():
    # measured: only the known-malicious list fires on <= 0.1% of random traffic with useful precision
    for weight in (rules.W_THIRD_PARTY_PULL, rules.W_PAYABLE_ARGLESS, rules.W_ZERO_TRANSFER,
                   rules.W_UNLIMITED_TO_EOA, rules.W_HIGH_VALUE, rules.W_PROXY_UPGRADE):
        assert weight < 0.8
    assert rules.W_KNOWN_MALICIOUS >= 0.8


def test_third_party_pull_and_suspect():
    me, victim = "0x" + "aa" * 20, "0x" + "bb" * 20
    drain = TxInput(0, "0x23b872dd" + "00" * 12 + victim[2:] + "00" * 12 + me[2:] + "0" * 63 + "1", 90000,
                    to=TOKEN, sender=me, target_is_contract=False)
    own = TxInput(0, "0x23b872dd" + "00" * 12 + me[2:] + "00" * 12 + victim[2:] + "0" * 63 + "1", 90000, to=TOKEN, sender=me)
    assert drain.third_party_pull is True and own.third_party_pull is False
    assert drain.suspect == ("sender", me)
    claim = TxInput(ETH // 100, "0x4e71d92d", 60000, to=TOKEN, sender=victim, to_is_contract=True)
    assert claim.suspect == ("to", TOKEN)  # victim-signed scam: blame the contract, never the victim


# ---------------------------------------------------------------- API
def test_benign_transfer_scores_low(client):
    r = client.post("/predict", json={"value": str(ETH // 20), "input": "0x", "gas": 21000, "gasPrice": str(30 * GWEI),
                                      "to": EOA, "nonce": 120, "baseFee": str(25 * GWEI), "toIsContract": False})
    assert r.status_code == 200 and r.json()["score"] < 0.5


def test_context_fields_accepted(client):
    r = client.post("/predict", json={"value": "0", "input": APPROVE_MAX, "gas": 60000, "gasPrice": hex(30 * GWEI),
                                      "to": TOKEN, "nonce": "3", "baseFee": 25 * GWEI, "maxPriorityFeePerGas": GWEI,
                                      "toIsContract": True, "targetIsContract": False, "targetNonce": 0})
    body = r.json()
    assert r.status_code == 200 and 0 <= body["score"] <= 1


def test_hex_and_bigint_values(client):
    assert client.post("/predict", json={"value": hex(10**30), "input": "", "gas": "0x5208", "to": EOA}).status_code == 200


@pytest.mark.parametrize("body", [{"value": "-1", "gas": 21000}, {"value": "abc", "gas": 1}, {"input": "0xzz", "gas": 1},
                                  {"gas": 1, "nonce": "-3"}])
def test_validation(client, body):
    assert client.post("/predict", json=body).status_code == 422


def test_ready_reports_model(client):
    j = client.get("/ready").json()
    assert j["status"] == "ready" and j["algorithm"].split("_")[0] in ("gbdt", "mlp", "logreg", "ensemble")


def test_api_key(monkeypatch, client):
    monkeypatch.setattr(server, "API_KEY", "k3y")
    assert client.post("/predict", json={"gas": 21000}).status_code == 401
    assert client.post("/predict", json={"gas": 21000}, headers={"X-API-Key": "k3y"}).status_code == 200
