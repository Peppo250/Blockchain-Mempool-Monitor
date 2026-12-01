import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import rules  # noqa: E402
import server  # noqa: E402
from features import FEATURE_NAMES, TxInput, extract  # noqa: E402

ETH = 10**18
EOA = "0x" + "11" * 20
MAX = "f" * 64
ADDR_WORD = "00" * 12 + "22" * 20


@pytest.fixture(scope="module")
def client():
    if not (ROOT / "model.json").exists():
        pytest.skip("model.json missing; run train.py")
    with TestClient(server.app) as c:
        yield c


def test_feature_vector_shape_and_units():
    v = extract(TxInput(value_wei=ETH, input_hex="0xabcd", gas=21000, gas_price_wei=10**9, to=EOA))
    assert len(v) == len(FEATURE_NAMES)
    assert v[0] == pytest.approx(0.6931, abs=1e-3)  # log1p(1 ETH) -- wei are converted, not fed raw
    assert v[4] == 0.0


def test_rules_unlimited_approval():
    tx = TxInput(0, "0x095ea7b3" + ADDR_WORD + MAX, 60000, to=EOA)
    assert "unlimited_approval" in {h.rule for h in rules.evaluate(tx)}
    limited = TxInput(0, "0x095ea7b3" + ADDR_WORD + "0" * 63 + "1", 60000, to=EOA)
    assert "unlimited_approval" not in {h.rule for h in rules.evaluate(limited)}


def test_rules_set_approval_for_all():
    tx = TxInput(0, "0xa22cb465" + ADDR_WORD + "0" * 63 + "1", 60000, to=EOA)
    assert "approval_for_all" in {h.rule for h in rules.evaluate(tx)}


def test_benign_transfer_scores_low(client):
    r = client.post("/predict", json={"value": str(ETH // 20), "input": "0x", "gas": 21000, "gasPrice": str(20 * 10**9), "to": EOA})
    assert r.status_code == 200
    assert r.json()["score"] < 0.5


def test_large_transfer_scores_high(client):
    r = client.post("/predict", json={"value": str(100 * ETH), "input": "0x", "gas": 21000, "gasPrice": str(30 * 10**9), "to": EOA})
    body = r.json()
    assert body["score"] >= 0.8
    assert any(x["rule"] == "high_value" for x in body["reasons"])


def test_hex_and_bigint_values(client):
    r = client.post("/predict", json={"value": hex(10**30), "input": "", "gas": "0x5208", "to": EOA})
    assert r.status_code == 200


@pytest.mark.parametrize("body", [{"value": "-1", "gas": 21000}, {"value": "abc", "gas": 1}, {"input": "0xzz", "gas": 1}])
def test_validation(client, body):
    assert client.post("/predict", json=body).status_code == 422


def test_ready_reports_model(client):
    j = client.get("/ready").json()
    assert j["status"] == "ready" and j["metrics"]["data"] == "synthetic"


def test_api_key(monkeypatch, client):
    monkeypatch.setattr(server, "API_KEY", "k3y")
    assert client.post("/predict", json={"gas": 21000}).status_code == 401
    assert client.post("/predict", json={"gas": 21000}, headers={"X-API-Key": "k3y"}).status_code == 200
