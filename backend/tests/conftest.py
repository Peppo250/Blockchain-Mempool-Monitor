import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.chain import Proposal  # noqa: E402
from app.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402

MULTI = "0x" + "aa" * 20
ALERT = "0x" + "bb" * 20
OPERATOR = "0x" + "cc" * 20
ATTACKER = "0x" + "dd" * 20


class FakeSender(SimpleNamespace):
    pass


class FakeChain:
    """In-memory stand-in for ChainGateway with the same surface the app uses."""

    def __init__(self):
        from web3 import Web3
        self.multisig_address = Web3.to_checksum_address(MULTI)
        self.alert_address = Web3.to_checksum_address(ALERT)
        self.operator = FakeSender(address=Web3.to_checksum_address(OPERATOR))
        self.chain_id = 31337
        self.banned: set[str] = set()
        self.proposals: list[Proposal] = []
        self.recorded: list[tuple] = []
        self._required = 2

    def is_connected(self): return True
    def owners(self): return [self.operator.address]
    def required(self): return self._required
    def is_banned(self, who): return who in self.banned
    def info(self): return {"chainId": self.chain_id, "multisig": {"address": self.multisig_address}}
    def list_proposals(self, limit=50): return list(reversed(self.proposals))[:limit]

    def pending_proposal_for(self, action, who, scan=200):
        for p in self.proposals:
            if not p.executed and p.action == action and p.target == who:
                return p.id
        return None

    def propose(self, action, who):
        p = Proposal(len(self.proposals), self.alert_address, 0, "0x", False, 0, self._required, action, who, [])
        self.proposals.append(p)
        return f"0x{len(self.proposals):064x}", p.id

    def record_alert(self, tx_hash, who, reason, score, evidence=""):
        self.recorded.append((tx_hash, who, reason, score))
        return "0x" + "01" * 32

    def confirm(self, sender, tx_id):
        p = self.proposals[tx_id]
        p.confirmations += 1
        p.confirmed_by.append(sender.address)
        return "0x" + "02" * 32

    def confirmations(self, tx_id): return self.proposals[tx_id].confirmations

    def execute(self, sender, tx_id):
        p = self.proposals[tx_id]
        p.executed = True
        (self.banned.add if p.action == "ban" else self.banned.discard)(p.target)
        return "0x" + "03" * 32

    def sender_cached(self, pk): return self.operator


class FakeScorer:
    def __init__(self): self.next_score = 0.1; self.suspect = None; self.suspect_role = "sender"
    def score(self, **kw):
        return {"score": self.next_score, "model_score": self.next_score, "rule_score": 0.0,
                "suspect": self.suspect, "suspect_role": self.suspect_role,
                "reasons": [{"rule": "high_value", "score": 0.7, "detail": "test"}], "model_version": "t"}
    def healthy(self): return True
    def close(self): pass


ADMIN_PW = "admin-password-123"


@pytest.fixture
def settings(tmp_path):
    s = Settings()
    s.app_env = "test"
    s.jwt_secret = "x" * 40
    s.db_path = tmp_path / "db.sqlite"
    s.bootstrap_admin_user, s.bootstrap_admin_password = "admin", ADMIN_PW
    s.enable_simulation, s.dev_confirm_pks, s.sim_pks = False, [], []
    s.threshold = 0.8
    s.login_max_attempts = 3
    return s


@pytest.fixture
def chain():
    return FakeChain()


@pytest.fixture
def scorer():
    return FakeScorer()


@pytest.fixture
def app(settings, chain, scorer):
    return create_app(settings, chain=chain, scorer=scorer, start_monitor=False)


@pytest.fixture
def client(app):
    with TestClient(app) as c:
        yield c


def login(client, username="admin", password=ADMIN_PW):
    r = client.post("/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}
