import asyncio

from app.events import Broadcaster
from app.monitor import LRUSet
from conftest import ALERT, ATTACKER, MULTI, OPERATOR


def _tx(sender=ATTACKER, to="0x" + "11" * 20, h="0x" + "ab" * 32, value=10**20):
    return {"hash": h, "from": sender, "to": to, "value": value, "input": "0x", "gas": 21000, "gasPrice": 10**9}


def _run_worker(monitor):
    monitor._worker.submit(lambda: None).result(timeout=5)  # drain the single chain-writer thread


def test_below_threshold_not_flagged(app, scorer):
    m = app.state.monitor
    scorer.next_score = 0.5
    assert m.process_tx(_tx()) is None
    assert app.state.db.list_alerts() == []


def test_flag_records_and_proposes(app, scorer, chain):
    m = app.state.monitor
    scorer.next_score = 0.95
    alert = m.process_tx(_tx())
    assert alert and alert["status"] == "flagged" and alert["reasons"][0]["rule"] == "high_value"
    _run_worker(m)
    stored = app.state.db.get_alert(alert["id"])
    assert stored["status"] == "proposed" and stored["proposal_id"] == 0
    assert chain.recorded and chain.recorded[0][2] == "high_value"


def test_same_tx_not_reprocessed_and_sender_not_reproposed(app, scorer, chain):
    m = app.state.monitor
    scorer.next_score = 0.95
    m.process_tx(_tx(h="0x" + "01" * 32))
    assert m.process_tx(_tx(h="0x" + "01" * 32)) is None  # duplicate tx
    m.process_tx(_tx(h="0x" + "02" * 32))  # new tx, same sender
    _run_worker(m)
    assert len(chain.proposals) == 1


def test_already_banned_sender(app, scorer, chain):
    from web3 import Web3
    chain.banned.add(Web3.to_checksum_address(ATTACKER))
    scorer.next_score = 0.99
    a = app.state.monitor.process_tx(_tx())
    _run_worker(app.state.monitor)
    assert app.state.db.get_alert(a["id"])["status"] == "already_banned"
    assert chain.proposals == []


def test_own_and_contract_traffic_skipped(app, scorer):
    """Regression: the old monitor scored its own multisig txs and could flag itself in a loop."""
    m = app.state.monitor
    scorer.next_score = 0.99
    assert m.process_tx(_tx(sender=OPERATOR)) is None
    assert m.process_tx(_tx(to=MULTI)) is None
    assert m.process_tx(_tx(to=ALERT)) is None


def test_inference_outage_is_not_all_clear(app, scorer):
    from app.scoring import InferenceError

    def boom(**kw):
        raise InferenceError("down")
    scorer.score = boom
    assert app.state.monitor.process_tx(_tx()) is None
    assert app.state.monitor.stats["errors"] == 1


def test_lru_bounded():
    s = LRUSet(3)
    for k in "abcd":
        assert s.add(k)
    assert len(s) == 3 and s.add("a")  # 'a' was evicted


def test_broadcaster_fanout_and_backpressure():
    async def run():
        bus = Broadcaster()
        bus.bind_loop(asyncio.get_running_loop())
        q = bus.subscribe()
        for i in range(600):
            bus.publish("e", {"i": i})
        await asyncio.sleep(0.05)
        assert q.qsize() == 500  # bounded
        first = q.get_nowait()
        assert first["data"]["i"] == 100  # oldest dropped
        bus.unsubscribe(q)
        assert bus.subscriber_count == 0
    asyncio.run(run())


def test_victim_signed_scam_bans_the_contract_not_the_victim(app, scorer, chain):
    """Fake claim()/airdrop scams are signed by the victim: the ban must target the scam contract."""
    from web3 import Web3
    scam = Web3.to_checksum_address("0x" + "5c" * 20)
    victim = Web3.to_checksum_address(ATTACKER)
    scorer.next_score, scorer.suspect, scorer.suspect_role = 0.97, scam, "to"
    alert = app.state.monitor.process_tx(_tx(sender=victim, to=scam))
    _run_worker(app.state.monitor)
    stored = app.state.db.get_alert(alert["id"])
    assert stored["suspect"] == scam and stored["suspect_role"] == "to" and stored["sender"] == victim
    assert chain.proposals[0].target == scam
    assert chain.recorded[0][1] == scam


def test_review_tier_alerts_without_chain_action(app, scorer, chain, settings):
    """Between the model's review and act thresholds: stored for a human, nothing written on-chain."""
    settings.threshold = None
    orig = scorer.score
    scorer.score = lambda **kw: {**orig(**kw), "thresholds": {"act": 0.99, "review": 0.2}}
    scorer.next_score = 0.6
    a = app.state.monitor.process_tx(_tx(h="0x" + "0a" * 32))
    _run_worker(app.state.monitor)
    assert a["status"] == "review" and chain.proposals == [] and chain.recorded == []
    scorer.next_score = 0.995
    b = app.state.monitor.process_tx(_tx(h="0x" + "0b" * 32))
    _run_worker(app.state.monitor)
    assert b["status"] == "flagged" and len(chain.proposals) == 1
    scorer.next_score = 0.1
    assert app.state.monitor.process_tx(_tx(h="0x" + "0c" * 32)) is None
    assert app.state.monitor.stats["review"] == 1 and app.state.monitor.stats["flagged"] == 1
