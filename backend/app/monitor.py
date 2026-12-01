"""Background mempool monitor.

Pipeline per new pending tx:  fetch -> filter (own/ignored/contract traffic) -> score ->
score >= act threshold    -> persist alert -> (worker) record on-chain + propose ban via multisig
score >= review threshold -> persist alert with status "review" for a human; no on-chain action.
Thresholds come from the model (measured false-positive rates) unless THRESH / REVIEW_THRESH override them.

Chain writes run on a single worker thread so the polling loop never blocks on receipts and
the operator key's nonces stay sequential.
"""
from __future__ import annotations

import logging
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Optional

from web3 import Web3

from .chain import ChainError, ChainGateway
from .config import LOCAL_CHAIN_IDS, Settings
from .db import Database
from .events import Broadcaster
from .context import ContextBuilder
from .scoring import InferenceClient, InferenceError

log = logging.getLogger("monitor")


class LRUSet:
    def __init__(self, maxsize: int):
        self.maxsize, self._d = maxsize, OrderedDict()

    def add(self, key: str) -> bool:
        """Returns False if already present."""
        if key in self._d:
            self._d.move_to_end(key)
            return False
        self._d[key] = None
        if len(self._d) > self.maxsize:
            self._d.popitem(last=False)
        return True

    def __len__(self) -> int:
        return len(self._d)


def _hex(v: Any) -> str:
    if v is None:
        return ""
    if isinstance(v, (bytes, bytearray)):
        return "0x" + bytes(v).hex()
    if hasattr(v, "hex"):
        s = v.hex()
        return s if s.startswith("0x") else "0x" + s
    return str(v)


class MempoolMonitor:
    def __init__(self, settings: Settings, chain: ChainGateway, scorer: InferenceClient, db: Database, bus: Broadcaster):
        self.s, self.chain, self.scorer, self.db, self.bus = settings, chain, scorer, db, bus
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._worker = ThreadPoolExecutor(max_workers=1, thread_name_prefix="chain-writer")
        self._seen = LRUSet(settings.seen_cache_size)
        self._in_flight: set[str] = set()  # senders with a ban being proposed right now
        self._filter = None
        self._context = ContextBuilder(chain.w3) if hasattr(chain, "w3") else None
        self.stats = {"scored": 0, "flagged": 0, "review": 0, "errors": 0, "last_poll": 0.0, "started_at": 0.0}

        skip = {chain.multisig_address, chain.alert_address}
        if chain.operator:
            skip.add(chain.operator.address)
        skip.update(Web3.to_checksum_address(a) for a in settings.ignore_addresses)
        self._skip = {a.lower() for a in skip}

    # ---- lifecycle ----
    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self.stats["started_at"] = time.time()
        self._thread = threading.Thread(target=self._run, name="mempool-monitor", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
        self._worker.shutdown(wait=False, cancel_futures=True)

    @property
    def running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    # ---- polling ----
    def _pending_hashes(self) -> list[str]:
        if self.s.mempool_source == "pending_filter":
            try:
                if self._filter is None:
                    self._filter = self.chain.w3.eth.filter("pending")
                return [_hex(h) for h in self._filter.get_new_entries()]
            except Exception as e:  # provider may not support filters, or the filter expired
                log.warning("pending filter failed (%s); falling back to pending block", e)
                self._filter = None
        block = self.chain.w3.eth.get_block("pending", full_transactions=False)
        return [_hex(h) for h in (block.get("transactions") or [])]

    def _run(self) -> None:
        log.info("monitor started (source=%s threshold=%s)", self.s.mempool_source, self.s.threshold or "model")
        self.bus.publish("monitor_started", {"threshold": self.s.threshold or "model"})
        backoff = 1.0
        while not self._stop.is_set():
            try:
                for h in self._pending_hashes():
                    if self._stop.is_set():
                        break
                    if self._seen.add(h):
                        self._process_hash(h)
                self.stats["last_poll"] = time.time()
                backoff = 1.0
                self._stop.wait(self.s.poll_interval)
            except Exception as e:
                self.stats["errors"] += 1
                log.exception("monitor loop error")
                self.bus.publish("monitor_error", {"error": str(e)})
                self._stop.wait(backoff)
                backoff = min(backoff * 2, 30.0)

    def _process_hash(self, tx_hash: str) -> None:
        try:
            tx = self.chain.w3.eth.get_transaction(tx_hash)
        except Exception:
            return  # dropped / already replaced
        self.process_tx(dict(tx))

    def process_tx(self, tx: dict[str, Any]) -> Optional[dict]:
        sender = Web3.to_checksum_address(tx["from"])
        to = Web3.to_checksum_address(tx["to"]) if tx.get("to") else None
        if sender.lower() in self._skip or (to and to.lower() in self._skip):
            return None
        tx_hash = _hex(tx.get("hash"))
        gas_price = int(tx.get("maxFeePerGas") or tx.get("gasPrice") or 0)
        try:
            input_hex = _hex(tx.get("input"))
            context = self._context.build(tx, input_hex) if self._context else None
            res = self.scorer.score(value=int(tx.get("value", 0)), input=input_hex, gas=int(tx.get("gas", 0)),
                                    gas_price=gas_price, to=to, context=context)
        except InferenceError as e:
            self.stats["errors"] += 1
            self.bus.publish("inference_error", {"tx": tx_hash, "error": str(e)})
            return None

        score = float(res.get("score", 0.0))
        self.stats["scored"] += 1
        self.bus.publish("tx_scored", {"tx": tx_hash, "from": sender, "to": to, "value": str(tx.get("value", 0)),
                                       "score": round(score, 4)})
        th = res.get("thresholds") or {}
        act = self.s.threshold if self.s.threshold is not None else float(th.get("act", 0.8))
        review = self.s.review_threshold if self.s.review_threshold is not None else float(th.get("review", act))
        if score < min(act, review):
            return None
        tier = "flagged" if score >= act else "review"
        self.stats["flagged" if tier == "flagged" else "review"] += 1
        suspect = res.get("suspect") or sender
        try:
            suspect = Web3.to_checksum_address(suspect)
        except Exception:
            suspect = sender
        alert_id = self.db.insert_alert(
            tx_hash=tx_hash, sender=sender, suspect=suspect, suspect_role=res.get("suspect_role", "sender"), recipient=to, value_wei=str(tx.get("value", 0)), score=score,
            model_score=res.get("model_score"), rule_score=res.get("rule_score"), reasons=res.get("reasons", []),
            source="monitor", status=tier,
        )
        if alert_id is None:
            return None
        alert = self.db.get_alert(alert_id)
        self.bus.publish("alert", alert)
        if tier == "review":
            return alert  # human triage only: no on-chain record, no ban proposal
        if self.chain.operator and (self.s.record_onchain or self.s.auto_propose_ban):
            self._worker.submit(self._act_on_alert, alert)
        return alert

    # ---- chain actions (worker thread) ----
    def _act_on_alert(self, alert: dict) -> None:
        aid = alert["id"]
        sender = alert.get("suspect") or alert["sender"]  # the likely bad actor, not always the signer
        reason = ",".join(r.get("rule", "") for r in alert.get("reasons", [])) or "ml_model"
        try:
            if self.s.record_onchain:
                h = self.chain.record_alert(alert["tx_hash"], sender, reason, alert["score"])
                self.db.update_alert(aid, onchain_tx=h, status="recorded")
                self.bus.publish("alert_recorded", {"alert_id": aid, "tx": h})
            if self.s.auto_propose_ban:
                self.propose_ban(sender, alert_id=aid)
        except Exception as e:
            log.exception("chain action failed for alert %s", aid)
            self.db.update_alert(aid, status="error", error=str(e)[:500])
            self.bus.publish("alert_error", {"alert_id": aid, "error": str(e)})

    def submit_proposal(self, action: str, who: str, timeout: float = 180) -> dict:
        """Thread-safe entry point for the API: runs on the single chain-writer thread."""
        return self._worker.submit(self.propose_ban, who, None, action).result(timeout=timeout)

    def propose_ban(self, who: str, alert_id: Optional[int] = None, action: str = "ban") -> dict:
        """Submit (or reuse) a multisig proposal. Must run on the chain-writer thread."""
        who = Web3.to_checksum_address(who)
        key = f"{action}:{who}"
        if key in self._in_flight:
            return {"status": "in_flight"}
        self._in_flight.add(key)
        try:
            banned = self.chain.is_banned(who)
            if (action == "ban" and banned) or (action == "unban" and not banned):
                if alert_id:
                    self.db.update_alert(alert_id, status="already_banned" if banned else "not_banned")
                return {"status": "noop", "banned": banned}
            existing = self.chain.pending_proposal_for(action, who)
            if existing is not None:
                if alert_id:
                    self.db.update_alert(alert_id, status="proposed", proposal_id=existing)
                return {"status": "exists", "proposal_id": existing}

            h, tx_id = self.chain.propose(action, who)
            if alert_id:
                self.db.update_alert(alert_id, status="proposed", proposal_id=tx_id)
            self.bus.publish("proposal_submitted", {"proposal_id": tx_id, "action": action, "target": who, "tx": h})
            self._auto_confirm(tx_id, alert_id)
            return {"status": "submitted", "proposal_id": tx_id, "tx": h}
        finally:
            self._in_flight.discard(key)

    def _auto_confirm(self, tx_id: int, alert_id: Optional[int]) -> None:
        signers = []
        if self.s.auto_confirm_own and self.chain.operator:
            signers.append(self.chain.operator)
        # Dev-only extra owner keys (refused on non-local chains, see main.py validation).
        if self.s.dev_confirm_pks and self.chain.chain_id in LOCAL_CHAIN_IDS:
            signers += [self.chain.sender_cached(pk) for pk in self.s.dev_confirm_pks]
        owners = set(self.chain.owners())
        done = set()
        for sender in signers:
            if sender.address not in owners or sender.address in done:
                continue
            try:
                h = self.chain.confirm(sender, tx_id)
                done.add(sender.address)
                self.bus.publish("proposal_confirmed", {"proposal_id": tx_id, "by": sender.address, "tx": h})
            except ChainError as e:
                self.bus.publish("proposal_error", {"proposal_id": tx_id, "error": str(e)})
        if self.chain.confirmations(tx_id) >= self.chain.required() and done:
            executor = self.chain.operator if self.chain.operator and self.chain.operator.address in owners else \
                next(s for s in signers if s.address in done)
            try:
                h = self.chain.execute(executor, tx_id)
                if alert_id:
                    self.db.update_alert(alert_id, status="banned")
                self.bus.publish("proposal_executed", {"proposal_id": tx_id, "tx": h})
            except ChainError as e:
                self.bus.publish("proposal_error", {"proposal_id": tx_id, "error": str(e)})
