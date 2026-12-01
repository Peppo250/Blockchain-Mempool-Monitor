"""Web3 gateway: contract handles, a nonce-safe transaction sender and multisig helpers."""
from __future__ import annotations

import json
import logging
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from eth_account import Account
from eth_account.signers.local import LocalAccount
from web3 import Web3
from web3.logs import DISCARD

log = logging.getLogger("chain")

SCORE_SCALE = 10_000
PROPOSAL_ACTIONS = ("ban", "unban")


class ChainError(RuntimeError):
    pass


@dataclass
class Proposal:
    id: int
    to: str
    value: int
    data: str
    executed: bool
    confirmations: int
    required: int
    action: Optional[str]
    target: Optional[str]
    confirmed_by: list[str]


class TxSender:
    """Serialises transactions per account and tracks nonces locally, so concurrent workers
    never reuse a nonce (the original code raced the monitor against the auto-confirm thread)."""

    def __init__(self, w3: Web3, acct: LocalAccount, gas_price_gwei: Optional[float], receipt_timeout: int):
        self.w3, self.acct = w3, acct
        self.gas_price_gwei = gas_price_gwei
        self.receipt_timeout = receipt_timeout
        self._lock = threading.Lock()
        self._next_nonce: Optional[int] = None

    @property
    def address(self) -> str:
        return self.acct.address

    def send(self, fn, wait: bool = True) -> tuple[str, Any]:
        with self._lock:
            chain_nonce = self.w3.eth.get_transaction_count(self.acct.address, "pending")
            nonce = max(chain_nonce, self._next_nonce or 0)
            params: dict[str, Any] = {"from": self.acct.address, "nonce": nonce, "chainId": self.w3.eth.chain_id}
            if self.gas_price_gwei is not None:
                params["gasPrice"] = self.w3.to_wei(self.gas_price_gwei, "gwei")
            try:
                gas = fn.estimate_gas({"from": self.acct.address})
            except Exception as e:  # surfaces revert reasons before spending gas
                raise ChainError(f"simulation reverted: {e}") from e
            params["gas"] = int(gas * 1.25) + 10_000
            tx = fn.build_transaction(params)
            signed = self.acct.sign_transaction(tx)
            tx_hash = self.w3.eth.send_raw_transaction(signed.raw_transaction)
            self._next_nonce = nonce + 1
        h = "0x" + tx_hash.hex().removeprefix("0x")
        if not wait:
            return h, None
        receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash, timeout=self.receipt_timeout)
        if receipt["status"] != 1:
            raise ChainError(f"transaction {h} reverted")
        return h, receipt


class ChainGateway:
    def __init__(self, rpc_url: str, artifacts_path: Path, operator_pk: str = "",
                 gas_price_gwei: Optional[float] = None, receipt_timeout: int = 120):
        self.w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 15}))
        self.artifacts_path = Path(artifacts_path)
        if not self.artifacts_path.exists():
            raise ChainError(f"missing {self.artifacts_path}; run `npm run deploy:localhost` (or your network) first")
        self.artifacts = json.loads(self.artifacts_path.read_text(encoding="utf-8"))
        self.alert_address = Web3.to_checksum_address(self.artifacts["AlertManager"]["address"])
        self.multisig_address = Web3.to_checksum_address(self.artifacts["MultiSigWallet"]["address"])
        self.alert = self.w3.eth.contract(address=self.alert_address, abi=self.artifacts["AlertManager"]["abi"])
        self.multisig = self.w3.eth.contract(address=self.multisig_address, abi=self.artifacts["MultiSigWallet"]["abi"])
        self._gas_price_gwei, self._receipt_timeout = gas_price_gwei, receipt_timeout
        self.operator: Optional[TxSender] = self.sender_for(operator_pk) if operator_pk else None
        self._extra_senders: dict[str, TxSender] = {}

    def sender_for(self, pk: str) -> TxSender:
        return TxSender(self.w3, Account.from_key(pk), self._gas_price_gwei, self._receipt_timeout)

    def sender_cached(self, pk: str) -> TxSender:
        addr = Account.from_key(pk).address
        if self.operator and addr == self.operator.address:
            return self.operator
        if addr not in self._extra_senders:
            self._extra_senders[addr] = self.sender_for(pk)
        return self._extra_senders[addr]

    def require_operator(self) -> TxSender:
        if not self.operator:
            raise ChainError("OPERATOR_PK not configured; backend is read-only")
        return self.operator

    # ---- reads ----
    def is_connected(self) -> bool:
        try:
            return self.w3.is_connected()
        except Exception:
            return False

    @property
    def chain_id(self) -> int:
        return int(self.w3.eth.chain_id)

    def owners(self) -> list[str]:
        return list(self.multisig.functions.getOwners().call())

    def required(self) -> int:
        return int(self.multisig.functions.required().call())

    def is_banned(self, who: str) -> bool:
        return bool(self.alert.functions.banned(Web3.to_checksum_address(who)).call())

    def info(self) -> dict:
        op = self.operator.address if self.operator else None
        owners = self.owners()
        return {
            "chainId": self.chain_id,
            "blockNumber": int(self.w3.eth.block_number),
            "multisig": {"address": self.multisig_address, "owners": owners, "required": self.required(),
                         "abi": self.artifacts["MultiSigWallet"]["abi"]},
            "alertManager": {"address": self.alert_address, "abi": self.artifacts["AlertManager"]["abi"],
                             "alertsCount": int(self.alert.functions.alertsCount().call())},
            "operator": {"address": op, "isOwner": op in owners if op else False,
                         "isReporter": bool(self.alert.functions.reporters(op).call()) if op else False},
        }

    def _decode(self, to: str, data: bytes) -> tuple[Optional[str], Optional[str]]:
        if Web3.to_checksum_address(to) != self.alert_address or not data:
            return None, None
        try:
            fn, args = self.alert.decode_function_input(data)
            target = next(iter(args.values()), None) if args else None
            return fn.fn_name, target
        except Exception:
            return None, None

    def list_proposals(self, limit: int = 50, with_signers: bool = True) -> list[Proposal]:
        count = int(self.multisig.functions.getTransactionCount().call())
        owners, required = self.owners(), self.required()
        out = []
        for tx_id in range(count - 1, max(-1, count - 1 - limit), -1):
            to, value, data, executed, n = self.multisig.functions.getTransaction(tx_id).call()
            action, target = self._decode(to, data)
            confirmed_by = ([o for o in owners if self.multisig.functions.confirmations(tx_id, o).call()]
                            if with_signers and not executed else [])
            out.append(Proposal(tx_id, to, int(value), "0x" + bytes(data).hex(), bool(executed), int(n), required,
                                action, target, confirmed_by))
        return out

    def pending_proposal_for(self, action: str, who: str, scan: int = 200) -> Optional[int]:
        who = Web3.to_checksum_address(who)
        for p in self.list_proposals(scan, with_signers=False):
            if not p.executed and p.action == action and p.target and Web3.to_checksum_address(p.target) == who:
                return p.id
        return None

    # ---- writes ----
    def record_alert(self, tx_hash: str, who: str, reason: str, score: float, evidence: str = "") -> str:
        op = self.require_operator()
        tx_hash_bytes = bytes.fromhex(tx_hash.removeprefix("0x").rjust(64, "0")[-64:])
        scaled = max(0, min(SCORE_SCALE, int(round(score * SCORE_SCALE))))
        fn = self.alert.functions.recordAlert(tx_hash_bytes, Web3.to_checksum_address(who), reason[:256], scaled, evidence)
        h, _ = op.send(fn)
        return h

    def propose(self, action: str, who: str) -> tuple[str, int]:
        if action not in PROPOSAL_ACTIONS:
            raise ChainError(f"unsupported action {action}")
        op = self.require_operator()
        calldata = self.alert.encode_abi(action, args=[Web3.to_checksum_address(who)])
        fn = self.multisig.functions.submitTransaction(self.alert_address, 0, calldata)
        h, receipt = op.send(fn)
        events = self.multisig.events.SubmitTx().process_receipt(receipt, errors=DISCARD)
        if not events:
            raise ChainError(f"SubmitTx event missing in {h}")
        return h, int(events[0]["args"]["txId"])

    def confirm(self, sender: TxSender, tx_id: int) -> str:
        h, _ = sender.send(self.multisig.functions.confirmTransaction(int(tx_id)))
        return h

    def execute(self, sender: TxSender, tx_id: int) -> str:
        h, _ = sender.send(self.multisig.functions.executeTransaction(int(tx_id)))
        return h

    def confirmations(self, tx_id: int) -> int:
        return int(self.multisig.functions.getTransaction(int(tx_id)).call()[4])
