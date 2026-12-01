"""Cheap on-chain context for a pending transaction, matching what the risk model was trained on.

For every pending tx the monitor sends the inference service:
  nonce, base fee, priority fee, whether `to` is a contract, and for approve/permit/transfer-style
  calls whether the decoded spender/recipient is a contract and how many transactions it has sent.
Lookups are cached so a busy mempool costs a handful of RPC calls per new address, not per tx.

The selector table mirrors inference_service/features.py (a test keeps them in sync).
"""
from __future__ import annotations

import threading
import time
from collections import OrderedDict
from typing import Any, Optional

from web3 import Web3

# selector -> index of the address argument that receives rights/assets
TARGET_ARG: dict[str, Optional[int]] = {
    "095ea7b3": 0, "39509351": 0, "a22cb465": 0, "d505accf": 1, "8fcbaf0c": 1, "2b67b570": None,
    "a9059cbb": 0, "23b872dd": 1, "42842e0e": 1, "b88d4fde": 1, "f242432a": 1, "2eb2c2d6": 1,
    "ac9650d8": None, "5ae401dc": None, "3593564c": None,
    "a8174404": None, "55944a42": None, "fb0f3ee1": None, "00000000": None, "b3a34c4c": None, "e7acab24": None,
    "ed98a574": None, "87201b41": None, "3659cfe6": None, "4f1ef286": None,
}


def decode_target(input_hex: str) -> Optional[str]:
    data = (input_hex or "").lower().removeprefix("0x")
    idx = TARGET_ARG.get(data[:8]) if len(data) >= 8 else None
    if idx is None:
        return None
    word = data[8 + 64 * idx: 8 + 64 * (idx + 1)]
    if len(word) != 64 or word[:24] != "0" * 24:
        return None
    return Web3.to_checksum_address("0x" + word[24:])


class _TTLCache:
    def __init__(self, maxsize: int, ttl: float):
        self.maxsize, self.ttl, self._d = maxsize, ttl, OrderedDict()
        self._lock = threading.Lock()

    def get(self, key):
        with self._lock:
            v = self._d.get(key)
            if v and v[1] > time.monotonic():
                self._d.move_to_end(key)
                return v[0]
            return None

    def put(self, key, value):
        with self._lock:
            self._d[key] = (value, time.monotonic() + self.ttl)
            self._d.move_to_end(key)
            while len(self._d) > self.maxsize:
                self._d.popitem(last=False)


class ContextBuilder:
    def __init__(self, w3: Web3):
        self.w3 = w3
        self._code = _TTLCache(50_000, 3600)    # contract-ness rarely changes
        self._nonce = _TTLCache(50_000, 60)
        self._base_fee: tuple[float, Optional[int]] = (0.0, None)
        self._block: tuple[int, dict[str, int]] = (-1, {})
        self._block_lock = threading.Lock()

    def _code_size(self, addr: str) -> Optional[int]:
        v = self._code.get(addr)
        if v is None:
            try:
                v = len(self.w3.eth.get_code(addr))
            except Exception:
                return None
            self._code.put(addr, v)
        return v

    def _nonce_of(self, addr: str) -> Optional[int]:
        v = self._nonce.get(addr)
        if v is None:
            try:
                v = int(self.w3.eth.get_transaction_count(addr))
            except Exception:
                return None
            self._nonce.put(addr, v)
        return v

    def _latest(self) -> tuple[Optional[int], dict[str, int]]:
        """Base fee and per-`to` call counts of the latest block (one full-block fetch per new block)."""
        ts, fee = self._base_fee
        if time.monotonic() - ts > 2:
            with self._block_lock:
                try:
                    num = int(self.w3.eth.block_number)
                    if num != self._block[0]:
                        blk = self.w3.eth.get_block(num, full_transactions=True)
                        counts: dict[str, int] = {}
                        for t in blk.get("transactions", []):
                            to = (t.get("to") or "").lower()
                            counts[to] = counts.get(to, 0) + 1
                        self._block = (num, counts)
                        fee = int(blk.get("baseFeePerGas") or 0) or None
                except Exception:
                    pass
                self._base_fee = (time.monotonic(), fee)
        return self._base_fee[1], self._block[1]

    def base_fee(self) -> Optional[int]:
        return self._latest()[0]

    def build(self, tx: dict[str, Any], input_hex: str) -> dict[str, Any]:
        to = tx.get("to")
        target = decode_target(input_hex)
        base_fee, counts = self._latest()
        to_size = self._code_size(Web3.to_checksum_address(to)) if to else None
        ctx: dict[str, Any] = {
            "from": tx.get("from"),
            "nonce": int(tx["nonce"]) if tx.get("nonce") is not None else None,
            "baseFee": base_fee,
            "maxPriorityFeePerGas": int(tx["maxPriorityFeePerGas"]) if tx.get("maxPriorityFeePerGas") is not None else None,
            "toIsContract": None if to_size is None else to_size > 0,
            "toCodeSize": to_size,
            "toBlockCount": counts.get(to.lower(), 0) if to and counts else None,
        }
        if target:
            t_size = self._code_size(target)
            ctx["targetIsContract"] = None if t_size is None else t_size > 0
            ctx["targetCodeSize"] = t_size
            ctx["targetNonce"] = self._nonce_of(target)
        return ctx
