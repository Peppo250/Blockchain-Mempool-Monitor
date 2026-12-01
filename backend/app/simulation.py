"""Demo-chain scenarios that replay real phishing patterns (and benign controls) on a local Hardhat node.

Every parameter is the median of that category in the real training data (PTXPhish + mainnet controls,
see inference_service/research/REPORT.md): sender nonce, priority fee, gas limit, value, and the code size
of the contract being called. Hardhat cheat codes (setBalance/setNonce/setCode) create accounts and
contracts with those properties; the contracts' code is a STOP opcode padded to the real size, so calls
succeed and the transaction looks, to the monitor, like its mainnet counterpart.

Refused on anything but a local dev chain (checked by the API before calling run()).
"""
from __future__ import annotations

import logging
import secrets
import threading
from dataclasses import dataclass
from typing import Callable

from eth_account import Account
from web3 import Web3

log = logging.getLogger("simulation")
GWEI = 10**9
ETH = 10**18


@dataclass(frozen=True)
class Scenario:
    key: str
    malicious: bool
    sender_nonce: int
    priority_gwei: float
    gas: int
    value_wei: int
    to_code_size: int | None          # None -> `to` is a fresh EOA
    data: Callable[[str, str], bytes]  # (sender, counterparty) -> calldata


def _word(addr: str) -> str:
    return addr[2:].lower().rjust(64, "0")


def _uint(n: int) -> str:
    return hex(n)[2:].rjust(64, "0")


SCENARIOS: dict[str, Scenario] = {
    # PTXPhish "Approve"/"Permit" drains: the scammer pulls a victim's tokens after a phishing approval
    "approval_drain": Scenario("approval_drain", True, 185, 16.0, 90_000, 0, 7_767,
                               lambda me, victim: bytes.fromhex("23b872dd" + _word(victim) + _word(me) + _uint(2_500 * 10**6))),
    # PTXPhish "Airdrop function"/"Wallet function": the victim sends ETH to a fake claim() contract
    "claim_scam": Scenario("claim_scam", True, 9, 17.8, 60_000, int(0.0117 * ETH), 1_375,
                           lambda me, _: bytes.fromhex("4e71d92d")),
    # PTXPhish "Free buy order": the scammer fills a phishing-signed Seaport order for nothing
    "free_order": Scenario("free_order", True, 1_273, 3.0, 400_000, 0, 24_367,
                           lambda me, victim: bytes.fromhex("a8174404" + "".join(_uint(i) for i in range(64)))),
    # PTXPhish "Zero value transfer": address poisoning (a known weak spot of the model)
    "address_poisoning": Scenario("address_poisoning", True, 24, 0.6, 60_000, 0, 11_075,
                                  lambda me, victim: bytes.fromhex("a9059cbb" + _word(victim) + _uint(0))),
    # benign controls with random-traffic medians
    "normal_payment": Scenario("normal_payment", False, 226, 1.0, 21_000, int(0.05 * ETH), None, lambda me, _: b""),
    "token_transfer": Scenario("token_transfer", False, 226, 1.0, 65_000, 0, 7_767,
                               lambda me, friend: bytes.fromhex("a9059cbb" + _word(friend) + _uint(250 * 10**6))),
}


def _rpc(w3: Web3, method: str, params: list) -> None:
    r = w3.provider.make_request(method, params)
    if isinstance(r, dict) and r.get("error"):
        raise RuntimeError(f"{method}: {r['error']}")


def _contract(w3: Web3, size: int) -> str:
    addr = Web3.to_checksum_address("0x" + secrets.token_hex(20))
    _rpc(w3, "hardhat_setCode", [addr, "0x00" + "5b" * (size - 1)])
    return addr


# Hardhat only allows hardhat_setNonce while the mempool is empty, which on an interval-mined chain is
# rarely true. Accounts with each scenario's realistic nonce are therefore prepared at startup (when the
# mempool is empty) and handed out one per click; setNonce is still tried first for fresh accounts.
_pool: dict[str, list] = {}
_pool_lock = threading.Lock()


def _new_account(w3: Web3, nonce: int):
    acct = Account.from_key("0x" + secrets.token_hex(32))
    _rpc(w3, "hardhat_setBalance", [acct.address, hex(100 * ETH)])
    _rpc(w3, "hardhat_setNonce", [acct.address, hex(nonce)])
    return acct


def prepare(w3: Web3, per_scenario: int = 40) -> int:
    made = 0
    for key, sc in SCENARIOS.items():
        for _ in range(per_scenario):
            try:
                acct = _new_account(w3, sc.sender_nonce)
            except Exception as e:  # mempool busy: stop and rely on what we have
                log.warning("pool preparation stopped early: %s", e)
                return made
            with _pool_lock:
                _pool.setdefault(key, []).append(acct)
            made += 1
    return made


def _account(w3: Web3, key: str, nonce: int):
    try:
        return _new_account(w3, nonce)
    except Exception:
        with _pool_lock:
            if _pool.get(key):
                return _pool[key].pop()
        raise RuntimeError("demo account pool exhausted; restart the demo or wait for an empty mempool")


def run(w3: Web3, key: str) -> dict:
    sc = SCENARIOS[key]
    acct = _account(w3, key, sc.sender_nonce)
    counterparty = Web3.to_checksum_address("0x" + secrets.token_hex(20))  # victim / friend / lookalike
    to = _contract(w3, sc.to_code_size) if sc.to_code_size else counterparty
    base = int(w3.eth.get_block("latest").get("baseFeePerGas") or 20 * GWEI)
    prio = int(sc.priority_gwei * GWEI)
    tx = {
        "type": 2, "chainId": w3.eth.chain_id, "nonce": sc.sender_nonce, "to": to, "value": sc.value_wei,
        "data": sc.data(acct.address, counterparty), "gas": sc.gas,
        "maxPriorityFeePerGas": prio, "maxFeePerGas": 2 * base + prio,
    }
    h = w3.eth.send_raw_transaction(acct.sign_transaction(tx).raw_transaction)
    return {"tx": "0x" + h.hex().removeprefix("0x"), "scenario": key, "malicious": sc.malicious,
            "sender": acct.address, "to": to}
