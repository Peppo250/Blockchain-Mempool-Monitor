"""Deterministic heuristics that complement the ML score and explain *why* a tx was flagged."""
from __future__ import annotations

import os
from dataclasses import dataclass

from features import WEI_PER_ETH, TxInput

MAX_UINT256_HEX = "f" * 64

SEL_APPROVE = "0x095ea7b3"            # approve(address,uint256)
SEL_SET_APPROVAL_FOR_ALL = "0xa22cb465"  # setApprovalForAll(address,bool)
SEL_TRANSFER_FROM = "0x23b872dd"       # transferFrom(address,address,uint256)
SEL_PERMIT = "0xd505accf"              # permit(...) EIP-2612

HIGH_VALUE_ETH = float(os.getenv("RULE_HIGH_VALUE_ETH", "50"))
HIGH_GAS_PRICE_GWEI = float(os.getenv("RULE_HIGH_GAS_PRICE_GWEI", "500"))


@dataclass(frozen=True)
class RuleHit:
    rule: str
    score: float
    detail: str


def evaluate(tx: TxInput) -> list[RuleHit]:
    hits: list[RuleHit] = []
    data = tx.calldata
    sel = tx.selector
    value_eth = tx.value_wei / WEI_PER_ETH

    if value_eth >= HIGH_VALUE_ETH:
        hits.append(RuleHit("high_value", 0.7, f"transfers {value_eth:.2f} ETH (>= {HIGH_VALUE_ETH})"))

    if sel == SEL_APPROVE and len(data) >= 8 + 128 and data[8 + 64 : 8 + 128] == MAX_UINT256_HEX:
        hits.append(RuleHit("unlimited_approval", 0.85, "ERC-20 approve() for unlimited amount"))

    if sel == SEL_SET_APPROVAL_FOR_ALL and len(data) >= 8 + 128 and int(data[8 + 64 : 8 + 128] or "0", 16) == 1:
        hits.append(RuleHit("approval_for_all", 0.85, "setApprovalForAll(operator, true) grants control of all NFTs"))

    if sel == SEL_PERMIT:
        hits.append(RuleHit("permit_signature", 0.5, "EIP-2612 permit submitted on-chain (common in drainer flows)"))

    if sel == SEL_TRANSFER_FROM and value_eth == 0:
        hits.append(RuleHit("transfer_from", 0.4, "transferFrom() moving third-party tokens"))

    if tx.gas_price_wei / 1e9 >= HIGH_GAS_PRICE_GWEI:
        hits.append(RuleHit("gas_price_outlier", 0.45, "extreme gas price (front-running / priority race)"))

    if not tx.to and tx.calldata_bytes > 0:
        hits.append(RuleHit("contract_creation", 0.2, "contract deployment"))

    return hits
