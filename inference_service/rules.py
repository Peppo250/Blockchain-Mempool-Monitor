"""Explainable signals that accompany the ML score.

Every rule was measured on the real evaluation set (PTXPhish + same-block mainnet controls, see
research/REPORT.md). A rule may raise an alert on its own (weight >= the model's act threshold) only
if it fires on <= 0.1% of random mainnet traffic. Everything else is a *signal*: it is reported as a
reason so a human can see why a transaction looks odd, but it cannot cross the threshold by itself.

The v1 rules (unlimited approval, approval-for-all, high value, gas outliers) were removed as alert
triggers after measurement: on real traffic they fired on 0 phishing transactions and on thousands of
ordinary DEX approvals and NFT listings.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from features import WEI_PER_ETH, TxInput

DENYLIST_PATH = Path(os.getenv("DENYLIST_PATH", str(Path(__file__).resolve().parent / "data" / "known_malicious.txt")))
HIGH_VALUE_ETH = float(os.getenv("RULE_HIGH_VALUE_ETH", "100"))

# Weights. ALERT-capable rules are >= 0.8; SIGNAL rules stay well below. Measured numbers in REPORT.md.
W_KNOWN_MALICIOUS = 0.999  # reputation: Etherscan exploit/heist/phish-hack label (must exceed the act threshold)
W_THIRD_PARTY_PULL = 0.6   # every phishing drain in the data, but also routine for custodial/bot operators
W_PAYABLE_ARGLESS = 0.5    # claim()/SecurityUpdate() scams, but also WETH deposit()
W_ZERO_TRANSFER = 0.6      # address poisoning
W_UNLIMITED_TO_EOA = 0.5   # victim-side ice phishing (not measurable on PTXPhish, whose labels are drains)
W_HIGH_VALUE = 0.3
W_PROXY_UPGRADE = 0.3


@dataclass(frozen=True)
class RuleHit:
    rule: str
    score: float
    detail: str


@lru_cache(maxsize=1)
def denylist() -> frozenset[str]:
    try:
        lines = DENYLIST_PATH.read_text(encoding="utf-8").splitlines()
    except OSError:
        return frozenset()
    return frozenset(x.strip().lower() for x in lines if x.startswith("0x"))


def evaluate(tx: TxInput) -> list[RuleHit]:
    hits: list[RuleHit] = []
    bad = denylist()
    cat = tx.category
    target = tx.target

    for role, addr in (("sender", tx.sender), ("recipient", tx.to), ("spender/recipient argument", target)):
        if addr and addr.lower() in bad:
            hits.append(RuleHit("known_malicious_address", W_KNOWN_MALICIOUS,
                                f"{role} {addr[:10]}… is labelled malicious (Etherscan exploit/heist/phish-hack, via Forta)"))
            break

    if tx.third_party_pull:
        dest = "an EOA" if tx.target_is_contract is False else "another account"
        hits.append(RuleHit("third_party_pull", W_THIRD_PARTY_PULL,
                            f"moves tokens/NFTs owned by someone else to {dest} (how approval drains are executed)"))

    if tx.value_wei > 0 and tx.calldata_bytes == 4 and tx.to and tx.to_is_contract is not False:
        hits.append(RuleHit("payable_argless_call", W_PAYABLE_ARGLESS,
                            f"sends {tx.value_wei / WEI_PER_ETH:.4g} ETH to an argument-less function (claim/airdrop-style scams)"))

    if tx.zero_amount_transfer:
        hits.append(RuleHit("zero_value_transfer", W_ZERO_TRANSFER,
                            "token transfer of 0 units: the address-poisoning pattern"))

    if cat in ("approve", "set_approval_for_all", "permit") and target and tx.target_is_contract is False:
        data = tx.calldata
        unlimited = (cat == "set_approval_for_all" and data[-1:] == "1") or (
            cat != "set_approval_for_all" and len(data) >= 136 and int(data[72:136] or "0", 16) >= 2**128)
        if unlimited:
            hits.append(RuleHit("unlimited_approval_to_eoa", W_UNLIMITED_TO_EOA,
                                "grants unlimited token/NFT rights to a personal wallet rather than a contract"))

    if tx.value_wei / WEI_PER_ETH >= HIGH_VALUE_ETH:
        hits.append(RuleHit("high_value", W_HIGH_VALUE, f"moves {tx.value_wei / WEI_PER_ETH:,.2f} ETH"))

    if cat == "upgrade":
        hits.append(RuleHit("proxy_upgrade", W_PROXY_UPGRADE, "upgrades a proxy contract's implementation"))

    return hits
