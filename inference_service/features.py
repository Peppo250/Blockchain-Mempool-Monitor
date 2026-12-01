"""Feature extraction shared by training and serving, so the two can never drift apart.

v2 features use only what a mempool monitor can know about a *pending* transaction:
the transaction itself, the current base fee, and cheap state lookups (is the callee a contract;
for approve/permit/transfer-style calls, is the decoded spender/recipient a contract and how many
transactions has it sent). Gas is expressed relative to the base fee, never in absolute gwei, so the
model does not learn gas-price eras.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Optional

WEI_PER_ETH = 10**18
WEI_PER_GWEI = 10**9
UNKNOWN = 0.5  # value for a boolean context feature the caller could not look up

# function selector -> (category, index of the address argument that receives rights/assets)
SELECTORS: dict[str, tuple[str, Optional[int]]] = {
    "095ea7b3": ("approve", 0),                # approve(spender, amount)
    "39509351": ("approve", 0),                # increaseAllowance(spender, added)
    "a22cb465": ("set_approval_for_all", 0),   # setApprovalForAll(operator, approved)
    "d505accf": ("permit", 1),                 # permit(owner, spender, value, deadline, v, r, s)
    "8fcbaf0c": ("permit", 1),                 # DAI permit(holder, spender, nonce, expiry, allowed, v, r, s)
    "2b67b570": ("permit", None),              # Permit2 permit(owner, PermitSingle, sig)
    "a9059cbb": ("transfer", 0),               # transfer(to, amount)
    "23b872dd": ("transfer_from", 1),          # transferFrom(from, to, amount) (ERC-20 and ERC-721)
    "42842e0e": ("nft_transfer", 1),           # safeTransferFrom(from, to, id)
    "b88d4fde": ("nft_transfer", 1),           # safeTransferFrom(from, to, id, data)
    "f242432a": ("nft_transfer", 1),           # ERC-1155 safeTransferFrom
    "2eb2c2d6": ("nft_transfer", 1),           # ERC-1155 safeBatchTransferFrom
    "ac9650d8": ("multicall", None),           # multicall(bytes[])
    "5ae401dc": ("multicall", None),           # multicall(deadline, bytes[])
    "3593564c": ("multicall", None),           # Uniswap Universal Router execute
    # NFT marketplace order execution (Seaport); "free buy order" phishing fills signed orders here
    "a8174404": ("marketplace", None),         # matchOrders
    "55944a42": ("marketplace", None),         # matchAdvancedOrders
    "fb0f3ee1": ("marketplace", None),         # fulfillBasicOrder
    "00000000": ("marketplace", None),         # fulfillBasicOrder_efficient_6GL6yc
    "b3a34c4c": ("marketplace", None),         # fulfillOrder
    "e7acab24": ("marketplace", None),         # fulfillAdvancedOrder
    "ed98a574": ("marketplace", None),         # fulfillAvailableOrders
    "87201b41": ("marketplace", None),         # fulfillAvailableAdvancedOrders
    # proxy administration
    "3659cfe6": ("upgrade", None),             # upgradeTo(address)
    "4f1ef286": ("upgrade", None),             # upgradeToAndCall(address, bytes)
}
# selectors whose first argument is the current owner of the assets being moved
PULL_SELECTORS = {"23b872dd", "42842e0e", "b88d4fde", "f242432a", "2eb2c2d6"}
CATEGORIES = ["eth_transfer", "approve", "set_approval_for_all", "permit", "transfer", "transfer_from",
              "nft_transfer", "multicall", "marketplace", "upgrade", "other_call", "creation"]

FEATURE_NAMES = [
    "log_value_eth", "has_value", "log_calldata_bytes", "bare_call", "log_gas_limit",
    "log_fee_premium", "log_priority_gwei", "log_sender_nonce", "to_is_contract",
    *[f"sel_{c}" for c in CATEGORIES],
    "target_present", "target_is_contract", "log_target_nonce", "unlimited_amount",
    "third_party_pull", "zero_amount_transfer",
    "log_to_code_size", "log_target_code_size", "log_to_block_count",
]


def _strip(h: str) -> str:
    h = (h or "").lower()
    return h[2:] if h.startswith("0x") else h


def selector_category(input_hex: str, to: Optional[str]) -> str:
    data = _strip(input_hex)
    if not to:
        return "creation"
    if len(data) < 8:
        return "eth_transfer"
    return SELECTORS.get(data[:8], ("other_call", None))[0]


def decode_target(input_hex: str) -> Optional[str]:
    """Address that receives rights or assets (spender, operator or recipient), if the call has one."""
    data = _strip(input_hex)
    if len(data) < 8:
        return None
    cat_idx = SELECTORS.get(data[:8])
    if not cat_idx or cat_idx[1] is None:
        return None
    start = 8 + 64 * cat_idx[1]
    word = data[start:start + 64]
    if len(word) != 64 or word[:24] != "0" * 24:
        return None
    return "0x" + word[24:]


def _amount_word(data: str, cat: str) -> Optional[int]:
    idx = {"approve": 1, "transfer": 1, "transfer_from": 2, "permit": 2}.get(cat)
    if idx is None:
        return None
    word = data[8 + 64 * idx: 8 + 64 * (idx + 1)]
    return int(word, 16) if len(word) == 64 else None


@dataclass(frozen=True)
class TxInput:
    value_wei: int
    input_hex: str
    gas: int
    gas_price_wei: int = 0                 # maxFeePerGas for EIP-1559, else gasPrice
    to: Optional[str] = None
    nonce: Optional[int] = None            # sender's nonce (in the tx itself)
    base_fee_wei: Optional[int] = None     # current block base fee
    priority_fee_wei: Optional[int] = None  # maxPriorityFeePerGas (EIP-1559 only)
    to_is_contract: Optional[bool] = None
    target_is_contract: Optional[bool] = None
    target_nonce: Optional[int] = None
    sender: Optional[str] = None           # tx.from
    to_code_size: Optional[int] = None     # bytes of code at `to` (0 for an EOA)
    target_code_size: Optional[int] = None  # bytes of code at the decoded spender/recipient
    to_block_count: Optional[int] = None   # other txs calling the same `to` in the latest block (popularity)

    @property
    def third_party_pull(self) -> Optional[bool]:
        """transferFrom-style call moving assets owned by someone other than the sender (None if unknown)."""
        data = self.calldata
        if data[:8] not in PULL_SELECTORS or len(data) < 72:
            return False
        if not self.sender:
            return None
        return "0x" + data[32:72] != self.sender.lower()

    @property
    def suspect(self) -> tuple[str, Optional[str]]:
        """Who is the likely bad actor if this tx is malicious: ("sender"|"to"|"target", address).

        Victim-signed patterns point at the counterparty: ETH sent to an argument-less function of a
        contract (fake claim/airdrop/"security update") -> the contract; a token/NFT approval or permit
        to a personal wallet -> that spender. Everything else (drains, order fills, poisoning transfers)
        is signed by the attacker -> the sender.
        """
        cat = self.category
        if self.value_wei > 0 and self.calldata_bytes == 4 and self.to and self.to_is_contract is not False:
            return "to", self.to
        if cat in ("approve", "set_approval_for_all", "permit") and self.target and self.target_is_contract is not True:
            return "target", self.target
        return "sender", self.sender

    @property
    def zero_amount_transfer(self) -> bool:
        """ERC-20 transfer/transferFrom of 0 tokens: the address-poisoning pattern."""
        cat = self.category
        amount = _amount_word(self.calldata, cat) if cat in ("transfer", "transfer_from") else None
        return amount == 0

    @property
    def calldata(self) -> str:
        return _strip(self.input_hex)

    @property
    def calldata_bytes(self) -> int:
        return len(self.calldata) // 2

    @property
    def selector(self) -> Optional[str]:
        return "0x" + self.calldata[:8] if len(self.calldata) >= 8 else None

    @property
    def category(self) -> str:
        return selector_category(self.input_hex, self.to)

    @property
    def target(self) -> Optional[str]:
        return decode_target(self.input_hex)


def _b(v: Optional[bool]) -> float:
    return UNKNOWN if v is None else float(bool(v))


def extract(tx: TxInput) -> list[float]:
    value_eth = max(tx.value_wei, 0) / WEI_PER_ETH
    base = tx.base_fee_wei or 0
    if base > 0 and tx.gas_price_wei > 0:
        premium = math.log(tx.gas_price_wei / base)
        prio = tx.priority_fee_wei if tx.priority_fee_wei is not None else max(0, tx.gas_price_wei - base)
    else:
        premium, prio = 0.0, tx.priority_fee_wei or 0
    cat = tx.category
    target = tx.target
    amount = _amount_word(tx.calldata, cat)
    unlimited = 1.0 if (amount is not None and amount >= 2**128) or (cat == "set_approval_for_all" and tx.calldata[-1:] == "1") else 0.0
    return [
        math.log1p(value_eth),
        1.0 if tx.value_wei > 0 else 0.0,
        math.log1p(tx.calldata_bytes),
        1.0 if tx.calldata_bytes == 4 else 0.0,
        math.log(max(tx.gas, 1)),
        max(-2.0, min(5.0, premium)),
        math.log1p(max(prio, 0) / WEI_PER_GWEI),
        math.log1p(tx.nonce) if tx.nonce is not None else 0.0,
        0.0 if not tx.to else _b(tx.to_is_contract),
        *[1.0 if cat == c else 0.0 for c in CATEGORIES],
        1.0 if target else 0.0,
        _b(tx.target_is_contract) if target else 0.0,
        math.log1p(tx.target_nonce) if target and tx.target_nonce is not None else 0.0,
        unlimited,
        _b(tx.third_party_pull),
        1.0 if tx.zero_amount_transfer else 0.0,
        math.log1p(tx.to_code_size) if tx.to_code_size is not None else -1.0,
        (math.log1p(tx.target_code_size) if tx.target_code_size is not None else -1.0) if target else 0.0,
        math.log1p(tx.to_block_count) if tx.to_block_count is not None else -1.0,
    ]
