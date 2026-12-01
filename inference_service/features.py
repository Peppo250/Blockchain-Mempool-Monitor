"""Feature extraction shared by training and serving, so the two can never drift apart."""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Optional

WEI_PER_ETH = 10**18
WEI_PER_GWEI = 10**9

FEATURE_NAMES = [
    "log_value_eth",
    "log_calldata_bytes",
    "log_gas",
    "log_gas_price_gwei",
    "is_contract_creation",
]


@dataclass(frozen=True)
class TxInput:
    value_wei: int
    input_hex: str
    gas: int
    gas_price_wei: int = 0
    to: Optional[str] = None

    @property
    def calldata(self) -> str:
        h = (self.input_hex or "").lower()
        return h[2:] if h.startswith("0x") else h

    @property
    def calldata_bytes(self) -> int:
        return len(self.calldata) // 2

    @property
    def selector(self) -> Optional[str]:
        return "0x" + self.calldata[:8] if len(self.calldata) >= 8 else None


def extract(tx: TxInput) -> list[float]:
    """Return the model's feature vector. All features are log-scaled so raw gas
    (10^4..10^7) does not swamp value (10^-6..10^3 ETH) during training."""
    value_eth = max(tx.value_wei, 0) / WEI_PER_ETH
    gas_price_gwei = max(tx.gas_price_wei, 0) / WEI_PER_GWEI
    return [
        math.log1p(value_eth),
        math.log1p(tx.calldata_bytes),
        math.log(max(tx.gas, 1)),
        math.log1p(gas_price_gwei),
        1.0 if not tx.to else 0.0,
    ]
