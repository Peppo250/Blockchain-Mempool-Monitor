"""HTTP client for the inference microservice."""
from __future__ import annotations

import logging
from typing import Any, Optional

import httpx

log = logging.getLogger("scoring")


class InferenceError(RuntimeError):
    pass


class InferenceClient:
    def __init__(self, url: str, api_key: str = "", timeout: float = 4.0):
        self.url = url
        headers = {"X-API-Key": api_key} if api_key else {}
        self._client = httpx.Client(timeout=timeout, headers=headers)

    def score(self, *, value: int, input: str, gas: int, gas_price: int = 0, to: Optional[str] = None) -> dict[str, Any]:
        body = {"value": str(int(value)), "input": input or "", "gas": int(gas), "gasPrice": str(int(gas_price)), "to": to}
        try:
            r = self._client.post(self.url, json=body)
            r.raise_for_status()
            return r.json()
        except (httpx.HTTPError, ValueError) as e:
            # Fail loudly: a silent score of 0.0 (old behaviour) hides an outage as "all clear".
            raise InferenceError(str(e)) from e

    def healthy(self) -> bool:
        try:
            base = self.url.rsplit("/", 1)[0]
            return self._client.get(f"{base}/health").status_code == 200
        except httpx.HTTPError:
            return False

    def close(self) -> None:
        self._client.close()
