"""HTTP client for the inference microservice."""
from __future__ import annotations

import logging
import time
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
        self._th: dict = {}
        self._th_at = 0.0

    def score(self, *, value: int, input: str, gas: int, gas_price: int = 0, to: Optional[str] = None,
              context: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        body = {"value": str(int(value)), "input": input or "", "gas": int(gas), "gasPrice": str(int(gas_price)), "to": to}
        for k, v in (context or {}).items():
            if v is not None:
                body[k] = str(v) if isinstance(v, int) and not isinstance(v, bool) else v
        try:
            r = self._client.post(self.url, json=body)
            r.raise_for_status()
            return r.json()
        except (httpx.HTTPError, ValueError) as e:
            # Fail loudly: a silent score of 0.0 (old behaviour) hides an outage as "all clear".
            raise InferenceError(str(e)) from e

    def thresholds(self) -> dict:
        """Act/review thresholds shipped with the model (cached for a minute)."""
        now = time.monotonic()
        if now - self._th_at > 60:
            try:
                base = self.url.rsplit("/", 1)[0]
                self._th = self._client.get(f"{base}/ready").json().get("thresholds") or self._th
                self._th_at = now
            except (httpx.HTTPError, ValueError):
                pass
        return self._th

    def healthy(self) -> bool:
        try:
            base = self.url.rsplit("/", 1)[0]
            return self._client.get(f"{base}/health").status_code == 200
        except httpx.HTTPError:
            return False

    def close(self) -> None:
        self._client.close()
