"""Build data/known_malicious.txt from Forta's MIT-licensed labelled datasets.

Sources (https://github.com/forta-network/labelled-datasets, MIT License, last updated 2023-01):
  labels/1/etherscan_malicious_labels.csv   banned_address           (Etherscan exploit / heist / phish-hack)
  labels/1/phishing_scams.csv               address                  (Etherscan phish-hack)
  labels/1/malicious_smart_contracts.csv    contract_address, contract_creator
Usage: python research/build_denylist.py
"""
from __future__ import annotations

import base64
import csv
import io
import json
import re
import subprocess
from pathlib import Path

import httpx

REPO = "forta-network/labelled-datasets"
FILES = {
    "labels/1/etherscan_malicious_labels.csv": ["banned_address"],
    "labels/1/phishing_scams.csv": ["address"],
    "labels/1/malicious_smart_contracts.csv": ["contract_address", "contract_creator"],
}
ADDR = re.compile(r"^0x[0-9a-f]{40}$")
OUT = Path(__file__).resolve().parents[1] / "data" / "known_malicious.txt"


def fetch(path: str) -> str:
    try:
        r = httpx.get(f"https://api.github.com/repos/{REPO}/contents/{path}",
                      headers={"Accept": "application/vnd.github.raw"}, timeout=60, follow_redirects=True)
        r.raise_for_status()
        return r.text
    except Exception:
        out = subprocess.run(["gh", "api", f"repos/{REPO}/contents/{path}"], capture_output=True, check=True)
        return base64.b64decode(json.loads(out.stdout)["content"]).decode()


def main() -> None:
    addrs: set[str] = set()
    for path, cols in FILES.items():
        for row in csv.DictReader(io.StringIO(fetch(path))):
            for c in cols:
                a = (row.get(c) or "").strip().lower()
                if ADDR.match(a):
                    addrs.add(a)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    header = ("# Known malicious Ethereum mainnet addresses (Etherscan exploit / heist / phish-hack labels).\n"
              "# Source: Forta Network labelled-datasets, https://github.com/forta-network/labelled-datasets (MIT License).\n"
              "# Regenerate with: python research/build_denylist.py\n")
    OUT.write_text(header + "\n".join(sorted(addrs)) + "\n", encoding="utf-8")
    print(f"wrote {OUT} ({len(addrs)} addresses)")


if __name__ == "__main__":
    main()
