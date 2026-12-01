"""Build a real, transaction-level training set from public sources.

Labels
  * PTXPhish (Chen et al., "Dissecting Payload-based Transaction Phishing on Ethereum", NDSS 2025):
    4,998 ground-truth phishing transactions in 11 categories + 13,557 benign ones.
    https://github.com/HypoopyH/PTXPhish  (no license file: downloaded at build time, never committed)
  * Same-block controls: for every phishing tx, N random other transactions from the SAME block.
    They are representative of real mempool traffic and cancel out gas-price eras (a model trained on
    2017 benign vs 2023 phishing would just learn the calendar). Labelled benign; a tiny fraction may
    be unlabeled phishing (label noise, documented in the model card).

Context (what the live monitor can also look up for a pending tx), queried at block-1 on an archive node:
  * code at `to` (is the callee a contract?)
  * for approve/permit/setApprovalForAll/transfer-style calls: code + nonce of the target address
    (spender / operator / recipient decoded from calldata)
  * base fee of the block

Usage:
  python research/build_dataset.py --rpc https://eth.drpc.org --out research/data
Resumable: every RPC response is cached in <out>/cache.sqlite.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import io
import json
import random
import re
import sqlite3
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from features import decode_target  # noqa: E402

LONDON_BLOCK = 12_965_000  # EIP-1559: base fee exists from here on
PTX_REPO, PTX_PATH = "HypoopyH/PTXPhish", "dataset/PTXPHISH.xlsx"
HASH_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")


# --------------------------------------------------------------------------- labels
def load_ptxphish(cache_dir: Path) -> list[tuple[str, str, int]]:
    """Returns (tx_hash, category, label) rows."""
    import pandas as pd

    path = cache_dir / "PTXPHISH.xlsx"
    if not path.exists():
        # GitHub API (raw.githubusercontent can be blocked on some networks); falls back to gh CLI
        url = f"https://api.github.com/repos/{PTX_REPO}/contents/{PTX_PATH}"
        try:
            r = httpx.get(url, headers={"Accept": "application/vnd.github.raw"}, timeout=60, follow_redirects=True)
            r.raise_for_status()
            path.write_bytes(r.content)
        except Exception:
            out = subprocess.run(["gh", "api", f"repos/{PTX_REPO}/contents/{PTX_PATH}"], capture_output=True, check=True)
            path.write_bytes(base64.b64decode(json.loads(out.stdout)["content"]))
    raw = pd.read_excel(path, header=None)
    header = raw.iloc[3].tolist()
    rows = []
    for i, h in enumerate(header):
        if not isinstance(h, str) or h == "Source":
            continue
        label = 0 if h.startswith("Benign") else 1
        for v in raw.iloc[4:, i].dropna().astype(str).str.strip():
            if HASH_RE.match(v):
                rows.append((v.lower(), h, label))
    return rows


# --------------------------------------------------------------------------- RPC with cache
class Rpc:
    def __init__(self, urls: list[str], cache: Path, concurrency: int):
        self.urls = urls
        self.db = sqlite3.connect(cache)
        self.db.execute("CREATE TABLE IF NOT EXISTS c (k TEXT PRIMARY KEY, v TEXT)")
        self.sem = asyncio.Semaphore(concurrency)
        self.client = httpx.AsyncClient(timeout=30, headers={"user-agent": "mempool-monitor-research/1.0"})
        self.calls = self.hits = self.failed = 0
        self.cooldown: dict[str, float] = {}

    async def __call__(self, method: str, params: list):
        key = json.dumps([method, params])
        row = self.db.execute("SELECT v FROM c WHERE k=?", (key,)).fetchone()
        if row:
            self.hits += 1
            return json.loads(row[0])
        async with self.sem:
            start = random.randrange(len(self.urls))
            for attempt in range(12):
                url = self.urls[(start + attempt) % len(self.urls)]
                wait = self.cooldown.get(url, 0) - time.monotonic()
                if wait > 0:
                    await asyncio.sleep(min(wait, 2))
                    continue
                try:
                    r = await self.client.post(url, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
                    if r.status_code == 429:
                        self.cooldown[url] = time.monotonic() + 10
                        raise RuntimeError("rate limited")
                    if r.status_code >= 400:
                        raise RuntimeError(f"http {r.status_code}")
                    body = r.json()
                    if "error" in body:
                        if "rate limit" in str(body["error"]).lower():
                            self.cooldown[url] = time.monotonic() + 10
                        raise RuntimeError(body["error"])
                    result = body.get("result")
                    break
                except Exception:
                    await asyncio.sleep(min(8, 0.25 * 2 ** attempt) + random.random() * 0.5)
            else:
                self.failed += 1
                return None  # transport/provider failure: not cached, retried on the next run
        self.calls += 1
        self.db.execute("INSERT OR REPLACE INTO c VALUES (?,?)", (key, json.dumps(result)))
        if self.calls % 500 == 0:
            self.db.commit()
        return result

    async def close(self):
        self.db.commit()
        await self.client.aclose()


async def gather_progress(label: str, coros, every: int = 1000):
    out, t0, done = [], time.time(), 0
    for chunk_start in range(0, len(coros), every):
        out += await asyncio.gather(*coros[chunk_start:chunk_start + every])
        done = len(out)
        print(f"  {label}: {done}/{len(coros)} ({time.time() - t0:.0f}s)", flush=True)
    return out


# --------------------------------------------------------------------------- build
async def build(args) -> None:
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    rng = random.Random(args.seed)
    rpc = Rpc(args.rpc, out / "cache.sqlite", args.concurrency)

    labelled = load_ptxphish(out)
    print(f"PTXPhish rows: {len(labelled)} ({sum(l for *_, l in labelled)} phishing)")

    txs = await gather_progress("transactions", [rpc("eth_getTransactionByHash", [h]) for h, *_ in labelled])
    records = []
    missing = pre_london = 0
    for (h, cat, label), tx in zip(labelled, txs):
        if not tx or not tx.get("blockNumber"):
            missing += 1
            continue
        if int(tx["blockNumber"], 16) < LONDON_BLOCK:
            pre_london += 1
            continue
        records.append({"tx": tx, "category": cat, "label": label, "source": "ptxphish"})
    print(f"kept {len(records)}  missing={missing}  pre-London dropped={pre_london}")

    # same-block controls
    phish_blocks = sorted({r["tx"]["blockNumber"] for r in records if r["label"] == 1})
    known = {r["tx"]["hash"].lower() for r in records}
    blocks = await gather_progress("blocks (full)", [rpc("eth_getBlockByNumber", [b, True]) for b in phish_blocks], every=300)
    base_fee: dict[str, int] = {}
    to_counts: dict[str, Counter] = {}
    rng_extra = random.Random(args.seed + 1)  # extra controls drawn separately so the first 2 stay cache-stable
    n_controls = 0

    def index_block(b):
        base_fee[b["number"]] = int(b.get("baseFeePerGas") or "0x0", 16)
        to_counts[b["number"]] = Counter((t.get("to") or "").lower() for t in b["transactions"])

    for b in blocks:
        if not b:
            continue
        index_block(b)
        pool = [t for t in b["transactions"] if t["hash"].lower() not in known]
        first = rng.sample(pool, min(2, len(pool)))
        rest = [t for t in pool if t not in first]
        extra = rng_extra.sample(rest, min(max(args.controls_per_block - 2, 0), len(rest)))
        for t in first + extra:
            records.append({"tx": t, "category": "Same-block control", "label": 0, "source": "control"})
            known.add(t["hash"].lower())
            n_controls += 1
    print(f"same-block controls: {n_controls}")

    # full blocks for every other labelled tx: base fee + how busy each `to` was in that block
    need = sorted({r["tx"]["blockNumber"] for r in records} - set(base_fee))
    more = await gather_progress("blocks (full, labelled)", [rpc("eth_getBlockByNumber", [b, True]) for b in need], every=500)
    for b in more:
        if b:
            index_block(b)

    # archive context at block-1
    async def context(r):
        tx = r["tx"]
        prev = hex(int(tx["blockNumber"], 16) - 1)
        to = tx.get("to")
        to_code = await rpc("eth_getCode", [to, prev]) if to else None
        target = decode_target(tx.get("input") or "0x")
        t_code = t_nonce = None
        if target:
            t_code, t_nonce = await asyncio.gather(rpc("eth_getCode", [target, prev]),
                                                   rpc("eth_getTransactionCount", [target, prev]))
        return {
            "to_is_contract": None if to_code is None and to else int(bool(to_code and to_code != "0x")),
            "to_code_size": (len(to_code) - 2) // 2 if to_code else (0 if to else None),
            "target_code_size": (len(t_code) - 2) // 2 if t_code else None,
            "target": target,
            "target_is_contract": None if target is None or t_code is None else int(t_code != "0x"),
            "target_nonce": None if t_nonce is None else int(t_nonce, 16),
        }

    ctx = await gather_progress("archive context", [context(r) for r in records], every=1000)
    await rpc.close()

    rows = []
    for r, c in zip(records, ctx):
        tx = r["tx"]
        rows.append({
            "tx_hash": tx["hash"].lower(), "label": r["label"], "category": r["category"], "source": r["source"],
            "block": int(tx["blockNumber"], 16), "from": tx["from"].lower(), "to": (tx.get("to") or "").lower(),
            "value": str(int(tx["value"], 16)), "input": tx.get("input") or "0x", "gas": int(tx["gas"], 16),
            "gas_price": str(int(tx.get("maxFeePerGas") or tx.get("gasPrice") or "0x0", 16)),
            "priority_fee": str(int(tx["maxPriorityFeePerGas"], 16)) if tx.get("maxPriorityFeePerGas") else "",
            "nonce": int(tx["nonce"], 16), "type": int(tx.get("type") or "0x0", 16),
            "base_fee": str(base_fee.get(tx["blockNumber"], 0)),
            # other txs in the same block calling the same `to` (the monitor counts this in the latest block)
            "to_block_count": max(0, to_counts.get(tx["blockNumber"], Counter()).get((tx.get("to") or "").lower(), 1) - 1)
            if tx.get("to") and tx["blockNumber"] in to_counts else "",
            **{k: ("" if v is None else v) for k, v in c.items()},
        })
    import pandas as pd

    df = pd.DataFrame(rows)
    df.to_csv(out / "dataset.csv.gz", index=False, compression="gzip")
    print(f"wrote {out / 'dataset.csv.gz'}: {len(df)} rows, {int(df.label.sum())} phishing | rpc calls {rpc.calls}, cache hits {rpc.hits}, failed {rpc.failed}")
    print(df.groupby(["source", "category"]).size().to_string())


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rpc", action="append", default=None, help="archive-capable RPC URL (repeatable)")
    ap.add_argument("--out", default=str(Path(__file__).resolve().parent / "data"))
    ap.add_argument("--controls-per-block", type=int, default=5)
    ap.add_argument("--concurrency", type=int, default=8)
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()
    args.rpc = args.rpc or ["https://eth-mainnet.public.blastapi.io", "https://eth-pokt.nodies.app",
                            "https://mainnet.gateway.tenderly.co", "https://eth.drpc.org"]
    asyncio.run(build(args))


if __name__ == "__main__":
    main()
