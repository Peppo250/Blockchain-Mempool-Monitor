// Demo chain only: keeps Hardhat's base fee at a mainnet-like level.
// With mostly empty blocks Hardhat's EIP-1559 base fee decays toward 0 wei, which would make every
// transaction's "fee premium over base fee" look absurd to a model trained on mainnet data.
const RPC = process.env.RPC_URL || "http://127.0.0.1:8545";
const BASE_FEE = BigInt(process.env.DEMO_BASE_FEE_GWEI || "20") * 10n ** 9n;
const hex = "0x" + BASE_FEE.toString(16);

async function rpc(method, params) {
  const r = await fetch(RPC, { method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
  return (await r.json()).result;
}

let last = -1;
setInterval(async () => {
  try {
    const n = parseInt(await rpc("eth_blockNumber", []), 16);
    if (n !== last) { await rpc("hardhat_setNextBlockBaseFeePerGas", [hex]); last = n; }
  } catch { /* node restarting */ }
}, 500);
console.log(`[basefee-keeper] holding base fee at ${BASE_FEE / 10n ** 9n} gwei`);
