// Container healthcheck for the local Hardhat node: succeeds once eth_chainId answers.
fetch("http://127.0.0.1:8545", {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] }),
})
  .then((r) => process.exit(r.ok ? 0 : 1))
  .catch(() => process.exit(1));
