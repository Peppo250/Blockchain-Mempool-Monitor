require("@nomicfoundation/hardhat-toolbox");
require("dotenv").config();

const { DEPLOYER_PK, SEPOLIA_RPC_URL, ETHERSCAN_API_KEY } = process.env;

// With automine (Hardhat's default) every tx is mined instantly and the mempool is always empty,
// so the monitor would never see anything. `hardhat node` therefore uses interval mining.
// Tests keep automine for speed.
const runningNode = process.argv.slice(2).includes("node");
const intervalMs = Number(process.env.HARDHAT_MINING_INTERVAL_MS || 4000);

/** @type import('hardhat/config').HardhatUserConfig */
module.exports = {
  solidity: {
    version: "0.8.24",
    settings: { optimizer: { enabled: true, runs: 200 } },
  },
  networks: {
    hardhat: {
      chainId: 31337,
      ...(runningNode && intervalMs > 0 ? { mining: { auto: false, interval: intervalMs, mempool: { order: "fifo" } } } : {}),
      initialBaseFeePerGas: 20_000_000_000, // mainnet-like; scripts/basefee-keeper.js holds it there on the demo chain
    },
    localhost: { url: process.env.LOCAL_RPC_URL || "http://127.0.0.1:8545", chainId: 31337 },
    ...(SEPOLIA_RPC_URL && DEPLOYER_PK
      ? { sepolia: { url: SEPOLIA_RPC_URL, accounts: [DEPLOYER_PK], chainId: 11155111 } }
      : {}),
  },
  etherscan: { apiKey: ETHERSCAN_API_KEY || "" },
  gasReporter: { enabled: process.env.REPORT_GAS === "true" },
  paths: {
    artifacts: "./artifacts",
    sources: "./contracts",
    tests: "./test",
    cache: "./cache",
  },
};
