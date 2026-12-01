/**
 * Deploys MultiSigWallet + AlertManager and writes backend/artifacts/contracts.json.
 *
 * Env (all optional on localhost):
 *   MULTISIG_OWNERS    comma-separated owner addresses (default: first 3 local signers)
 *   MULTISIG_REQUIRED  confirmations required (default: 2, capped at #owners)
 *   REPORTER_ADDRESS   address allowed to call AlertManager.recordAlert (default: deployer).
 *                      On localhost the reporter is granted automatically through the multisig;
 *                      on live networks the owners must approve the printed setReporter proposal.
 */
const hre = require("hardhat");
const fs = require("fs");
const path = require("path");

const LOCAL = ["hardhat", "localhost"].includes(hre.network.name);

async function main() {
  const { ethers } = hre;
  // A local node in interval-mining mode would make every deploy tx wait for the next block.
  // Mine instantly while deploying, then hand control back to interval mining.
  let restoreIntervalMining = false;
  if (LOCAL) {
    try {
      if (!(await hre.network.provider.send("hardhat_getAutomine"))) {
        await hre.network.provider.send("evm_setAutomine", [true]);
        restoreIntervalMining = true;
      }
    } catch { /* not a Hardhat node */ }
  }
  try {
    await deploy(ethers);
  } finally {
    if (restoreIntervalMining) await hre.network.provider.send("evm_setAutomine", [false]);
  }
}

async function deploy(ethers) {
  const signers = await ethers.getSigners();
  const deployer = signers[0];
  console.log(`Network: ${hre.network.name}  deployer: ${deployer.address}`);

  let owners = (process.env.MULTISIG_OWNERS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
    .map((a) => ethers.getAddress(a));
  if (owners.length === 0) {
    if (!LOCAL) throw new Error("MULTISIG_OWNERS is required on non-local networks");
    owners = signers.slice(0, 3).map((s) => s.address);
  }
  const required = Math.min(Number(process.env.MULTISIG_REQUIRED || 2), owners.length);
  const reporter = ethers.getAddress(process.env.REPORTER_ADDRESS || deployer.address);

  const multi = await ethers.deployContract("MultiSigWallet", [owners, required]);
  await multi.waitForDeployment();
  const multiAddress = await multi.getAddress();
  console.log(`MultiSigWallet ${multiAddress}  (${required}-of-${owners.length})`);

  const alert = await ethers.deployContract("AlertManager", [multiAddress]);
  await alert.waitForDeployment();
  const alertAddress = await alert.getAddress();
  console.log(`AlertManager   ${alertAddress}`);

  // Grant the reporter role through the multisig.
  const data = alert.interface.encodeFunctionData("setReporter", [reporter, true]);
  if (owners.includes(deployer.address)) {
    await (await multi.connect(deployer).submitTransaction(alertAddress, 0, data)).wait();
    const txId = (await multi.getTransactionCount()) - 1n;
    if (LOCAL) {
      const ownerSigners = signers.filter((s) => owners.includes(s.address)).slice(0, required);
      for (const s of ownerSigners) await (await multi.connect(s).confirmTransaction(txId)).wait();
      await (await multi.connect(deployer).executeTransaction(txId)).wait();
      console.log(`Reporter ${reporter} enabled`);
    } else {
      console.log(`Submitted multisig tx #${txId}: setReporter(${reporter}). Owners must confirm + execute it.`);
    }
  } else {
    console.log(`Deployer is not an owner. Have an owner submit to ${multiAddress}: ${data}`);
  }

  const { chainId } = await ethers.provider.getNetwork();
  const out = {
    network: hre.network.name,
    chainId: Number(chainId),
    deployedAt: new Date().toISOString(),
    MultiSigWallet: { address: multiAddress, abi: JSON.parse(multi.interface.formatJson()) },
    AlertManager: { address: alertAddress, abi: JSON.parse(alert.interface.formatJson()) },
  };
  const outDir = process.env.ARTIFACTS_OUT_DIR || path.join(__dirname, "..", "backend", "artifacts");
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(path.join(outDir, "contracts.json"), JSON.stringify(out, null, 2));
  console.log(`Artifacts written to ${path.join(outDir, "contracts.json")}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
