const hre = require("hardhat");
const fs = require("fs");
const path = require("path");

async function main() {
  const [deployer] = await hre.ethers.getSigners();
  console.log("Deploying with:", deployer.address);

  // Deploy MultiSigWallet
  const Multi = await hre.ethers.getContractFactory("MultiSigWallet");
  const multi = await Multi.deploy([deployer.address], 1);
  await multi.waitForDeployment();
  const multiAddress = await multi.getAddress();
  console.log("MultiSigWallet deployed at:", multiAddress);

  // Deploy AlertManager
  const Alert = await hre.ethers.getContractFactory("AlertManager");
  const alert = await Alert.deploy(multiAddress);
  await alert.waitForDeployment();
  const alertAddress = await alert.getAddress();
  console.log("AlertManager deployed at:", alertAddress);

  // Write combined artifacts for backend
  const outFile = path.join(__dirname, "..", "backend", "artifacts", "contracts.json");
  const result = {
    MultiSigWallet: {
      address: multiAddress,
      abi: JSON.parse(multi.interface.formatJson())
    },
    AlertManager: {
      address: alertAddress,
      abi: JSON.parse(alert.interface.formatJson())
    }
  };
  fs.writeFileSync(outFile, JSON.stringify(result, null, 2));
  console.log("✅ Artifacts written to backend/artifacts/contracts.json");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
