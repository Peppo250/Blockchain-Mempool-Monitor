const { expect } = require("chai");
const { ethers } = require("hardhat");
const { loadFixture } = require("@nomicfoundation/hardhat-toolbox/network-helpers");

async function deployFixture() {
  const [o1, o2, o3, reporter, attacker, target] = await ethers.getSigners();
  const multi = await ethers.deployContract("MultiSigWallet", [[o1.address, o2.address, o3.address], 2]);
  const alert = await ethers.deployContract("AlertManager", [await multi.getAddress()]);
  return { multi, alert, o1, o2, o3, reporter, attacker, target };
}

/** Submit `calldata` against AlertManager through the multisig and get it to `confirms` confirmations. */
async function propose(multi, alert, calldata, signers) {
  await multi.connect(signers[0]).submitTransaction(await alert.getAddress(), 0, calldata);
  const txId = (await multi.getTransactionCount()) - 1n;
  for (const s of signers) await multi.connect(s).confirmTransaction(txId);
  return txId;
}

describe("MultiSigWallet", () => {
  it("rejects bad constructor args", async () => {
    const [a] = await ethers.getSigners();
    const F = await ethers.getContractFactory("MultiSigWallet");
    await expect(F.deploy([], 1)).to.be.revertedWith("owners required");
    await expect(F.deploy([a.address], 2)).to.be.revertedWith("invalid required");
    await expect(F.deploy([a.address, a.address], 1)).to.be.revertedWith("owner duplicate");
    await expect(F.deploy([ethers.ZeroAddress], 1)).to.be.revertedWith("invalid owner");
  });

  it("exposes owners and threshold", async () => {
    const { multi, o1, o2, o3 } = await loadFixture(deployFixture);
    expect(await multi.getOwners()).to.deep.equal([o1.address, o2.address, o3.address]);
    expect(await multi.required()).to.equal(2n);
  });

  it("only owners can submit / confirm / execute", async () => {
    const { multi, alert, attacker } = await loadFixture(deployFixture);
    await expect(multi.connect(attacker).submitTransaction(await alert.getAddress(), 0, "0x"))
      .to.be.revertedWithCustomError(multi, "NotOwner");
    await expect(multi.connect(attacker).confirmTransaction(0)).to.be.revertedWithCustomError(multi, "NotOwner");
    await expect(multi.connect(attacker).executeTransaction(0)).to.be.revertedWithCustomError(multi, "NotOwner");
  });

  it("enforces threshold, then executes once", async () => {
    const { multi, alert, o1, o2, target } = await loadFixture(deployFixture);
    const data = alert.interface.encodeFunctionData("ban", [target.address]);
    const txId = await propose(multi, alert, data, [o1]);
    await expect(multi.executeTransaction(txId))
      .to.be.revertedWithCustomError(multi, "InsufficientConfirmations").withArgs(1, 2);
    await multi.connect(o2).confirmTransaction(txId);
    await expect(multi.executeTransaction(txId)).to.emit(multi, "ExecuteTx").and.to.emit(alert, "Banned");
    expect(await alert.banned(target.address)).to.equal(true);
    await expect(multi.executeTransaction(txId)).to.be.revertedWithCustomError(multi, "AlreadyExecuted");
  });

  it("blocks double confirm, confirm/revoke after execution and unknown ids", async () => {
    const { multi, alert, o1, o2, o3, target } = await loadFixture(deployFixture);
    const data = alert.interface.encodeFunctionData("ban", [target.address]);
    const txId = await propose(multi, alert, data, [o1, o2]);
    await expect(multi.connect(o1).confirmTransaction(txId)).to.be.revertedWithCustomError(multi, "AlreadyConfirmed");
    await multi.executeTransaction(txId);
    await expect(multi.connect(o3).confirmTransaction(txId)).to.be.revertedWithCustomError(multi, "AlreadyExecuted");
    await expect(multi.connect(o1).revokeConfirmation(txId)).to.be.revertedWithCustomError(multi, "AlreadyExecuted");
    await expect(multi.confirmTransaction(99)).to.be.revertedWithCustomError(multi, "TxNotFound");
    await expect(multi.executeTransaction(99)).to.be.revertedWithCustomError(multi, "TxNotFound");
  });

  it("revoke lowers the confirmation count", async () => {
    const { multi, alert, o1, o2, target } = await loadFixture(deployFixture);
    const data = alert.interface.encodeFunctionData("ban", [target.address]);
    const txId = await propose(multi, alert, data, [o1, o2]);
    await expect(multi.connect(o2).revokeConfirmation(txId)).to.emit(multi, "Revoke");
    const t = await multi.getTransaction(txId);
    expect(t.numConfirmations).to.equal(1n);
    await expect(multi.connect(o2).revokeConfirmation(txId)).to.be.revertedWithCustomError(multi, "NotConfirmed");
    await expect(multi.executeTransaction(txId)).to.be.revertedWithCustomError(multi, "InsufficientConfirmations");
  });

  it("bubbles up the callee revert reason", async () => {
    const { multi, alert, o1, o2, target } = await loadFixture(deployFixture);
    const data = alert.interface.encodeFunctionData("unban", [target.address]);
    const txId = await propose(multi, alert, data, [o1, o2]);
    await expect(multi.executeTransaction(txId)).to.be.revertedWith("not banned");
    expect((await multi.getTransaction(txId)).executed).to.equal(false);
  });

  it("accepts ETH and forwards value", async () => {
    const { multi, o1, o2, target } = await loadFixture(deployFixture);
    const addr = await multi.getAddress();
    await expect(o1.sendTransaction({ to: addr, value: ethers.parseEther("1") })).to.emit(multi, "Deposit");
    await multi.connect(o1).submitTransaction(target.address, ethers.parseEther("0.5"), "0x");
    await multi.connect(o1).confirmTransaction(0);
    await multi.connect(o2).confirmTransaction(0);
    await expect(multi.executeTransaction(0)).to.changeEtherBalance(target, ethers.parseEther("0.5"));
  });
});

describe("AlertManager", () => {
  it("rejects zero owner", async () => {
    const F = await ethers.getContractFactory("AlertManager");
    await expect(F.deploy(ethers.ZeroAddress)).to.be.revertedWith("owner zero");
  });

  it("only owner (multisig) can ban / unban / set reporters", async () => {
    const { alert, attacker, target } = await loadFixture(deployFixture);
    await expect(alert.connect(attacker).ban(target.address)).to.be.revertedWith("only owner");
    await expect(alert.connect(attacker).unban(target.address)).to.be.revertedWith("only owner");
    await expect(alert.connect(attacker).setReporter(attacker.address, true)).to.be.revertedWith("only owner");
    await expect(alert.connect(attacker).transferOwnership(attacker.address)).to.be.revertedWith("only owner");
  });

  it("reporter can record alerts but cannot ban", async () => {
    const { multi, alert, o1, o2, reporter, target } = await loadFixture(deployFixture);
    const h = ethers.keccak256(ethers.toUtf8Bytes("tx"));
    await expect(alert.connect(reporter).recordAlert(h, target.address, "x", 1, "")).to.be.revertedWith("only reporter");

    await propose(multi, alert, alert.interface.encodeFunctionData("setReporter", [reporter.address, true]), [o1, o2]);
    await multi.executeTransaction(0);

    await expect(alert.connect(reporter).recordAlert(h, target.address, "high_value", 9123, "ipfs://cid"))
      .to.emit(alert, "AlertRaised")
      .withArgs(0, h, target.address, "high_value", 9123, (t) => t > 0n, "ipfs://cid");
    expect(await alert.alertsCount()).to.equal(1n);
    await expect(alert.connect(reporter).recordAlert(h, target.address, "x", 10001, "")).to.be.revertedWith("score out of range");
    await expect(alert.connect(reporter).recordAlert(h, target.address, "r".repeat(257), 1, "")).to.be.revertedWith("reason too long");
    await expect(alert.connect(reporter).ban(target.address)).to.be.revertedWith("only owner");
  });

  it("ban / unban state machine", async () => {
    const { multi, alert, o1, o2, target } = await loadFixture(deployFixture);
    const ban = alert.interface.encodeFunctionData("ban", [target.address]);
    await propose(multi, alert, ban, [o1, o2]);
    await multi.executeTransaction(0);
    await propose(multi, alert, ban, [o1, o2]);
    await expect(multi.executeTransaction(1)).to.be.revertedWith("already banned");
    await propose(multi, alert, alert.interface.encodeFunctionData("unban", [target.address]), [o1, o2]);
    await expect(multi.executeTransaction(2)).to.emit(alert, "Unbanned");
    expect(await alert.banned(target.address)).to.equal(false);
  });

  it("ownership can be transferred by the multisig", async () => {
    const { multi, alert, o1, o2, o3 } = await loadFixture(deployFixture);
    await propose(multi, alert, alert.interface.encodeFunctionData("transferOwnership", [o3.address]), [o1, o2]);
    await expect(multi.executeTransaction(0)).to.emit(alert, "OwnershipTransferred");
    expect(await alert.owner()).to.equal(o3.address);
  });
});
