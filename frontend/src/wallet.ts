import { BrowserProvider, Contract, type Eip1193Provider, type JsonRpcSigner } from "ethers";

declare global {
  interface Window { ethereum?: Eip1193Provider }
}

export interface Wallet { address: string; chainId: number; signer: JsonRpcSigner }

export async function connectWallet(): Promise<Wallet> {
  if (!window.ethereum) throw new Error("No browser wallet found. Install MetaMask or another EIP-1193 wallet.");
  const provider = new BrowserProvider(window.ethereum);
  await provider.send("eth_requestAccounts", []);
  const signer = await provider.getSigner();
  const { chainId } = await provider.getNetwork();
  return { address: await signer.getAddress(), chainId: Number(chainId), signer };
}

/** Confirm or execute a multisig proposal from the connected owner wallet; resolves when mined. */
export async function multisigCall(
  wallet: Wallet, address: string, abi: unknown[], fn: "confirmTransaction" | "executeTransaction" | "revokeConfirmation", txId: number,
): Promise<string> {
  const c = new Contract(address, abi as never, wallet.signer);
  const tx = await c[fn](txId);
  await tx.wait();
  return tx.hash as string;
}

export function errorMessage(e: unknown): string {
  const any = e as { shortMessage?: string; reason?: string; message?: string };
  return any?.shortMessage || any?.reason || any?.message || String(e);
}
