import { formatEther } from "ethers";

export const short = (a?: string | null, n = 6) => (a ? `${a.slice(0, n)}…${a.slice(-4)}` : "—");

export const ago = (unix: number) => {
  const s = Math.max(0, Math.round(Date.now() / 1000 - unix));
  if (s < 5) return "just now";
  return s < 60 ? `${s}s ago` : s < 3600 ? `${Math.round(s / 60)}m ago` : `${Math.round(s / 3600)}h ago`;
};

export const eth = (wei: string | number) => {
  try {
    const v = Number(formatEther(BigInt(wei)));
    return `${v.toLocaleString(undefined, { maximumFractionDigits: v < 1 ? 4 : 2 })} ETH`;
  } catch {
    return String(wei);
  }
};

export const severity = (s: number) => (s >= 0.9 ? "high" : s >= 0.7 ? "mid" : "low");

export const RULE_LABELS: Record<string, string> = {
  ml_model: "ML model",
  high_value: "High value",
  unlimited_approval: "Unlimited approval",
  approval_for_all: "Approval for all",
  permit_signature: "Permit signature",
  transfer_from: "transferFrom",
  gas_price_outlier: "Gas price outlier",
  contract_creation: "Contract creation",
  manual: "Manual report",
  third_party_pull: "Pulls someone else's assets",
  payable_argless_call: "ETH to claim()-style call",
  zero_value_transfer: "Zero-value transfer",
  known_malicious_address: "Known malicious address",
  unlimited_approval_to_eoa: "Unlimited approval to a wallet",
  proxy_upgrade: "Proxy upgrade",
};
export const ruleLabel = (r: string) => RULE_LABELS[r] ?? r.replace(/_/g, " ");

export const STATUS_LABELS: Record<string, string> = {
  flagged: "Flagged",
  review: "Needs review",
  recorded: "Recorded on-chain",
  proposed: "Ban proposed",
  banned: "Banned",
  already_banned: "Already banned",
  not_banned: "Not banned",
  error: "Error",
};
export const statusLabel = (s: string) => STATUS_LABELS[s] ?? s.replace(/_/g, " ");
