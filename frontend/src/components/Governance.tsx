import { useState } from "react";
import { isAddress } from "ethers";
import { api, type ChainConfig, type Proposal } from "../api";
import { short } from "../format";
import type { Wallet } from "../wallet";
import { errorMessage } from "../wallet";

type Fn = "confirmTransaction" | "executeTransaction" | "revokeConfirmation";

export function Governance({ cfg, proposals, wallet, isOwner, canPropose, token, onAction, onNotify }: {
  cfg: ChainConfig | null; proposals: Proposal[]; wallet: Wallet | null; isOwner: boolean; canPropose: boolean;
  token: string; onAction: (fn: Fn, id: number) => void; onNotify: (msg: string, ok: boolean) => void;
}) {
  return (
    <section className="card" aria-labelledby="gov-title">
      <div className="section-head">
        <div>
          <h2 id="gov-title">Multisig governance</h2>
          <p className="muted small">
            {cfg ? `${cfg.multisig.required}-of-${cfg.multisig.owners.length} owners must sign before a ban takes effect.` : "Loading…"}
          </p>
        </div>
      </div>
      <div className="gov-grid">
        <ProposalList proposals={proposals} wallet={wallet} isOwner={isOwner} showWalletHint={!cfg?.demo} onAction={onAction} />
        {canPropose && <ManualProposal token={token} onDone={onNotify} />}
      </div>
    </section>
  );
}

function ProposalList({ proposals, wallet, isOwner, showWalletHint, onAction }: {
  proposals: Proposal[]; wallet: Wallet | null; isOwner: boolean; showWalletHint: boolean; onAction: (fn: Fn, id: number) => void;
}) {
  if (!proposals.length) return <p className="muted small">No proposals yet.</p>;
  const me = wallet?.address.toLowerCase();
  return (
    <ul className="list proposals">
      {proposals.map((p) => {
        const mine = !!me && p.confirmed_by.some((a) => a.toLowerCase() === me);
        const ready = p.confirmations >= p.required;
        const pct = p.executed ? 100 : Math.min(100, (p.confirmations / p.required) * 100);
        return (
          <li key={p.id} className="prop">
            <div className="prop-main">
              <div><strong>#{p.id} {p.action ?? "call"}</strong> <span className="mono small" title={p.target ?? p.to}>{short(p.target ?? p.to)}</span></div>
              <div className="sigbar" aria-label={`${p.confirmations} of ${p.required} confirmations`}><span style={{ width: `${pct}%` }} className={p.executed ? "done" : ""} /></div>
              <div className="muted small">{p.executed ? "executed" : `${p.confirmations} of ${p.required} signatures`}</div>
            </div>
            {!p.executed && isOwner && (
              <div className="row">
                {!mine && <button onClick={() => onAction("confirmTransaction", p.id)}>Confirm</button>}
                {mine && !ready && <button className="ghost" onClick={() => onAction("revokeConfirmation", p.id)}>Revoke</button>}
                {ready && <button className="primary" onClick={() => onAction("executeTransaction", p.id)}>Execute</button>}
              </div>
            )}
          </li>
        );
      })}
      {!wallet && showWalletHint && <li className="muted small">Connect an owner wallet to confirm or execute proposals.</li>}
    </ul>
  );
}

function ManualProposal({ token, onDone }: { token: string; onDone: (msg: string, ok: boolean) => void }) {
  const [address, setAddress] = useState("");
  const [action, setAction] = useState<"ban" | "unban">("ban");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const valid = isAddress(address);
  const submit = async (e: React.FormEvent) => {
    e.preventDefault(); if (!valid) return; setBusy(true);
    try {
      const r = await api<{ status: string; proposal_id?: number }>("/api/proposals", token,
        { method: "POST", body: JSON.stringify({ action, address, reason: reason || "manual" }) });
      onDone(r.status === "noop" ? `Nothing to do: that address is already ${action === "ban" ? "banned" : "not banned"}.`
        : r.status === "exists" ? `A pending proposal already exists (#${r.proposal_id}).` : `Proposal #${r.proposal_id} submitted.`, r.status !== "noop");
      setAddress(""); setReason("");
    } catch (e) { onDone(errorMessage(e), false); } finally { setBusy(false); }
  };
  return (
    <form className="stack manual" onSubmit={submit}>
      <h3>Report an address</h3>
      <div className="row">
        <select value={action} onChange={(e) => setAction(e.target.value as "ban" | "unban")} aria-label="Action">
          <option value="ban">Ban</option><option value="unban">Unban</option>
        </select>
        <input className="grow mono" placeholder="0x address" value={address} onChange={(e) => setAddress(e.target.value.trim())}
          aria-invalid={!!address && !valid} aria-label="Address" />
      </div>
      <input placeholder="Reason (optional)" maxLength={256} value={reason} onChange={(e) => setReason(e.target.value)} aria-label="Reason" />
      <button className="primary" disabled={!valid || busy}>{busy ? "Submitting…" : "Submit multisig proposal"}</button>
    </form>
  );
}
