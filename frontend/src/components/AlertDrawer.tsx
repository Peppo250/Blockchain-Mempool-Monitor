import { useEffect, useRef } from "react";
import type { Alert } from "../api";
import { eth, ruleLabel, severity, statusLabel } from "../format";
import { X } from "../icons";

export function AlertDrawer({ alert, threshold, onClose }: { alert: Alert; threshold: number; onClose: () => void }) {
  const closeRef = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    closeRef.current?.focus();
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const sev = severity(alert.score);
  return (
    <div className="drawer-backdrop" onClick={onClose}>
      <aside className="drawer" role="dialog" aria-modal="true" aria-labelledby="drawer-title" onClick={(e) => e.stopPropagation()}>
        <header className="drawer-head">
          <div>
            <h2 id="drawer-title">Alert #{alert.id}</h2>
            <span className={`badge st-${alert.status}`}>{statusLabel(alert.status)}</span>
          </div>
          <button ref={closeRef} className="icon-btn" onClick={onClose} aria-label="Close"><X /></button>
        </header>

        <div className="gauge">
          <div className={`gauge-value sev-${sev}`}>{alert.score.toFixed(3)}</div>
          <div className="muted small">risk score · flag threshold {threshold}</div>
          <div className="bar"><span className={`fill sev-bg-${sev}`} style={{ width: `${Math.min(100, alert.score * 100)}%` }} /><span className="mark" style={{ left: `${threshold * 100}%` }} /></div>
        </div>

        {alert.model_score != null && alert.rule_score != null && (
          <div className="split">
            <ScoreBar label="ML model" value={alert.model_score} />
            <ScoreBar label="Rules" value={alert.rule_score} />
            <p className="muted small">The final score is the higher of the two, so a confident rule can flag what the model misses.</p>
          </div>
        )}

        <h3>Why it was flagged</h3>
        <ul className="reasons">
          {alert.reasons.length === 0 && <li className="muted">No reasons recorded.</li>}
          {alert.reasons.map((r) => (
            <li key={r.rule}><strong>{ruleLabel(r.rule)}</strong><span className="muted"> · {r.rule === "ml_model" ? "model score" : "rule weight"} {r.score.toFixed(2)}</span><p>{r.detail}</p></li>
          ))}
        </ul>

        <h3>Transaction</h3>
        <dl className="kv">
          <dt>Suspect</dt><dd className="mono">{alert.suspect ?? alert.sender}
            <span className="muted small"> ({alert.suspect_role === "to" ? "contract the victim paid" : alert.suspect_role === "target" ? "spender granted rights" : "transaction signer"})</span></dd>
          <dt>Signed by</dt><dd className="mono">{alert.sender}</dd>
          <dt>Recipient</dt><dd className="mono">{alert.recipient ?? "—"}</dd>
          <dt>Value</dt><dd>{eth(alert.value_wei)}</dd>
          <dt>Tx hash</dt><dd className="mono">{alert.tx_hash}</dd>
          <dt>On-chain record</dt><dd className="mono">{alert.onchain_tx ?? "—"}</dd>
          <dt>Ban proposal</dt><dd>{alert.proposal_id != null ? `#${alert.proposal_id}` : "—"}</dd>
          <dt>Source</dt><dd>{alert.source}{alert.created_by ? ` (by ${alert.created_by})` : ""}</dd>
          <dt>Detected</dt><dd>{new Date(alert.created_at * 1000).toLocaleString()}</dd>
          {alert.error && <><dt>Error</dt><dd className="error">{alert.error}</dd></>}
        </dl>
      </aside>
    </div>
  );
}

function ScoreBar({ label, value }: { label: string; value: number }) {
  const sev = severity(value);
  return (
    <div className="scorebar">
      <span className="small">{label}</span>
      <div className="bar"><span className={`fill sev-bg-${sev}`} style={{ width: `${Math.min(100, value * 100)}%` }} /></div>
      <span className={`small score sev-${sev}`}>{value.toFixed(3)}</span>
    </div>
  );
}
