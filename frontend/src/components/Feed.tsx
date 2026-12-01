import type { StreamEvent } from "../api";
import { severity, short } from "../format";

type D = Record<string, unknown>;
const KINDS: Record<string, { label: string; tone: string; text: (d: D) => string }> = {
  tx_scored: { label: "Scored", tone: "neutral", text: (d) => `${short(String(d.from))} → risk ${Number(d.score).toFixed(3)}` },
  alert: { label: "Flagged", tone: "danger", text: (d) => `${short(String(d.suspect ?? d.sender))} scored ${Number(d.score).toFixed(3)}${d.status === "review" ? " (review)" : ""}` },
  alert_recorded: { label: "Logged", tone: "info", text: (d) => `alert #${d.alert_id} written to AlertManager` },
  proposal_submitted: { label: "Proposed", tone: "info", text: (d) => `${d.action} ${short(String(d.target))} · proposal #${d.proposal_id}` },
  proposal_confirmed: { label: "Signed", tone: "info", text: (d) => `proposal #${d.proposal_id} by ${short(String(d.by))}` },
  proposal_executed: { label: "Banned", tone: "ok", text: (d) => `proposal #${d.proposal_id} executed` },
  monitor_started: { label: "Monitor", tone: "neutral", text: (d) => `watching the mempool (threshold ${d.threshold})` },
  monitor_error: { label: "Error", tone: "warn", text: (d) => String(d.error).slice(0, 140) },
  inference_error: { label: "Error", tone: "warn", text: (d) => `scoring failed: ${String(d.error).slice(0, 120)}` },
  alert_error: { label: "Error", tone: "warn", text: (d) => String(d.error).slice(0, 140) },
  proposal_error: { label: "Error", tone: "warn", text: (d) => String(d.error).slice(0, 140) },
};

export function Feed({ events, live }: { events: StreamEvent[]; live: boolean }) {
  return (
    <section className="card feed-card" aria-labelledby="feed-title">
      <div className="section-head">
        <h2 id="feed-title">Live feed</h2>
        <span className={`live-pill ${live ? "on" : ""}`}><span className="dot" />{live ? "streaming" : "reconnecting"}</span>
      </div>
      {events.length === 0 ? <p className="muted small">Waiting for events…</p> : (
        <ul className="feed">
          {events.map((e, i) => {
            const k = KINDS[e.event] ?? { label: e.event.replace(/_/g, " "), tone: "neutral", text: () => "" };
            const tone = e.event === "tx_scored" ? `sev-${severity(Number(e.data.score))}` : "";
            return (
              <li key={`${e.ts}-${i}`} className={`ev tone-${k.tone}`}>
                <time className="muted small">{new Date(e.ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false })}</time>
                <span className="ev-tag">{k.label}</span>
                <span className={`small ev-text ${tone}`}>{k.text(e.data)}</span>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
