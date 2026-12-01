import { ATTACKS, type AttackType, type Run } from "../pipeline";
import { Check, Code, Drain, Key, Leaf, Spinner } from "../icons";
import { severity, short } from "../format";

const ICONS: Record<AttackType, typeof Drain> = {
  approval_drain: Drain, claim_scam: Key, free_order: Code, address_poisoning: Code, normal_payment: Leaf, token_transfer: Leaf,
};

export function AttackLab({ runs, busy, disabledReason, onLaunch }: {
  runs: Run[]; busy: AttackType | null; disabledReason: string | null; onLaunch: (t: AttackType) => void;
}) {
  return (
    <section className="card lab" aria-labelledby="lab-title">
      <div className="section-head">
        <div>
          <h2 id="lab-title">Attack lab</h2>
          <p className="muted small">Send a real transaction to the private chain and watch the monitor react.</p>
        </div>
      </div>
      <div className="attack-grid">
        {ATTACKS.map((a) => {
          const Icon = ICONS[a.type];
          return (
            <button key={a.type} className={`attack ${a.tone}`} disabled={!!busy || !!disabledReason} onClick={() => onLaunch(a.type)}
              title={disabledReason ?? undefined}>
              <span className="attack-icon">{busy === a.type ? <Spinner /> : <Icon />}</span>
              <span className="attack-title">{a.title}</span>
              <span className="attack-blurb">{a.blurb}</span>
              <span className="attack-catch">{a.catches}</span>
            </button>
          );
        })}
      </div>
      {disabledReason && <p className="muted small">{disabledReason}</p>}

      <div className="runs" aria-live="polite">
        {runs.length === 0
          ? <p className="muted small empty-hint">Pick an attack above. Its journey through the pipeline shows up here, stage by stage.</p>
          : runs.map((r) => <RunCard key={r.launch.id} run={r} />)}
      </div>
    </section>
  );
}

function RunCard({ run }: { run: Run }) {
  const meta = ATTACKS.find((a) => a.type === run.launch.type)!;
  const label = run.outcome === "banned" ? "Banned" : run.outcome === "allowed" ? "Allowed" : run.outcome === "review" ? "Needs review"
    : run.outcome === "failed" ? "Failed" : "In progress";
  const active = run.stages.find((s) => s.state === "active");
  const status =
    run.outcome === "failed" ? run.launch.error :
    run.outcome === "banned" ? `Banned through multisig proposal #${run.proposalId} in ${run.elapsed?.toFixed(1)} s from detection. ${run.stages.find((s) => s.key === "flagged")?.detail ?? ""}` :
    run.outcome === "allowed" ? `Risk score ${run.score?.toFixed(3)} is below the review threshold, so the transaction goes through untouched.` :
    run.outcome === "review" ? `Risk score ${run.score?.toFixed(3)} is suspicious but below the act threshold: queued for a human, nothing is written on-chain.` :
    active ? `${active.title}… ${active.detail ?? ""}` : "Starting…";
  return (
    <article className={`run ${run.outcome}`}>
      <header className="run-head">
        <strong>{meta.title}</strong>
        {run.suspect && <span className="mono muted small" title={run.suspect}>suspect {short(run.suspect)}{run.suspectRole && run.suspectRole !== "sender" ? ` (${run.suspectRole === "to" ? "contract" : "spender"})` : ""}</span>}
        {!run.suspect && run.sender && <span className="mono muted small" title={run.sender}>from {short(run.sender)}</span>}
        {run.score !== undefined && <span className={`score small sev-${severity(run.score)}`}>score {run.score.toFixed(3)}</span>}
        <span className={`badge ${run.outcome}`}>{run.outcome === "running" && <Spinner width={12} height={12} />}{label}</span>
      </header>
      <ol className="stepper" style={{ gridTemplateColumns: `repeat(${run.stages.length}, minmax(0, 1fr))` }}>
        {run.stages.map((s) => (
          <li key={s.key} className={`step ${s.state}`} title={`${s.title}: ${s.detail ?? ""}`}>
            <span className="node">{s.state === "done" ? <Check width={11} height={11} /> : s.state === "active" ? <span className="dot-pulse" /> : null}</span>
            <span className="step-label">{s.label}</span>
          </li>
        ))}
      </ol>
      <p className="run-status small">{status}</p>
    </article>
  );
}
