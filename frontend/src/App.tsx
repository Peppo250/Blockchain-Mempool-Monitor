import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  api, ApiError, loadSession, saveSession, subscribe,
  type Alert, type ChainConfig, type Proposal, type Session, type Stats, type StreamEvent,
} from "./api";
import { connectWallet, errorMessage, multisigCall, type Wallet } from "./wallet";
import { ago, eth, ruleLabel, severity, short, statusLabel } from "./format";
import { buildRuns, type AttackType, type Launch } from "./pipeline";
import { Github, Logo } from "./icons";
import { Landing, REPO_URL } from "./components/Landing";
import { AttackLab } from "./components/AttackLab";
import { AlertDrawer } from "./components/AlertDrawer";
import { Feed } from "./components/Feed";
import { Governance } from "./components/Governance";

const REFRESH_ON = new Set(["alert", "alert_recorded", "alert_error", "proposal_submitted", "proposal_confirmed", "proposal_executed"]);
const MAX_EVENTS = 400;
const MAX_RUNS = 6;

export default function App() {
  const [session, setSession] = useState<Session | null>(loadSession);
  const logout = useCallback(() => { saveSession(null); setSession(null); }, []);
  if (!session) return <Landing onLogin={(s) => { saveSession(s); setSession(s); }} />;
  return <Dashboard session={session} onLogout={logout} />;
}

function Dashboard({ session, onLogout }: { session: Session; onLogout: () => void }) {
  const { token, role } = session;
  const [cfg, setCfg] = useState<ChainConfig | null>(null);
  const [stats, setStats] = useState<Stats | null>(null);
  const [alerts, setAlerts] = useState<Alert[] | null>(null);
  const [proposals, setProposals] = useState<Proposal[]>([]);
  const [events, setEvents] = useState<StreamEvent[]>([]);
  const [live, setLive] = useState(false);
  const [wallet, setWallet] = useState<Wallet | null>(null);
  const [toast, setToast] = useState<{ kind: "ok" | "err"; msg: string } | null>(null);
  const [loadErr, setLoadErr] = useState<string | null>(null);
  const [launches, setLaunches] = useState<Launch[]>([]);
  const [launching, setLaunching] = useState<AttackType | null>(null);
  const [openAlert, setOpenAlert] = useState<Alert | null>(null);
  const refreshTimer = useRef<number | null>(null);
  const toastTimer = useRef<number | null>(null);
  const launchSeq = useRef(0);

  const notify = useCallback((kind: "ok" | "err", msg: string) => {
    setToast({ kind, msg });
    if (toastTimer.current) window.clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => setToast(null), 5000);
  }, []);

  const refresh = useCallback(async () => {
    // Each panel updates as soon as its own request lands; one slow chain read never blanks the page.
    const load = <T,>(path: string, set: (v: T) => void) => api<T>(path, token).then(set);
    const results = await Promise.allSettled([
      load<ChainConfig>("/api/config", setCfg), load<Stats>("/api/stats", setStats),
      load<Alert[]>("/api/alerts?limit=100", setAlerts), load<Proposal[]>("/api/proposals?limit=20", setProposals),
    ]);
    const failed = results.filter((r): r is PromiseRejectedResult => r.status === "rejected").map((r) => r.reason);
    if (failed.some((e) => e instanceof ApiError && e.status === 401)) return onLogout();
    setLoadErr(failed.length ? errorMessage(failed[0]) : null);
  }, [token, onLogout]);

  const scheduleRefresh = useCallback(() => {
    if (refreshTimer.current) return;
    refreshTimer.current = window.setTimeout(() => { refreshTimer.current = null; void refresh(); }, 500);
  }, [refresh]);

  useEffect(() => { void refresh(); const t = window.setInterval(refresh, 15000); return () => window.clearInterval(t); }, [refresh]);
  useEffect(() => subscribe(token, (e) => {
    setEvents((f) => [e, ...f].slice(0, MAX_EVENTS));
    if (REFRESH_ON.has(e.event)) scheduleRefresh();
  }, setLive), [token, scheduleRefresh]);
  useEffect(() => {
    const t = window.setTimeout(onLogout, Math.max(0, session.expires_at * 1000 - Date.now()));
    return () => window.clearTimeout(t);
  }, [session.expires_at, onLogout]);

  const threshold = cfg?.threshold ?? 0.8;
  const reviewThreshold = cfg?.reviewThreshold ?? threshold;
  const required = cfg?.multisig.required ?? 2;
  const runs = useMemo(() => buildRuns(launches, events, threshold, required, reviewThreshold).reverse(),
    [launches, events, threshold, required, reviewThreshold]);
  const isOwner = useMemo(
    () => !!(wallet && cfg?.multisig.owners.some((o) => o.toLowerCase() === wallet.address.toLowerCase())), [wallet, cfg]);
  const wrongChain = !!(wallet && cfg && wallet.chainId !== cfg.chainId);
  const canSimulate = !!cfg?.simulationEnabled && (role === "admin" || !!cfg?.demo);
  const canPropose = role === "operator" || role === "admin";

  const launch = async (type: AttackType) => {
    const id = ++launchSeq.current;
    setLaunching(type);
    setLaunches((l) => [...l, { id, type, hash: null, at: Date.now() }].slice(-MAX_RUNS));
    try {
      const r = await api<{ sent: string[] }>("/api/simulate", token, { method: "POST", body: JSON.stringify({ type, count: 1 }) });
      setLaunches((l) => l.map((x) => (x.id === id ? { ...x, hash: r.sent[0] ?? null } : x)));
    } catch (e) {
      setLaunches((l) => l.map((x) => (x.id === id ? { ...x, error: errorMessage(e) } : x)));
      notify("err", errorMessage(e));
    } finally { setLaunching(null); }
  };

  const onConnect = async () => { try { setWallet(await connectWallet()); } catch (e) { notify("err", errorMessage(e)); } };
  const onMultisig = async (fn: "confirmTransaction" | "executeTransaction" | "revokeConfirmation", id: number) => {
    if (!wallet || !cfg) return;
    try {
      const h = await multisigCall(wallet, cfg.multisig.address, cfg.multisig.abi, fn, id);
      notify("ok", `${fn.replace("Transaction", "")} #${id} mined: ${short(h, 10)}`); void refresh();
    } catch (e) { notify("err", errorMessage(e)); }
  };

  return (
    <div className="app">
      <header className="topbar">
        <div className="brand">
          <Logo width={26} height={26} />
          <strong>Mempool Monitor</strong>
          {cfg && <span className="chip">chain {cfg.chainId}{cfg.demo ? " · private demo chain" : ""}</span>}
        </div>
        <div className="row wrap">
          {!cfg?.demo && (wallet ? (
            <span className={`chip ${isOwner ? "ok" : ""}`} title={wallet.address}>
              {short(wallet.address)} · {isOwner ? "owner" : "not an owner"}{wrongChain ? " · wrong network" : ""}
            </span>
          ) : <button onClick={onConnect}>Connect wallet</button>)}
          <a className="icon-btn" href={REPO_URL} target="_blank" rel="noreferrer" aria-label="Source on GitHub" title="Source on GitHub"><Github /></a>
          <span className="chip">{session.username} · {role}</span>
          <button className="ghost" onClick={onLogout}>{cfg?.demo && session.username === "demo" ? "Exit demo" : "Sign out"}</button>
        </div>
      </header>

      {cfg?.demo && (
        <div className="banner info">
          <strong>You're in the public demo.</strong> A private Hardhat chain runs inside this server, so nothing touches real funds.
          Launch an attack and follow it through the pipeline. Here the multisig signatures come from test keys; in production, human owners sign from their own wallets.
        </div>
      )}
      {loadErr && <div className="banner error">Backend problem: {loadErr}</div>}
      {stats && !stats.monitor.running && <div className="banner warn">The mempool monitor is not running.</div>}

      <section className="tiles" aria-label="Summary">
        <Tile label="Transactions scored" value={stats?.monitor.scored} />
        <Tile label="Flagged" value={stats?.monitor.flagged} />
        <Tile label="Addresses banned" value={stats ? stats.by_status.banned ?? 0 : undefined} tone="ok" />
        <Tile label="Needs review" value={stats?.monitor.review} tone="warn" hint="scored between the review and act thresholds" />
        <Tile label="Act / review threshold" value={cfg?.threshold != null ? `${cfg.threshold.toFixed(3)} / ${(cfg.reviewThreshold ?? cfg.threshold).toFixed(2)}` : undefined}
          hint="act: ~0.1% false alarms on mainnet traffic, logs on-chain and proposes a ban. review: ~1%, human triage only" />
        {!!stats?.monitor.errors && <Tile label="Monitor errors" value={stats.monitor.errors} tone="warn" />}
      </section>

      <div className="main-grid">
        {canSimulate || cfg?.demo
          ? <AttackLab runs={runs} busy={launching} onLaunch={launch}
              disabledReason={cfg && !cfg.simulationEnabled ? "Simulation is disabled on this deployment." : null} />
          : null}
        <Feed events={events} live={live} />
      </div>

      <section className="card" aria-labelledby="alerts-title">
        <div className="section-head">
          <div>
            <h2 id="alerts-title">Alerts</h2>
            <p className="muted small">Every transaction that crossed the threshold. Select one to see why it was flagged.</p>
          </div>
        </div>
        <AlertsTable alerts={alerts} onOpen={setOpenAlert} />
      </section>

      <Governance cfg={cfg} proposals={proposals} wallet={wallet} isOwner={isOwner && !wrongChain} canPropose={canPropose}
        token={token} onAction={onMultisig} onNotify={(m, ok) => { notify(ok ? "ok" : "err", m); void refresh(); }} />

      <footer className="app-foot muted small">
        Mempool Monitor · open source (MIT) · <a href={REPO_URL} target="_blank" rel="noreferrer">GitHub</a>
      </footer>

      {openAlert && <AlertDrawer alert={openAlert} threshold={threshold} onClose={() => setOpenAlert(null)} />}
      {toast && <div className={`toast ${toast.kind}`} role="status">{toast.msg}</div>}
    </div>
  );
}

function Tile({ label, value, tone, hint }: { label: string; value?: number | string; tone?: "ok" | "warn"; hint?: string }) {
  return (
    <div className={`tile ${tone ?? ""}`} title={hint}>
      <div className="muted small">{label}</div>
      <div className="tile-value">{value ?? <span className="skeleton" />}</div>
    </div>
  );
}

function AlertsTable({ alerts, onOpen }: { alerts: Alert[] | null; onOpen: (a: Alert) => void }) {
  if (alerts === null) return <div className="skeleton-block" />;
  if (!alerts.length) return <p className="muted empty-hint">No alerts yet. Launch an attack in the lab and it will land here within a few seconds.</p>;
  return (
    <div className="table-wrap">
      <table>
        <thead><tr><th>Detected</th><th>Suspect</th><th>Value</th><th>Score</th><th>Why</th><th>Status</th></tr></thead>
        <tbody>
          {alerts.map((a) => (
            <tr key={a.id} tabIndex={0} className="clickable" onClick={() => onOpen(a)}
              onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && (e.preventDefault(), onOpen(a))}
              aria-label={`Alert ${a.id}, score ${a.score.toFixed(3)}, ${statusLabel(a.status)}`}>
              <td className="nowrap">{ago(a.created_at)}</td>
              <td className="mono" title={`suspect ${a.suspect ?? a.sender} (signed by ${a.sender})`}>{short(a.suspect ?? a.sender)}
                {a.suspect_role && a.suspect_role !== "sender" && <span className="muted small"> {a.suspect_role === "to" ? "contract" : "spender"}</span>}</td>
              <td className="nowrap">{eth(a.value_wei)}</td>
              <td><ScoreCell score={a.score} /></td>
              <td>{a.reasons.map((r) => <span key={r.rule} className="tag" title={r.detail}>{ruleLabel(r.rule)}</span>)}</td>
              <td className="nowrap"><span className={`badge st-${a.status}`} title={a.error ?? undefined}>{statusLabel(a.status)}</span>
                {a.proposal_id != null && <span className="muted small"> #{a.proposal_id}</span>}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function ScoreCell({ score }: { score: number }) {
  const sev = severity(score);
  return (
    <span className="scorecell">
      <span className={`score sev-${sev}`}>{score.toFixed(3)}</span>
      <span className="minibar"><span className={`sev-bg-${sev}`} style={{ width: `${Math.min(100, score * 100)}%` }} /></span>
    </span>
  );
}
