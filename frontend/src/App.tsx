import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { formatEther, isAddress } from "ethers";
import {
  api, ApiError, loadSession, saveSession, subscribe,
  type Alert, type ChainConfig, type Proposal, type Session, type Stats, type StreamEvent,
} from "./api";
import { connectWallet, errorMessage, multisigCall, type Wallet } from "./wallet";

const short = (a?: string | null, n = 6) => (a ? `${a.slice(0, n)}…${a.slice(-4)}` : "—");
const ago = (unix: number) => {
  const s = Math.max(0, Math.round(Date.now() / 1000 - unix));
  return s < 60 ? `${s}s ago` : s < 3600 ? `${Math.round(s / 60)}m ago` : `${Math.round(s / 3600)}h ago`;
};
const eth = (wei: string) => { try { return `${Number(formatEther(BigInt(wei))).toLocaleString(undefined, { maximumFractionDigits: 4 })} ETH`; } catch { return wei; } };
const REFRESH_ON = new Set(["alert", "alert_recorded", "alert_error", "proposal_submitted", "proposal_confirmed", "proposal_executed"]);

export default function App() {
  const [session, setSession] = useState<Session | null>(loadSession);
  const logout = useCallback(() => { saveSession(null); setSession(null); }, []);
  if (!session) return <Login onLogin={(s) => { saveSession(s); setSession(s); }} />;
  return <Dashboard session={session} onLogout={logout} />;
}

function Login({ onLogin }: { onLogin: (s: Session) => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [demo, setDemo] = useState(false);
  useEffect(() => { api<{ demo: boolean }>("/auth/options", null).then((o) => setDemo(o.demo)).catch(() => {}); }, []);
  const tryDemo = async () => {
    setBusy(true); setErr(null);
    try { onLogin(await api<Session>("/auth/demo", null, { method: "POST" })); }
    catch (e) { setErr(e instanceof ApiError ? e.message : "Cannot reach the backend"); }
    finally { setBusy(false); }
  };
  const submit = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy(true); setErr(null);
    try { onLogin(await api<Session>("/auth/login", null, { method: "POST", body: JSON.stringify({ username, password }) })); }
    catch (e) { setErr(e instanceof ApiError ? e.message : "Cannot reach the backend"); }
    finally { setBusy(false); }
  };
  return (
    <main className="login">
      <form className="card login-card" onSubmit={submit}>
        <h1>Mempool Monitor</h1>
        <p className="muted">Sign in to view alerts and govern bans.</p>
        <label>Username<input autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required /></label>
        <label>Password<input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required /></label>
        {err && <div className="error" role="alert">{err}</div>}
        <button className={demo ? "" : "primary"} disabled={busy}>{busy ? "Signing in…" : "Sign in"}</button>
        {demo && (
          <>
            <div className="divider"><span>or</span></div>
            <button type="button" className="primary" disabled={busy} onClick={tryDemo}>Try the live demo</button>
            <p className="muted small">Public demo on a private test chain. Simulate attacks and watch them get caught, scored and banned. Resets when idle.</p>
          </>
        )}
      </form>
    </main>
  );
}

function Dashboard({ session, onLogout }: { session: Session; onLogout: () => void }) {
  const { token, role } = session;
  const [cfg, setCfg] = useState<ChainConfig | null>(null);
  const [stats, setStats] = useState<Stats | null>(null);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [proposals, setProposals] = useState<Proposal[]>([]);
  const [feed, setFeed] = useState<StreamEvent[]>([]);
  const [live, setLive] = useState(false);
  const [wallet, setWallet] = useState<Wallet | null>(null);
  const [toast, setToast] = useState<{ kind: "ok" | "err"; msg: string } | null>(null);
  const [loadErr, setLoadErr] = useState<string | null>(null);
  const refreshTimer = useRef<number | null>(null);

  const notify = (kind: "ok" | "err", msg: string) => { setToast({ kind, msg }); window.setTimeout(() => setToast(null), 5000); };

  const refresh = useCallback(async () => {
    // Each panel updates as soon as its own request lands; one slow chain read never blanks the page.
    const load = <T,>(path: string, set: (v: T) => void) => api<T>(path, token).then(set);
    const results = await Promise.allSettled([
      load<ChainConfig>("/api/config", setCfg), load<Stats>("/api/stats", setStats),
      load<Alert[]>("/api/alerts?limit=100", setAlerts), load<Proposal[]>("/api/proposals?limit=30", setProposals),
    ]);
    const failed = results.filter((r): r is PromiseRejectedResult => r.status === "rejected").map((r) => r.reason);
    if (failed.some((e) => e instanceof ApiError && e.status === 401)) return onLogout();
    setLoadErr(failed.length ? errorMessage(failed[0]) : null);
  }, [token, onLogout]);

  const scheduleRefresh = useCallback(() => {
    if (refreshTimer.current) return;
    refreshTimer.current = window.setTimeout(() => { refreshTimer.current = null; void refresh(); }, 400);
  }, [refresh]);

  useEffect(() => { void refresh(); const t = window.setInterval(refresh, 15000); return () => window.clearInterval(t); }, [refresh]);
  useEffect(() => subscribe(token, (e) => {
    setFeed((f) => [e, ...f].slice(0, 200));
    if (REFRESH_ON.has(e.event)) scheduleRefresh();
  }, setLive), [token, scheduleRefresh]);
  useEffect(() => {
    const ms = session.expires_at * 1000 - Date.now();
    const t = window.setTimeout(onLogout, Math.max(0, ms));
    return () => window.clearTimeout(t);
  }, [session.expires_at, onLogout]);

  const isOwner = useMemo(
    () => !!(wallet && cfg?.multisig.owners.some((o) => o.toLowerCase() === wallet.address.toLowerCase())),
    [wallet, cfg],
  );
  const wrongChain = !!(wallet && cfg && wallet.chainId !== cfg.chainId);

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
          <span className={`dot ${live ? "on" : "off"}`} title={live ? "Live stream connected" : "Stream disconnected"} />
          <strong>Mempool Monitor</strong>
          {cfg && <span className="muted small">chain {cfg.chainId} · block {cfg.blockNumber} · threshold {cfg.threshold}</span>}
        </div>
        <div className="row">
          {wallet ? (
            <span className={`pill ${isOwner ? "ok" : ""}`} title={wallet.address}>
              {short(wallet.address)} {isOwner ? "· owner" : "· not an owner"}{wrongChain ? " · wrong network" : ""}
            </span>
          ) : <button onClick={onConnect}>Connect wallet</button>}
          <span className="pill">{session.username} · {role}</span>
          <button className="ghost" onClick={onLogout}>Sign out</button>
        </div>
      </header>

      {cfg?.demo && (
        <div className="banner info">
          Public demo: a private Hardhat chain runs inside the server, so nothing touches a real network. Press a
          <strong> Simulate attack</strong> button and watch the live feed. Bans execute automatically here; in
          production, human multisig owners confirm them from their wallets.
        </div>
      )}
      {loadErr && <div className="banner error">Backend problem: {loadErr}</div>}
      {stats && !stats.monitor.running && <div className="banner warn">Mempool monitor is not running.</div>}

      <section className="tiles">
        <Tile label="Txs scored" value={stats?.monitor.scored} />
        <Tile label="Flagged" value={stats?.monitor.flagged} />
        <Tile label="Alerts (24h)" value={stats?.last_24h} />
        <Tile label="Banned" value={stats ? stats.by_status.banned ?? 0 : undefined} />
        <Tile label="Monitor errors" value={stats?.monitor.errors} warn={!!stats?.monitor.errors} />
      </section>

      <div className="grid">
        <section className="card span2">
          <h2>Alerts</h2>
          <AlertsTable alerts={alerts} />
        </section>

        <section className="card">
          <h2>Ban proposals <span className="muted small">{cfg ? `${cfg.multisig.required}-of-${cfg.multisig.owners.length} multisig` : ""}</span></h2>
          <ProposalList proposals={proposals} wallet={wallet} isOwner={isOwner && !wrongChain} onAction={onMultisig} />
        </section>

        <section className="card">
          <h2>Live feed</h2>
          <Feed events={feed} />
        </section>

        {(role === "operator" || role === "admin") && (
          <section className="card">
            <h2>Manual action</h2>
            <ManualProposal token={token} onDone={(m, ok) => { notify(ok ? "ok" : "err", m); void refresh(); }} />
          </section>
        )}

        {(role === "admin" || cfg?.demo) && cfg?.simulationEnabled && (
          <section className="card">
            <h2>Simulate attack <span className="muted small">local chain only</span></h2>
            <Simulate token={token} onDone={(m, ok) => notify(ok ? "ok" : "err", m)} />
          </section>
        )}
      </div>

      {toast && <div className={`toast ${toast.kind}`} role="status">{toast.msg}</div>}
    </div>
  );
}

function Tile({ label, value, warn }: { label: string; value?: number; warn?: boolean }) {
  return <div className={`tile ${warn ? "warn" : ""}`}><div className="muted small">{label}</div><div className="tile-value">{value ?? "—"}</div></div>;
}

function scoreClass(s: number) { return s >= 0.9 ? "sev-high" : s >= 0.7 ? "sev-mid" : "sev-low"; }

function AlertsTable({ alerts }: { alerts: Alert[] }) {
  if (!alerts.length) return <p className="muted">No alerts yet. Flagged mempool transactions will appear here.</p>;
  return (
    <div className="table-wrap">
      <table>
        <thead><tr><th>When</th><th>Sender</th><th>Value</th><th>Score</th><th>Reasons</th><th>Status</th></tr></thead>
        <tbody>
          {alerts.map((a) => (
            <tr key={a.id}>
              <td className="nowrap">{ago(a.created_at)}</td>
              <td className="mono" title={a.sender}>{short(a.sender)}</td>
              <td className="nowrap">{eth(a.value_wei)}</td>
              <td><span className={`score ${scoreClass(a.score)}`}>{a.score.toFixed(3)}</span></td>
              <td>{a.reasons.map((r) => <span key={r.rule} className="tag" title={r.detail}>{r.rule}</span>)}</td>
              <td><span className={`status st-${a.status}`} title={a.error ?? undefined}>{a.status.replace("_", " ")}</span>
                {a.proposal_id != null && <span className="muted small"> #{a.proposal_id}</span>}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function ProposalList({ proposals, wallet, isOwner, onAction }: {
  proposals: Proposal[]; wallet: Wallet | null; isOwner: boolean;
  onAction: (fn: "confirmTransaction" | "executeTransaction" | "revokeConfirmation", id: number) => void;
}) {
  if (!proposals.length) return <p className="muted">No proposals.</p>;
  const me = wallet?.address.toLowerCase();
  return (
    <ul className="list">
      {proposals.map((p) => {
        const mine = !!me && p.confirmed_by.some((a) => a.toLowerCase() === me);
        const ready = p.confirmations >= p.required;
        return (
          <li key={p.id} className="prop">
            <div>
              <strong>#{p.id} {p.action ?? "call"}</strong> <span className="mono" title={p.target ?? p.to}>{short(p.target ?? p.to)}</span>
              <div className="muted small">{p.executed ? "executed" : `${p.confirmations}/${p.required} confirmations`}</div>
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
      {!wallet && <li className="muted small">Connect an owner wallet to confirm or execute proposals.</li>}
    </ul>
  );
}

function Feed({ events }: { events: StreamEvent[] }) {
  if (!events.length) return <p className="muted">Waiting for events…</p>;
  return (
    <ul className="feed">
      {events.map((e, i) => {
        const d = e.data as Record<string, string | number>;
        const detail = e.event === "tx_scored" ? `${short(String(d.from))} → score ${d.score}`
          : e.event === "alert" ? `${short(String(d.sender))} flagged (${Number(d.score).toFixed(3)})`
          : d.proposal_id != null ? `proposal #${d.proposal_id}${d.target ? ` ${short(String(d.target))}` : ""}`
          : d.error ? String(d.error).slice(0, 120) : "";
        return (
          <li key={`${e.ts}-${i}`} className={`ev ev-${e.event}`}>
            <span className="muted small nowrap">{new Date(e.ts * 1000).toLocaleTimeString()}</span>
            <span className="ev-name">{e.event.replace(/_/g, " ")}</span>
            <span className="small">{detail}</span>
          </li>
        );
      })}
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
      onDone(r.status === "noop" ? `Nothing to do: address is already ${action === "ban" ? "banned" : "not banned"}`
        : `Proposal ${r.proposal_id ?? ""} ${r.status}`, r.status !== "noop");
      setAddress(""); setReason("");
    } catch (e) { onDone(errorMessage(e), false); } finally { setBusy(false); }
  };
  return (
    <form className="stack" onSubmit={submit}>
      <div className="row">
        <select value={action} onChange={(e) => setAction(e.target.value as "ban" | "unban")} aria-label="Action">
          <option value="ban">Ban</option><option value="unban">Unban</option>
        </select>
        <input className="grow mono" placeholder="0x address" value={address} onChange={(e) => setAddress(e.target.value.trim())}
          aria-invalid={!!address && !valid} />
      </div>
      <input placeholder="Reason (optional)" maxLength={256} value={reason} onChange={(e) => setReason(e.target.value)} />
      <button className="primary" disabled={!valid || busy}>{busy ? "Submitting…" : "Submit multisig proposal"}</button>
    </form>
  );
}

function Simulate({ token, onDone }: { token: string; onDone: (msg: string, ok: boolean) => void }) {
  const [busy, setBusy] = useState<string | null>(null);
  const run = async (type: string) => {
    setBusy(type);
    try {
      const r = await api<{ sent: string[] }>("/api/simulate", token, { method: "POST", body: JSON.stringify({ type, count: 1 }) });
      onDone(`Sent ${r.sent.length} ${type} tx`, true);
    } catch (e) { onDone(errorMessage(e), false); } finally { setBusy(null); }
  };
  return (
    <div className="row wrap">
      {[["high_value", "High-value drain"], ["unlimited_approval", "Unlimited approve()"], ["exploit_like", "Exploit-like call"]].map(([k, l]) => (
        <button key={k} disabled={!!busy} onClick={() => run(k)}>{busy === k ? "Sending…" : l}</button>
      ))}
    </div>
  );
}
