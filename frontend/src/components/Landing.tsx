import { useEffect, useState } from "react";
import { api, ApiError, type Session } from "../api";
import { Arrow, Check, Github, Logo, Shield, Spinner } from "../icons";

export const REPO_URL = "https://github.com/Peppo250/Blockchain-Mempool-Monitor";

const STEPS = [
  { title: "Watch the mempool", body: "Every pending transaction is pulled from the node before it is mined." },
  { title: "Score the risk", body: "An ML model and explainable rules (drains, unlimited approvals, exploit-style calls) rate each one." },
  { title: "Log it on-chain", body: "Suspicious transactions are written to an AlertManager contract as a permanent audit trail." },
  { title: "Ban by multisig", body: "A ban is proposed to an M-of-N multisig, so no single key can blacklist anyone." },
];

export function Landing({ onLogin }: { onLogin: (s: Session) => void }) {
  const [demo, setDemo] = useState<boolean | null>(null);
  const [showLogin, setShowLogin] = useState(false);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState<"demo" | "login" | null>(null);

  useEffect(() => {
    api<{ demo: boolean }>("/auth/options", null).then((o) => { setDemo(o.demo); if (!o.demo) setShowLogin(true); })
      .catch(() => { setDemo(false); setShowLogin(true); });
  }, []);

  const fail = (e: unknown) => setErr(e instanceof ApiError ? e.message : "Can't reach the server. If the demo was asleep, give it a few seconds and retry.");

  const tryDemo = async () => {
    setBusy("demo"); setErr(null);
    try { onLogin(await api<Session>("/auth/demo", null, { method: "POST" })); } catch (e) { fail(e); } finally { setBusy(null); }
  };
  const login = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy("login"); setErr(null);
    try { onLogin(await api<Session>("/auth/login", null, { method: "POST", body: JSON.stringify({ username, password }) })); }
    catch (e) { fail(e); } finally { setBusy(null); }
  };

  return (
    <div className="landing">
      <header className="landing-nav">
        <div className="brand"><Logo width={26} height={26} /><strong>Mempool Monitor</strong></div>
        <a className="nav-link" href={REPO_URL} target="_blank" rel="noreferrer"><Github /> Source</a>
      </header>

      <main className="hero">
        <section className="hero-copy">
          <p className="eyebrow"><Shield width={14} height={14} /> Ethereum security · open source</p>
          <h1>Catch malicious transactions while they're still in the mempool.</h1>
          <p className="lede">
            Mempool Monitor scores every pending transaction, explains why it looks dangerous, writes the
            alert on-chain and routes the ban through a multisig, all before a human has refreshed a block explorer.
          </p>

          {demo !== false && (
            <div className="cta-row">
              <button className="primary big" onClick={tryDemo} disabled={busy !== null || demo === null}>
                {busy === "demo" ? <><Spinner /> Starting demo…</> : <>Try the live demo <Arrow /></>}
              </button>
              <span className="muted small">No sign-up. A private test chain, so nothing touches real funds.</span>
            </div>
          )}
          {err && <div className="error" role="alert">{err}</div>}

          <ol className="steps">
            {STEPS.map((s, i) => (
              <li key={s.title}><span className="step-n">{i + 1}</span><div><strong>{s.title}</strong><p className="muted">{s.body}</p></div></li>
            ))}
          </ol>
        </section>

        <aside className="hero-side">
          <PipelinePreview />
          {demo && !showLogin && (
            <button className="link-btn" onClick={() => setShowLogin(true)}>Operator sign in</button>
          )}
          {showLogin && (
            <form className="card login-card" onSubmit={login}>
              <h2>Operator sign in</h2>
              <label>Username<input autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required /></label>
              <label>Password<input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required /></label>
              <button className={demo ? "" : "primary"} disabled={busy !== null}>{busy === "login" ? "Signing in…" : "Sign in"}</button>
            </form>
          )}
        </aside>
      </main>

      <footer className="landing-foot muted small">
        Solidity · Hardhat · FastAPI · web3.py · React. MIT licensed. <a href={REPO_URL} target="_blank" rel="noreferrer">View on GitHub</a>
      </footer>
    </div>
  );
}

/** Static illustration of one caught transaction: the same stages the live tracker shows. */
function PipelinePreview() {
  const rows: [string, string, string?][] = [
    ["Caught in mempool", "0x9965…A4dc → 75 ETH"],
    ["Risk score", "0.999", "high"],
    ["Reasons", "ML model · High value"],
    ["Logged on-chain", "AlertManager #12"],
    ["Owners confirm", "2 of 2 signatures"],
  ];
  return (
    <div className="card preview" aria-label="Example of a detected transaction">
      <div className="preview-head"><span className="pulse" /> Pending transaction</div>
      <ul>
        {rows.map(([k, v, sev]) => (
          <li key={k}><span className="tick"><Check width={12} height={12} /></span><span className="muted">{k}</span><span className={sev ? `score sev-${sev}` : "mono"}>{v}</span></li>
        ))}
      </ul>
      <div className="preview-foot"><span className="badge banned">Banned</span><span className="muted small">9.8 s after it was detected</span></div>
    </div>
  );
}
