export const API_BASE: string = (import.meta.env.VITE_API_BASE as string | undefined) ?? "http://127.0.0.1:8000";

export type Role = "viewer" | "operator" | "admin";
export interface Session { token: string; role: Role; username: string; expires_at: number }

export interface Reason { rule: string; score: number; detail: string }
export interface Alert {
  id: number; tx_hash: string; sender: string; suspect: string | null; suspect_role: string | null; recipient: string | null; value_wei: string;
  score: number; model_score: number | null; rule_score: number | null; reasons: Reason[];
  source: string; status: string; proposal_id: number | null; onchain_tx: string | null;
  error: string | null; created_by: string | null; created_at: number;
}
export interface Proposal {
  id: number; to: string; value: number; data: string; executed: boolean; confirmations: number;
  required: number; action: string | null; target: string | null; confirmed_by: string[];
}
export interface ChainConfig {
  chainId: number; blockNumber: number; threshold: number | null; reviewThreshold?: number | null; simulationEnabled: boolean; autoProposeBan: boolean; demo?: boolean;
  multisig: { address: string; owners: string[]; required: number; abi: unknown[] };
  alertManager: { address: string; abi: unknown[]; alertsCount: number };
  operator: { address: string | null; isOwner: boolean; isReporter: boolean };
}
export interface Stats {
  total: number; last_24h: number; by_status: Record<string, number>; subscribers: number;
  monitor: { scored: number; flagged: number; review?: number; errors: number; running: boolean; last_poll: number };
}
export interface StreamEvent { event: string; ts: number; data: Record<string, unknown> }

export class ApiError extends Error {
  constructor(public status: number, message: string) { super(message); }
}

const SESSION_KEY = "mm.session";

export function loadSession(): Session | null {
  try {
    const s = JSON.parse(sessionStorage.getItem(SESSION_KEY) || "null") as Session | null;
    return s && s.expires_at * 1000 > Date.now() ? s : null;
  } catch { return null; }
}
export function saveSession(s: Session | null) {
  try { s ? sessionStorage.setItem(SESSION_KEY, JSON.stringify(s)) : sessionStorage.removeItem(SESSION_KEY); } catch { /* storage blocked */ }
}

export async function api<T>(path: string, token: string | null, init: RequestInit = {}): Promise<T> {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (token) headers.Authorization = `Bearer ${token}`;
  const r = await fetch(API_BASE + path, { ...init, headers: { ...headers, ...(init.headers as object) } });
  if (!r.ok) {
    let msg = r.statusText;
    try { const j = await r.json(); msg = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail); } catch { /* not json */ }
    throw new ApiError(r.status, msg);
  }
  return r.json() as Promise<T>;
}

/** SSE over fetch so we can send the Authorization header (EventSource cannot). Reconnects with backoff. */
export function subscribe(token: string, onEvent: (e: StreamEvent) => void, onStatus: (live: boolean) => void): () => void {
  let stopped = false;
  let ctrl: AbortController | null = null;
  let backoff = 1000;

  const run = async () => {
    while (!stopped) {
      ctrl = new AbortController();
      try {
        const r = await fetch(`${API_BASE}/sse/alerts`, { headers: { Authorization: `Bearer ${token}` }, signal: ctrl.signal });
        if (r.status === 401) { onStatus(false); return; }
        if (!r.ok || !r.body) throw new Error(String(r.status));
        onStatus(true); backoff = 1000;
        const reader = r.body.pipeThrough(new TextDecoderStream()).getReader();
        let buf = "";
        for (;;) {
          const { value, done } = await reader.read();
          if (done) break;
          buf += value;
          let i;
          while ((i = buf.indexOf("\n\n")) >= 0) {
            const chunk = buf.slice(0, i); buf = buf.slice(i + 2);
            const data = chunk.split("\n").filter((l) => l.startsWith("data: ")).map((l) => l.slice(6)).join("\n");
            if (data) { try { onEvent(JSON.parse(data)); } catch { /* ignore malformed */ } }
          }
        }
      } catch { /* network error or abort */ }
      onStatus(false);
      if (stopped) return;
      await new Promise((res) => setTimeout(res, backoff));
      backoff = Math.min(backoff * 2, 30000);
    }
  };
  void run();
  return () => { stopped = true; ctrl?.abort(); };
}
