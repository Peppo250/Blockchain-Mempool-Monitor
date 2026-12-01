import type { Reason, StreamEvent } from "./api";
import { ruleLabel } from "./format";

export type AttackType = "approval_drain" | "claim_scam" | "free_order" | "address_poisoning" | "normal_payment" | "token_transfer";

export interface Launch { id: number; type: AttackType; hash: string | null; error?: string; at: number }

export type StageState = "done" | "active" | "pending" | "skipped";
export interface Stage { key: string; label: string; title: string; detail?: string; state: StageState; t?: number }

export interface Run {
  launch: Launch;
  score?: number;
  sender?: string;
  suspect?: string;
  suspectRole?: string;
  reasons: Reason[];
  alertId?: number;
  proposalId?: number;
  confirmations: number;
  outcome: "running" | "banned" | "allowed" | "review" | "failed";
  stages: Stage[];
  elapsed?: number; // seconds from detection to final state (server clock)
}

const lc = (v: unknown) => String(v ?? "").toLowerCase();

/**
 * Derive each launched attack's progress from the event stream. Pure and order-tolerant: events that
 * arrived before the simulate request returned its tx hash are still matched.
 */
export function buildRuns(launches: Launch[], eventsNewestFirst: StreamEvent[], threshold: number, required: number, reviewThreshold = threshold): Run[] {
  const events = [...eventsNewestFirst].reverse();
  return launches.map((launch) => {
    const run: Run = { launch, reasons: [], confirmations: 0, outcome: "running", stages: [] };
    let tier: string | undefined;
    let tScored: number | undefined, tAlert: number | undefined, tRecorded: number | undefined,
      tProposed: number | undefined, tBanned: number | undefined;
    const confirmTimes: number[] = [];
    const hash = lc(launch.hash);

    if (hash) {
      for (const e of events) {
        const d = e.data;
        if (e.event === "tx_scored" && lc(d.tx) === hash && tScored === undefined) {
          run.score = Number(d.score); run.sender = String(d.from); tScored = e.ts;
        } else if (e.event === "alert" && lc(d.tx_hash) === hash) {
          run.alertId = Number(d.id); run.sender = String(d.sender);
          run.suspect = String(d.suspect || d.sender); run.suspectRole = String(d.suspect_role || "sender");
          tier = String(d.status || "flagged");
          run.reasons = (d.reasons as Reason[]) ?? []; run.score = Number(d.score); tAlert = e.ts;
        } else if (e.event === "alert_recorded" && run.alertId !== undefined && Number(d.alert_id) === run.alertId) {
          tRecorded = e.ts;
        } else if (e.event === "proposal_submitted" && run.suspect && run.proposalId === undefined
          && d.action === "ban" && lc(d.target) === lc(run.suspect)) {
          run.proposalId = Number(d.proposal_id); tProposed = e.ts;
        } else if (e.event === "proposal_confirmed" && run.proposalId !== undefined && Number(d.proposal_id) === run.proposalId) {
          run.confirmations += 1; confirmTimes.push(e.ts);
        } else if (e.event === "proposal_executed" && run.proposalId !== undefined && Number(d.proposal_id) === run.proposalId) {
          tBanned = e.ts;
        }
      }
    }

    const below = run.score !== undefined && run.score < reviewThreshold && tAlert === undefined;
    const review = tier === "review";
    if (launch.error) run.outcome = "failed";
    else if (tBanned) run.outcome = "banned";
    else if (review) run.outcome = "review";
    else if (below) run.outcome = "allowed";

    const st = (done: boolean, prevDone: boolean): StageState => (done ? "done" : prevDone && run.outcome === "running" ? "active" : "pending");
    const sent = !!launch.hash;
    const scored = tScored !== undefined;
    const flagged = tAlert !== undefined;
    const recorded = tRecorded !== undefined;
    const proposed = tProposed !== undefined;
    const confirmed = run.confirmations >= required;
    const banned = tBanned !== undefined;

    run.stages = [
      { key: "sent", label: "Sent", title: "Broadcast", detail: launch.error ?? (sent ? "signed & sent to the node" : "sending…"), state: launch.error ? "pending" : sent ? "done" : "active" },
      { key: "scored", label: "In mempool", title: "Caught in the mempool", detail: scored ? `risk score ${run.score!.toFixed(3)}` : "waiting for the monitor", state: st(scored, sent), t: tScored },
    ];
    if (below) {
      run.stages.push({ key: "allowed", label: "Allowed", title: "Allowed", detail: `below the ${reviewThreshold.toFixed(2)} review threshold, no action`, state: "done", t: tScored });
    } else if (review) {
      run.stages.push({ key: "flagged", label: "Flagged", title: "Flagged", detail: `why: ${run.reasons.map((r) => ruleLabel(r.rule)).join(", ") || "ML model"}`, state: "done", t: tAlert });
      run.stages.push({ key: "review", label: "Review", title: "Queued for human review", detail: `between the review (${reviewThreshold.toFixed(2)}) and act (${threshold.toFixed(3)}) thresholds`, state: "done", t: tAlert });
    } else {
      run.stages.push(
        { key: "flagged", label: "Flagged", title: "Flagged", detail: flagged ? `why: ${run.reasons.map((r) => ruleLabel(r.rule)).join(", ") || "ML model"}` : `score ≥ ${threshold}`, state: st(flagged, scored), t: tAlert },
        { key: "recorded", label: "Logged", title: "Logging the alert on-chain", detail: "AlertManager.recordAlert()", state: st(recorded, flagged), t: tRecorded },
        { key: "proposed", label: "Proposed", title: "Proposing a ban to the multisig", detail: proposed ? `multisig proposal #${run.proposalId}` : "MultiSigWallet.submitTransaction()", state: st(proposed, recorded), t: tProposed },
        { key: "confirmed", label: "Signed", title: "Collecting owner signatures", detail: `${Math.min(run.confirmations, required)} of ${required} signatures`, state: st(confirmed, proposed), t: confirmTimes[required - 1] },
        { key: "banned", label: "Banned", title: "Executing the ban", detail: banned ? "AlertManager.ban() executed" : "MultiSigWallet.executeTransaction()", state: st(banned, confirmed), t: tBanned },
      );
    }
    const end = tBanned ?? (below ? tScored : review ? tAlert : undefined);
    if (end !== undefined && tScored !== undefined) run.elapsed = Math.max(0, end - tScored);
    return run;
  });
}

export const ATTACKS: { type: AttackType; title: string; blurb: string; catches: string; tone: "danger" | "safe" | "hard" }[] = [
  { type: "approval_drain", title: "Approval drain", blurb: "A scammer calls transferFrom to pull a victim's tokens into their own wallet after a phishing approval.", catches: "Most common real phishing pattern", tone: "danger" },
  { type: "claim_scam", title: "Fake claim() airdrop", blurb: "A victim sends ETH to a small, unknown contract's argument-less claim() function.", catches: "Bans the scam contract, not the victim", tone: "danger" },
  { type: "free_order", title: "Free NFT order fill", blurb: "A scammer fills a phishing-signed Seaport order, taking NFTs for nothing.", catches: "Usually lands in the review tier", tone: "hard" },
  { type: "address_poisoning", title: "Address poisoning", blurb: "A zero-amount token transfer that plants a look-alike address in the victim's history.", catches: "Known weak spot: review tier at best", tone: "hard" },
  { type: "normal_payment", title: "Normal payment", blurb: "A 0.05 ETH transfer from an established wallet. Control case: should pass.", catches: "Should not be flagged", tone: "safe" },
  { type: "token_transfer", title: "Token transfer", blurb: "Someone sends 250 USDC-style tokens they own to a friend. Control case: should pass.", catches: "Should not be flagged", tone: "safe" },
];
