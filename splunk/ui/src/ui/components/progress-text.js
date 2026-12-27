// The words of the job panel (pure, test/labels.test.mjs). Stage ids: exchangeprint/progress.py.
import { fmtNum } from "../format.js";
import { readable } from "../labels.js";
import tables from "../../engine/generated/tables.json" with { type: "json" };

export const STAGE_TEXT = Object.fromEntries(tables.PROGRESS_STAGES);
export const elapsedText = (s) => { s = Math.max(0, Math.floor(s)); return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`; };

/** The panel's words for a job {title, status, ev, summary}: {stage, detail, pct}. */
export function jobView(job) {
  if (job.status !== "running") return { stage: { done: "Done", failed: "Failed", cancelled: "Cancelled", empty: "Nothing found", unusable: "Nothing usable" }[job.status], detail: job.summary || "", pct: 100 };
  const ev = job.ev;
  if (!ev) return { stage: "Starting\u2026", detail: "", pct: null };
  const known = ev.total > 0 && ev.done >= 0 && !(ev.total === 1 && ev.done === 0);
  const parts = [];
  if (known) parts.push(`${fmtNum(ev.done)} of ${fmtNum(ev.total)}`);
  if (ev.rows) parts.push(`${fmtNum(ev.rows)} rows`);
  if (ev.detail) parts.push(String(ev.detail));
  return { stage: STAGE_TEXT[ev.stage] || readable(ev.stage), detail: parts.join(" \u00b7 "), pct: known ? Math.min(100, (100 * ev.done) / ev.total) : null };
}
