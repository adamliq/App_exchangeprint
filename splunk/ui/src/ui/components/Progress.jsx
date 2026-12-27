// The job panel in the corner: what runs, its stage with a bar (only when a total is known), the
// elapsed time and Cancel (not while the result is being kept: ev.final). A finished job keeps its
// summary until it is dismissed. One polite live region speaks stage changes and the end; ticks never shift the layout.
import { elapsedText, jobView } from "./progress-text.js";

export function Progress({ job, now, onCancel, onDismiss }) {
  if (!job) return null;
  const v = jobView(job), running = job.status === "running";
  return (
    <div class={`ep-progress ${job.status}`} role="region" aria-label="Job progress" data-testid="job-panel" data-status={job.status}>
      <div class="hd"><b class="ttl" title={job.title}>{job.title}</b><span class="el" title="Elapsed">{elapsedText(((job.t1 || now) - job.t0) / 1000)}</span>
        {running ? !job.ev?.final && <button class="ep-btn sm" type="button" disabled={job.cancelling} onClick={onCancel}>{job.cancelling ? "Cancelling\u2026" : "Cancel"}</button>
          : <button class="ep-iconbtn x" type="button" aria-label="Dismiss the job summary" onClick={onDismiss}>{"\u2715"}</button>}</div>
      <div class={`track${v.pct === null ? " indeterminate" : ""}`} role="progressbar" aria-label={v.stage} aria-valuemin="0" aria-valuemax="100"
        aria-valuenow={v.pct === null ? undefined : String(Math.round(v.pct))}><i style={v.pct === null ? undefined : { width: `${v.pct}%` }} /></div>
      <div class="ln"><b>{v.stage}</b></div>
      <div class={running ? "ln ep-muted" : "ep-break"} title={v.detail}>{v.detail || "\u00a0"}</div>
      <div class="ep-sr-only" aria-live="polite">{job.title}: {v.stage}{running ? "" : `. ${v.detail}`}</div>
    </div>
  );
}
