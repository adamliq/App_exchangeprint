// Data: open a report, build the baseline and analyse a window (from Splunk, from files or from
// the demo), the analyses of this tab, the baseline file and the log.
import { useContext, useRef, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, Seg } from "../components/basic.jsx";
import { TargetCard } from "../components/TargetCard.jsx";
import { NotAvailable } from "../model/api.js";
import { windowText } from "../model/target.js";
import { classifyFile, headOf } from "../model/files.js";
import { runDemo } from "../demo.js";
import { DASH, fmtBytes, fmtDay, fmtMinute, fmtNum, fmtScore, fmtTime, plural, tuneNote } from "../format.js";
import { download } from "../download.js";
import { readText } from "../../ingest/files.js";

const DAY = 86400;
/** A date-time field's value (UTC) for an epoch, and back. */
const toField = (s) => new Date(s * 1000).toISOString().slice(0, 16);
const fromField = (v) => Date.parse(`${v}:00Z`) / 1000;
/** The default windows: the last whole day to analyse, and the 14 days before it to learn from. */
const windows = (now = Date.now() / 1000) => { const today = Math.floor(now / DAY) * DAY; return { baseline: [today - 15 * DAY, today - DAY], live: [today - DAY, today] }; };

function Drop({ onFiles }) {
  const [over, setOver] = useState(false);
  const input = useRef(null);
  return (
    <div class={`ep-drop${over ? " over" : ""}`} data-testid="drop" onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)}
      onDrop={(e) => { e.preventDefault(); setOver(false); onFiles([...e.dataTransfer.files]); }}>
      <b>Drop files here</b> or <button class="ep-btn sm" type="button" onClick={() => input.current?.click()}>Choose files</button>
      <input ref={input} type="file" multiple hidden data-testid="file-input" aria-label="Files to open" onChange={(e) => { onFiles([...e.target.files]); e.target.value = ""; }} />
      <div class="ep-small ep-muted">A report (JSON) opens at once. Message-trace exports (JSON, JSON lines or CSV, also .gz) are listed below. Files are read in this browser and are not uploaded.</div>
    </div>
  );
}

const Window = ({ value, onChange, name }) => (
  <div class="ep-row">
    {["From", "To"].map((l, i) => <label class="ep-field" key={l}>{l} (UTC)<input type="datetime-local" aria-label={`${name}: ${l.toLowerCase()} (UTC)`} value={toField(value[i])}
      onInput={(e) => { const t = fromField(e.target.value); if (Number.isFinite(t)) onChange(value.map((x, j) => (j === i ? t : x))); }} /></label>)}
  </div>);

export function DataView() {
  const { api, env, run, setRun, runOp, busy, toast, allow, setBadge, demoBase, logs, refresh, setTab, files, setFiles, source, setSource } = useContext(Ctx);
  const [win, setWin] = useState(windows);
  const [learn, setLearn] = useState(false);
  const [over, setOver] = useState(null);                 // {plan, kind, append}: a window above the row cap
  const [tuned, setTuned] = useState(null);
  const b = api.baseline, engine = api.has("detect");
  const sources = [env.inSplunk && ["splunk", "Splunk"], ["files", "Files"], env.source === "demo" && ["demo", "Demo"]].filter(Boolean);
  const badWindow = source === "splunk" && ["baseline", "live"].find((k) => !(win[k][1] > win[k][0]));

  const openFiles = async (list) => {
    const events = [];
    for (const f of list) {
      try {
        const kind = classifyFile(f.name, await headOf(f));
        if (kind === "events") events.push(f);
        else if (kind === "report") { setRun(api.openText(await readText(await f.arrayBuffer()), f.name, allow)); setBadge(null); }
        else if (kind === "state") await runOp(`Import ${f.name}`, async () => { const r = await api.importState(await f.arrayBuffer()); return `Baseline of ${plural(r.state.sessions, "session")} imported.`; });
        else if (kind === "config" || kind === "allowlist") { toast(`Import ${f.name} on the Settings tab`, "warn"); setTab("settings"); }
        else toast(`${f.name}: not a file this app can read`, "error");
      } catch (e) { toast(`${f.name}: ${e.message}`, "error"); }
    }
    if (events.length) { setFiles((x) => [...x, ...events]); setSource("files"); }
  };
  const readFiles = () => Promise.all(files.map(async (f) => ({ name: f.name, data: await f.arrayBuffer() })));
  /** What to read: a window of Splunk events, the chosen files, or the demo's own. */
  const request = async (kind, plan) => (source === "splunk" ? { source, earliest: plan?.earliest ?? win[kind][0], latest: plan?.latest ?? win[kind][1], ...(plan?.cap ? { cap: plan.cap } : {}) }
    : source === "files" ? { source, files: await readFiles() } : { source });
  const title = { baseline: "Build the baseline", append: "Extend the baseline", live: "Analyse" };
  const start = (kind, plan = null) => {
    setOver(null);
    return runOp(title[kind], async (opts) => {
      try {
        const req = await request(kind === "live" ? "live" : "baseline", plan);
        if (kind !== "live") {
          const r = await api.buildBaseline({ ...req, append: kind === "append" }, opts);
          setFiles([]); setTuned(null);
          return `${plural(r.state.sessions, "session")} from ${plural(r.state.days, "day")}.`;
        }
        const { report } = await api.detect({ ...req, learn }, opts);
        const label = source === "splunk" ? `${fmtMinute(req.earliest)} \u2013 ${fmtMinute(req.latest)}` : source === "files" ? files.map((f) => f.name).join(", ").slice(0, 60) : "demo";
        const next = api.open(report, { label, entries: allow, from: source });
        setFiles([]); setBadge(null); setRun(next);
        return `${plural(report.sessions, "session")}, ${plural(next.model.shown().length, "anomaly", "anomalies")}.`;
      } catch (e) {
        if (e.name === "RowCapError") setOver({ plan: e.detail, kind });
        throw e;
      }
    });
  };
  const tune = (apply) => runOp(apply ? "Apply the suggested threshold" : "Check the outlier threshold", async (opts) => {
    const r = await api.tune(apply, opts);
    setTuned(apply ? null : r);
    return `${apply ? "Applied" : "Suggested"}: ${fmtScore(r.suggested)}.`;
  });
  const demo = () => runOp("Run the demo", async (opts) => { const r = await runDemo(api, demoBase, { entries: allow, ...opts }); setBadge(r.badge); setRun(r.run); return r.badge.text; });
  const exportState = () => runOp("Export the baseline", async (opts) => { const r = await api.call("exportState", {}, opts); download(r.name, r.data, "application/gzip"); return `${r.name}, ${fmtBytes(r.data.byteLength)}.`; });
  const noInput = source === "files" && !files.length;
  const why = !engine ? new NotAvailable("This").message : busy ? "A job is running" : badWindow ? "The window ends before it starts" : noInput ? "Choose message-trace files first" : "";
  const Go = ({ kind, primary, needs, children }) => <button class={`ep-btn${primary ? " primary" : ""}`} type="button" disabled={!!why || needs} title={why || undefined} onClick={() => start(kind)}>{children}</button>;
  return (
    <div class="ep-grid cols-2">
      <div class="ep-grid">
        <Card title="Open files"><Drop onFiles={openFiles} />
          {files.length > 0 && <><ul class="ep-list" data-testid="files">{files.map((f, i) => <li key={i}>{f.name} <span class="ep-muted">({fmtBytes(f.size)})</span>{" "}
            <button class="ep-link" type="button" aria-label={`Remove ${f.name}`} onClick={() => setFiles((x) => x.filter((_, j) => j !== i))}>remove</button></li>)}</ul>
            <p class="ep-small ep-muted">{b ? "Analyse them against the baseline, or use them to extend it, below." : "There is no baseline yet: build one from them below, or analyse one IP without it."}</p></>}
        </Card>
        <Card title="Build and analyse" sub="First learn what is normal from past mail flow, then compare a later window with it." actions={sources.length > 1 && <Seg value={source} label="Read events from" options={sources} onChange={setSource} />}>
          {!engine && <p class="ep-err">{new NotAvailable("Building and analysing").message}.</p>}
          <h3>1. Baseline</h3>
          {source === "splunk" && <Window name="Baseline" value={win.baseline} onChange={(v) => setWin((x) => ({ ...x, baseline: v }))} />}
          <div class="ep-row"><Go kind="baseline" primary={!b}>{b ? "Rebuild the baseline" : "Build the baseline"}</Go><Go kind="append" needs={!b}>Extend it</Go></div>
          <p class="ep-small ep-muted">Two weeks or more work best. A baseline from a period with an attack in it teaches that attack as normal.</p>
          <h3>2. Analysis</h3>
          {source === "splunk" && <Window name="Analysis" value={win.live} onChange={(v) => setWin((x) => ({ ...x, live: v }))} />}
          <label class="ep-check"><input type="checkbox" checked={learn} onChange={(e) => setLearn(e.target.checked)} /> Add its sessions that were not flagged to the baseline, and remember its campaigns</label>
          <div class="ep-row" style={{ marginTop: "8px" }}><Go kind="live" primary={!!b} needs={!b}>Analyse</Go>
            {env.source === "demo" && <button class="ep-btn" type="button" disabled={busy || !engine} onClick={demo}>Run the whole demo again</button>}</div>
          {badWindow && <p class="ep-err" role="alert">The {badWindow === "live" ? "analysis" : "baseline"} window ends before it starts.</p>}
          {over && <div class="ep-banner error" role="alert" data-testid="over-cap" style={{ marginTop: "10px" }}><span>This window holds {fmtNum(over.plan.events)} events, more than one job reads ({fmtNum(over.plan.cap)}). Nothing was fetched.{" "}
            {over.plan.choices?.newest && <button class="ep-btn sm" type="button" onClick={() => start(over.kind, over.plan.choices.newest)}>Use the newest {fmtNum(over.plan.choices.newest.events)}, from {fmtMinute(over.plan.choices.newest.earliest)}</button>}{" "}
            {over.plan.choices?.cap && <button class="ep-btn sm" type="button" onClick={() => start(over.kind, { cap: over.plan.choices.cap })}>Read them all (slow, may run out of memory)</button>}</span></div>}
        </Card>
        <TargetCard source={source} files={files} readFiles={readFiles} Window={Window} />
      </div>
      <div class="ep-grid">
        <Card title="Baseline" sub={b ? null : "None yet."} actions={<>
          <button class="ep-btn sm" type="button" disabled={!b || busy} onClick={() => tune(false)}>Check the threshold</button>
          <button class="ep-btn sm" type="button" disabled={!b || busy} onClick={exportState}>Export</button></>}>
          {b && <dl class="ep-kv" data-testid="baseline">
            <dt>Sessions</dt><dd>{fmtNum(b.sessions)}</dd><dt>Window</dt><dd>{fmtDay(b.from)} {"\u2013"} {fmtDay(b.to)}, {plural(b.days, "day")} with mail</dd>
            <dt>Own domains</dt><dd>{(b.own_domains?.domains || b.own_domains || []).join(", ") || DASH}{b.own_domains?.source ? ` (${b.own_domains.source})` : ""}</dd>
            <dt>Thresholds</dt><dd>outlier {fmtScore(b.thresholds?.outlier)}, cluster {fmtScore(b.thresholds?.cluster)}</dd></dl>}
          {api.waiting.length > 0 && <p class="ep-err" role="status" data-testid="waiting">You changed {api.waiting.map((k) => ({ own_domains: "your own domains", subject_mode: "the handling of subjects" }[k])).join(" and ")} after this baseline was built. Rebuild it for that to apply: extending it keeps the old setting.</p>}
          {tuned && <div data-testid="tuned"><p>Suggested outlier threshold: <b>{fmtScore(tuned.suggested)}</b>, now {fmtScore(tuned.current)}. <button class="ep-btn sm" type="button" disabled={busy || tuned.suggested === tuned.current} onClick={() => tune(true)}>Apply it</button></p>
            <p class="ep-small ep-muted">{tuneNote(tuned)}</p></div>}
          <p class="ep-small ep-muted">Kept in {api.storage === "indexeddb" ? "this browser" : "memory until this tab closes"}. The exported file (state.json.gz) also works with the command line; to import one, drop it under "Open files".</p>
        </Card>
        <Card title={`Analyses in this tab (${api.runs.length})`} sub="The last eight, and the full run that the analysis of an address was started from. Export a report from the Anomalies tab to keep it.">
          {api.runs.length ? <div class="ep-table-wrap"><table class="ep-table" data-testid="runs"><thead><tr><th>Run</th><th>Window (UTC)</th><th class="num">Sessions</th><th class="num">Anomalies</th><th /></tr></thead>
            <tbody>{api.runs.map((r) => { const s = r.model.summary(); return <tr key={r.id} class={r.id === run?.id ? "on" : ""}><td class="ep-wrap">{r.label}{r.source === "imported" ? " (imported)" : ""}</td><td>{windowText(r.model.target?.window || s.window)}</td>
              <td class="num">{fmtNum(s.sessions)}</td><td class="num">{fmtNum(s.anomalies)}</td><td>{r.id === run?.id ? "open" : <button class="ep-btn sm" type="button" aria-label={`Open ${r.label}`} onClick={() => setRun(r)}>Open</button>}</td></tr>; })}</tbody></table></div>
            : <p class="ep-muted">None yet.</p>}
        </Card>
        <Card title="Log" actions={<button class="ep-btn sm" type="button" onClick={refresh}>Refresh</button>}>
          <div class="ep-log" role="log" aria-label="Log" tabIndex={0}>{logs.current.length ? [...logs.current].reverse().map((l, i) => <div key={i} class={l.level}>{fmtTime(l.at)} {l.message}</div>) : <span class="ep-muted">Nothing yet.</span>}</div>
        </Card>
      </div>
    </div>
  );
}
