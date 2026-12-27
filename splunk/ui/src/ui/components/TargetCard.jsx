// The "Analyse one IP" card of the Data tab: an address or range, a window, with or without the
// baseline. Splunk sends only the mail of the address; files and the demo are filtered by the engine.
import { useContext, useEffect, useRef, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card } from "./basic.jsx";
import { NotAvailable } from "../model/api.js";
import { checkTarget, namesOf } from "../model/target.js";
import { fmtNum, plural } from "../format.js";

const DAY = 86400;
const SOURCE_TEXT = { splunk: "Splunk sends only the mail of the address, so a window of months is practical.", files: "Reads the files listed under \"Open files\". They stay listed for the next address.", demo: "Reads the eleven days of the demo's mail (2026-12-04 to 2026-12-14)." };

/** source, files: the choices of the Data tab; readFiles() → [{name, data}]; Window: its two date fields */
export function TargetCard({ source, files, readFiles, Window }) {
  const { api, runOp, busy, setRun, allow, focus, setFocus, setTab } = useContext(Ctx);
  const asked = focus.target;                             // {text, window, baseline, jump}: from another tab, or the last one here
  const [text, setText] = useState(asked?.text || "");
  const [win, setWin] = useState(() => { const now = Math.ceil(Date.now() / 3.6e6) * 3600, demo = Date.UTC(2026, 11, 15) / 1000; return asked?.window || (source === "demo" ? [demo - 7 * DAY, demo] : [now - 30 * DAY, now]); });
  const [all, setAll] = useState(asked?.all ?? true);     // files: every date in them
  const [wanted, setWanted] = useState(asked?.baseline ?? true);
  const [touched, setTouched] = useState(false);
  const [none, setNone] = useState("");                   // the engine's words for "no such mail"
  const [over, setOver] = useState(null);                 // the plan of a fetch that passed the row cap
  const box = useRef(null), field = useRef(null);
  useEffect(() => {
    if (!asked?.jump) return;
    setFocus((f) => ({ ...f, target: { ...f.target, jump: false } }));
    box.current?.scrollIntoView({ block: "start" });
    field.current?.focus({ preventScroll: true });
  }, []);
  const b = api.baseline, engine = api.has("detect"), baseline = !!b && wanted;
  const check = checkTarget(text), whole = source === "files" && all, badWindow = !whole && !(win[1] > win[0]);
  const own = api.config?.own_domains || [];
  const edit = (set) => (v) => { set(v); setNone(""); setOver(null); };
  const why = !engine ? new NotAvailable("This").message : busy ? "A job is running" : badWindow ? "The window ends before it starts" : source === "files" && !files.length ? "Choose message-trace files first" : "";
  const start = (cap = null) => {
    setTouched(true);
    if (why || !check.ok) { if (!check.ok) field.current?.focus(); return; }
    setNone(""); setOver(null);
    const name = namesOf(check.cidrs), where = source === "files" ? " (files)" : "";
    setFocus((f) => ({ ...f, target: { text, window: win, all, baseline: wanted, jump: false } }));
    runOp(`Analyse ${name}${where}`, async (opts) => {
      try {
        const { report } = await api.detect({ source, ...(source === "files" ? { files: await readFiles() } : {}), ...(whole ? {} : { earliest: win[0], latest: win[1] }), ...(cap ? { cap } : {}), target: { ips: text }, baseline }, opts);
        const next = api.open(report, { label: `IP ${name}`.slice(0, 60 - where.length) + where, entries: allow, from: source });
        setRun(next);
        const without = next.model.target?.without || [], empty = without.length ? ` No rows with this source address: ${namesOf(without)}.` : "";
        return `${plural(report.messages, "message")} from ${namesOf(check.cidrs.filter((c) => !without.includes(c)))} in ${plural(report.sessions, "session")}, ${plural(next.model.shown().length, "anomaly", "anomalies")}.${empty} See the banner for what was not evaluated.`;
      } catch (e) {
        if (e.name === "NoTargetMail") setNone(e.message);
        else if (e.name === "RowCapError") setOver(e.detail);
        throw e;
      }
    });
  };
  return (
    <div ref={box} class="ep-side-box" style={{ alignSelf: "start" }} data-testid="target-card"><Card title="Analyse one IP" sub={`Only the mail that came from one address or range, against the baseline or without one. ${SOURCE_TEXT[source]}`}>
      <form onSubmit={(e) => { e.preventDefault(); start(); }}>
        <label class="ep-field">IP address or range (up to 16, separated by commas)<input ref={field} class="ep-mono" value={text} placeholder="203.0.113.7 or 203.0.113.0/24" data-testid="target-ips" spellcheck={false} autocomplete="off"
          aria-invalid={touched && !check.ok ? "true" : "false"} aria-describedby="ep-target-msg" onInput={(e) => { edit(setText)(e.currentTarget.value); setTouched(false); }} onBlur={() => setTouched(!!text.trim())} /></label>
        <div class="ep-small" id="ep-target-msg" aria-live="polite" style={{ minHeight: "18px", margin: "4px 0" }}>
          {touched && !check.ok ? <span class="ep-err ep-break" data-testid="target-error">{check.messages.join("; ")}</span>
            : check.ok && <span class="ep-muted ep-break">Matches the source address (FromIP), never the destination: <span class="ep-mono">{check.cidrs.join(", ")}</span></span>}
          {check.slow && source === "splunk" && <div data-testid="target-slow">This range can be written in too many ways for Splunk's index to find it. Splunk reads all mail of the window instead, which is slower.</div>}</div>
        {source === "files" && <label class="ep-check"><input type="checkbox" checked={all} onChange={(e) => edit(setAll)(e.target.checked)} /> Every date in the files</label>}
        {!whole && <><Window name="One IP" value={win} onChange={edit(setWin)} />
          <div class="ep-row ep-small"><span class="ep-muted">Up to that end:</span>{[7, 30, 90].map((n) => <button key={n} class="ep-btn sm" type="button" onClick={() => edit(setWin)([win[1] - n * DAY, win[1]])}>{n} days</button>)}</div></>}
        <div style={{ margin: "8px 0" }}><label class="ep-check"><input type="checkbox" checked={baseline} disabled={!b} data-testid="target-baseline" onChange={(e) => setWanted(e.target.checked)} /> Use the baseline</label></div>
        {!baseline && <p class="ep-small ep-muted" data-testid="target-nobaseline">{b ? "" : "There is no baseline yet, which is no obstacle. "}Nothing will be compared with the past.{" "}
          {own.length ? `Own domains from the settings: ${own.join(", ")}.` : <>Your own domains are not set, so they will be guessed from this little mail, often wrongly. <button class="ep-link" type="button" onClick={() => setTab("settings")}>Enter them in Settings</button>.</>}</p>}
        <div class="ep-row"><button class="ep-btn primary" type="submit" disabled={!!why} title={why || undefined}>Analyse this address</button>{source === "files" && !files.length && <span class="ep-small ep-muted">Choose message-trace files first.</span>}</div>
        {badWindow && <p class="ep-err" role="alert">The window ends before it starts.</p>}
      </form>
      {none && <div class="ep-banner" role="alert" data-testid="target-none" style={{ marginTop: "10px" }}><span><b>Nothing to analyse.</b> {none[0].toUpperCase() + none.slice(1)}. The open run stays as it is.</span></div>}
      {over && <div class="ep-banner error" role="alert" data-testid="target-over" style={{ marginTop: "10px" }}><span>More than {fmtNum(over.cap)} rows came from here, the most one job reads. The fetch was stopped and nothing was analysed. Choose a shorter window{" "}
        {over.choices?.cap && <>or <button class="ep-btn sm" type="button" onClick={() => start(over.choices.cap)}>Read up to {fmtNum(over.choices.cap)} rows (may run out of memory)</button></>}</span></div>}
      <p class="ep-small ep-muted" style={{ marginTop: "8px" }}>Results that need everybody's mail, such as clusters, replies and findings on a whole network, are left out, and the page says so. The run never changes the baseline. Mail recorded without a source address cannot be found.</p>
    </Card></div>
  );
}
