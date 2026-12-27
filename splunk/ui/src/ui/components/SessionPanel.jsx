// Everything about one session: triage, signals, patterns with their evidence, timing, campaign and
// cluster, who wrote to whom, neighbours and the fingerprint.
import { useContext, useEffect, useRef } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { AllowBadge, Card, CopyButton, Empty, FamilyTag, InvestigateButton, MixBar, Risk, TypeBadge, Verdict } from "./basic.jsx";
import { VirtualTable } from "./VirtualTable.jsx";
import { WordingEvidence } from "./Wording.jsx";
import { partsOf, STATUS_ORDER } from "../charts.jsx";
import { DASH, fmtBytes, fmtDur, fmtNum, fmtPct, fmtScore, fmtTime, plural } from "../format.js";
import { directionLabel, kindLabel, markField, markLabel, NOTE, outcomeLabel, readable, sendingLabel, sigLabel, statusLabel, timingLabel } from "../labels.js";
import { rawEventsSpl } from "../env.js";
import { splitEntity } from "../model/report.js";
import { splitWordingMarks } from "../model/wording.js";
import { claimed } from "../../engine/config.js";

/** A link to the raw events in Splunk's search, or a disabled button outside Splunk. */
export function RawEvents({ entity, start, end }) {
  const { env } = useContext(Ctx);
  return env.inSplunk
    ? <a class="ep-btn sm" href={env.searchUrl(rawEventsSpl(entity), Math.floor(start) - 3600, Math.ceil(end || start) + 3600)} target="_blank" rel="noopener">Open raw events in Search</a>
    : <button class="ep-btn sm" type="button" disabled title="Available inside Splunk">Open raw events in Search</button>;
}

export function PatternEvidence({ m, model }) {
  const p = model.patternOf.get(m.id) || {};
  const rows = [["Because", m.because?.join("; ")], ["Against", m.against?.join("; ")], ["Missing", m.missing?.join("; ")],
    ["Scores", `rule ${fmtScore(m.score)}, margin ${fmtScore(m.margin)}, coverage ${fmtScore(m.coverage)}`], ["ATT&CK", (m.mitre || p.mitre)?.join("; ")], ["Catalogue", (m.catalogue || p.catalogue)?.join(", ")]];
  return (
    <details class="ep-details ep-pattern" open={m.confidence === "high"}>
      <summary><b>{m.name || model.patternName(m.id)}</b> <FamilyTag family={m.family || p.family} /> score {fmtScore(m.score)}{m.confidence ? ` \u00b7 ${m.confidence}` : ""}</summary>
      <dl class="ep-kv ep-small">{rows.map(([k, v]) => <div key={k} class="ep-kvrow"><dt>{k}</dt><dd>{v || DASH}</dd></div>)}</dl>
    </details>
  );
}

const EDGE_COLUMNS = [
  { key: "sender", label: "Sender", width: 170, grow: true }, { key: "recipient", label: "Recipient", width: 170, grow: true },
  { key: "subject", label: "Subject (redacted)", width: 200, grow: true, render: (e) => e.subject || DASH },
  { key: "messages", label: "Msgs", width: 52, num: true, render: (e) => fmtNum(e.messages) },
  { key: "status", label: "Status", width: 150, render: (e) => Object.entries(e.status || {}).map(([k, n]) => `${statusLabel(k)} ${n}`).join(", ") },
  { key: "bytes", label: "Size", width: 68, num: true, render: (e) => fmtBytes(e.bytes) },
  { key: "first", label: "First (UTC)", width: 150, render: (e) => fmtTime(e.first) },
];
/** One value of a cross-session mark: times and durations in readable form. */
const markValue = (k, x) => (/^first/.test(k) ? fmtTime(x) : k === "delay_s" ? fmtDur(x) : k === "share" ? fmtPct(x) : Array.isArray(x) ? x.join(", ") : String(x));
const markText = (m) => Object.entries(m).filter(([, x]) => x !== null).map(([k, x]) => `${markField(k)} ${markValue(k, x)}`).join("; ");
/** The address a rewritten (SRS) sender claims to forward for: "srs=<domain>=<user>@<forwarder>". */
export function Forwarded({ address }) {
  const from = claimed(String(address ?? ""));
  return from ? <><dt>Forwarded</dt><dd>Exchange or another forwarder rewrote this sender. <span class="ep-mono ep-break">{address.split("@").pop()}</span> passed on mail that claims to come from <span class="ep-mono ep-break">{from}</span>. Only the forwarder vouches for that.</dd></> : null;
}
/** The source addresses of an anomaly or a table row, and how much of its mail has none. */
export function Sources({ x }) {
  const { investigate } = useContext(Ctx);
  const ips = x?.source_ips || [], n = x?.n_ips ?? ips.length;
  if (!x || (!n && !x.no_ip)) return null;
  return <><dt>Source addresses</dt><dd data-testid="sources">{n ? <><span class="ep-mono ep-break">{ips.map((ip, i) => <span key={ip}>{i ? ", " : ""}<button class="ep-link ep-mono" type="button" title={`Investigate ${ip}`} onClick={() => investigate(ip)}>{ip}</button></span>)}</span>{n > ips.length ? ` and ${fmtNum(n - ips.length)} more` : ""}</> : "None usable"}
    {x.no_ip > 0 && <span class="ep-muted">{n ? "; " : ": "}{plural(x.no_ip, "message")} without a usable address (blank, private or Microsoft), so an IP entry of the allow-list does not cover this sender</span>}</dd></>;
}

export function SessionPanel({ sid }) {
  const { api, model, toast, openSession, openCampaign, showGraph, investigate, askAllow } = useContext(Ctx);
  const d = sid ? model.session(sid) : null;
  if (!d) return <Empty title={sid ? "Not in this report" : "Select a session"}>{sid ? `${sid} is a baseline session: the report keeps its id only.` : "Pick a row to see its triage, signals, matched patterns and nearest baseline sessions."}</Empty>;
  const a = d.analysis, [kind, id] = splitEntity(d.entity), { others } = splitWordingMarks(d.marks);
  // a session of the baseline is not in the report, so its id is text, not a link
  const Sid = ({ s }) => (d.known(s) ? <button class="ep-link ep-mono" type="button" onClick={() => openSession(s)}>{s}</button> : <span class="ep-mono">{s}</span>);
  return (
    <div data-testid="session-panel">
      <h2 class="ep-mono ep-break">{d.session_id}</h2>
      <div class="ep-row" style={{ margin: "6px 0" }}>
        <RawEvents entity={d.entity} start={d.start} end={d.end} />
        {d.anomaly && <CopyButton label="Copy LLM prompt" toast={toast} title="A prompt with the local parts of addresses and the names of VIPs masked, to paste into an LLM you are allowed to use. The page sends nothing." text={() => model.prompt(d.session_id, api.config?.vips)} />}
        {d.anomaly && <button class="ep-btn sm" type="button" onClick={() => showGraph({ scope: "entity", value: d.entity })}>Show in graph</button>}
        {kind !== "rcp" && id !== "<>" && <button class="ep-btn sm" type="button" onClick={() => askAllow(id)}>Allow-list{"\u2026"}</button>}
      </div>
      {d.display && <p class="ep-break" style={{ margin: "4px 0" }}>{d.display}</p>}
      <dl class="ep-kv">
        <dt>Entity</dt><dd><span class="ep-mono">{d.entity}</span> <span class="ep-muted">({d.own ? "own " : ""}{kindLabel(d.kind).toLowerCase()})</span> <InvestigateButton entity={d.entity} onInvestigate={investigate} /></dd>
        <Forwarded address={id} />
        <dt>Window</dt><dd>{fmtTime(d.start)} {"\u2192"} {fmtTime(d.end)} ({fmtDur(d.end - d.start)})</dd>
        <dt>Volume</dt><dd>{plural(d.messages, "message")}, {plural(d.recipients, "recipient row")}{d.directions ? ` (${Object.keys(d.directions).map(directionLabel).join(", ").toLowerCase()})` : ""}</dd>
        <dt>Result</dt><dd>{d.types?.length ? <span class="ep-ev">{d.types.map((t) => <TypeBadge type={t} key={t} />)}</span> : "Not flagged"} <AllowBadge mark={d.mark} conflicts={d.allowlisted?.conflicts} /></dd>
        <dt>Outcome</dt><dd data-testid="session-outcome">{outcomeLabel(d.outcome)}</dd>
        <dt>Similarity</dt><dd>{model.cold ? "Not compared: this run has no baseline" : fmtScore(d.nn_score)}{typeof d.own_history_score === "number" ? ` (own history ${fmtScore(d.own_history_score)})` : ""}{d.nn_session && <> to <Sid s={d.nn_session} /></>}</dd>
        <Sources x={d.features} />
        {d.timing && <><dt>Timing</dt><dd>{timingLabel(d.timing)}</dd></>}
        {d.sending && <><dt>Looks sent by</dt><dd title="Descriptive only: never changes the risk">{sendingLabel(d.sending.mode || d.sending)}{d.sending.reasons?.length ? `: ${d.sending.reasons.join("; ")}` : ""}</dd></>}
        {d.clusterInfo && <><dt>Cluster</dt><dd>{d.clusterInfo.id}: {plural(d.clusterInfo.size, "near-identical session")}, {d.clusterInfo.cluster_keys} separate senders, similarity {fmtScore(d.clusterInfo.min_similarity)}{"\u2013"}{fmtScore(d.clusterInfo.max_similarity)}</dd></>}
        {d.campaign && <><dt>Campaign</dt><dd><button class="ep-link" type="button" onClick={() => openCampaign(d.campaign)}>{d.campaign}</button>
          {d.campaignInfo && ` ${plural(d.campaignInfo.n_entities, "entity", "entities")}, ${plural(d.campaignInfo.days?.length || 0, "day")}${d.campaignInfo.new ? ", new" : ""}`}</dd></>}
        {d.archetype && <><dt>Archetype</dt><dd>{d.archetype.id || d.archetype}{d.archetype.sim !== undefined ? ` (similarity ${fmtScore(d.archetype.sim)})` : ""}</dd></>}
        {d.suppressed && <><dt>Suppressed</dt><dd>{readable(d.suppressed)}: the risk is capped at 2</dd></>}
      </dl>
      <MixBar parts={partsOf(d.status, STATUS_ORDER, statusLabel)} label="Recipient rows by status" />
      {a && <>
        <h3>Triage (heuristic)</h3>
        <div class="ep-row"><Verdict verdict={a.verdict} /><Risk score={a.risk_score} /></div>
        <p class="ep-break" style={{ margin: "6px 0" }}>{a.summary}</p>
        {a.risk_factors?.length > 0 && <ul class="ep-list">{a.risk_factors.map((f, i) => <li key={i}><b>{f.score_modifier >= 0 ? "+" : ""}{f.score_modifier}</b> {f.explanation}</li>)}</ul>}
        {a.attack_techniques?.length > 0 && <div class="ep-small"><span class="ep-muted">ATT&CK:</span> {a.attack_techniques.join("; ")}</div>}
        {a.catalogue?.length > 0 && <div class="ep-small"><span class="ep-muted">Catalogue:</span> {a.catalogue.join(", ")}</div>}
        {a.recommended_actions?.length > 0 && <details class="ep-details" open><summary>Recommended actions</summary><ul class="ep-list">{a.recommended_actions.map((x, i) => <li key={i}>{x}</li>)}</ul></details>}
      </>}
      <h3>Key signals</h3>
      {d.signals.length ? d.signals.map((s, i) => (
        <div class="ep-sig" key={i}><span class="sev">{s.severity ? `${s.pillar} \u00b7 sev ${s.severity}` : "signal"}</span><span class="ep-break"><b>{sigLabel(s.kind)}</b>{s.text ? `: ${s.text}` : ""}
          {s.details?.length > 0 && <span class="ep-sig-details">{s.details.slice(0, 6).map((x, j) => <span key={j}>{x}</span>)}{s.details.length > 6 && <span>{fmtNum(s.details.length - 6)} more</span>}</span>}</span></div>))
        : <div class="ep-muted ep-small">{model.cold ? "None. Nothing was compared with a baseline." : "None: the session matched the baseline."}</div>}
      {d.anomaly && <><h3>Matched patterns</h3>
        {d.matched_patterns?.length ? d.matched_patterns.map((m) => <PatternEvidence key={m.id} m={m} model={model} />) : <div class="ep-muted ep-small">No library pattern matched.</div>}</>}
      <WordingEvidence marks={d.marks} />
      {Object.keys(others).length > 0 && <><h3>Links to other sessions</h3>
        <dl class="ep-kv">{Object.entries(others).map(([k, v]) => [<dt key={k}>{markLabel(k)}</dt>, <dd key={`${k}-v`} class="ep-break">{markText(v)}</dd>])}</dl></>}
      {d.related?.length > 0 && <><h3>Related sessions</h3><div class="ep-ev ep-small">{d.related.map((r) => <Sid s={r} key={r} />)}</div></>}
      {d.edges?.length > 0 && <><h3>Who wrote to whom ({fmtNum(d.edges.length)})</h3>
        <p class="ep-small ep-muted">{NOTE.delivered} {NOTE.subject}</p>
        <VirtualTable columns={EDGE_COLUMNS} rows={d.edges} height={320} rowKey={(e) => `${e.sender}|${e.recipient}|${e.template}`} label="Who wrote to whom" /></>}
      {d.neighbours.length > 0 && <><h3>Nearest baseline sessions</h3>
        {d.neighbours.map((h) => <div class="ep-nb" key={h.session_id}><span class="ep-scorebar" style={{ width: `${Math.max(2, (h.score || 0) * 60)}px` }} /><span class="score">{fmtScore(h.score)}</span> <Sid s={h.session_id} /></div>)}</>}
      {d.fingerprint && <><h3>Fingerprint (what was compared)</h3><pre class="ep-pre">{d.fingerprint}</pre></>}
    </div>
  );
}

/** The sticky card at the right of a split view. In a narrow window it stands below the table, so a
 * newly opened item (`open`, its key) is scrolled into view there. */
export function SideCard({ open = null, children }) {
  const box = useRef(null);
  useEffect(() => { if (open && matchMedia("(max-width: 1200px)").matches) box.current?.scrollIntoView({ block: "start" }); }, [open]);
  return <div class="ep-side-box" ref={box}><Card className="ep-side">{children}</Card></div>;
}

