// Anomalies: the flagged sessions (or every session) as a table with filters, and the panel of
// the selected one.
import { useContext, useEffect, useMemo, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { AllowBadge, Card, EntityCell, FacetSelect, Risk, Seg, TypeChips, Verdict } from "../components/basic.jsx";
import { AllowNote } from "../components/Allowlist.jsx";
import { SessionPanel, SideCard } from "../components/SessionPanel.jsx";
import { VirtualTable } from "../components/VirtualTable.jsx";
import { DASH, fmtNum, fmtPct, fmtScore, fmtTime } from "../format.js";
import { kindLabel, outcomeLabel, sendingLabel, sigLabel, TYPE_LABEL, VERDICT_LABEL } from "../labels.js";
import { download } from "../download.js";

export const sessionColumns = (model, investigate) => [
  { key: "risk", label: "Risk", width: 96, num: true, render: (r) => <Risk score={r.risk} /> },
  { key: "entity", label: "Entity", width: 260, render: (r) => <EntityCell entity={r.entity} onInvestigate={investigate} /> },
  { key: "verdict", label: "Verdict", width: 158, render: (r) => (r.mark ? <AllowBadge mark={r.mark} /> : <Verdict verdict={r.verdict} />), title: (r) => VERDICT_LABEL[r.verdict] || "Not flagged" },
  { key: "signals", label: "Signals", width: 270, grow: true, sortable: false, render: (r) => r.signals.map(sigLabel).join(", ") || DASH },
  { key: "types", label: "Types", width: 96, sortable: false, render: (r) => <TypeChips types={r.types} />, title: (r) => r.types.map((t) => TYPE_LABEL[t] || t).join("\n") || "Not flagged" },
  { key: "pattern", label: "Top pattern", width: 200, render: (r) => (r.pattern ? model.patternName(r.pattern) : DASH) },
  { key: "campaign", label: "Campaign", width: 90, render: (r) => r.campaign || DASH },
  { key: "start", label: "Start (UTC)", width: 152, render: (r) => fmtTime(r.start) },
  { key: "messages", label: "Messages", width: 84, num: true, render: (r) => fmtNum(r.messages) },
  { key: "recipients", label: "Rows", width: 64, num: true, headTitle: "Recipient rows", render: (r) => fmtNum(r.recipients) },
  { key: "delivered", label: "Delivered", width: 82, num: true, headTitle: "Share of recipient rows delivered (may be in Junk)", render: (r) => fmtPct(r.delivered) },
  { key: "outcome", label: "Outcome", width: 150, render: (r) => outcomeLabel(r.outcome) },
  { key: "sending", label: "Sent by", width: 92, headTitle: "How the sending looks. Descriptive only: never changes the risk.", render: (r) => (r.sending ? sendingLabel(r.sending) : DASH) },
  { key: "nn_score", label: "Similarity", width: 84, num: true, render: (r) => fmtScore(r.nn_score) },
  { key: "cluster", label: "Cluster", width: 72, render: (r) => r.cluster || DASH },
];

export function AnomaliesView() {
  const { model, focus, setFocus, investigate, showListed, toast } = useContext(Ctx);
  const [f, setF] = useState(() => ({ scope: "anomalies", type: "", verdict: "", kind: "", pattern: "", campaign: "", text: "", entity: "", ...(focus.filter || {}) }));
  const [sort, setSort] = useState({ key: "risk", dir: "desc" });
  useEffect(() => { if (focus.filter) setFocus((x) => ({ ...x, filter: null })); }, []);
  const set = (k) => (v) => setF((x) => ({ ...x, [k]: v }));
  const facets = useMemo(() => model.facets(f.scope), [model, f.scope]);
  const { rows, total } = useMemo(() => model.sessions({ ...f, sort, listed: showListed }), [model, f, sort, showListed]);
  const columns = useMemo(() => sessionColumns(model, investigate), [model]);
  const save = (format) => { try { const r = model.exportRun(format); download(r.name, r.text, r.mime); } catch (e) { toast(e.message, "error"); } };
  const filtered = Object.entries(f).some(([k, v]) => k !== "scope" && v);
  return (
    <div class="ep-grid split">
      <Card title={`${f.scope === "all" ? "Sessions" : "Anomalies"} (${fmtNum(total)})`} sub="Sorted by heuristic risk; click a column to sort. The verdict is a first triage from signals and patterns, not proof."
        actions={<>
          <button class="ep-btn sm" type="button" onClick={() => save("csv")}>Export CSV</button>
          <button class="ep-btn sm" type="button" onClick={() => save("json")}>Export JSON</button>
          <button class="ep-btn sm" type="button" onClick={() => save("jsonl")}>Sessions JSONL</button></>}>
        <AllowNote />
        <div class="ep-row ep-filters">
          <Seg value={f.scope} label="Scope" options={[["anomalies", "Anomalies"], ["all", "All sessions"]]} onChange={set("scope")} />
          <FacetSelect label="Type" any="Any type" value={f.type} options={facets.types} onChange={set("type")} />
          <FacetSelect label="Verdict" any="Any verdict" value={f.verdict} options={facets.verdicts} onChange={set("verdict")} name={(v) => VERDICT_LABEL[v] || v} />
          <FacetSelect label="Entity kind" any="Any entity kind" value={f.kind} options={facets.kinds} onChange={set("kind")} name={kindLabel} />
          <FacetSelect label="Pattern" any="Any pattern" value={f.pattern} options={facets.patterns} onChange={set("pattern")} name={(v) => model.patternName(v)} />
          <FacetSelect label="Campaign" any="Any campaign" value={f.campaign} options={facets.campaigns} onChange={set("campaign")} />
          <input class="ep-input" type="search" placeholder="Filter entity, text or signal" aria-label="Filter entity, text or signal" value={f.text} onInput={(e) => set("text")(e.target.value)} style={{ flex: "1 1 180px" }} />
          {f.entity && <span class="ep-small" data-testid="entity-filter">Only the anomalies of <b class="ep-mono ep-break">{f.entity}</b></span>}
          {filtered && <button class="ep-btn sm" type="button" onClick={() => setF((x) => ({ scope: x.scope, type: "", verdict: "", kind: "", pattern: "", campaign: "", text: "", entity: "" }))}>Clear filters</button>}
        </div>
        {model.target && !total && !filtered && f.scope !== "all" && <p class="ep-small" data-testid="target-unflagged">Nothing is flagged{model.shown(true).length ? " besides what the allow-list hides" : ""}. That is no all-clear: this run covers only the mail from the analysed address{model.cold ? " and compares nothing with the past" : ""}. <button class="ep-link" type="button" onClick={() => set("scope")("all")}>Show all {fmtNum(model.r.results.length)} sessions</button> with their signals.</p>}
        <VirtualTable columns={columns} rows={rows} sort={sort} onSort={setSort} height={620} freeze={2} selectedKey={focus.session} label={f.scope === "all" ? "Sessions" : "Anomalies"}
          onRowClick={(r) => setFocus((x) => ({ ...x, session: r.session_id }))} rowClass={(r) => (r.mark === "listed" ? "ep-al-dim" : "")} />
        {facets.signals.length > 0 && <p class="ep-small ep-muted">Most common signals: {facets.signals.slice(0, 8).map(([k, n]) => `${sigLabel(k)} (${fmtNum(n)})`).join(", ")}.</p>}
      </Card>
      <SideCard open={focus.session}><SessionPanel sid={focus.session} /></SideCard>
    </div>
  );
}
