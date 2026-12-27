// Patterns: the known-pattern library with its matches in this run, the baseline's archetypes and
// how the live window differs from them.
import { useContext, useEffect, useMemo, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, Empty, FamilyTag, Seg, Tags } from "../components/basic.jsx";
import { SideCard } from "../components/SessionPanel.jsx";
import { NotEvaluated } from "../components/Target.jsx";
import { VirtualTable } from "../components/VirtualTable.jsx";
import { sortRows } from "../model/report.js";
import { DASH, fmtNum, fmtPct, plural } from "../format.js";
import { driftLabel, readable, tokenText } from "../labels.js";

const num = (v) => (typeof v === "number" ? fmtNum(v, Number.isInteger(v) ? 0 : 1) : DASH);
const ORDER = { attack: 0, abuse: 1, benign: 2 };

/** One clue of a pattern in words; {v} stands for the value of a session. */
const clue = (c) => (c.text || readable(c.arg).toLowerCase()).replace(/\{v:[^}]*\}%?/g, c.value === undefined ? "" : `${c.op === "<=" ? "at most" : "at least"} ${/%\}/.test(c.text) ? fmtPct(c.value) : fmtNum(c.value)}`);

function Library({ p }) {
  const { go, model } = useContext(Ctx);
  const [sort, setSort] = useState(null);
  const [sel, setSel] = useState(null);
  const rows = useMemo(() => sortRows([...p.library].sort((a, b) => ORDER[a.family] - ORDER[b.family] || b.sessions - a.sessions || (a.id < b.id ? -1 : 1)), sort), [p, sort]);
  const d = rows.find((r) => r.id === sel), left = rows.filter((r) => r.sessions === null).length;
  const why = `Not evaluated ${model.cold ? "for one address without a baseline" : "for one address"}`;
  const n = (k) => ({ key: k, num: true, render: (r) => fmtNum(r[k]), title: (r) => (r[k] === null ? why : undefined) });
  const columns = [
    { key: "name", label: "Pattern", width: 280, grow: true }, { key: "family", label: "Family", width: 84, render: (r) => <FamilyTag family={r.family} /> },
    { ...n("sessions"), label: "Sessions", width: 78 }, { ...n("entities"), label: "Entities", width: 74 },
    { ...n("anomalies"), label: "Anomalies", width: 88 },
    { key: "mitre", label: "ATT&CK", width: 220, sortable: false, render: (r) => (r.mitre || []).join("; ") || DASH, title: (r) => (r.mitre || []).join("\n") },
  ];
  return (
    <div class="ep-grid split">
      <Card title={`Pattern library (${fmtNum(rows.length)})`} sub={`Known sending behaviours and how many sessions of this run matched each. ${plural(p.unmatched, "session")} matched no pattern.`}>
        <VirtualTable columns={columns} rows={rows} rowKey={(r) => r.id} sort={sort} onSort={setSort} selectedKey={sel} onRowClick={(r) => setSel(r.id)} height={760} label="Pattern library" />
        {left > 0 && <p class="ep-small" data-testid="patterns-skipped">{plural(left, "pattern")} with a dash {left === 1 ? "was" : "were"} not evaluated: {left === 1 ? "it needs" : "they need"} mail from other addresses{model.cold ? ", or a baseline" : ""}.</p>}
        <p class="ep-small ep-muted">Library version {p.version || DASH}. "Suspected" in a name means that message trace cannot prove it.</p>
      </Card>
      <SideCard open={sel}>{d ? <>
        <div class="ep-card-head"><h2>{d.name}</h2><FamilyTag family={d.family} /></div>
        {d.note && <p>{d.note}</p>}
        <dl class="ep-kv">{[["Needs", d.require], ["One of", d.any_of], ["Supported by", d.support], ["Speaks against", d.against]].filter(([, l]) => l?.length).map(([k, l]) => [<dt key={k}>{k}</dt>, <dd key={`${k}-v`}>{l.map(clue).join("; ")}</dd>])}</dl>
        <h3>In this run</h3>
        <dl class="ep-kv"><dt>Matches</dt><dd>{d.sessions === null ? `${why}.` : `${fmtNum(d.sessions)} sessions, ${fmtNum(d.entities)} entities, ${fmtNum(d.anomalies)} anomalies`}</dd>
          <dt>ATT&CK</dt><dd>{(d.mitre || []).join("; ") || DASH}</dd><dt>Catalogue</dt><dd>{(d.catalogue || []).join(", ") || DASH}</dd></dl>
        {d.sessions > 0 && <button class="ep-btn" type="button" style={{ marginTop: "10px" }} onClick={() => go("anomalies", { filter: { scope: "all", pattern: d.id }, session: null })}>List its sessions</button>}
      </> : <Empty title="Select a pattern">Pick a row to see what it describes and open its sessions.</Empty>}</SideCard>
    </div>
  );
}

const Rows = ({ rows, cols, empty }) => (rows.length
  ? <div class="ep-table-wrap" style={{ maxHeight: "420px" }}><table class="ep-table"><thead><tr>{cols.map(([l, , n], i) => <th key={i} class={n ? "num" : ""}>{l}</th>)}</tr></thead>
    <tbody>{rows.map((r) => <tr key={r.id}>{cols.map(([, f, n], i) => <td key={i} class={n ? "num" : ""}>{f(r)}</td>)}</tr>)}</tbody></table></div>
  : <p class="ep-muted">{empty}</p>);
/** An archetype's typical tokens; the sessions behind it are only in the baseline. */
const label = (r) => <Tags items={r?.label} label={tokenText} />;
const share = (v) => fmtPct(v, 1);

function Archetypes({ p }) {
  const { openSession, investigate, model } = useContext(Ctx);
  const names = new Map(p.archetypes.map((a) => [a.id, a]));
  const who = (list, n = list?.length) => (list?.length ? <>{list.slice(0, 3).map((e, i) => <span key={e}>{i ? ", " : ""}<button class="ep-link ep-mono" type="button" onClick={() => investigate(e)}>{e}</button></span>)}{n > 3 ? ` and ${fmtNum(n - 3)} more` : ""}</> : DASH);
  return (
    <div class="ep-grid">
      <Card title={`Emerging (${fmtNum(p.emerging.length)})`} sub="Groups of similar sessions that fit no archetype of the baseline. New does not mean malicious.">
        <Rows rows={p.emerging} empty="Nothing new: every group of sessions fits an archetype." cols={[["Id", (r) => r.id], ["Typical features", label], ["Sessions", (r) => num(r.sessions), 1], ["Separate senders", (r) => num(r.cluster_keys), 1],
          ["Entities", (r) => who(r.entities, r.n_entities)], ["Often resembles", (r) => (r.top_pattern ? model.patternName(r.top_pattern) : DASH)], ["Example", (r) => (r.session_ids?.[0] ? <button class="ep-link" type="button" onClick={() => openSession(r.session_ids[0])}>open</button> : DASH)]]} />
      </Card>
      <div class="ep-grid cols-2">
        <Card title={`Vanished (${fmtNum(p.vanished.length)})`} sub="Sending habits active on most baseline days and absent now. A silent notifier or a stopped report is worth a look.">
          <Rows rows={p.vanished} empty="No habit of the baseline is missing." cols={[["Id", (r) => r.id], ["Typical features", label], ["Expected", (r) => num(r.expected), 1], ["Seen", (r) => num(r.observed), 1], ["Entities", (r) => who(r.sample_entities)]]} />
        </Card>
        <Card title="Drift" sub="Archetypes with many more or fewer sessions than the baseline predicts for a window this long.">
          <Rows rows={p.drift} empty="Every archetype has about as many sessions as expected." cols={[["Id", (r) => r.id], ["Status", (r) => driftLabel(r.status)], ["Expected", (r) => num(r.expected), 1], ["Seen", (r) => num(r.observed), 1], ["z", (r) => num(r.z), 1], ["Typical features", (r) => label(names.get(r.id))]]} />
        </Card>
      </div>
      <Card title={`Archetypes of the baseline (${fmtNum(p.archetypes.length)})`} sub="The usual kinds of sending, learned from the baseline.">
        <Rows rows={p.archetypes} empty="The baseline is too small for archetypes." cols={[["Id", (r) => r.id], ["Typical features", label], ["Status", (r) => driftLabel(r.status)], ["Baseline sessions", (r) => num(r.size), 1], ["Share", (r) => share(r.share_base), 1], ["In this run", (r) => num(r.live_sessions), 1], ["Share", (r) => share(r.share_live), 1], ["Entities", (r) => who(r.sample_entities)]]} />
      </Card>
    </div>
  );
}

export function PatternsView() {
  const { model, focus, setFocus } = useContext(Ctx);
  const p = useMemo(() => model.patterns(), [model]);
  const [tab, setTab] = useState(focus.section || "library");
  useEffect(() => { if (focus.section) setFocus((f) => ({ ...f, section: null })); }, []);
  return (
    <div>
      <div class="ep-row" style={{ marginBottom: "12px" }}><Seg value={tab} label="Section" onChange={setTab} options={[["library", "Library"], ["archetypes", "Archetypes and drift"]]} /></div>
      {tab === "library" ? <Library p={p} /> : model.skipped("population")
        ? <NotEvaluated>Emerging, vanished and drifting archetypes compare the amount of all mail with the baseline. This run holds only the mail of one address, so none of them can be called new or missing.{model.cold ? "" : " The nearest archetype of a session stands in its panel."}</NotEvaluated> : <Archetypes p={p} />}
    </div>
  );
}
