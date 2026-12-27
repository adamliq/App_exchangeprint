// Overview: tiles, similarity histogram, sessions over time, top entities, signals by entity,
// delivery outcomes and directions, field coverage.
import { useContext, useMemo, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, MixBar, Seg, Tile } from "../components/basic.jsx";
import { AllowNote } from "../components/Allowlist.jsx";
import { NoneText, NotEvaluated } from "../components/Target.jsx";
import { Chart, DIRECTION_ORDER, heatmapOption, histogramOption, partsOf, rankedBarsOption, seriesOption, STATUS_ORDER, timelineOption } from "../charts.jsx";
import { DASH, fmtNum, fmtPct } from "../format.js";
import { directionLabel, fieldLabel, NOTE, readable, statusLabel } from "../labels.js";

const FIELD_NOTE = { ip: "Blank or private for much internal and outbound mail.", to_ip: "Often blank." };
const PARSE_LABEL = { records: "records read", rows: "recipient rows kept", duplicates: "duplicate rows dropped", status_upgraded: "pending rows replaced by a final status", bad_json: "unreadable records",
  bad_record: "records without the expected fields", no_time: "records without a time", no_recipient: "records without a recipient", unknown_status: "rows with an unknown status", bad_time: "rows dropped for a date far from all others",
  truncated: "files that end in the middle: the rest of them is missing" };

export function OverviewView() {
  const { model, summary: s, theme, go, setTab, openSession } = useContext(Ctx);
  const o = useMemo(() => model.overview(), [model]);
  const [by, setBy] = useState("status");
  const opts = useMemo(() => ({ hist: histogramOption(o), time: timelineOption(o), top: rankedBarsOption({ items: o.top.map((e) => ({ label: e.entity, value: e.risk })), valueName: "highest risk" }),
    heat: o.heat.cells.length ? heatmapOption(o.heat) : null }), [o, theme]);
  const series = useMemo(() => (o.series ? seriesOption({ series: o.series, by }) : null), [o, by, theme]);
  const filter = (f) => go("anomalies", { filter: f, session: null });
  const statusRest = s.rows - STATUS_ORDER.reduce((n, k) => n + (o.status[k] || 0), 0);
  const parse = Object.entries(o.parse).filter(([, n]) => n > 0);
  return (
    <div>
      <div class="ep-tiles" data-testid="tiles">
        <Tile label="Messages" value={fmtNum(s.messages)} note={`${fmtNum(s.rows)} recipient rows \u00b7 ${fmtNum(s.sessions)} sessions`} />
        <Tile label="Anomalies" value={fmtNum(s.anomalies)} note={`${model.cold ? "" : `outlier ${s.types.OUTLIER} \u00b7 `}${s.clusters === null ? "" : `cluster ${s.types.CLUSTER} \u00b7 `}pattern ${s.types.PATTERN} \u00b7 campaign ${s.types.CAMPAIGN}`} onClick={() => filter({})} />
        <Tile label="Likely malicious" value={fmtNum(s.verdicts.likely_malicious)} note={`${fmtNum(s.verdicts.suspicious)} suspicious${s.hidden ? ` \u00b7 ${fmtNum(s.hidden)} allow-listed hidden` : ""}`} onClick={() => filter({ verdict: "likely_malicious" })} />
        <Tile label="Clusters" value={fmtNum(s.clusters)} note={s.clusters === null ? "not evaluated for one address" : `near-identical sessions from different senders${s.clusterSkipped ? ` \u00b7 ${fmtNum(s.clusterSkipped)} sessions not compared` : ""}`} onClick={s.clusters === null ? undefined : () => filter({ type: "CLUSTER" })} />
        <Tile label="Campaigns" value={fmtNum(s.campaigns.total)} note={`${s.campaigns.new === null ? "not compared with earlier ones" : `${fmtNum(s.campaigns.new)} new`} \u00b7 ${s.campaigns.full === null ? "full chains not evaluated" : `${fmtNum(s.campaigns.full)} with a full chain (inferred)`}`} onClick={() => setTab("campaigns")} />
        <Tile label="Emerging archetypes" value={fmtNum(s.emerging)} note={s.emerging === null ? "not evaluated for one address" : `${fmtNum(s.vanished)} vanished`} onClick={() => go("patterns", { section: "archetypes" })} />
      </div>
      <AllowNote />
      {s.clusterSkipped > 0 && <p class="ep-small ep-muted" data-testid="cluster-skipped">Clustering compares at most 3,000 different sessions, delivered mail and the strongest signals first. {fmtNum(s.clusterSkipped)} sessions were left out, so a cluster can be larger than shown. The other checks covered them.</p>}
      <div class="ep-grid cols-2" style={{ marginTop: "14px" }}>
        <Card title="Similarity to the baseline" sub="Each session's similarity to its nearest baseline session; the counts are on a log scale. A session left of the OUTLIER line is an outlier only if it also shows more than everyday change, such as a sender that is merely new.">
          {model.cold ? <NotEvaluated title="Not compared">This run has no baseline, so there is no similarity to show.</NotEvaluated> : <Chart option={opts.hist} label="Histogram of nearest-neighbour similarity to the baseline" />}
        </Card>
        <Card title="Sessions over time" sub={`Session start against similarity, by triage verdict. Click a point to open it.${o.points.length < o.pointsTotal ? ` ${fmtNum(o.points.length)} of ${fmtNum(o.pointsTotal)} sessions drawn: every anomaly and an even sample of the rest.` : ""}`}>
          {model.cold ? <NotEvaluated title="Not compared">The chart needs the similarity to a baseline. All {fmtNum(s.sessions)} sessions are <button class="ep-link" type="button" onClick={() => filter({ scope: "all" })}>listed</button>.</NotEvaluated> : <Chart option={opts.time} label="Sessions over time by verdict" onClick={(p) => { const x = o.points[p.value?.[2]]; if (x) openSession(x.sid); }} />}
        </Card>
        <Card title="Top entities by risk" sub="The highest heuristic risk among each entity's anomalies. Click a bar to list them.">
          {o.top.length ? <Chart option={opts.top} height={26 * o.top.length + 40} label="Top entities by risk" onClick={(p) => filter({ text: p.name })} /> : <NoneText>No anomalies.</NoneText>}
        </Card>
        <Card title="Signals by entity" sub="How many of each entity's anomalous sessions raised each signal.">
          {opts.heat ? <Chart option={opts.heat} height={26 * o.heat.entities.length + 150} label="Signals by entity" /> : <NoneText>No anomalies.</NoneText>}
        </Card>
      </div>
      <Card title="What Exchange did with the mail" sub={`${NOTE.delivered} ${NOTE.blocked}`} style={{ marginTop: "14px" }}
        actions={series && <Seg value={by} label="Show over time" onChange={setBy} options={[["status", "Status"], ["direction", "Direction"], ["flagged", "Flagged sessions"]]} />}>
        <div class="ep-grid cols-2">
          <div><h3>Recipient rows by status</h3><MixBar parts={partsOf(o.status, STATUS_ORDER, statusLabel)} label="Recipient rows by status" />{statusRest > 0 && <p class="ep-small ep-muted" data-testid="status-rest">{fmtNum(statusRest)} more rows have another status, such as expanded groups, resolved or pending.</p>}</div>
          <div><h3>Messages by direction</h3><MixBar parts={partsOf(o.directions, DIRECTION_ORDER, directionLabel)} label="Messages by direction" /><p class="ep-small ep-muted">A message to own and external recipients counts in both.</p></div>
        </div>
        {series ? <Chart option={series} height={240} label={`Per ${o.series.unit}: ${by === "flagged" ? "flagged sessions" : by === "direction" ? "messages by direction" : "recipient rows by status"}`} /> : null}
        <p class="ep-small ep-muted">Direction depends on your own mail domains ({o.own.source || "unknown"}): {o.own.domains.join(", ") || "none"}.</p>
      </Card>
      <Card title="Field coverage" sub="The share of rows that carried each field. A signal that needs a missing field cannot fire." style={{ marginTop: "14px" }}>
        <div class="ep-cover" data-testid="coverage">{Object.entries(o.completeness).map(([k, v]) => (
          <div key={k} title={FIELD_NOTE[k]}><span class="ep-small">{fieldLabel(k)}</span><span class="ep-meter" role="img" aria-label={v === null ? `${fieldLabel(k)}: not evaluated` : `${fieldLabel(k)} ${fmtPct(v, 1)}`}><i style={{ width: `${100 * (v || 0)}%` }} /></span><b class="ep-small">{fmtPct(v, v > 0.99 && v < 1 ? 1 : 0)}</b></div>))}</div>
        {model.target && <p class="ep-small ep-muted">Only rows with the analysed source address are here, so the coverage of that field says nothing.{model.target.input.unreadable > 0 && ` ${fmtNum(model.target.input.unreadable)} more records of the input could not be read; whose they are is not known.`}</p>}
        <p class="ep-small ep-muted">{parse.length ? parse.map(([k, n]) => `${PARSE_LABEL[k] || readable(k).toLowerCase()}: ${fmtNum(n)}`).join(" \u00b7 ") : DASH}</p>
      </Card>
    </div>
  );
}
