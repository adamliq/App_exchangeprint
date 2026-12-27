// Graph: who wrote to whom among the anomalies, with their domains, networks, campaigns and
// clusters. The engine worker lays it out (always the same picture for the same graph); a table
// shows the same edges.
import { useContext, useEffect, useMemo, useRef, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, Empty, forcedColors, Seg } from "../components/basic.jsx";
import { NoneText } from "../components/Target.jsx";
import { VirtualTable } from "../components/VirtualTable.jsx";
import { Chart, graphOption } from "../charts.jsx";
import { fmtNum, plural } from "../format.js";
import { countBy } from "../model/report.js";

const EDGE_COLUMNS = [
  { key: "src", label: "From", width: 300, grow: true, render: (e) => <span class="ep-mono">{e.src}</span> }, { key: "kind", label: "Link", width: 100 },
  { key: "dst", label: "To", width: 300, grow: true, render: (e) => <span class="ep-mono">{e.dst}</span> }, { key: "n", label: "Count", width: 80, num: true, render: (e) => fmtNum(e.n) }];
const LEGEND = [["sq", "Sender"], ["sq round", "Sender domain"], ["tri", "Source network or address"], ["", "Mailbox or recipient"], ["diamond", "Campaign"], ["pin", "Cluster"]];

export function GraphView() {
  const { api, model, focus, theme, investigate, openCampaign } = useContext(Ctx);
  const [scope, setScope] = useState(focus.graph?.scope || "flagged");
  const [value, setValue] = useState(focus.graph?.value || "");
  const [maxNodes, setMax] = useState(150);
  const [pos, setPos] = useState(null);
  const canDraw = api.has("layoutGraph");
  const [view, setView] = useState(canDraw && !forcedColors() ? "graph" : "table");
  const chart = useRef(null);
  const choices = useMemo(() => ({ entity: countBy(model.shown(true).map((a) => a.entity)).map((x) => x[0]), campaign: model.campaigns().list.map((c) => c.id), cluster: (model.r.clusters || []).map((c) => c.id) }), [model]);
  const list = choices[scope];
  const chosen = list ? (value && (scope === "entity" || list.includes(value)) ? value : list[0] || "") : "";
  const g = useMemo(() => model.graph({ scope, value: chosen, maxNodes }), [model, scope, chosen, maxNodes]);
  useEffect(() => {
    if (!canDraw || !g.nodes.length) return undefined;
    let alive = true;
    setPos(null);
    api.call("layoutGraph", { n: g.nodes.length, src: g.edges.map((e) => g.index.get(e.src)), dst: g.edges.map((e) => g.index.get(e.dst)), size: g.nodes.map(() => 6) })
      .then((r) => alive && setPos({ g, pos: r.pos }), () => alive && setView("table"));
    return () => { alive = false; };
  }, [g]);
  const option = useMemo(() => (pos?.g === g ? graphOption({ graph: g, pos: pos.pos }) : null), [pos, g, theme]);
  const edges = useMemo(() => g.edges, [g]);
  const open = (id) => { const n = g.nodes[g.index.get(id)]; if (!n) return; if (n.kind === "campaign") openCampaign(id); else if (n.kind !== "cluster") investigate(id); };
  return (
    <Card title="Who wrote to whom" sub="Senders, recipients, networks and campaigns of the anomalies. Point at a node to see its links; click it to investigate. Scroll to zoom, drag to move."
      actions={<><Seg value={view} label="Show as" options={[["graph", "Graph"], ["table", "Table"]]} onChange={setView} />
        <button class="ep-btn sm" type="button" disabled={view !== "graph" || !option} onClick={() => chart.current?.setOption(option, true)}>Fit</button></>}>
      <div class="ep-row ep-filters">
        <Seg value={scope} label="Scope" onChange={(s) => { setScope(s); setValue(""); }} options={[["flagged", "Suspicious and above"], ["all", "All anomalies"], ["entity", "One entity"], ["campaign", "One campaign"], ["cluster", "One cluster"]]} />
        {list && <select class="ep-input" aria-label={`Choose the ${scope}`} value={chosen} style={{ maxWidth: "340px" }} onChange={(e) => setValue(e.target.value)}>
          {chosen && !list.includes(chosen) && <option value={chosen}>{chosen}</option>}{list.map((x) => <option key={x} value={x}>{x}</option>)}</select>}
        <label class="ep-check">At most<select class="ep-input" value={maxNodes} onChange={(e) => setMax(Number(e.target.value))}>{[150, 500, 1500].map((n) => <option key={n} value={n}>{n}</option>)}</select>nodes</label>
      </div>
      <p class="ep-small ep-muted" role="status" data-testid="graph-status">{plural(g.nodes.length, "node")}, {plural(g.edges.length, "link")}{g.total > g.nodes.length ? `. The ${fmtNum(g.total - g.nodes.length)} least risky and least busy nodes are left out` : ""}. An anomaly lists at most 25 of its sender and recipient pairs.</p>
      {!g.nodes.length ? <Empty title="Nothing to draw">{scope === "cluster" && model.skipped("clusters") ? "Clusters are not evaluated for the mail of one address." : <NoneText>No anomalies in this scope.</NoneText>}</Empty>
        : view === "table" ? <VirtualTable columns={EDGE_COLUMNS} rows={edges} rowKey={(e) => `${e.src}|${e.dst}`} height={620} label="Links" onRowClick={(e) => open(e.src.includes(":") ? e.src : e.dst)} />
          : <><div class="ep-graph">{option ? <Chart option={option} height={640} onReady={(c) => { chart.current = c; }} label={`Graph of ${g.nodes.length} nodes and ${g.edges.length} links; the Table view lists them`} onClick={(p) => p.dataType === "node" && open(p.data.id)} />
            : <div class="ep-empty">Laying out the graph{"\u2026"}</div>}</div>
          <div class="ep-legend" style={{ marginTop: "8px" }}>{LEGEND.map(([c, l]) => <span class="k" key={l}><span class={`sw ${c}`} style={{ background: "var(--text-secondary)" }} />{l}</span>)}
            <span class="k"><span class="sw" style={{ background: "var(--critical)" }} />Likely malicious</span><span class="k"><span class="sw" style={{ background: "var(--serious)" }} />Suspicious</span><span class="k"><span class="sw" style={{ background: "var(--good)" }} />Benign</span><span class="k"><span class="sw" style={{ background: "var(--series-1)" }} />Sender or source address without a verdict of its own</span><span class="k"><span class="sw" style={{ background: "var(--baseline-pt)" }} />Recipient, not flagged itself</span></div></>}
    </Card>
  );
}
