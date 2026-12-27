// Campaigns: the timeline, the kill chain and signature of the selected campaign, and the table.
import { useContext, useMemo, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, Empty, Risk, Tags } from "../components/basic.jsx";
import { KillChain } from "../components/KillChain.jsx";
import { VirtualTable } from "../components/VirtualTable.jsx";
import { campaignTimelineOption, Chart } from "../charts.jsx";
import { sortRows } from "../model/report.js";
import { NoneText } from "../components/Target.jsx";
import { DASH, fmtMinute, fmtNum, plural } from "../format.js";
import { SIGNATURE_LABEL, signatureText, sigLabel, stageLabel } from "../labels.js";

const furthest = (c) => { const s = c.kill_chain?.stages; return s?.length ? s[s.length - 1].stage : null; };

export function CampaignsView() {
  const { model, focus, setFocus, theme, openSession, showGraph, go } = useContext(Ctx);
  const c = useMemo(() => model.campaigns(), [model]);
  const [sort, setSort] = useState(null);
  const option = useMemo(() => campaignTimelineOption(c), [c, theme]);
  const rows = useMemo(() => sortRows(c.list, sort, (r, k) => (k === "days" ? r.days?.length : k === "stage" ? stageLabel(furthest(r) || "") : k === "sender_domains" ? r.sender_domains?.length : r[k])), [c, sort]);
  if (!c.list.length) return <Empty title="No campaigns"><NoneText>No sessions of this run could be linked across senders, networks or days.</NoneText></Empty>;
  const sel = c.list.find((x) => x.id === focus.campaign) || c.list[0];
  const pick = (id) => setFocus((f) => ({ ...f, campaign: id }));
  const patternText = (k) => (k.startsWith("anom:") ? sigLabel(k.slice(5)) : model.patternName(k));
  const signature = Object.entries(sel.signature || {}).filter(([, v]) => (Array.isArray(v) ? v.length : v));
  const columns = [
    { key: "id", label: "Campaign", width: 104, render: (r) => <>{r.id}{r.new && <> <span class="ep-tag">new</span></>}</> },
    { key: "max_risk", label: "Risk", width: 96, num: true, render: (r) => <Risk score={r.max_risk} /> },
    { key: "patterns", label: "Patterns", width: 260, grow: true, sortable: false, render: (r) => Object.keys(r.patterns || {}).map(patternText).join(", ") || DASH },
    { key: "stage", label: "Furthest stage", width: 150, render: (r) => (furthest(r) ? stageLabel(furthest(r)) : DASH) },
    { key: "sessions", label: "Sessions", width: 78, num: true, render: (r) => fmtNum(r.sessions) }, { key: "n_entities", label: "Entities", width: 74, num: true, render: (r) => fmtNum(r.n_entities) },
    { key: "days", label: "Days", width: 58, num: true, render: (r) => fmtNum(r.days?.length) },
    { key: "recipients_hit", label: "Mailboxes reached", width: 132, num: true, headTitle: "Own addresses with a delivered row", render: (r) => fmtNum(r.recipients_hit) },
    { key: "delivered", label: "Delivered", width: 82, num: true, render: (r) => fmtNum(r.delivered) }, { key: "blocked", label: "Blocked", width: 72, num: true, render: (r) => fmtNum(r.blocked) },
    { key: "first_seen", label: "First seen (UTC)", width: 136, render: (r) => fmtMinute(r.first_seen) }, { key: "last_seen", label: "Last seen (UTC)", width: 136, render: (r) => fmtMinute(r.last_seen) },
  ];
  return (
    <div class="ep-grid">
      <Card title="Campaign timeline" sub="One lane per campaign. Dots are sessions of this run, sized by messages; grey ticks are earlier active days; numbered diamonds are kill-chain stages. Click a mark to select its campaign.">
        <Chart option={option} height={Math.max(230, 34 * c.list.length + 110)} label="Campaign timeline"
          onClick={(p) => { const lane = p.value?.[1]; if (c.list[lane]) pick(c.list[lane].id); }} />
      </Card>
      <Card title={`Campaigns (${fmtNum(rows.length)})`} sub={`Sessions linked by the same template, sender domain, network or pattern, or by a reply. Select a row for its details.${model.target ? " Members that wrote from other addresses are missing. A campaign that is new gets its number in this run alone: the full run may use the same one for another campaign." : ""}${model.cold ? " Not compared with the campaigns of earlier runs." : ""}`}>
        <VirtualTable columns={columns} rows={rows} rowKey={(r) => r.id} sort={sort} onSort={setSort} selectedKey={sel.id} onRowClick={(r) => pick(r.id)} height={300} label="Campaigns" />
      </Card>
      <Card title={`${sel.id}: ${Object.keys(sel.patterns || {}).map(patternText).join(", ") || "linked sessions"}`} sub={`${plural(sel.sessions, "session")} from ${plural(sel.n_entities, "entity", "entities")} on ${plural(sel.days?.length || 0, "day")}. ${plural(sel.delivered, "delivered row")}, ${fmtNum(sel.blocked)} blocked, ${plural(sel.recipients_hit, "own mailbox", "own mailboxes")} reached.`}
        actions={<><button class="ep-btn sm" type="button" onClick={() => go("anomalies", { filter: { scope: "all", campaign: sel.id }, session: null })}>List its sessions</button>
          <button class="ep-btn sm" type="button" onClick={() => showGraph({ scope: "campaign", value: sel.id })}>Show in graph</button></>}>
        <h3>Mail kill chain</h3>
        <KillChain chain={sel.kill_chain} onOpen={openSession} />
        <div class="ep-grid cols-2">
          <div><h3>What links it</h3>
            {signature.length ? <dl class="ep-kv">{signature.map(([k, v]) => [<dt key={k}>{SIGNATURE_LABEL[k] || k}</dt>,
              <dd key={`${k}-v`}>{(Array.isArray(v) ? v : typeof v === "object" ? Object.keys(v) : [v]).map((x) => (k === "P" ? patternText(String(x)) : signatureText(k, String(x)))).join(", ")}</dd>])}</dl> : <p class="ep-muted">{DASH}</p>}
            <h3>Sender domains</h3><Tags items={sel.sender_domains} />
            <h3>Networks</h3><Tags items={sel.networks} /></div>
          <div><h3>Entities</h3><Tags items={(sel.entities || []).slice(0, 30)} />{sel.n_entities > 30 && <p class="ep-small ep-muted">{fmtNum(sel.n_entities - 30)} more.</p>}
            <h3>Sessions</h3><div class="ep-ev ep-small">{(sel.session_ids || []).slice(0, 40).map((s) => (model.resultOf.has(s)
              ? <button key={s} class="ep-link ep-mono" type="button" onClick={() => openSession(s)}>{s}</button> : <span key={s} class="ep-mono ep-muted" title="A session of an earlier run">{s}</span>))}</div></div>
        </div>
      </Card>
    </div>
  );
}
