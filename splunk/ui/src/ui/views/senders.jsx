// Threat senders: who sent mail (by address, domain or source network), what Exchange did with it
// and what was found, with the panel of the selected row.
import { useContext, useMemo, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { AllowBadge, Card, Empty, EntityCell, MixBar, Risk, Seg, Sparkline, Tags, Tile, TypeChips, Verdict } from "../components/basic.jsx";
import { AllowNote } from "../components/Allowlist.jsx";
import { NotEvaluated } from "../components/Target.jsx";
import { Forwarded, RawEvents, SideCard, Sources } from "../components/SessionPanel.jsx";
import { VirtualTable } from "../components/VirtualTable.jsx";
import { partColor } from "../charts.jsx";
import { DASH, fmtBytes, fmtMinute, fmtNum, fmtShare, plural } from "../format.js";
import { kindLabel, lureLabel, NOTE, statusLabel, TYPE_LABEL, VERDICT_LABEL } from "../labels.js";

export const ENTITY_PREFIX = { address: "snd", domain: "dom", network: "net" };
const senderColumns = (model, investigate) => [
  { key: "max_risk", label: "Risk", width: 96, num: true, render: (r) => <Risk score={r.max_risk} /> },
  { key: "key", label: "Sender", width: 270, render: (r) => <EntityCell entity={r.key} onInvestigate={(k) => investigate(`${ENTITY_PREFIX[r.kind]}:${k}`)} />, title: (r) => r.key },
  { key: "verdict", label: "Verdict", width: 158, render: (r) => (r.allowlisted ? <AllowBadge mark={model.markOf(r)} conflicts={r.allowlisted.conflicts} /> : <Verdict verdict={r.verdict} />), title: (r) => VERDICT_LABEL[r.verdict] || "No anomalies" },
  { key: "messages", label: "Messages", width: 84, num: true, render: (r) => fmtNum(r.messages) }, { key: "recipients", label: "Recipients", width: 88, num: true, render: (r) => fmtNum(r.recipients) },
  { key: "delivered", label: "Delivered", width: 82, num: true, render: (r) => fmtNum(r.delivered) }, { key: "blocked", label: "Blocked", width: 72, num: true, render: (r) => fmtNum(r.blocked) },
  { key: "failed", label: "Failed", width: 62, num: true, render: (r) => fmtNum(r.failed) },
  { key: "series", label: "Over time", width: 106, sortable: false, render: (r) => <Sparkline values={r.series} title={`Messages over time: ${r.key}`} /> },
  { key: "new", label: "New", width: 52, headTitle: "No delivered mail in the baseline, which does not keep mail that was always blocked", render: (r) => (r.new === null ? DASH : r.new ? "yes" : ""), title: (r) => (r.new === null ? "Not compared: this run has no baseline" : r.new ? "yes" : "") },
  { key: "types", label: "Types", width: 96, render: (r) => (r.types?.length ? <TypeChips types={r.types} /> : DASH), title: (r) => (r.types || []).map((t) => TYPE_LABEL[t] || t).join("\n") },
  { key: "patterns", label: "Patterns", width: 220, grow: true, sortable: false, render: (r) => (r.patterns || []).map((p) => model.patternName(p)).join(", ") || DASH },
  { key: "last_seen", label: "Last seen (UTC)", width: 136, render: (r) => fmtMinute(r.last_seen) },
];

function SenderPanel({ row }) {
  const { model, go, openCampaign, askAllow, investigate, showGraph, openIps, showListed } = useContext(Ctx);
  if (!row) return <Empty title="Select a sender">Pick a row to see its delivery outcomes, subjects, networks and findings.</Empty>;
  const entity = `${ENTITY_PREFIX[row.kind]}:${row.key}`;
  const lures = Object.entries(row.lures || {});
  const ips = row.kind === "network" ? (model.r.ips || []).filter((x) => x.network === row.key) : [], shared = ips.filter((x) => x.shared).length;
  const hidden = showListed ? 0 : ips.filter((x) => x.anomalies && model.markOf(x) === "listed").length;
  return (
    <div data-testid="sender-panel">
      <h2 class="ep-mono ep-break">{row.key}</h2>
      <div class="ep-row" style={{ margin: "6px 0" }}>
        <button class="ep-btn sm" type="button" onClick={() => investigate(entity)}>Investigate</button>
        {row.anomalies > 0 && <button class="ep-btn sm" type="button" onClick={() => showGraph({ scope: "entity", value: entity })}>Show in graph</button>}
        <RawEvents entity={entity} start={row.first_seen} end={row.last_seen} />
        {row.key !== "<>" && <button class="ep-btn sm" type="button" onClick={() => askAllow(row.key)}>Allow-list{"\u2026"}</button>}
      </div>
      <div class="ep-row"><Verdict verdict={row.verdict} /><Risk score={row.max_risk} /><AllowBadge mark={model.markOf(row)} conflicts={row.allowlisted?.conflicts} /></div>
      <dl class="ep-kv" style={{ margin: "8px 0" }}>
        <dt>Kind</dt><dd>{row.own ? "Own" : "External"} {kindLabel(row.kind).toLowerCase()}{row.new === null ? ", not compared with a baseline" : row.new ? ", no delivered mail in the baseline" : ""}</dd>
        <Forwarded address={row.key} />
        <dt>Volume</dt><dd>{plural(row.messages, "message")} to {plural(row.recipients, "recipient")}, {fmtBytes(row.bytes)}</dd>
        <dt>Seen</dt><dd>{fmtMinute(row.first_seen)} {"\u2192"} {fmtMinute(row.last_seen)}</dd>
        <Sources x={row} />
        <dt>After a block</dt><dd>{row.delivered_after_block ? "Similar mail was delivered after an earlier message was blocked" : model.target ? "Not seen in the mail from this address" : "Not seen"}</dd>
        {row.campaigns?.length > 0 && <><dt>Campaigns</dt><dd>{row.campaigns.map((c, i) => <span key={c}>{i ? ", " : ""}<button class="ep-link" type="button" onClick={() => openCampaign(c)}>{c}</button></span>)}</dd></>}
      </dl>
      <MixBar label="Recipient rows by status" parts={[["delivered", "Delivered", row.delivered], ["quarantined", "Blocked", row.blocked], ["failed", statusLabel("failed"), row.failed], ["", "Other", row.other]].map(([k, label, value]) => ({ key: label, label, value, color: partColor(["delivered", "quarantined", "spam", "failed"], k) }))} />
      <p class="ep-small ep-muted">{NOTE.sender}</p>
      <h3>Patterns</h3><Tags items={row.patterns} label={(p) => model.patternName(p)} />
      {row.mitre?.length > 0 && <><h3>ATT&CK</h3><Tags items={row.mitre} /></>}
      {lures.length > 0 && <><h3>Wording in subjects</h3><Tags items={lures.map(([k, n]) => `${lureLabel(k)} (${fmtNum(n)})`)} /></>}
      <h3>Subjects (redacted)</h3>{row.subjects?.length ? <ul class="ep-list ep-break">{row.subjects.map((s, i) => <li key={i}>{s || "(blank)"}</li>)}</ul> : <span class="ep-muted">{DASH}</span>}
      {ips.length > 0 && <><h3>Single addresses</h3><p class="ep-small">{plural(ips.length, "address", "addresses")} of this network {ips.length === 1 ? "has a row" : "have rows"} in Threat IPs{shared ? `, ${fmtNum(shared)} of them shared by unrelated senders` : ""}{hidden ? `, ${fmtNum(hidden)} hidden by the allow-list` : ""}. <button class="ep-link" type="button" onClick={() => openIps(row.key)}>Show {ips.length === 1 ? "it" : "them"}</button></p></>}
      {row.kind !== "network" && <><h3>Source networks</h3><Tags items={row.networks} /></>}
      {row.kind !== "address" && <><h3>Sender domains</h3><Tags items={row.sender_domains} /></>}
      {row.anomalies > 0 && <button class="ep-btn" type="button" style={{ marginTop: "12px" }} onClick={() => go("anomalies", { filter: { entity }, session: null })}>List its {plural(row.anomalies, "anomaly", "anomalies")}</button>}
    </div>
  );
}

export function SendersView() {
  const { model, investigate, showListed, openIps } = useContext(Ctx);
  const [kind, setKind] = useState("address");
  const [filter, setFilter] = useState("all");
  const [text, setText] = useState("");
  const [sort, setSort] = useState(null);
  const [sel, setSel] = useState(null);
  const s = useMemo(() => model.senders({ kind, filter, text, sort, listed: showListed }), [model, kind, filter, text, sort, showListed]);
  const columns = useMemo(() => senderColumns(model, investigate), [model]);
  const pick = (f) => { setFilter(f); setText(""); };
  // a run on one address judges no network, unless one lies wholly inside the target: no figure is known then
  const unjudged = kind === "network" && model.skipped("networks") && !s.listed;
  const t = s.tiles, none = { value: DASH, note: "not evaluated for one address" };
  const noun = { address: "addresses", domain: "domains", network: "networks" }[kind];
  return (
    <div>
      <div class="ep-tiles">
        <Tile label={`External ${noun}`} value={fmtNum(t.external)} note={kind === "network" && model.skipped("networks") ? "only those evaluated as a whole" : s.listed < s.total ? "among the listed rows" : "in this run"} {...(unjudged ? none : {})} />
        <Tile label="Likely malicious" value={fmtNum(t.malicious)} note="highest verdict, own senders included" onClick={() => pick("malicious")} {...(unjudged ? { ...none, onClick: undefined } : {})} />
        <Tile label="New" value={fmtNum(t.new)} note={t.new === null ? "not compared: this run has no baseline" : "no delivered mail in the baseline, own senders included"} onClick={t.new === null ? undefined : () => pick("new")} {...(unjudged ? { ...none, onClick: undefined } : {})} />
        <Tile label="Messages" value={fmtNum(t.messages)} note={`from external ${noun}`} {...(unjudged ? none : {})} />
        <Tile label="Blocked" value={fmtShare(t.blocked, t.delivered + t.blocked + t.failed + t.other)} note={`${fmtNum(t.blocked)} rows filtered or quarantined`} {...(unjudged ? none : {})} />
        <Tile label="Delivered after a block" value={fmtNum(t.after_block)} note="same mail got through later" onClick={() => pick("after_block")} {...(unjudged ? { ...none, onClick: undefined } : {})} />
      </div>
      <AllowNote rows={s.marked} />
      <div class="ep-grid split" style={{ marginTop: "14px" }}>
        <Card title={unjudged ? "Threat senders" : `Threat senders (${fmtNum(s.rows.length)})`} sub={kind === "network" ? <>Networks (/24, or /64 for IPv6) that mail of external senders came from, with the findings of every sender that used them. Your own mailboxes and single addresses are in{" "}
          <button class="ep-link" type="button" onClick={() => openIps("")}>Threat IPs</button>.</> : `${NOTE.sender} Flagged senders first.${model.target ? " Counts only mail from the analysed address: a sender may also have used others." : ""}`}>
          <div class="ep-row ep-filters">
            <Seg value={kind} label="Group by" onChange={(k) => { setKind(k); setSel(null); }} options={[["address", "Address"], ["domain", "Domain"], ["network", "Source network"]]} />
            <Seg value={filter} label="Filter" onChange={setFilter} options={[["all", "All"], ["anomalous", "Anomalous"], ["malicious", "Likely malicious"], ...(model.cold ? [] : [["new", "New"]]), ["after_block", "After a block"]]} />
            <input class="ep-input" type="search" value={text} placeholder="Filter sender, subject or network" aria-label="Filter sender, subject or network" onInput={(e) => setText(e.target.value)} style={{ flex: "1 1 180px" }} />
          </div>
          {kind === "network" && model.skipped("networks") && <p class="ep-small" data-testid="senders-networks">{s.listed ? "Only networks that lie wholly inside the analysed ranges are judged. The others are not evaluated." : "Not evaluated: a network is judged by the mail of all its addresses, and this run holds only a part of them."}</p>}
          {unjudged ? <NotEvaluated>Open <button class="ep-link" type="button" onClick={() => openIps("")}>Threat IPs</button> for the address itself.</NotEvaluated> : <VirtualTable columns={columns} rows={s.rows} rowKey={(r) => r.key} sort={sort} onSort={setSort} height={600} freeze={2} selectedKey={sel?.key ?? null} onRowClick={setSel} label="Threat senders" rowClass={(r) => (model.markOf(r) === "listed" ? "ep-al-dim" : "")} />}
          {s.listed < s.total && <p class="ep-small ep-muted">The report lists every flagged sender and the 500 busiest others: {fmtNum(s.listed)} of {fmtNum(s.total)} {noun}.</p>}
        </Card>
        <SideCard open={sel?.key}><SenderPanel row={sel && s.rows.find((r) => r.key === sel.key)} /></SideCard>
      </div>
    </div>
  );
}
