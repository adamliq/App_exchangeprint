// Threat IPs: the source addresses of the window (DESIGN.md 9.1), how much of their mail belongs to
// findings, and the panel of the selected one. The wording never judges an address: a shared one
// serves many innocent senders, and only its network is compared with the baseline.
import { useContext, useEffect, useMemo, useRef, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { AllowBadge, Card, Empty, EntityCell, MixBar, Risk, Seg, Sparkline, Tags, Tile, TypeChips, Verdict } from "../components/basic.jsx";
import { AllowNote } from "../components/Allowlist.jsx";
import { AnalyseButton } from "../components/Target.jsx";
import { RawEvents, SideCard } from "../components/SessionPanel.jsx";
import { VirtualTable } from "../components/VirtualTable.jsx";
import { bucketOption, Chart, partColor } from "../charts.jsx";
import { DASH, fmtBytes, fmtDur, fmtMinute, fmtNum, fmtShare, fmtTime, plural } from "../format.js";
import { listedLabel, lureLabel, NOTE, sharedLabel, statusLabel, TYPE_LABEL, VERDICT_LABEL } from "../labels.js";
import { download } from "../download.js";
import { namesOf } from "../model/target.js";

const addresses = (n) => plural(n, "address", "addresses");
const FILTERS = [["all", "All"], ["anomalous", "With findings"], ["malicious", "Likely malicious"], ["new", "New network"], ["blocked", "Blocked mail"], ["after_block", "After a block"], ["listed", "Threat list"], ["shared", "Shared"]];
/** Why an address is called shared, in a sentence. */
const sharedWhy = (r, limit) => (r.shared === "microsoft" ? "It is in the published ranges of Exchange Online, which send the mail of every Microsoft 365 customer."
  : `At least ${limit} different sender domains wrote from it without a finding of their own${r.threat_list === "address" ? " (your threat-list entry for the address aside)" : ""}, so it looks like a mail service or a relay.`);
/** Shared, perhaps shared (mail that claims a free-mail domain) or neither, in a table cell. */
export const SharedCell = ({ r, none = DASH }) => (r.shared ? <span class="ep-tag" style={{ whiteSpace: "nowrap" }}>{sharedLabel(r.shared)}</span>
  : r.freemail > 0 ? <span class="ep-tag" title={freemailText(r)}>Free-mail?</span> : none);
const freemailText = (r) => `${fmtNum(r.freemail)} of ${plural(r.messages, "message")} ${r.freemail === 1 ? "claims" : "claim"} a free-mail domain: probably a server of the provider, which many people share`;
/** The worst finding credited to an address, or that there is one on its network only. */
export const WorstFinding = ({ r, model }) => (model.markOf(r) ? <AllowBadge mark={model.markOf(r)} conflicts={r.allowlisted.conflicts} />
  : r.verdict || !r.network_findings ? <Verdict verdict={r.verdict} /> : <span>Network finding</span>);
const worstText = (r) => VERDICT_LABEL[r.verdict] || (r.network_findings ? "No finding on a sender is credited to this address, but one on its whole network includes its mail" : r.network_findings === null ? "No finding on a sender. Findings on the whole network are not evaluated for one address" : "No findings");
/** Why a finding whose session holds mail from an address is not credited to it. */
const notCredited = (a) => (a.kind === "net" ? "about all senders of the network" : a.kind === "rcp" ? "about the mailbox: many servers wrote to it" : a.entity === "snd:<>" ? "about bounces, which come from many servers"
  : a.own ? "about the own account, not this address" : "about other addresses of the sender");
const netText = (r) => (r.new_net === null ? "not compared" : r.new_net ? "new" : "known");

const columnsOf = (model, investigate) => [
  { key: "max_risk", label: "Risk", width: 96, num: true, headTitle: "Risk of the worst finding of a sender that used this address", render: (r) => <Risk score={r.max_risk} /> },
  { key: "key", label: "IP address", width: 190, render: (r) => <EntityCell entity={r.key} onInvestigate={investigate} />, title: (r) => r.key },
  { key: "shared", label: "Shared", width: 106, headTitle: "Unrelated senders use this address", render: (r) => <SharedCell r={r} />, title: (r) => (r.shared ? sharedLabel(r.shared) : r.freemail > 0 ? freemailText(r) : "No sign that unrelated senders use it") },
  { key: "verdict", label: "Worst finding", width: 158, headTitle: "The verdict of the worst finding of a sender that used this address, not of the address", render: (r) => <WorstFinding r={r} model={model} />, title: worstText },
  { key: "messages", label: "Messages", width: 84, num: true, render: (r) => fmtNum(r.messages) },
  { key: "finding_share", label: "In findings", width: 92, num: true, headTitle: "Share of its messages that belong to findings", render: (r) => fmtShare(r.finding_messages, r.messages), title: (r) => `${fmtNum(r.finding_messages)} of ${plural(r.messages, "message")}` },
  { key: "n_senders", label: "Senders", width: 74, num: true, render: (r) => fmtNum(r.n_senders) },
  { key: "delivered", label: "Delivered", width: 82, num: true, headTitle: "Recipient rows delivered (may be in Junk)", render: (r) => fmtNum(r.delivered) }, { key: "blocked", label: "Blocked", width: 72, num: true, headTitle: "Recipient rows filtered as spam or quarantined", render: (r) => fmtNum(r.blocked) },
  { key: "failed", label: "Failed", width: 62, num: true, headTitle: "Recipient rows that failed", render: (r) => fmtNum(r.failed) },
  { key: "series", label: "Over time", width: 106, sortable: false, render: (r) => <Sparkline values={r.series} title={`Messages over time: ${r.key}`} /> },
  { key: "new_net", label: "Network", width: 88, headTitle: "Did the baseline have delivered mail from its network (/24, or /64 for IPv6)? It keeps neither mail that was always blocked nor single addresses.", render: (r) => (r.new_net === null ? DASH : netText(r)), title: (r) => `${r.network}: ${r.new_net === null ? "not compared" : r.new_net ? "no delivered mail in the baseline" : "delivered mail in the baseline"}` },
  { key: "threat_list", label: "Threat list", width: 100, headTitle: "On your threat list: this address, or a sender or domain that used it", render: (r) => (r.threat_list ? listedLabel(r.threat_list) : DASH) },
  { key: "delivered_after_block", label: "After a block", width: 98, num: true, headTitle: "Messages of any sender delivered after the first blocked one from this address", render: (r) => fmtNum(r.delivered_after_block) },
  { key: "types", label: "Types", width: 96, render: (r) => (r.types?.length ? <TypeChips types={r.types} /> : DASH), title: (r) => (r.types || []).map((t) => TYPE_LABEL[t] || t).join("\n") },
  { key: "patterns", label: "Patterns", width: 220, grow: true, sortable: false, render: (r) => (r.patterns || []).map((p) => model.patternName(p)).join(", ") || DASH },
  { key: "campaigns", label: "Campaigns", width: 100, render: (r) => (r.campaigns || []).join(", ") || DASH },
  { key: "recipients", label: "Recipients", width: 88, num: true, render: (r) => fmtNum(r.recipients) },
  { key: "last_seen", label: "Last seen (UTC)", width: 136, render: (r) => fmtMinute(r.last_seen) },
];

/** A sample of a longer list: tags, and how many are not shown. */
const Sample = ({ items, n, label }) => <><Tags items={items} label={label} />{n > (items?.length || 0) && <p class="ep-small ep-muted">{fmtNum(n - items.length)} more are not in the report.</p>}</>;

/** What an analyst can check next. Never a block for an address that others use. */
function nextSteps(r) {
  const out = [];
  if (r.shared) out.push(`Do not block this address: unrelated senders use it.${r.anomalies ? " Act on the senders and domains of the findings." : ""}`);
  else if (r.freemail > 0) out.push(`${plural(r.freemail, "message claims", "messages claim")} a free-mail domain. Such mail normally comes from the provider's servers, which many people share, so blocking this address could stop genuine mail.`);
  else if (r.anomalies && r.verdict !== "benign") {
    out.push(r.finding_messages < r.messages ? `${plural(r.messages - r.finding_messages, "message")} from here ${r.messages - r.finding_messages === 1 ? "belongs" : "belong"} to no finding. Check the other senders before you block the address.`
      : "All its mail in this window belongs to findings. Analyse it over a longer window before you block it: others may use it on other days.");
  }
  if (r.own_messages && r.anomalies) out.push("Own sender addresses were used from here. Check the sign-in log of those accounts, and whether the address is an own system or service.");
  if (r.finding_delivered > 0) out.push(`Find the ${plural(r.finding_delivered, "message")} of the findings that ${r.finding_delivered === 1 ? "was" : "were"} delivered, and remove ${r.finding_delivered === 1 ? "it if it proves" : "them if they prove"} malicious.`);
  if (!r.anomalies && r.network_findings) out.push("Open the finding on its network to see which senders it is about. Other addresses of the network may have sent that mail.");
  if (r.shared && r.threat_list === "address") out.push("The address is on your threat list, so all mail from it is flagged, whoever sent it. Consider listing the senders or domains instead.");
  if (r.threat_list === "address" && !r.anomalies) out.push("The address is on your threat list, but no finding is credited to it.");
  return out;
}

function IpPanel({ row, limit }) {
  const { model, go, openCampaign, askAllow, investigate, showGraph, showListed, setShowListed, openSession } = useContext(Ctx);
  if (!row) return <Empty title="Select an address">Pick a row to see who used the address, what Exchange did with the mail and which findings belong to it.</Empty>;
  const entity = `ip:${row.key}`, lures = Object.entries(row.lures || {}), steps = nextSteps(row);
  const open = model.sessions({ entity, listed: showListed }).total, rest = row.messages - row.finding_messages;
  const beside = (row.uncredited || []).map((s) => model.anomalyOf.get(s)).filter(Boolean).sort((a, b) => b.analysis.risk_score - a.analysis.risk_score);
  const hidden = !showListed && row.anomalies > 0 && model.markOf(row) === "listed";
  return (
    <div data-testid="ip-panel">
      <h2 class="ep-mono ep-break">{row.key}</h2>
      <div class="ep-row" style={{ margin: "6px 0" }}>
        {row.anomalies > 0 && <button class="ep-btn sm" type="button" disabled={!open} onClick={() => go("anomalies", { filter: { entity }, session: null })}>List its {plural(open, "anomaly", "anomalies")}</button>}
        <button class="ep-btn sm" type="button" onClick={() => investigate(row.key)}>Investigate</button>
        {row.anomalies > 0 && <button class="ep-btn sm" type="button" onClick={() => showGraph({ scope: "entity", value: entity })}>Show in graph</button>}
        <RawEvents entity={entity} start={row.first_seen} end={row.last_seen} />
        <AnalyseButton target={{ text: row.key }} />
        <button class="ep-btn sm" type="button" onClick={() => askAllow(row.key)}>Allow-list{"\u2026"}</button>
      </div>
      {hidden && <p class="ep-small" data-testid="ip-row-hidden">This address is hidden by the allow-list. <button class="ep-link" type="button" onClick={() => setShowListed(true)}>Show allow-listed rows</button></p>}
      {open < row.anomalies && <p class="ep-small ep-muted" data-testid="ip-hidden">{fmtNum(row.anomalies - open)} of its {fmtNum(row.anomalies)} anomalies {row.anomalies - open === 1 ? "is" : "are"} hidden by the allow-list.</p>}
      <div class="ep-row"><span class="ep-small ep-muted">Worst finding:</span>{row.verdict ? <><Verdict verdict={row.verdict} /><Risk score={row.max_risk} /></> : <span>{row.network_findings ? "none of its own, but one on its whole network" : row.network_findings === null ? "none on a sender; its whole network is not evaluated in this run" : "none"}</span>}<AllowBadge mark={model.markOf(row)} conflicts={row.allowlisted?.conflicts} /></div>
      {row.shared && <div class="ep-banner" data-testid="ip-shared" style={{ margin: "8px 0" }}><span><b>Shared address.</b> {sharedWhy(row, limit)}{" "}
        {row.finding_messages > 0 ? `${fmtNum(row.finding_messages)} of its ${plural(row.messages, "message")} belong${row.finding_messages === 1 ? "s" : ""} to findings. The finding is about the sender and says nothing about the others who use the address.` : row.network_findings > 0 ? `No finding on a sender is credited to it; ${plural(row.network_findings, "finding")} on its network ${row.network_findings === 1 ? "includes" : "include"} its mail.` : beside.length ? "No finding is credited to it." : "None of its messages belongs to a finding."}</span></div>}
      {beside.length > 0 && <div data-testid="ip-uncredited"><h3>Findings not credited to this address ({fmtNum(beside.length)})</h3><p class="ep-small ep-muted">They include mail from it, but do not count in its risk or in its messages in findings.</p>
        <ul class="ep-list">{beside.slice(0, 8).map((a) => <li key={a.session_id}><button class="ep-link ep-mono ep-break" type="button" onClick={() => openSession(a.session_id)}>{a.entity}</button> <Verdict verdict={a.analysis.verdict} /> <span class="ep-small ep-muted">risk {a.analysis.risk_score}, {notCredited(a)}</span></li>)}</ul>
        {beside.length > 8 && <p class="ep-small ep-muted">The 8 of highest risk. Investigate lists them all.</p>}</div>}
      <div class="ep-small ep-muted" style={{ marginTop: "8px" }}>Messages from this address</div>
      <MixBar label="Messages from this address" parts={[{ key: "f", label: "In findings", value: row.finding_messages, color: "var(--series-2)" }, { key: "o", label: "Other mail", value: rest, color: "var(--baseline-pt)" }]} />
      <div class="ep-small ep-muted">Recipient rows by status</div>
      <MixBar label="Recipient rows by status" parts={[["delivered", "Delivered", row.delivered], ["quarantined", "Blocked", row.blocked], ["failed", statusLabel("failed"), row.failed], ["", "Other", row.other]].map(([k, label, value]) => ({ key: label, label, value, color: partColor(["delivered", "quarantined", "spam", "failed"], k) }))} />
      <dl class="ep-kv" style={{ margin: "8px 0" }}>
        <dt>Network</dt><dd><button class="ep-link ep-mono" type="button" onClick={() => investigate(row.network)}>{row.network}</button>{" "}
          {row.new_net === null ? (model.cold ? "is not compared: this run has no baseline" : "is not compared: the baseline does not learn Microsoft networks") : row.new_net ? "had no delivered mail in the baseline, which does not keep mail that was always blocked" : `had delivered mail in the baseline${row.net_senders ? ` from ${row.net_senders >= 64 ? "64 or more senders" : plural(row.net_senders, "sender")}` : ""}`}.{" "}
          {row.new_net !== null && <span class="ep-muted">The baseline does not keep single addresses.</span>}</dd>
        <dt>Volume</dt><dd>{plural(row.messages, "message")} to {plural(row.recipients, "recipient")}, {fmtBytes(row.bytes)}{row.own_messages ? `; ${fmtNum(row.own_messages)} with an own sender address` : ""}{row.bounces ? `; ${fmtNum(row.bounces)} without a sender (bounces)` : ""}{row.freemail ? `; ${fmtNum(row.freemail)} claiming a free-mail domain` : ""}</dd>
        <dt>Seen</dt><dd>{fmtMinute(row.first_seen)} {"\u2192"} {fmtMinute(row.last_seen)}</dd>
        <dt>Threat list</dt><dd>{row.threat_list === "address" ? "This address is on it" : row.threat_list === "sender" ? "A sender or domain on it used this address; the address itself is not listed" : "No match"}</dd>
        <dt>First block</dt><dd>{row.first_block === null ? "None" : fmtTime(row.first_block)}</dd>
        <dt>After a block</dt><dd>{row.first_block === null ? DASH : row.delivered_after_block ? `${plural(row.delivered_after_block, "message")} from here ${row.delivered_after_block === 1 ? "was" : "were"} delivered later${row.shared ? ", which may be unrelated senders" : " (any sender)"}` : "Nothing was delivered later"}</dd>
        {row.finding_messages > 0 && <><dt>Time to block</dt><dd data-testid="ip-ttb">{row.time_to_block === null ? "No message of its findings was blocked" : row.time_to_block === 0 ? "The first message of its findings was already blocked" : `${fmtDur(row.time_to_block)} from the first message of its findings to the first one blocked`}. <span class="ep-muted">Removal after delivery is not in the trace.</span></dd></>}
        {row.campaigns?.length > 0 && <><dt>Campaigns</dt><dd>{row.campaigns.map((c, i) => <span key={c}>{i ? ", " : ""}<button class="ep-link" type="button" onClick={() => openCampaign(c)}>{c}</button></span>)}</dd></>}
        {row.types?.length > 0 && <><dt>Types</dt><dd><TypeChips types={row.types} /></dd></>}
      </dl>
      {steps.length > 0 && <><h3>What to check next</h3><ul class="ep-list" data-testid="ip-next">{steps.map((x) => <li key={x}>{x}</li>)}</ul></>}
      {row.anomalies > 0 && <><h3>Patterns</h3><Tags items={row.patterns} label={(p) => model.patternName(p)} /></>}
      {row.mitre?.length > 0 && <><h3>ATT&CK</h3><Tags items={row.mitre} /></>}
      {row.n_finding_senders > 0 && <><h3>Senders in findings ({fmtNum(row.n_finding_senders)})</h3><Sample items={row.finding_senders} n={row.n_finding_senders} /></>}
      <h3>All senders ({fmtNum(row.n_senders)})</h3><Sample items={row.senders} n={row.n_senders} label={(x) => (x === "<>" ? "no sender (bounces)" : x)} />
      <h3>Sender domains ({fmtNum(row.n_domains)}, {fmtNum(row.other_domains)} with mail outside findings{row.threat_list === "address" ? " or flagged only because the address is listed" : ""})</h3><Sample items={row.sender_domains} n={row.n_domains} />
      <h3>Own mailboxes with delivered mail ({fmtNum(row.n_mailboxes)})</h3><Sample items={row.mailboxes} n={row.n_mailboxes} />
      {lures.length > 0 && <><h3>Wording in subjects</h3><Tags items={lures.map(([k, n]) => `${lureLabel(k)} (${fmtNum(n)})`)} /></>}
      <h3>Subjects (redacted)</h3>{row.subjects?.length ? <ul class="ep-list ep-break">{row.subjects.map((s, i) => <li key={i}>{s || "(blank)"}</li>)}</ul> : <span class="ep-muted">{DASH}</span>}
      <p class="ep-small ep-muted">{NOTE.ip} {NOTE.sender} {NOTE.delivered}</p>
    </div>
  );
}

/** Three small charts over the window: addresses, likely malicious ones, messages. */
function OverTime({ series, totals }) {
  const { theme } = useContext(Ctx);
  const x = totals.series, leftOut = totals.shared.likely_malicious + totals.freemail.likely_malicious;
  const charts = useMemo(() => [
    ["Unique IPs", [{ name: "Addresses", data: x.ips, color: "s1" }]],
    ["Likely malicious IPs", [{ name: "Addresses", data: x.likely_malicious, color: "critical" }]],
    ["Messages", [{ name: "In findings", data: x.finding_messages, color: "s2" }, { name: "Other mail", data: x.messages.map((n, i) => n - x.finding_messages[i]), color: "s1" }]],
  ].map(([title, sets]) => [title, bucketOption(series, sets), sets.reduce((n, s) => n + s.data.reduce((a, b) => a + b, 0), 0)]), [series, totals, theme]);
  return (
    <Card title="Over the window" sub={`Per ${series.unit} (UTC). An address counts in every ${series.unit} it was active in; as likely malicious, when it sent a message of a finding${leftOut ? `. The second chart leaves out ${addresses(leftOut)} with such a finding: shared ones, and those where only free-mail senders have it` : ""}.`} style={{ marginBottom: "14px" }}>
      <div class="ep-grid cols-3" data-testid="ip-charts">{charts.map(([title, option, sum]) => <div key={title}><h3>{title}</h3>{sum ? <Chart option={option} height={180} label={`${title} per ${series.unit}`} /> : <p class="ep-muted">None in this window.</p>}</div>)}</div>
    </Card>
  );
}

export function IpsView() {
  const { model, focus, setFocus, investigate, showListed, setTab, toast } = useContext(Ctx);
  const [filter, setFilter] = useState("all");
  const [text, setText] = useState(focus.row || focus.filter?.text || "");
  const [sort, setSort] = useState(null);
  const [sel, setSel] = useState(focus.row || null);
  const table = useRef(null);
  useEffect(() => { if (focus.filter || focus.row) setFocus((x) => ({ ...x, filter: null, row: null })); }, []);
  const s = useMemo(() => model.ips({ filter, text, sort, listed: showListed }), [model, filter, text, sort, showListed]);
  const columns = useMemo(() => columnsOf(model, investigate), [model]);
  if (!s) return <Empty title="No source addresses in this report">It was made by an earlier version of exchangeprint. Analyse the window again to get this table. <button class="ep-link" type="button" onClick={() => setTab("data")}>Open the Data tab</button></Empty>;
  // a tile stands above the charts, so its list is brought into view
  const pick = (f, by = null) => { setFilter(f); setText(""); setSort(by); table.current?.scrollIntoView({ block: "start" }); };
  const { all, shared, freemail, rest, excluded: x } = s.totals, t = s.tiles, rows = all.delivered + all.blocked + all.failed + all.other;
  const unlisted = (n) => (n > 0 ? `; ${fmtNum(n)} more are only in the totals` : "");
  const notCounted = [[shared.likely_malicious, "shared"], [freemail.likely_malicious, "free-mail"]].filter(([n]) => n).map(([n, what]) => `${fmtNum(n)} ${what}`).join(", ");
  const save = () => { try { const f = model.exportRun("ips"); download(f.name, f.text, f.mime); } catch (e) { toast(e.message, "error"); } };
  return (
    <div>
      <div class="ep-tiles" data-testid="ip-tiles">
        <Tile label="Unique IPs" value={fmtNum(all.ips)} note={`${fmtNum(all.flagged)} with findings${all.network_only ? `, ${fmtNum(all.network_only)} more only on their network` : ""}`} onClick={() => pick("all")} />
        <Tile label="Likely malicious" value={fmtNum(t.malicious)} note={`by their worst finding${notCounted && `; ${notCounted} not counted`}`} onClick={() => pick("malicious")} />
        <Tile label="In new networks" value={fmtNum(t.new)} note={t.new === null ? "not compared: this run has no baseline" : `no delivered mail from the network in the baseline${unlisted(rest.new_nets)}`} onClick={t.new === null ? undefined : () => pick("new")} />
        <Tile label="Messages" value={fmtNum(all.messages)} note={`${fmtNum(all.finding_messages)} in findings`} onClick={() => pick("all", { key: "messages", dir: "desc" })} />
        <Tile label="Blocked" value={fmtShare(all.blocked, rows)} note={`${fmtNum(all.blocked)} of ${fmtNum(rows)} recipient rows`} onClick={() => pick("blocked")} />
        <Tile label="Delivered after a block" value={fmtNum(t.after_block)} note={`${plural(all.delivered_after_block, "message")} from the same address, any sender${unlisted(rest.after_block_ips)}`} onClick={() => pick("after_block")} />
        <Tile label="On the threat list" value={fmtNum(t.listed)} note="the address or a sender that used it" onClick={() => pick("listed")} />
        <Tile label="Shared services" value={fmtNum(t.shared)} note={`${fmtNum(shared.flagged)} with findings${unlisted(shared.ips - (model.r.ips.filter((r) => r.shared).length))}`} onClick={() => pick("shared")} />
      </div>
      <AllowNote rows={s.marked} />
      {model.r.series && <OverTime series={model.r.series} totals={s.totals} />}
      <div class="ep-grid split">
        <div class="ep-side-box" ref={table}>
          <Card title={`Threat IPs (${fmtNum(s.rows.length)})`} sub={`${NOTE.ipRisk} Addresses with findings first.`} actions={<button class="ep-btn sm" type="button" onClick={save}>Export CSV</button>}>
            <div class="ep-row ep-filters">
              <Seg value={filter} label="Filter" onChange={setFilter} options={model.cold ? FILTERS.filter(([k]) => k !== "new") : FILTERS} />
              <input class="ep-input" type="search" value={text} placeholder="Filter address, sender, subject, pattern or campaign" aria-label="Filter address, sender, subject, pattern or campaign" onInput={(e) => setText(e.target.value)} style={{ flex: "1 1 220px" }} />
            </div>
            {filter === "listed" && !t.listed && <p class="ep-small">No address of this window matches your threat list. You can paste IP addresses and networks, one per line, <button class="ep-link" type="button" onClick={() => setTab("settings")}>in Settings</button>.</p>}
            {!s.listed && model.target && <p class="ep-small" data-testid="ip-norow">No row for the analysed address: it is private, or it sent only outgoing, relayed or own mail. Its {plural(model.target.sessions, "session")} {model.target.sessions === 1 ? "is" : "are"} in <button class="ep-link" type="button" onClick={() => investigate(namesOf(model.target.cidrs))}>Investigate</button>.</p>}
            <VirtualTable columns={columns} rows={s.rows} rowKey={(r) => r.key} sort={sort} onSort={setSort} height={600} freeze={2} selectedKey={sel} onRowClick={(r) => setSel(r.key)} label="Threat IPs" rowClass={(r) => (model.markOf(r) === "listed" ? "ep-al-dim" : "")} />
            {rest.ips > 0 && <p class="ep-small ep-muted" data-testid="ip-rest">The report lists every flagged address and the 500 busiest others: {fmtNum(s.listed)} of {fmtNum(s.total)}. The other {fmtNum(rest.ips)}, with {plural(rest.messages, "message")}, are in the totals and charts only.</p>}
            <div class="ep-small ep-muted" data-testid="ip-excluded">
              <p>{NOTE.ip}</p>
              <p>Not in this table: {plural(x.own_messages, "message")} that {x.own_messages === 1 ? "is" : "are"} not inbound (from your own senders, relayed, or outgoing bounces) from {addresses(x.own_ips)} that no finding is about, {plural(x.private_messages, "message")} with a private address{x.no_ip_messages === null ? ". Mail without a source address cannot be part of this run. " : <> and {fmtNum(x.no_ip_messages)} without one.{" "}
                {x.inbound_private + x.inbound_no_ip ? `${plural(x.inbound_private + x.inbound_no_ip, "of the last two was", "of the last two were")} inbound. ` : "None of the last two was inbound. "}</>}
                {s.totals.findings_without_ip > 0 && `${plural(s.totals.findings_without_ip, "finding")} on external senders ${s.totals.findings_without_ip === 1 ? "has" : "have"} no usable address. `}</p>
              <p>Shared means a published Exchange Online address, or at least {s.totals.shared_domains} sender domains with mail outside findings (our default); findings that exist only because you listed the address do not count here. Free-mail? marks an address with mail that claims a free-mail domain: probably a shared server of the provider, so it is not counted as likely malicious when only such senders have that finding. Google and newsletter services are not recognised by name.</p>
            </div>
          </Card>
        </div>
        <SideCard open={sel}><IpPanel row={sel && model.ipRow(sel)} limit={s.totals.shared_domains} /></SideCard>
      </div>
    </div>
  );
}
