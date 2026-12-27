// Investigate: everything this run holds on one address, domain, network, campaign or subject text.
import { useContext, useMemo, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, Empty, Risk, Verdict } from "../components/basic.jsx";
import { SearchBox } from "../components/SearchBox.jsx";
import { AnalyseButton } from "../components/Target.jsx";
import { targetOfSearch } from "../model/target.js";
import { SessionPanel, SideCard } from "../components/SessionPanel.jsx";
import { VirtualTable } from "../components/VirtualTable.jsx";
import { sessionColumns } from "./anomalies.jsx";
import { lookup } from "../model/lookup.js";
import { sortRows } from "../model/report.js";
import { DASH, fmtMinute, fmtNum, plural } from "../format.js";
import { listedLabel, NOTE, sharedLabel, sigLabel, stageLabel } from "../labels.js";
import { SharedCell, WorstFinding } from "./ips.jsx";

/** A short plain table of the first 20 rows. */
function Found({ title, sub, rows, cols, onOpen, name }) {
  if (!rows.length) return null;
  return (
    <Card title={`${title} (${fmtNum(rows.length)})`} sub={sub}>
      <div class="ep-table-wrap"><table class="ep-table"><thead><tr>{cols.map(([l, , n]) => <th key={l} class={n ? "num" : ""}>{l}</th>)}</tr></thead>
        <tbody>{rows.slice(0, 20).map((r) => <tr key={name(r)}>{cols.map(([l, f, n], i) => <td key={l} class={n ? "num" : i ? "" : "ep-wrap ep-name"}>{i || !onOpen ? f(r) : <button class="ep-link ep-mono" type="button" onClick={() => onOpen(r)}>{f(r)}</button>}</td>)}</tr>)}</tbody></table></div>
      {rows.length > 20 && <p class="ep-small ep-muted">The first 20 of {fmtNum(rows.length)}.</p>}
    </Card>
  );
}

const senderCols = (first) => [[first, (r) => r.key], ["Risk", (r) => <Risk score={r.max_risk} />, 1], ["Verdict", (r) => <Verdict verdict={r.verdict} />], ["Messages", (r) => fmtNum(r.messages), 1], ["Delivered", (r) => fmtNum(r.delivered), 1],
  ["Blocked", (r) => fmtNum(r.blocked), 1], ["Failed", (r) => fmtNum(r.failed), 1], ["Last seen", (r) => fmtMinute(r.last_seen)]];

const ipCols = (model) => [["IP address", (r) => r.key], ["Risk", (r) => <Risk score={r.max_risk} />, 1], ["Worst finding", (r) => <WorstFinding r={r} model={model} />], ["Shared", (r) => <SharedCell r={r} none="no" />], ["Senders", (r) => fmtNum(r.n_senders), 1],
  ["Messages", (r) => fmtNum(r.messages), 1], ["In findings", (r) => fmtNum(r.finding_messages), 1], ["Delivered", (r) => fmtNum(r.delivered), 1], ["Blocked", (r) => fmtNum(r.blocked), 1],
  ["Threat list", (r) => (r.threat_list ? listedLabel(r.threat_list) : DASH)], ["Last seen", (r) => fmtMinute(r.last_seen)]];

export function InvestigateView() {
  const { model, focus, setFocus, investigate, openCampaign, openIp, showGraph } = useContext(Ctx);
  const [sort, setSort] = useState(null);
  const q = focus.lookup;
  const f = useMemo(() => (q ? lookup(model, q) : null), [model, q]);
  const rows = useMemo(() => (f?.sessions ? sortRows(f.sessions, sort) : []), [f, sort]);
  const columns = useMemo(() => sessionColumns(model, investigate), [model]);
  const target = targetOfSearch(f?.q), about = model.target;
  if (!f?.q.ok) {
    return <Card title="Investigate" sub="Search this run for a sender, a mailbox, a domain, an IP address or range, a campaign id, or words from a subject.">
      <SearchBox big shortcut={false} testid="search-big" onSearch={investigate} value={q || ""} />
      <Empty title="Nothing searched yet">Examples: <span class="ep-mono">jane.doe@contoso.com</span>, <span class="ep-mono">fabrikam.com</span>, <span class="ep-mono">203.0.113.0/24</span>, <span class="ep-mono">K0001</span>, invoice.</Empty></Card>;
  }
  const nothing = !f.sessions.length && !f.senders.length && !f.domains.length && !f.networks.length && !f.mailboxes.length && !f.ips?.length;
  const addresses = <Found title="Source addresses" rows={f.ips || []} name={(r) => r.key} cols={ipCols(model)} onOpen={(r) => openIp(r.key)}
    sub={`${NOTE.ipRisk} Click an address to open its row in Threat IPs.${f.q.kind === "ip" ? "" : " A row names at most 10 of its senders and domains, so addresses may be missing here."}`} />;
  // the page knows only a part of the senders of a busy address, and says so
  const only = f.q.kind === "ip" || f.q.value.startsWith("ip:") ? f.ips?.length === 1 && f.ips[0] : null;
  const here = only ? f.senders.length : 0;
  const senderNote = only && only.n_senders > here ? `${fmtNum(here)} of the ${fmtNum(only.n_senders)} senders that used ${only.key} ${here === 1 ? "is" : "are"} listed. The tables keep flagged senders and the busiest others.` : undefined;
  const goEntity = (prefix, k = "key") => (r) => investigate(`${prefix}:${r[k]}`);
  return (
    <div>
      <Card title={<span class="ep-break">{q}</span>} sub={`Searched as ${{ text: "words in subjects and descriptions", ip: "an IP address or range", entity: "an entity", campaign: "a campaign", address: "an address", domain: "a domain and its subdomains" }[f.q.kind]}. ${f.exactly ? "This run is about exactly these addresses, so all of it is shown."
        : f.whole ? `This run holds only the mail from ${about.name}, and all of it is shown. The rest of what you searched was not analysed.` : `Only this run is searched, nothing is fetched.${about ? " It holds only the mail of the analysed address." : ""}`}`}
        actions={<><AnalyseButton target={target} />{f.q.kind === "entity" && model.graph({ scope: "entity", value: f.q.value }).nodes.length > 0 && <button class="ep-btn sm" type="button" onClick={() => showGraph({ scope: "entity", value: f.q.value })}>Show in graph</button>}
          <button class="ep-btn sm" type="button" onClick={() => investigate("")}>New search</button></>}>
        {target?.why && <p class="ep-small ep-muted" data-testid="analyse-why">No separate analysis for this search. {target.why}</p>}
        {nothing && about ? <Empty title="Not in this run">This run holds only the mail from {about.name}. Anything else may well be in the window: open a run on all mail to search for it.</Empty>
          : nothing ? <Empty title="Not in this run">Nothing matches. The sender, source address and mailbox tables list every flagged entry but only the 500 busiest others, so a quiet, unremarkable one may be missing here and still be in the raw events.{f.q.kind === "ip" && " Private addresses, and those that only your own mail came from, have no row."}{target?.text && " To be sure, analyse the address itself."}</Empty>
          : <dl class="ep-kv" data-testid="lookup-summary">
            <dt>Sessions</dt><dd>{fmtNum(f.sessions.length)}, {fmtNum(f.sessions.filter((s) => s.types.length).length)} flagged{about && !f.sessions.some((s) => s.types.length) ? ". That is no all-clear: see above for what was not evaluated" : ""}</dd>
            <dt>Highest risk</dt><dd>{f.maxRisk >= 0 ? <Risk score={f.maxRisk} /> : DASH}</dd>
            {only?.shared && <><dt>Shared address</dt><dd data-testid="lookup-shared">{sharedLabel(only.shared)}: unrelated senders use it too. A finding is about its sender, so do not block the address.</dd></>}
            {f.received && <><dt>Suspicious mail received</dt><dd>{fmtNum(f.received.delivered)} delivered (may be in Junk), {fmtNum(f.received.blocked)} blocked</dd></>}
            {f.uncertain > 0 && <><dt>Not certain</dt><dd data-testid="lookup-uncertain">{plural(f.uncertain, "finding")} not listed here {f.uncertain === 1 ? "has" : "have"} a cut list of addresses and mail from this network. Whether {f.uncertain === 1 ? "it" : "they"} used this address is not in the report; the raw events tell.</dd></>}
            {f.byNetwork > 0 && <><dt>By network</dt><dd>{plural(f.byNetwork, "session")} matched only by the network: this older report cuts the list of addresses, so this address may not have taken part.</dd></>}
            <dt>Found as</dt><dd>{[[f.senders, "sender"], [f.domains, "domain"], [f.networks, "network"], [f.ips || [], "source address"]].filter(([l]) => l.length).map(([l, n]) => plural(l.length, n, n === "source address" ? "source addresses" : undefined)).concat(f.mailboxes.length ? [plural(f.mailboxes.length, "mailbox", "mailboxes")] : []).join(", ") || DASH}</dd>
            <dt>Campaigns</dt><dd>{f.campaigns.length ? f.campaigns.map((c, i) => <span key={c}>{i ? ", " : ""}<button class="ep-link" type="button" onClick={() => openCampaign(c)}>{c}</button></span>) : DASH}</dd></dl>}
      </Card>
      {!nothing && <div class="ep-grid split" style={{ marginTop: "14px" }}>
        <div class="ep-grid">
          {f.q.kind === "ip" && addresses}
          <Card title={`Sessions (${fmtNum(rows.length)})`} sub={f.whole ? `Every session of this run${f.exactly ? "" : ` (the mail from ${about.name})`}, flagged or not, highest risk first.` : "Sessions of a matching entity, anomalies whose source addresses or sender and recipient pairs match, and those of a mailbox's suspicious senders. An anomaly lists at most 25 of its pairs, so other recipients may be missing here."}>
            <VirtualTable columns={columns} rows={rows} sort={sort} onSort={setSort} height={360} freeze={2} selectedKey={focus.session} onRowClick={(r) => setFocus((x) => ({ ...x, session: r.session_id }))} label="Matching sessions" />
          </Card>
          {senderNote && !here && <p class="ep-small ep-muted">{senderNote}</p>}
          <Found title="Senders" sub={senderNote} rows={f.senders} name={(r) => r.key} cols={senderCols("Address")} onOpen={goEntity("snd")} />
          <Found title="Sender domains" rows={f.domains} name={(r) => r.key} cols={senderCols("Domain")} onOpen={goEntity("dom")} />
          <Found title="Source networks" rows={f.networks} name={(r) => r.key} cols={senderCols("Network")} onOpen={goEntity("net")} />
          {f.q.kind !== "ip" && addresses}
          <Found title="Mailboxes" rows={f.mailboxes} name={(r) => r.address} onOpen={goEntity("rcp", "address")} cols={[["Mailbox", (r) => r.address], ["Risk", (r) => <Risk score={r.max_risk} />, 1], ["Furthest stage", (r) => (r.stage ? stageLabel(r.stage) : r.engaged === null ? "not evaluated" : DASH)],
            ["Suspicious delivered", (r) => fmtNum(r.suspicious_delivered), 1], ["Blocked", (r) => fmtNum(r.suspicious_blocked), 1], ["Replied", (r) => (r.engaged === null ? "not evaluated" : r.engaged ? "yes" : "no")], ["Unusual sending", (r) => (r.misuse || []).map(sigLabel).join(", ") || (r.engaged === null ? "not evaluated" : DASH)]]} />
        </div>
        <SideCard open={focus.session}><SessionPanel sid={focus.session || (rows.length === 1 ? rows[0].session_id : null)} /></SideCard>
      </div>}
    </div>
  );
}
