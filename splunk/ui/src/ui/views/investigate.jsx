// Investigate: everything this run holds on one address, domain, network, campaign or subject text.
import { useContext, useMemo, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, Empty, Risk, Verdict } from "../components/basic.jsx";
import { SearchBox } from "../components/SearchBox.jsx";
import { SessionPanel, SideCard } from "../components/SessionPanel.jsx";
import { VirtualTable } from "../components/VirtualTable.jsx";
import { sessionColumns } from "./anomalies.jsx";
import { lookup } from "../model/lookup.js";
import { sortRows } from "../model/report.js";
import { DASH, fmtMinute, fmtNum, plural } from "../format.js";
import { sigLabel, stageLabel } from "../labels.js";

/** A short plain table of the first 20 rows. */
function Found({ title, rows, cols, onOpen, name }) {
  if (!rows.length) return null;
  return (
    <Card title={`${title} (${fmtNum(rows.length)})`}>
      <div class="ep-table-wrap"><table class="ep-table"><thead><tr>{cols.map(([l, , n]) => <th key={l} class={n ? "num" : ""}>{l}</th>)}</tr></thead>
        <tbody>{rows.slice(0, 20).map((r) => <tr key={name(r)}>{cols.map(([l, f, n], i) => <td key={l} class={n ? "num" : i ? "" : "ep-wrap ep-name"}>{i || !onOpen ? f(r) : <button class="ep-link ep-mono" type="button" onClick={() => onOpen(r)}>{f(r)}</button>}</td>)}</tr>)}</tbody></table></div>
      {rows.length > 20 && <p class="ep-small ep-muted">The first 20 of {fmtNum(rows.length)}.</p>}
    </Card>
  );
}

const senderCols = (first) => [[first, (r) => r.key], ["Risk", (r) => <Risk score={r.max_risk} />, 1], ["Verdict", (r) => <Verdict verdict={r.verdict} />], ["Messages", (r) => fmtNum(r.messages), 1], ["Delivered", (r) => fmtNum(r.delivered), 1],
  ["Blocked", (r) => fmtNum(r.blocked), 1], ["Failed", (r) => fmtNum(r.failed), 1], ["Last seen", (r) => fmtMinute(r.last_seen)]];

export function InvestigateView() {
  const { model, focus, setFocus, investigate, openCampaign, showGraph } = useContext(Ctx);
  const [sort, setSort] = useState(null);
  const q = focus.lookup;
  const f = useMemo(() => (q ? lookup(model, q) : null), [model, q]);
  const rows = useMemo(() => (f?.sessions ? sortRows(f.sessions, sort) : []), [f, sort]);
  const columns = useMemo(() => sessionColumns(model, investigate), [model]);
  if (!f?.q.ok) {
    return <Card title="Investigate" sub="Search this run for a sender, a mailbox, a domain, an IP address or range, a campaign id, or words from a subject.">
      <SearchBox big shortcut={false} testid="search-big" onSearch={investigate} value={q || ""} />
      <Empty title="Nothing searched yet">Examples: <span class="ep-mono">jane.doe@contoso.com</span>, <span class="ep-mono">fabrikam.com</span>, <span class="ep-mono">203.0.113.0/24</span>, <span class="ep-mono">K0001</span>, invoice.</Empty></Card>;
  }
  const nothing = !f.sessions.length && !f.senders.length && !f.domains.length && !f.networks.length && !f.mailboxes.length;
  const goEntity = (prefix, k = "key") => (r) => investigate(`${prefix}:${r[k]}`);
  return (
    <div>
      <Card title={<span class="ep-break">{q}</span>} sub={`Searched as ${{ text: "words in subjects and descriptions", ip: "an IP address or range", entity: "an entity", campaign: "a campaign", address: "an address", domain: "a domain and its subdomains" }[f.q.kind]}. Only this run is searched, nothing is fetched.`}
        actions={<>{f.q.kind === "entity" && model.graph({ scope: "entity", value: f.q.value }).nodes.length > 0 && <button class="ep-btn sm" type="button" onClick={() => showGraph({ scope: "entity", value: f.q.value })}>Show in graph</button>}
          <button class="ep-btn sm" type="button" onClick={() => investigate("")}>New search</button></>}>
        {nothing ? <Empty title="Not in this run">Nothing matches. The sender and mailbox tables list every flagged entity but only the 500 busiest others, so a quiet, unremarkable sender may be missing here and still be in the raw events.</Empty>
          : <dl class="ep-kv" data-testid="lookup-summary">
            <dt>Sessions</dt><dd>{fmtNum(f.sessions.length)}, {fmtNum(f.sessions.filter((s) => s.types.length).length)} flagged</dd>
            <dt>Highest risk</dt><dd>{f.maxRisk >= 0 ? <Risk score={f.maxRisk} /> : DASH}</dd>
            {f.received && <><dt>Suspicious mail received</dt><dd>{fmtNum(f.received.delivered)} delivered (may be in Junk), {fmtNum(f.received.blocked)} blocked</dd></>}
            <dt>Found as</dt><dd>{[[f.senders, "sender"], [f.domains, "domain"], [f.networks, "network"]].filter(([l]) => l.length).map(([l, n]) => plural(l.length, n)).concat(f.mailboxes.length ? [plural(f.mailboxes.length, "mailbox", "mailboxes")] : []).join(", ") || DASH}</dd>
            <dt>Campaigns</dt><dd>{f.campaigns.length ? f.campaigns.map((c, i) => <span key={c}>{i ? ", " : ""}<button class="ep-link" type="button" onClick={() => openCampaign(c)}>{c}</button></span>) : DASH}</dd></dl>}
      </Card>
      {!nothing && <div class="ep-grid split" style={{ marginTop: "14px" }}>
        <div class="ep-grid">
          <Card title={`Sessions (${fmtNum(rows.length)})`} sub="Sessions of a matching entity, anomalies whose sender and recipient pairs match, and those of a mailbox's suspicious senders. An anomaly lists at most 25 of its pairs, so other recipients may be missing here.">
            <VirtualTable columns={columns} rows={rows} sort={sort} onSort={setSort} height={360} freeze={2} selectedKey={focus.session} onRowClick={(r) => setFocus((x) => ({ ...x, session: r.session_id }))} label="Matching sessions" />
          </Card>
          <Found title="Senders" rows={f.senders} name={(r) => r.key} cols={senderCols("Address")} onOpen={goEntity("snd")} />
          <Found title="Sender domains" rows={f.domains} name={(r) => r.key} cols={senderCols("Domain")} onOpen={goEntity("dom")} />
          <Found title="Source networks" rows={f.networks} name={(r) => r.key} cols={senderCols("Network")} onOpen={goEntity("net")} />
          <Found title="Mailboxes" rows={f.mailboxes} name={(r) => r.address} onOpen={goEntity("rcp", "address")} cols={[["Mailbox", (r) => r.address], ["Risk", (r) => <Risk score={r.max_risk} />, 1], ["Furthest stage", (r) => (r.stage ? stageLabel(r.stage) : DASH)],
            ["Suspicious delivered", (r) => fmtNum(r.suspicious_delivered), 1], ["Blocked", (r) => fmtNum(r.suspicious_blocked), 1], ["Replied", (r) => (r.engaged ? "yes" : "no")], ["Unusual sending", (r) => (r.misuse || []).map(sigLabel).join(", ") || DASH]]} />
        </div>
        <SideCard open={focus.session}><SessionPanel sid={focus.session || (rows.length === 1 ? rows[0].session_id : null)} /></SideCard>
      </div>}
    </div>
  );
}
