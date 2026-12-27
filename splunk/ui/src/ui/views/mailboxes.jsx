// Mailboxes: which own mailboxes received suspicious mail, which answered it, and which now send
// unlike their own history.
import { useContext, useMemo, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, Empty, EntityCell, Risk, Seg, Sparkline, Tags, Tile } from "../components/basic.jsx";
import { SideCard } from "../components/SessionPanel.jsx";
import { VirtualTable } from "../components/VirtualTable.jsx";
import { DASH, fmtNum, plural } from "../format.js";
import { NOTE, sigLabel, stageLabel } from "../labels.js";

/** What an empty cell about the mailbox's own sending means: null is a run on one address. */
const unseen = (r, none) => (r.engaged === null ? "Not evaluated: this run does not hold what the mailbox sent" : none);

const columnsOf = (investigate) => [
  { key: "max_risk", label: "Risk", width: 96, num: true, render: (r) => <Risk score={r.max_risk} /> },
  { key: "address", label: "Mailbox", width: 240, render: (r) => <EntityCell entity={r.address} onInvestigate={investigate} />, title: (r) => r.address },
  { key: "stage", label: "Furthest stage", width: 156, headTitle: "Furthest kill-chain stage seen for this mailbox, from the suspicious mail it received and what it sent (inferred)", render: (r) => (r.stage ? stageLabel(r.stage) : DASH), title: (r) => (r.stage ? stageLabel(r.stage) : unseen(r, "None")) },
  { key: "suspicious_delivered", label: "Suspicious delivered", width: 142, num: true, render: (r) => fmtNum(r.suspicious_delivered) },
  { key: "suspicious_blocked", label: "Suspicious blocked", width: 134, num: true, render: (r) => fmtNum(r.suspicious_blocked) },
  { key: "engaged", label: "Replied", width: 70, headTitle: "Wrote to a suspect sender after receiving its mail", render: (r) => (r.engaged === null ? DASH : r.engaged ? "yes" : ""), title: (r) => (r.engaged ? "yes" : unseen(r, "")) },
  { key: "misuse", label: "Unusual sending", width: 220, grow: true, render: (r) => (r.misuse || []).map(sigLabel).join(", ") || DASH, title: (r) => (r.misuse || []).map(sigLabel).join(", ") || unseen(r, "None") },
  { key: "campaigns", label: "Campaigns", width: 110, sortable: false, render: (r) => (r.campaigns || []).join(", ") || DASH },
  { key: "inbound", label: "Inbound", width: 74, num: true, render: (r) => fmtNum(r.inbound) }, { key: "outbound", label: "Outbound", width: 82, num: true, render: (r) => fmtNum(r.outbound) },
  { key: "external_recipients", label: "Ext. recipients", width: 110, num: true, headTitle: "Distinct external recipients", render: (r) => fmtNum(r.external_recipients) },
  { key: "series", label: "Over time", width: 106, sortable: false, render: (r) => <Sparkline values={r.series} title={`Messages over time: ${r.address}`} /> },
];

function MailboxPanel({ m }) {
  const { model, investigate, openCampaign } = useContext(Ctx), outside = m?.engaged === null;
  if (!m) return <Empty title="Select a mailbox">Pick a row to see who wrote to it and how it sends.</Empty>;
  return (
    <div data-testid="mailbox-panel">
      <h2 class="ep-mono ep-break">{m.address}</h2>
      <div class="ep-row" style={{ margin: "6px 0" }}><button class="ep-btn sm" type="button" onClick={() => investigate(m.address)}>Investigate</button><Risk score={m.max_risk} /></div>
      <h3>Received</h3>
      <dl class="ep-kv"><dt>Inbound</dt><dd>{plural(m.inbound, "message")} from {plural(m.external_senders, "external sender")}: {fmtNum(m.delivered)} delivered, {fmtNum(m.blocked)} blocked</dd>
        <dt>First contact</dt><dd>{m.first_contact === null ? "Not compared: this run has no baseline" : `${plural(m.first_contact, "message")} from senders it had never heard from${model.target ? ". Whether it wrote to them first is not part of this run" : ""}`}</dd>
        <dt>Suspicious</dt><dd>{fmtNum(m.suspicious_delivered)} delivered, {fmtNum(m.suspicious_blocked)} blocked</dd></dl>
      <h3>Suspicious senders</h3><Tags items={m.suspicious_senders} />
      <h3>Sent</h3>
      {outside ? <p class="ep-small" data-testid="mailbox-sent-skipped">Not evaluated. This run holds only the mail from the analysed address, not what the mailbox sent. Whether it replied or now behaves unusually takes an analysis of all mail.</p> : <dl class="ep-kv"><dt>Outbound</dt><dd>{plural(m.outbound, "message")} to {plural(m.external_recipients, "external recipient")}</dd>
        <dt>Replied to a suspect</dt><dd>{m.engaged ? "Yes: it wrote to a suspect sender after receiving its mail" : "Not seen"}</dd>
        <dt>Unusual sending</dt><dd>{(m.misuse || []).map(sigLabel).join(", ") || "Not seen"}</dd></dl>}
      {m.campaigns?.length > 0 && <><h3>Campaigns</h3><div class="ep-ev">{m.campaigns.map((c) => <button key={c} class="ep-link" type="button" onClick={() => openCampaign(c)}>{c}</button>)}</div></>}
      <h3>What to check next</h3>
      <ul class="ep-list">
        {m.misuse?.length > 0 && <li>Sign-in logs for this account from the time of the first unusual message.</li>}
        {m.misuse?.length > 0 && <li>Mailbox rules and forwarding settings: message trace does not record them.</li>}
        {m.engaged && <li>Ask the user what was exchanged with the suspect sender.</li>}
        {m.suspicious_delivered > 0 && <li>Find and remove the delivered messages if they prove malicious.</li>}
        {!m.misuse?.length && !m.engaged && !m.suspicious_delivered && <li>{model.target ? "Nothing in the mail from this address." : "Nothing in this run."}</li>}
      </ul>
      <p class="ep-small ep-muted">{NOTE.delivered}</p>
    </div>
  );
}

export function MailboxesView() {
  const { model, investigate } = useContext(Ctx);
  const [filter, setFilter] = useState("all");
  const [text, setText] = useState("");
  const [sort, setSort] = useState(null);
  const [sel, setSel] = useState(null);
  const m = useMemo(() => model.mailboxes({ filter, text, sort }), [model, filter, text, sort]);
  const columns = useMemo(() => columnsOf(investigate), []);
  const pick = (f) => { setFilter(f); setText(""); };
  const t = m.tiles;
  return (
    <div>
      <div class="ep-tiles">
        <Tile label="Mailboxes" value={fmtNum(t.mailboxes)} note={model.target ? "own addresses that got inbound mail from the analysed address" : "own addresses that exchanged mail with outside"} />
        <Tile label="Received suspicious mail" value={fmtNum(t.received)} note="delivered, may be in Junk" onClick={() => pick("received")} />
        <Tile label="Replied to a suspect" value={fmtNum(t.engaged)} note={t.engaged === null ? "not evaluated for one address" : "inferred from mail flow"} onClick={t.engaged === null ? undefined : () => pick("engaged")} />
        <Tile label="Unusual sending" value={fmtNum(t.misuse)} note={t.misuse === null ? "not evaluated for one address" : "unlike their own history"} onClick={t.misuse === null ? undefined : () => pick("misuse")} />
        <Tile label="Suspicious rows blocked" value={fmtNum(t.blocked)} note="filtered as spam or quarantined" />
      </div>
      <div class="ep-grid split">
        <Card title={`Mailboxes (${fmtNum(m.rows.length)})`} sub={`Own addresses, ${model.target ? "those with suspicious mail first" : "most at risk first"}. Suspicious means mail of a session triaged as suspicious or likely malicious.`}>
          <div class="ep-row ep-filters">
            <Seg value={filter} label="Filter" onChange={setFilter} options={[["all", "All"], ["received", "Received suspicious mail"], ...(t.engaged === null ? [] : [["engaged", "Replied"], ["misuse", "Unusual sending"]])]} />
            <input class="ep-input" type="search" value={text} placeholder="Filter mailbox, sender or campaign" aria-label="Filter mailbox, sender or campaign" onInput={(e) => setText(e.target.value)} style={{ flex: "1 1 180px" }} />
          </div>
          <VirtualTable columns={columns} rows={m.rows} rowKey={(r) => r.address} sort={sort} onSort={setSort} height={600} freeze={2} selectedKey={sel?.address ?? null} onRowClick={setSel} label="Mailboxes" />
          {m.listed < m.total && <p class="ep-small ep-muted">The report lists every affected mailbox and the 500 busiest others: {fmtNum(m.listed)} of {fmtNum(m.total)}.</p>}
        </Card>
        <SideCard open={sel?.address}><MailboxPanel m={sel && m.rows.find((r) => r.address === sel.address)} /></SideCard>
      </div>
    </div>
  );
}
