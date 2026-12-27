// The evidence behind "one lure, many wordings" and "changed after a block" (DESIGN.md section 17).
import { fmtNum, fmtTime, plural } from "../format.js";
import { changeLabel, linkLabel, NOTE, themeLabel } from "../labels.js";
import { splitWordingMarks } from "../model/wording.js";

const Kv = ({ rows }) => <dl class="ep-kv">{rows.filter(([, v]) => v).map(([k, v]) => [<dt key={k}>{k}</dt>, <dd key={`${k}-v`} class="ep-break">{v}</dd>])}</dl>;
const by = (m) => `${plural(m.messages, "message")} from ${plural(m.senders, "sender")} (${plural(m.domains, "domain")}, ${plural(m.networks, "network")}) to ${plural(m.recipients, "mailbox", "mailboxes")}`;
const theme = (m, of) => m.theme ? `${themeLabel(m.theme)} (named by ${fmtNum(m.themed)} of ${plural(of, "subject")}; English word list)` : themeLabel(m.theme);
const linked = (m) => m.linked_by.length > 0 && m.linked_by.map(linkLabel).join(", ");

const Varied = ({ m }) => (
  <div data-testid="wording-varied">
    <p><b>{fmtNum(m.wordings)} different wordings</b> in {m.compared < m.messages ? `the first ${fmtNum(m.compared)} of ` : ""}{plural(m.messages, "message")}. Compared without numbers, dates, addresses, reply prefixes and the recipient's name; subjects with a common frame, as in most mail merge, do not count.</p>
    <Kv rows={[["Theme", theme(m, m.compared)], ["Mail", by(m)], ["Linked by", linked(m)], ["Pace", `up to ${plural(m.max_wordings_10m, "wording")} within ten minutes`],
      ["Recipient names in subjects", m.names > 0 && `${fmtNum(m.names)} different`]]} />
    {m.samples.length > 0 && <details class="ep-details" open><summary>Examples (redacted)</summary><ul class="ep-list">{m.samples.map((s, i) => <li key={i} class="ep-break">{s}</li>)}</ul></details>}
  </div>
);

const Adapted = ({ m }) => (
  <div data-testid="wording-adapted">
    <p><b>Changed after a block: {m.changed.map(changeLabel).join(", ")}.</b> {plural(m.blocked_before, "row")} blocked first ({fmtTime(m.first_block)}); after the change {plural(m.delivered_after, "row")} delivered, from {fmtTime(m.first_ok)}.</p>
    <Kv rows={[["Theme", theme(m, m.messages)], ["Mail", by(m)], ["Linked by", linked(m)],
      ["Wording compared", m.compared < m.messages && `in ${fmtNum(m.compared)} of ${plural(m.messages, "message")}: a change of wording in the others is not seen`]]} />
    <div class="ep-table-wrap"><table class="ep-table" aria-label="Rounds of sending">
      <thead><tr><th class="num">Round</th><th>Start (UTC)</th><th>What was new</th><th class="num">Blocked</th><th class="num">Delivered</th><th class="num">Wordings</th><th>Sender and network</th><th>First subject (redacted)</th></tr></thead>
      <tbody>{m.rounds.map((r, i) => <tr key={i} class={r.adapted ? "ep-round-hit" : ""}>
        <td class="num">{fmtNum(r.n)}</td><td>{fmtTime(r.start)}</td><td>{i === 0 ? "First try" : r.changed.length ? r.changed.map(changeLabel).join(", ") : "Nothing"}{r.adapted ? <b> (got through)</b> : ""}</td>
        <td class="num">{fmtNum(r.blocked)}</td><td class="num">{fmtNum(r.delivered)}</td><td class="num">{fmtNum(r.wordings)}</td>
        <td class="ep-mono">{r.sender}{r.network ? <><br />{r.network}</> : ""}</td><td>{r.subject}</td></tr>)}</tbody></table></div>
    {m.n_rounds > m.rounds.length && <p class="ep-small ep-muted">{fmtNum(m.n_rounds - m.rounds.length)} {m.n_rounds - m.rounds.length === 1 ? "more round is" : "more rounds are"} not listed.</p>}
  </div>
);

export function WordingEvidence({ marks }) {
  const { varied, adapted } = splitWordingMarks(marks);
  if (!varied && !adapted) return null;
  return (
    <section data-testid="wording-evidence">
      <h3>Varied or changing wording</h3>
      <p class="ep-small ep-muted">{NOTE.wording} Counted over all mail of the sender, or of the linked senders, until a day of silence: so also over other sessions than this one.</p>
      {adapted && <Adapted m={adapted} />}
      {varied && <Varied m={varied} />}
    </section>
  );
}
