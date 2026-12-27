// The allow-list in the app: the Settings card, the add dialog, the import preview and the "Show
// allow-listed" switch. Every rule (what an item may be, limits, merging, safe CSV) is the
// engine's (engine/allowlist.js). Reasons and file contents are text from outside: text nodes only.
import { useContext, useRef, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card } from "./basic.jsx";
import { Modal } from "./Modal.jsx";
import { DASH, fmtNum, plural } from "../format.js";
import { conflictLabel, kindLabel } from "../labels.js";
import { download } from "../download.js";
import { dayPlus } from "../model/allowlist.js";
import { parseText, merge, exportText, MESSAGES } from "../../engine/allowlist.js";

const REASON_MAX = 200;
const add = (current, entry) => merge(current, [entry], "merge").entries;
/** One typed item checked by the engine's file rules: {entry} or {error, warning}. */
export function checkEntry({ item, reason, expires }) {
  const r = parseText(JSON.stringify({ version: 1, entries: [{ item: item.trim(), reason, ...(expires ? { expires } : {}), added: dayPlus(0) }] }), "json");
  return { entry: r.errors.length ? null : r.entries[0], error: r.errors[0]?.message || (r.entries.length ? "" : MESSAGES.empty), warning: r.warnings[0]?.message || "" };
}

/** "Show allow-listed (n)" and what the allow-list did to this run. rows: how many rows of the table
 * below are hidden; an IP entry can cover a row without covering any sender. */
export function AllowNote({ rows = 0 }) {
  const { model, showListed, setShowListed, investigate } = useContext(Ctx);
  const a = model.r.allowlist;
  const entities = [...new Set((a?.conflicts || []).map((c) => c.entity))];
  if (!a || !(a.suppressed.anomalies || entities.length || rows)) return null;
  const n = a.suppressed.anomalies;
  return (
    <div class="ep-al-note" data-testid="al-note">
      {(n > 0 || rows > 0) && <div class="ep-row ep-small">
        <button class={`ep-btn sm${showListed ? " on" : ""}`} type="button" aria-pressed={showListed ? "true" : "false"} data-testid="al-toggle" onClick={() => setShowListed(!showListed)}>Show allow-listed ({fmtNum(n || rows)})</button>
        <span class="ep-muted">{n > 0 ? "Findings of senders on the allow-list are left out of the totals. Their scores are unchanged." : ""}{rows > 0 ? `${n > 0 ? " " : ""}${plural(rows, "allow-listed row is", "allow-listed rows are")} hidden in this table until you show them.` : ""}</span></div>}
      {entities.length > 0 && <div class="ep-banner error" data-testid="al-conflict-banner"><span><b>Conflict:</b> {plural(entities.length, "allow-listed entity is", "allow-listed entities are")} still shown:{" "}
        {entities.slice(0, 5).map((e, i) => <span key={e}>{i ? ", " : ""}<button class="ep-link ep-mono" type="button" onClick={() => investigate(e)}>{e}</button> ({a.conflicts.filter((c) => c.entity === e).map((c) => conflictLabel(c.reason)).join(", ")})</span>)}
        {entities.length > 5 ? " and more" : ""}.</span></div>}
    </div>
  );
}

export function AllowDialog({ item: first, onClose }) {
  const { allow, changeAllow, toast } = useContext(Ctx);
  // the list keeps canonical items: 198.51.100.7 is stored as 198.51.100.7/32
  const stored = first === true ? null : checkEntry({ item: first, reason: "x" }).entry?.item ?? first;
  const old = allow.find((e) => e.item === stored);
  const [item, setItem] = useState(first === true ? "" : first);
  const [reason, setReason] = useState(old?.reason || "");
  const [expires, setExpires] = useState(old ? old.expires || "" : dayPlus(90));
  const [error, setError] = useState("");
  const domain = item.includes("@") ? item.split("@").pop() : null;
  const save = async (e) => {
    e.preventDefault();
    if (!reason.trim()) { setError("Give a reason, so that the next analyst knows why."); return; }
    const r = checkEntry({ item, reason, expires });
    if (!r.entry) { setError(r.error); return; }
    await changeAllow(add(allow, r.entry));
    toast(`${r.entry.item} is on the allow-list${r.warning ? `. Note: ${r.warning}` : ""}`, r.warning ? "warn" : "info");
    onClose();
  };
  return (
    <Modal title="Add to the allow-list" onClose={onClose} testid="al-dialog">
      <form class="ep-form" onSubmit={save}>
        <p class="ep-small ep-muted">Findings of an allow-listed sender are still analysed and marked, but left out of the totals and ranked last. Threat-list hits, look-alike domains and
          full chains are always shown. A sender address is only a claim, so for an address or a domain, mail from a new network and every severity 3 signal are shown too. An IP address or range covers its own rows in Threat IPs, and a sender only when all its mail came from there. An address or a domain covers no row in Threat IPs.</p>
        <label class="ep-field">Address, domain, IP address or range<input value={item} data-testid="al-item" onInput={(e) => { setItem(e.target.value); setError(""); }} spellcheck={false} /></label>
        {domain && <button class="ep-link ep-small" type="button" onClick={() => setItem(domain)}>Use the whole domain {domain} instead</button>}
        <label class="ep-field">Reason<input value={reason} maxLength={REASON_MAX} data-testid="al-reason" onInput={(e) => { setReason(e.target.value); setError(""); }} /></label>
        <label class="ep-field">Expires (UTC date, empty = never)<input type="date" value={expires.slice(0, 10)} onInput={(e) => setExpires(e.target.value)} /></label>
        {error && <div class="ep-err" role="alert">{error}</div>}
        <div class="ep-row"><button class="ep-btn primary" type="submit" data-testid="al-save">Save</button><button class="ep-btn" type="button" onClick={onClose}>Cancel</button></div>
      </form>
    </Modal>
  );
}

function ImportDialog({ file, onClose }) {
  const { allow, changeAllow, toast } = useContext(Ctx);
  const [mode, setMode] = useState("merge");
  const m = file.errors.length ? null : merge(allow, file.entries, mode);
  const problems = [...file.errors.map((e) => ({ ...e, bad: true })), ...(m?.errors || []).map((e) => ({ ...e, bad: true })), ...file.warnings];
  const ok = m && !m.errors.length && file.entries.length > 0;
  return (
    <Modal title={`Import ${file.name}`} onClose={onClose} testid="al-import" wide>
      <p>{plural(file.entries.length, "valid entry", "valid entries")} ({file.format}).{file.errors.length ? " Fix the errors below first: nothing is imported from a file with errors." : ""}</p>
      {m && <p>{fmtNum(m.diff.added.length)} added, {fmtNum(m.diff.changed.length)} changed, {fmtNum(m.diff.removed.length)} removed, {fmtNum(m.diff.unchanged.length)} unchanged.</p>}
      {!file.errors.length && <label class="ep-check"><input type="checkbox" checked={mode === "replace"} onChange={(e) => setMode(e.target.checked ? "replace" : "merge")} /> Replace the current list instead of adding to it</label>}
      {problems.length > 0 && <div class="ep-table-wrap" style={{ maxHeight: "260px", margin: "8px 0" }}><table class="ep-table"><thead><tr><th class="num">Line</th><th>Item</th><th>Problem</th></tr></thead>
        <tbody>{problems.slice(0, 200).map((e, i) => <tr key={i}><td class="num">{e.line}</td><td class="ep-mono ep-wrap">{e.item}</td><td>{e.bad ? "Error: " : "Note: "}{e.message}</td></tr>)}</tbody></table></div>}
      <div class="ep-row"><button class="ep-btn primary" type="button" disabled={!ok} onClick={async () => { await changeAllow(m.entries); toast("Allow-list imported"); onClose(); }}>Import</button>
        <button class="ep-btn" type="button" onClick={onClose}>Cancel</button></div>
    </Modal>
  );
}

export function AllowCard() {
  const { allow, changeAllow, askAllow, allowStorage } = useContext(Ctx);
  const [file, setFile] = useState(null);
  const input = useRef(null);
  const pick = async (f) => { if (f) setFile({ name: f.name, ...parseText(new Uint8Array(await f.arrayBuffer()), null, f.name) }); };
  const save = (fmt) => download(`exchangeprint-allowlist.${fmt}`, exportText(allow, fmt), fmt === "json" ? "application/json" : "text/csv");
  const today = dayPlus(0);
  return (
    <Card title={`Allow-list (${fmtNum(allow.length)})`} sub="Senders, domains and networks you trust. They are still analysed and marked; their findings are left out of the totals. Scores never change."
      actions={<>
        <button class="ep-btn sm" type="button" onClick={() => askAllow(true)} data-testid="al-add">Add{"\u2026"}</button>
        <button class="ep-btn sm" type="button" onClick={() => input.current?.click()}>Import{"\u2026"}</button>
        <input ref={input} type="file" accept=".csv,.txt,.json" hidden aria-label="Allow-list file" onChange={(e) => { pick(e.target.files[0]); e.target.value = ""; }} />
        <button class="ep-btn sm" type="button" disabled={!allow.length} onClick={() => save("csv")}>Export CSV</button>
        <button class="ep-btn sm" type="button" disabled={!allow.length} onClick={() => save("json")}>Export JSON</button></>}>
      {allow.length ? <div class="ep-table-wrap" style={{ maxHeight: "360px" }}><table class="ep-table" data-testid="al-table">
        <thead><tr><th>Item</th><th>Kind</th><th>Reason</th><th>Expires</th><th>Added</th><th><span class="ep-sr-only">Actions</span></th></tr></thead>
        <tbody>{allow.map((e) => <tr key={e.item}><td class="ep-mono ep-wrap">{e.item}</td><td>{kindLabel(e.kind)}</td><td class="ep-wrap">{e.reason || DASH}</td>
          <td>{e.expires ? <>{e.expires.slice(0, 10)}{e.expires.slice(0, 10) < today ? " (expired)" : ""}</> : "never"}</td><td>{e.added || DASH}</td>
          <td><span class="ep-row" style={{ flexWrap: "nowrap" }}><button class="ep-btn sm" type="button" aria-label={`Edit ${e.item}`} onClick={() => askAllow(e.item)}>Edit</button>
            <button class="ep-btn sm" type="button" aria-label={`Remove ${e.item}`} onClick={() => changeAllow(allow.filter((x) => x.item !== e.item))}>Remove</button></span></td></tr>)}</tbody></table></div>
        : <p class="ep-muted">The list is empty.</p>}
      <p class="ep-small ep-muted">Kept in this browser only{allowStorage === "memory" ? ", until this tab closes" : ""}. To use it with the command line, export it and pass <span class="ep-mono">--allowlist FILE</span>.</p>
      {file && <ImportDialog file={file} onClose={() => setFile(null)} />}
    </Card>
  );
}
