// Settings: who is who, known and threat-listed senders, thresholds, subjects, the allow-list, and
// what this browser keeps.
import { useContext, useRef, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card } from "../components/basic.jsx";
import { AllowCard } from "../components/Allowlist.jsx";
import { Modal } from "../components/Modal.jsx";
import { download } from "../download.js";
import { listProblems } from "../model/ip.js";

const LISTS = [
  ["own_domains", "Your own mail domains", "Your accepted domains, subdomains included. They decide what is inbound, outbound and internal. Leave empty to have them guessed from the traffic. A baseline is learned with them: after a change, rebuild it on the Data tab."],
  ["partner_domains", "Partner domains", "Domains you do business with. Mail from a look-alike of one of them is flagged."],
  ["protected_domains", "Other protected domains", "More names to watch for look-alikes, such as brands you own but do not use for mail."],
  ["vips", "People often impersonated", "The part before the @, for example jane.doe. The same name at an outside address is flagged."],
  ["known_senders", "Known senders", "Addresses, domains or ranges of your own systems that send in bulk, such as scanners and newsletters. Their findings stay in the report with a risk of at most 2. An address or domain is only a claim: it does not count when the mail comes from a new network, claims your own domain from an unknown network, or is on the threat list. A range always counts."],
  ["threat_senders", "Threat list (senders, domains, IPs and networks)", "What you know to be hostile. Paste mail addresses, domains, IP addresses and networks such as 198.51.100.0/24, one per line. Mail from them always counts as a finding, and a listed IP address has its own filter in Threat IPs. Do not list the address of a shared mail service: everybody who uses it would be flagged. Mail without a public source address cannot match an IP entry."],
];
const SENDER_LISTS = ["known_senders", "threat_senders"];
const EXAMPLE = { threat_senders: "203.0.113.5\n198.51.100.0/24\n2001:db8:9::/48\nbad.example\ninvoice@bad.example" };
const NUMBERS = [
  ["outlier_threshold", "Outlier threshold", "A session less similar than this to every baseline session is an OUTLIER, unless it shows only everyday change.", { min: 0, max: 1, step: "any" }],
  ["cluster_threshold", "Cluster threshold", "Sessions of different senders at least this similar form a CLUSTER.", { min: 0, max: 1, step: "any" }],
  ["pattern_flag_score", "Pattern score", "An attack or abuse pattern flags a session from this score on.", { min: 0, max: 1, step: "any" }],
  ["cluster_min_entities", "Senders in a cluster", "At least this many separate senders.", { min: 2, step: 1 }],
  ["burst_messages", "Burst", "Messages within ten minutes that count as a burst.", { min: 1, step: 1 }],
  ["varied_wordings", "Wordings of one lure", "Different wordings from one new sender, or a linked group, that are unusual. Subjects with a common frame, as in most mail merge, do not count.", { min: 2, step: 1 }],
  ["fanout_external", "External recipients", "Distinct external recipients of one own mailbox within an hour that are unusual.", { min: 1, step: 1 }],
  ["min_history", "History", "Earlier sessions needed before a sender is compared with its own history.", { min: 1, step: 1 }],
];
const WAITS = { own_domains: "The own domains", subject_mode: "The handling of subjects" };
/** What a changed setting still needs before it applies. */
const savedText = (waiting) => (waiting.length ? `${waiting.map((k) => WAITS[k]).join(" and ")} will apply when you rebuild the baseline (Data tab). Everything else applies to the next analysis.`
  : "They apply to the next baseline or analysis.");
const lines = (s) => s.split(/[\s,;]+/).filter(Boolean);
const formOf = (config) => ({ ...Object.fromEntries(LISTS.map(([k]) => [k, (config?.[k] || []).join("\n")])), ...Object.fromEntries(NUMBERS.map(([k]) => [k, String(config?.[k] ?? "")])), subject_mode: config?.subject_mode || "redacted" });

function ConfigForm() {
  const { api, model, toast, refresh } = useContext(Ctx);
  const [f, setF] = useState(() => formOf(api.config));
  const [error, setError] = useState("");
  const input = useRef(null);
  const saved = formOf(api.config), dirty = Object.keys(f).some((k) => f[k] !== saved[k]);
  const set = (k) => (e) => { setF((x) => ({ ...x, [k]: e.target.value })); setError(""); };
  const store = async (config, message) => {
    const wrong = SENDER_LISTS.flatMap((k) => { const list = Array.isArray(config?.[k]) ? config[k].filter((x) => typeof x === "string") : [], p = listProblems(list);
      return p.length ? [`${LISTS.find(([x]) => x === k)[1].split(" (")[0]}: ${p.slice(0, 5).join("; ")}${p.length > 5 ? `; and ${p.length - 5} more` : ""}.`] : []; });
    if (wrong.length) { setError(`Not saved. ${wrong.join(" ")}`); return; }
    try { setF(formOf(await api.setConfig(config))); setError(""); toast(`${message} ${savedText(api.waiting)}`, api.waiting.length ? "warn" : "info"); refresh(); } catch (e) { setError(e.message); }
  };
  const save = (e) => {
    e.preventDefault();
    store({ ...api.config, ...Object.fromEntries(LISTS.map(([k]) => [k, lines(f[k])])), ...Object.fromEntries(NUMBERS.map(([k]) => [k, f[k].trim() === "" ? NaN : Number(f[k])])), subject_mode: f.subject_mode },
      "Settings saved.");
  };
  const pick = async (file) => { if (!file) return; try { await store(JSON.parse(await file.text()), `${file.name} imported.`); } catch { setError(`${file.name} is not a JSON file`); } };
  const guess = model?.r.own_domains;
  return (
    <form onSubmit={save} class="ep-form" data-testid="config-form">
      <Card title="Senders and domains" sub="One per line."
        actions={<><button class="ep-btn sm" type="button" onClick={() => input.current?.click()}>Import{"\u2026"}</button><input ref={input} type="file" accept=".json" hidden aria-label="Settings file" onChange={(e) => { pick(e.target.files[0]); e.target.value = ""; }} />
          <button class="ep-btn sm" type="button" onClick={() => download("exchangeprint-config.json", JSON.stringify(api.config, null, 2) + "\n", "application/json")}>Export</button></>}>
        {guess?.source === "inferred" && guess.domains?.length > 0 && !f.own_domains.trim() && <div class="ep-banner"><span>Guessed from the traffic: <b>{guess.domains.join(", ")}</b>. If that is right, confirm it.{" "}
          <button class="ep-btn sm" type="button" onClick={() => setF((x) => ({ ...x, own_domains: guess.domains.join("\n") }))}>Use these</button></span></div>}
        <div class="ep-fields">{LISTS.map(([k, label, help]) => <label class="ep-field" key={k}><b>{label}</b><span class="ep-small ep-muted">{help}</span><textarea rows={k === "threat_senders" ? 6 : 4} placeholder={EXAMPLE[k] && `For example:\n${EXAMPLE[k]}`} spellcheck={false} value={f[k]} name={k} onInput={set(k)} /></label>)}</div>
      </Card>
      <Card title="Detection" sub="The defaults were set on synthetic mail, so expect to adjust them. Check the outlier threshold on the Data tab after building a baseline.">
        <div class="ep-fields">{NUMBERS.map(([k, label, help, attrs]) => <label class="ep-field" key={k}><b>{label}</b><span class="ep-small ep-muted">{help}{api.defaults?.[k] === undefined ? "" : ` Default ${api.defaults[k]}.`}</span><input type="number" name={k} value={f[k]} {...attrs} onInput={set(k)} /></label>)}
          <label class="ep-field"><b>Subjects in the report</b><span class="ep-small ep-muted">Subjects are always redacted: addresses, long numbers and long codes are cut out. They can also be left out, from the next baseline on; varied or changing wording is then not evaluated.</span>
            <select value={f.subject_mode} name="subject_mode" onChange={set("subject_mode")}><option value="redacted">Redacted</option><option value="none">Left out</option></select></label></div>
        {error && <p class="ep-err" role="alert">{error}</p>}
        <div class="ep-row" style={{ marginTop: "12px" }}><button class="ep-btn primary" type="submit" disabled={!dirty}>Save settings</button>
          <button class="ep-btn" type="button" disabled={!dirty} onClick={() => { setF(saved); setError(""); }}>Undo changes</button>
          <button class="ep-btn" type="button" onClick={() => setF(formOf({ ...api.defaults, ...Object.fromEntries(LISTS.map(([k]) => [k, api.config[k]])) }))}>Default numbers</button></div>
      </Card>
    </form>
  );
}

function PrivacyCard() {
  const { api, env, allowStorage, changeAllow, toast, refresh } = useContext(Ctx);
  const [ask, setAsk] = useState(false);
  const clear = async () => {
    try {
      if (api.has("clear")) await api.clear();
      await changeAllow([]);
      for (const s of ["localStorage", "sessionStorage"]) { try { for (const k of Object.keys(globalThis[s])) if (k.startsWith("exchangeprint:")) globalThis[s].removeItem(k); } catch { /* blocked */ } }
      toast("The baseline, the settings and the allow-list were deleted from this browser");
    } catch (e) { toast(e.message, "error"); }
    setAsk(false); refresh();
  };
  return (
    <Card title="Privacy" sub="Mail addresses are personal data.">
      <ul class="ep-list">
        <li>All analysis runs in this browser. The only network requests go to the server this page came from.</li>
        <li>Reports name senders and recipients in full and hold redacted subjects. Treat an exported file like the message trace itself.</li>
        {api.storage === "memory" ? <li>The baseline and the settings are kept in memory until this tab closes{env.source === "demo" ? "; the demo never writes them to this browser" : ""}. {allowStorage === "memory" ? "So is the allow-list." : "The allow-list stays in this browser's storage until you delete it."}</li>
          : <li>The baseline, the settings and the allow-list are kept in this browser's storage, for each Splunk user name. Anyone who uses the same browser profile can read them.</li>}
        <li>"Copy LLM prompt" masks the part before the @ and the names of people often impersonated. Subjects and domains stay readable: check the text before you paste it.</li>
      </ul>
      <button class="ep-btn" type="button" style={{ marginTop: "8px" }} onClick={() => setAsk(true)}>Delete everything kept in this browser{"\u2026"}</button>
      {ask && <Modal title="Delete everything kept in this browser?" onClose={() => setAsk(false)} testid="clear-dialog">
        <p>This deletes the baseline, the settings and the allow-list. It cannot be undone. Events in Splunk and exported files are not touched.</p>
        <div class="ep-row"><button class="ep-btn" type="button" onClick={() => setAsk(false)}>Cancel</button><button class="ep-btn danger" type="button" onClick={clear}>Delete</button></div></Modal>}
    </Card>
  );
}

export function SettingsView() {
  const { api } = useContext(Ctx);
  return (
    <div class="ep-grid">
      {api.config ? <ConfigForm key={api.config === api.defaults} /> : <Card title="Settings"><p class="ep-err">The browser engine did not start, so the settings cannot be read.</p></Card>}
      <AllowCard />
      <PrivacyCard />
    </div>
  );
}
