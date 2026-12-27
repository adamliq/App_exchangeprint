// The shell: header with search and status pills, tabs, banners, the job panel with Cancel,
// toasts, light and dark themes. Views get everything through Ctx.
import { useState, useEffect, useCallback, useRef } from "preact/hooks";
import { createContext } from "preact";
import { fmtNum } from "./format.js";
import { Progress } from "./components/Progress.jsx";
import { SearchBox } from "./components/SearchBox.jsx";
import { saveAllowlist } from "./model/allowlist.js";
import { OverviewView } from "./views/overview.jsx";
import { AnomaliesView } from "./views/anomalies.jsx";
import { PatternsView } from "./views/patterns.jsx";
import { CampaignsView } from "./views/campaigns.jsx";
import { SendersView } from "./views/senders.jsx";
import { IpsView } from "./views/ips.jsx";
import { MailboxesView } from "./views/mailboxes.jsx";
import { GraphView } from "./views/graph.jsx";
import { InvestigateView } from "./views/investigate.jsx";
import { DataView } from "./views/data.jsx";
import { SettingsView } from "./views/settings.jsx";
import { AllowDialog } from "./components/Allowlist.jsx";
import { AnalyseButton, lookupOf, TargetBanner } from "./components/Target.jsx";
import { longerWindow, targetOfSearch, windowText } from "./model/target.js";
import { checkSearch } from "./model/lookup.js";

export const Ctx = createContext(null);
export const TABS = [
  ["overview", "Overview", OverviewView], ["anomalies", "Anomalies", AnomaliesView], ["patterns", "Patterns", PatternsView], ["campaigns", "Campaigns", CampaignsView],
  ["senders", "Threat senders", SendersView], ["ips", "Threat IPs", IpsView], ["mailboxes", "Mailboxes", MailboxesView], ["graph", "Graph", GraphView], ["investigate", "Investigate", InvestigateView],
  ["data", "Data", DataView], ["settings", "Settings", SettingsView],
];
const SOURCE_LABEL = { splunk: "Splunk", demo: "demo", files: "files" };
const LOOKUP_KEY = "exchangeprint:lookup", THEME_KEY = "exchangeprint:theme";
const stored = (store, key) => { try { return globalThis[store].getItem(key); } catch { return null; } };
const keep = (store, key, value) => { try { globalThis[store].setItem(key, value); } catch { /* storage blocked */ } };
/** The tab of a location hash, or null. Search texts and addresses never go into the URL. */
export const tabOfHash = (h) => { const k = String(h || "").replace(/^#/, "").split("?")[0]; return TABS.some((t) => t[0] === k) ? k : null; };

export function App({ api, env, boot }) {
  const [run, setRunState] = useState(api.runs[0] || null);
  const [tab, setTabState] = useState(() => tabOfHash(location.hash) || (run ? "overview" : "data"));
  const [focus, setFocus] = useState({ session: null, campaign: null, filter: null, row: null, graph: null, target: null, lookup: stored("sessionStorage", LOOKUP_KEY) || "" });
  const [theme, setTheme] = useState(() => stored("localStorage", THEME_KEY) || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"));
  const [toasts, setToasts] = useState([]);
  const [job, setJob] = useState(null);
  api.current = run;
  const [now, setNow] = useState(Date.now());
  const [badge, setBadge] = useState(boot.badge);
  const [allow, setAllow] = useState(boot.allowlist.entries);
  const [allowAsk, setAllowAsk] = useState(null);          // the item the "Allow-list" dialog is about
  const [showListed, setShowListed] = useState(false);
  const [files, setFiles] = useState([]);                  // message-trace files waiting for a purpose on the Data tab
  const [source, setSource] = useState(env.inSplunk ? "splunk" : env.source === "demo" ? "demo" : "files");       // where the Data tab reads events: chosen there, or by dropping files
  const [, refresh] = useState(0);                         // bumps when the baseline or configuration changed
  const logs = useRef([]);
  const top = useRef(null);
  const ctl = useRef(null);
  document.querySelector(".ep-root")?.setAttribute("data-theme", theme);
  useEffect(() => { keep("localStorage", THEME_KEY, theme); }, [theme]);

  // the height of the sticky header, for the sticky panels below it
  useEffect(() => {
    const el = top.current;
    if (typeof ResizeObserver === "undefined") return undefined;
    const ro = new ResizeObserver(() => el.closest(".ep-root")?.style.setProperty("--ep-top-h", `${Math.ceil(el.getBoundingClientRect().height)}px`));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const setTab = useCallback((t) => { setTabState(t); try { history.replaceState(null, "", `#${t}`); } catch { /* sandboxed */ } window.scrollTo(0, 0); }, []);
  const log = (level, message) => { logs.current = [...logs.current.slice(-200), { at: Date.now() / 1000, level, message }]; };
  // toasts: errors stay longest; the timer waits while the pointer or the focus is on one
  const hover = useRef(false);
  const dropToast = useCallback((id) => setToasts((t) => t.filter((x) => x.id !== id)), []);
  const toast = useCallback((message, level = "info") => {
    const id = `${Date.now()}-${Math.random()}`;
    setToasts((t) => [...t.slice(-2), { id, message, level }]);
    const arm = (ms) => setTimeout(() => (hover.current ? arm(1500) : dropToast(id)), ms);
    arm({ error: 9000, warn: 6000 }[level] || 3000);
  }, []);
  useEffect(() => api.engine?.on((ev) => {
    if (ev.type === "log") { log(ev.level, ev.message); if (ev.level !== "info") toast(ev.message, ev.level); }
    else if (ev.type === "fatal") { log("error", ev.message); toast(`The engine stopped: ${ev.message}`, "error"); }
    else if (ev.type === "restarted") refresh((x) => x + 1);
  }), []);

  /** Run one long operation with the job panel; fn({signal, onProgress}) → a summary text, or nothing.
   * A cancelled job ends when the engine says so, and what changed before that is read, not assumed. */
  const runOp = useCallback(async (title, fn) => {
    if (ctl.current) { toast("Another job is running. Wait for it or cancel it first.", "warn"); return false; }
    ctl.current = new AbortController();
    const t0 = Date.now();
    let last = null;
    const kept = () => ({ "the baseline": JSON.stringify(api.baseline), "the settings": JSON.stringify(api.config) }), before = kept();
    const changed = () => { const now_ = kept(), names = Object.keys(now_).filter((k) => now_[k] !== before[k]); return names.length ? `Changed before that: ${names.join(" and ")}.` : ""; };
    setNow(t0);
    setJob({ title, t0, status: "running" });
    const timer = setInterval(() => setNow(Date.now()), 1000);
    const finish = (status, summary) => { log(status === "failed" ? "error" : "info", `${title}: ${summary || status}`); setJob({ title, t0, t1: Date.now(), status, summary }); };
    try {
      const summary = await fn({ signal: ctl.current.signal, onProgress: (ev) => {
        if (ev.stage !== last) { last = ev.stage; log("info", `${title}: ${ev.stage}`); }
        setJob((j) => (j?.status === "running" ? { ...j, ev } : j));
      } });
      finish("done", ctl.current.signal.aborted ? `Finished before it could be cancelled. ${summary || ""}`.trim() : summary);
      return true;
    } catch (e) {
      if (e?.name === "AbortError") finish("cancelled", changed() || "Nothing was changed.");
      else if (e?.name === "NoTargetMail") finish(e.detail?.unusable ? "unusable" : "empty", e.message[0].toUpperCase() + e.message.slice(1));
      else { finish("failed", `${e?.message || String(e)} ${changed()}`.trim()); toast(e?.message || String(e), "error"); }
      return false;
    } finally { clearInterval(timer); ctl.current = null; refresh((x) => x + 1); }
  }, []);

  /** Where the focus goes when the button that had it disappears */
  const toPanel = () => document.getElementById("ep-panel")?.focus({ preventScroll: true });
  const showRun = (r) => { setRunState(r); setFocus((f) => ({ ...f, session: null, campaign: null, row: null, filter: null, graph: null })); };
  /** Open a run: on the Overview, or on its address when it is about one. */
  const setRun = useCallback((r) => { showRun(r); if (r.model.target?.cidrs.length) investigate(lookupOf(r)); else setTab("overview"); }, []);
  const go = useCallback((t, patch) => { setFocus((f) => ({ ...f, ...patch })); setTab(t); }, []);
  const investigate = useCallback((q) => { const lookup = String(q ?? "").trim(); keep("sessionStorage", LOOKUP_KEY, lookup); go("investigate", { lookup, session: null }); }, []);
  /** Open "Analyse one IP" for an address; its window: longerWindow(). It reads the source of the open run, not files that merely lie on the Data tab;
   * after a run on files the choice made there stands. */
  const analyseIp = useCallback((text) => { const { from = null } = api.current || {}; if (from && from !== "files") setSource(from); go("data", { target: { ...focus.target, text, all: true, window: longerWindow(api.current?.model) || undefined, jump: true } }); }, [focus.target]);
  /** Save the allow-list and mark the open reports with it (scores never change). */
  const changeAllow = useCallback(async (entries) => {
    await saveAllowlist(boot.allowlist.store, entries);
    setAllow(entries);
    const runs = api.reapply(entries);
    setRunState((r) => runs.find((x) => x.id === r?.id) || r);
  }, []);

  const onTabKey = (e) => {
    const i = TABS.findIndex(([k]) => k === tab), n = TABS.length;
    const to = { ArrowRight: (i + 1) % n, ArrowLeft: (i - 1 + n) % n, Home: 0, End: n - 1 }[e.key];
    if (to === undefined) return;
    e.preventDefault();
    document.getElementById(`tab-${TABS[to][0]}`)?.focus();
    setTab(TABS[to][0]);
  };
  const cancel = () => { ctl.current?.abort(); setJob((j) => (j?.status === "running" ? { ...j, cancelling: true } : j)); };
  const cold = !!run?.model.cold, back = api.runs.find((r) => r.id === run?.back) || null;
  const guess = run?.model.r.own_domains?.source === "inferred" ? run.model.r.own_domains.domains || [] : null;
  const named = api.config?.own_domains || [], waiting = api.waiting.includes("own_domains");
  const confirmed = named.length > 0 && guess?.length === named.length && guess.every((d) => named.includes(d));
  const summary = run ? run.model.summary() : null;
  const View = TABS.find(([k]) => k === tab)[2];
  const ctx = { api, env, run, setRun, model: run?.model || null, summary, runOp, busy: job?.status === "running", toast, setTab, go, investigate, analyseIp, files, setFiles, source, setSource, focus, setFocus, theme, setTheme, logs,
    setBadge, allow, allowStorage: boot.allowlist.store.kind, changeAllow, askAllow: setAllowAsk, showListed, setShowListed, demoBase: boot.demoBase, refresh: () => refresh((x) => x + 1),
    openSession: (sid) => go("anomalies", { session: sid }), openCampaign: (id) => go("campaigns", { campaign: id }), showGraph: (graph) => go("graph", { graph }),
    openIp: (key) => go("ips", { row: key, filter: null }), openIps: (text) => go("ips", { row: null, filter: { text } }) };

  return (
    <Ctx.Provider value={ctx}>
      <div class="ep-top" ref={top}>
        <header class="ep-header">
          <div class="ep-brand" title="exchangeprint">exchangeprint<small>Exchange Online mail flow: outliers, clusters, patterns, campaigns</small></div>
          <SearchBox onSearch={investigate} value={focus.lookup} />
          <div class="ep-pills" data-testid="pills">
            <span class="ep-pill" title="Where the data comes from">source <b>{SOURCE_LABEL[env.source] || env.source}</b></span>
            {run && <span class="ep-pill" title={`The open analysis: ${run.label}`} data-testid="run-pill">run <b>{run.label}</b>{run.source === "imported" ? " (read-only)" : ""}</span>}
            {badge && !run?.model.target && <span class={`ep-pill ${badge.ok ? "ok" : "err"}`} data-testid="parity" title={badge.detail}><span aria-hidden="true">{badge.ok ? "\u2713" : "\u2715"} </span>{badge.text}</span>}
            <button class="ep-iconbtn" type="button" aria-label={`Switch to the ${theme === "dark" ? "light" : "dark"} theme`} onClick={() => setTheme(theme === "dark" ? "light" : "dark")}>{theme === "dark" ? "Light" : "Dark"}</button>
            {env.inSplunk && <a class="ep-iconbtn" href={`${env.root}/${env.locale}/app/${env.app}/search`} title="Splunk search in this app">Search</a>}
          </div>
        </header>
        <nav class="ep-tabs" role="tablist" aria-label="Views" onKeyDown={onTabKey}>
          {TABS.map(([k, label]) => (
            <button key={k} class="ep-tab" role="tab" type="button" id={`tab-${k}`} aria-selected={tab === k ? "true" : "false"} aria-controls="ep-panel" tabIndex={tab === k ? 0 : -1} onClick={() => setTab(k)}>
              {label}{k === "anomalies" && summary?.anomalies ? <span class="count">{fmtNum(summary.anomalies)}</span> : null}
            </button>))}
        </nav>
      </div>
      <div class="ep-banners">
        {boot.engineError && <div class="ep-banner error" role="alert">The browser engine did not start ({boot.engineError}). Reports still open read-only.</div>}
        {!boot.engineError && api.storage === "memory" && env.source !== "demo" && <div class="ep-banner">Browser storage is not available here (private window or policy): the baseline is lost when this tab closes. Export it from the Data tab to keep it.</div>}
        <TargetBanner run={run} back={back} onBack={() => { showRun(back); toPanel(); }}
          onInvestigate={tab === "investigate" && focus.lookup === (run?.model.target ? lookupOf(run) : null) ? null : () => { investigate(lookupOf(run)); toPanel(); }} />
        {tab !== "settings" && (waiting && !cold ? <div class="ep-banner" data-testid="own-waiting">
          <span>You changed your own mail domains. The baseline still uses <b>{(api.baseline.own_domains?.domains || []).join(", ") || "none"}</b>, and so does every analysis until you{" "}
            <button class="ep-link" type="button" onClick={() => setTab("data")}>rebuild the baseline</button>.</span></div>
          : guess && !confirmed && <div class="ep-banner" data-testid="own-inferred">
            <span>Your own mail domains were guessed from {cold ? "the mail of this address alone, which is a weak guess" : "the traffic"}: <b>{guess.join(", ") || "none found"}</b>. Direction and look-alike checks depend on them.{" "}
              {named.length ? "This analysis was made before you entered them: run it again to use yours."
                : <button class="ep-link" type="button" onClick={() => setTab("settings")}>Confirm them in Settings</button>}</span></div>)}
      </div>
      <main class="ep-main" id="ep-panel" role="tabpanel" tabIndex={-1} aria-labelledby={`tab-${tab}`}>
        {run || ["data", "settings"].includes(tab) ? <View key={`${tab}:${run?.id}`} /> : <NoRun setTab={setTab} target={tab === "investigate" && focus.lookup ? targetOfSearch(checkSearch(focus.lookup)) : null} />}
      </main>
      <Progress job={job} now={now} onCancel={cancel} onDismiss={() => { setJob(null); toPanel(); }} />
      {allowAsk && <AllowDialog item={allowAsk} onClose={() => setAllowAsk(null)} />}
      <div class="ep-toasts" onMouseEnter={() => { hover.current = true; }} onMouseLeave={() => { hover.current = false; }} onFocusIn={() => { hover.current = true; }} onFocusOut={() => { hover.current = false; }}>{toasts.map((t) => (
        <div key={t.id} class={`ep-toast ${t.level}`} role={t.level === "error" || t.level === "warn" ? "alert" : "status"}>
          <span>{t.message}</span><button class="ep-iconbtn x" type="button" aria-label="Dismiss notification" onClick={() => dropToast(t.id)}>{"\u2715"}</button>
        </div>))}</div>
      <footer class="ep-small ep-muted ep-footer">exchangeprint {__EP_VERSION__} {"\u00b7"} {summary ? `window ${windowText(run.model.target?.window || summary.window)}` : "no run open"}</footer>
    </Ctx.Provider>
  );
}

const NoRun = ({ setTab, target }) => (
  <div class="ep-empty"><h2>No analysis is open</h2>
    <div>Build a baseline and analyse mail flow on the <button class="ep-link" type="button" onClick={() => setTab("data")}>Data</button> tab, or open a report file there.</div>
    {target?.text && <p>A single address can be analysed without either. <AnalyseButton target={target} /></p>}</div>
);
