// EngineHost: the engine worker's RPC server (DESIGN.md section 12).
//
//   page -> worker  {id, method, args}
//   worker -> page  {type: "ready"} | {id, ok: true, result} | {id, ok: false, error: {name, message, detail}}
//                   {type: "event", ev}     ev = {type: "progress", job: <call id>, op, stage, done, total, rows?, detail?}
//                                                (stage ids as in exchangeprint/progress.py)
//                                              | {type: "log", level: "warn" | "error", message}
//
// Methods (args → result):
//   init         {user, storage?: "auto" | "memory", splunk?: {splunkdPath, csrf, app}, demoBase?}
//                → {storage: "indexeddb" | "memory", state: Summary | null, config, defaults, methods}
//   getConfig    {} → {config, defaults}
//   setConfig    {config, replace? (default true)} → {config, state: Summary | null}   an invalid key rejects,
//                naming it; own_domains and subject_mode wait for the next baseline (engine.js withConfig)
//   plan         {earliest, latest, cap?, target?} → Plan (ingest/collect.js planSlices, planTarget): events, slices, over, choices
//   buildBaseline {source, earliest, latest, cap?, files?, append?} → {state: Summary, ingest}
//   tune         {apply?} → the engine's tuning result
//   detect       {source, earliest, latest, cap?, files?, learn?, allow?} → {report, ingest, state?: Summary (learn)}
//                with target: {ips: text or [text]}, only the mail of these source addresses (DESIGN.md 16): never learns,
//                baseline: false compares with none; files and the demo are read whole and the engine filters by
//                address and, when both earliest and latest are given (epoch seconds), by time
//   importState  {data: ArrayBuffer} → {state: Summary, config}
//   exportState  {} → {name, data: ArrayBuffer}
//   clear        {scope?: "state" | "all"} → {cleared}
//   layoutGraph  {n, src, dst, size?, iterations?, seed?} → {pos: Float32Array [x0, y0, x1, y1, ...]}
//   cancel       {callId?} → {cancelled}   a cancelled call rejects with AbortError and has changed nothing;
//                one that is already keeping its result (progress with final: true) runs to its end
//
// source is "splunk" (default), "files" (files: [{name, data: ArrayBuffer}]) or "demo". Times are
// epoch seconds or Splunk time modifiers ("-7d@d"). A search above the row cap rejects with
// name "RowCapError" and detail = the Plan; a bad target with "TargetError", an address without mail with "NoTargetMail". Summary = {sessions, from, to, days, own_domains, thresholds, built_with}.
import * as browserEngine from "./engine.js";
import { BASELINE_KEYS } from "./engine.js";
import { openStore } from "./store.js";
import { layoutGraph } from "./layout.js";
import { SplunkSource } from "../ingest/collect.js";
import { SplunkClient } from "../ingest/rest.js";
import { filesToChunks, gzip, readText } from "../ingest/files.js";
import { DemoSource } from "../ingest/demo.js";

export const METHODS = ["init", "setConfig", "getConfig", "plan", "buildBaseline", "tune", "detect", "importState", "exportState",
  "clear", "layoutGraph", "cancel"];
// these change the state, so they run one at a time in arrival order
const EXCLUSIVE = new Set(["init", "setConfig", "buildBaseline", "tune", "detect", "importState", "clear"]);

const aborted = () => Object.assign(new Error("cancelled"), { name: "AbortError" });
/** Let queued messages (a cancel) in, then stop if this call was cancelled. */
async function checkpoint(signal) {
  await new Promise((r) => setTimeout(r, 0));
  if (signal?.aborted) throw aborted();
}

export class EngineHost {
  /** emit(event); engine: the functions of engine.js (tests pass their own) */
  constructor(emit = () => {}, engine = browserEngine) {
    this.emit = emit;
    this.engine = engine;
    this.openStore = openStore;
    this.calls = new Map();           // RPC call id → AbortController
    this.chain = Promise.resolve();   // tail of the EXCLUSIVE queue
    this.state = null;
    this.config = this.engine.defaultConfig();
  }

  async call(method, args = {}, { signal = null, id = null } = {}) {
    if (!METHODS.includes(method)) throw new Error(`unknown method ${method}`);
    if (method !== "init" && method !== "cancel" && !this.store) throw new Error("call init first");
    const run = () => this[method](args || {}, { signal, onProgress: (p) => this.emit({ type: "progress", job: id, op: method, ...p }) });
    if (!EXCLUSIVE.has(method)) return run();
    const mine = this.chain.then(() => { if (signal?.aborted) throw aborted(); return run(); });
    this.chain = mine.catch(() => {});
    return mine;
  }

  async init({ user = "anonymous", storage = "auto", splunk = null, demoBase = "data/" }) {
    this.store = await this.openStore(user, storage);
    this.client = splunk ? new SplunkClient({ splunkdPath: splunk.splunkdPath, csrf: splunk.csrf, app: splunk.app }) : null;
    this.demo = new DemoSource({ base: demoBase });
    try {
      const saved = await this.store.get("config");
      if (saved) this.config = this.engine.checkConfig(saved);
      const bytes = await this.store.get("state");
      const state = bytes ? this.engine.stateFromText(await readText(bytes)) : null;
      if (state && saved) this.state = this.engine.withConfig(state, this.config);
      else if (state) this.adopt(state);
    } catch (e) {
      this.warn(`The saved baseline could not be read (${e.message}); build or import it again`);
    }
    return { storage: this.store.kind, state: this.summary(), config: this.config, defaults: this.engine.defaultConfig(), methods: METHODS };
  }

  warn(message) { this.emit({ type: "log", level: "warn", message }); }
  summary() { return this.state ? this.engine.stateSummary(this.state) : null; }

  /** Make a state and its configuration the current ones. */
  adopt(state) {
    this.state = state;
    this.config = this.engine.stateConfig(state);
  }

  /** Keep the state and the configuration in the browser; a full disk is a warning, not a failure. */
  async save() {
    try {
      await this.store.set("config", this.config);
      if (this.state) await this.store.set("state", await gzip(this.engine.stateToText(this.state)));
    } catch (e) {
      this.warn(`The baseline could not be saved in this browser (${e.message}); export it from the Data tab to keep it`);
    }
  }

  /** The end of a job that changes what is kept: a last look at the cancel signal, then the change
   * and its save, which are not cancelled any more. `final` tells the page so. */
  async commit(change, { signal, onProgress }) {
    await checkpoint(signal);
    onProgress({ stage: "save", done: 0, total: null, final: true });
    change();
    await this.save();
  }

  needState() {
    if (!this.state) throw new Error("There is no baseline yet: build one or import a state file first");
    return this.state;
  }

  async getConfig() { return { config: this.config, defaults: this.engine.defaultConfig() }; }

  async setConfig({ config, replace = true }) {
    this.config = this.engine.checkConfig(replace ? config : { ...this.config, ...config });
    if (this.state) this.state = this.engine.withConfig(this.state, this.config);
    await this.save();
    return { config: this.config, state: this.summary() };
  }

  splunk() {
    if (!this.client) throw new Error("This page is not running inside Splunk; use files instead");
    return new SplunkSource(this.client, { warn: (m) => this.warn(m) });
  }

  async plan({ earliest, latest, cap, target = null }, { signal }) {
    const cidrs = target ? this.engine.parseTarget(target.ips, null, true).cidrs : null;
    return this.splunk().plan({ earliest, latest, cap, target: cidrs }, { signal });
  }

  /** The rows of a request as text chunks the engine parses: {chunks, ingest}. */
  async rows({ source = "splunk", files = [], ...range }, purpose, opts) {
    if (source === "splunk") return this.splunk().collect(range, opts);
    if (source === "demo") return this.demo.collect(purpose, opts);
    if (source === "files") return filesToChunks(files, opts);
    throw new Error(`unknown source ${source}`);
  }

  async buildBaseline(args, { signal, onProgress }) {
    const before = args.append ? this.engine.copyState(this.needState()) : null;
    const { chunks, ingest } = await this.rows(args, "baseline", { signal, onProgress });
    onProgress({ stage: "sessions", done: 0, total: null });
    const state = await this.engine.buildBaseline(chunks, this.config, before, { onProgress });
    await this.commit(() => { this.state = state; }, { signal, onProgress });
    return { state: this.summary(), ingest };
  }

  async tune({ apply = false }, { signal, onProgress }) {
    onProgress({ stage: "tune", done: 0, total: null });
    const state = apply ? this.engine.copyState(this.needState()) : this.needState();
    const result = await this.engine.tune(state, apply);
    if (!apply) { await checkpoint(signal); return result; }
    const waiting = Object.fromEntries(BASELINE_KEYS.filter((k) => k in this.config).map((k) => [k, this.config[k]]));
    await this.commit(() => { this.adopt(state); this.config = { ...this.config, ...waiting }; }, { signal, onProgress });
    return result;
  }

  /** The mail of one source address or range. Nothing that is kept changes. */
  async detectTarget({ target, baseline = true, allow = null, learn = false, ...args }, { signal, onProgress }) {
    if (learn) throw new Error("An analysis of one address never learns");
    const { cidrs } = this.engine.parseTarget(target.ips, null, false);          // a bad item, before anything is read
    const state = baseline ? this.needState() : null, fetched = (args.source ?? "splunk") === "splunk";
    const given = [args.earliest, args.latest].map((t) => t ?? null), whole = given.every((t) => t === null);
    if (!fetched && !whole && !(given.every(Number.isFinite) && given[1] > given[0])) throw new Error("Give both ends of the window, the start before the end");
    const { chunks, ingest } = await this.rows(fetched ? { ...args, target: cidrs } : args, "all", { signal, onProgress });
    onProgress({ stage: "sessions", done: 0, total: null });
    const about = this.engine.parseTarget(target.ips, fetched ? ingest.window : whole ? null : given, fetched);
    const report = await this.engine.detectTarget(chunks, about, { state, config: this.config, allow, onProgress });
    await checkpoint(signal);
    return { report, ingest };
  }

  async detect(args, { signal, onProgress }) {
    if (args.target) return this.detectTarget(args, { signal, onProgress });
    const learn = args.learn === true;
    // learning works on a copy, so a cancelled or failed run leaves the baseline as it was
    const state = learn ? this.engine.copyState(this.needState()) : this.needState();
    const { chunks, ingest } = await this.rows(args, "live", { signal, onProgress });
    onProgress({ stage: "sessions", done: 0, total: null });
    const report = await this.engine.detect(chunks, state, { learn, allow: args.allow ?? null, onProgress });
    if (!learn) { await checkpoint(signal); return { report, ingest }; }
    await this.commit(() => { this.state = state; }, { signal, onProgress });
    return { report, ingest, state: this.summary() };
  }

  async importState({ data }) {
    this.adopt(this.engine.stateFromText(await readText(new Uint8Array(data))));
    await this.save();
    return { state: this.summary(), config: this.config };
  }

  async exportState() {
    const data = (await gzip(this.engine.stateToText(this.needState()))).buffer;
    return { name: "state.json.gz", data, transfer: [data] };
  }

  async clear({ scope = "all" }) {
    if (scope !== "all" && scope !== "state") throw new Error(`unknown scope ${scope}`);
    await this.store.remove("state");
    this.state = null;
    if (scope === "all") { await this.store.remove("config"); this.config = this.engine.defaultConfig(); }
    return { cleared: scope };
  }

  async layoutGraph(args) {
    const pos = layoutGraph(args);
    return { pos, transfer: [pos.buffer] };
  }

  /** Cancel one call, or every running one. A call stops at its next checkpoint. */
  async cancel({ callId = null }) {
    const list = callId === null ? [...this.calls.values()] : [this.calls.get(callId)].filter(Boolean);
    for (const c of list) c.abort();
    return { cancelled: list.length };
  }
}

/** Serve the RPC protocol on a worker scope (engine: tests pass their own). */
export function serve(scope, engine) {
  const host = new EngineHost((ev) => scope.postMessage({ type: "event", ev }), engine);
  scope.onmessage = async ({ data }) => {
    const { id, method, args } = data || {};
    if (id === undefined) return;
    const ctl = new AbortController();
    if (method !== "cancel") host.calls.set(id, ctl);
    try {
      const { transfer = [], ...result } = await host.call(method, args, { signal: ctl.signal, id });
      scope.postMessage({ id, ok: true, result }, transfer);
    } catch (err) {
      scope.postMessage({ id, ok: false, error: { name: err?.name || "Error", message: err?.message || String(err), detail: err?.detail ?? null } });
    } finally { host.calls.delete(id); }
  };
  scope.postMessage({ type: "ready" });
  return host;
}
