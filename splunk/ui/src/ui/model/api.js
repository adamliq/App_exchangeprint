// The page's side of the engine: one place that knows the RPC methods and their arguments
// (src/worker/host.js). The engine builds baselines and reports; every view reads the open report
// through ReportModel, whether it came from the engine, a file or the demo.
import { ReportModel, parseReportText } from "./report.js";
import { apply } from "../../engine/allowlist.js";

export class NotAvailable extends Error {
  constructor(what) { super(`${what} needs the browser engine, which did not start`); this.name = "NotAvailable"; }
}

export class Api {
  /** engine: EngineClient or null (no engine); init: the engine's init result */
  constructor(engine, init = null) {
    this.engine = engine;
    this.methods = new Set(init?.methods || []);
    this.storage = init?.storage || "memory";
    this.baseline = init?.state || null;        // {sessions, from, to, days, own_domains, thresholds, built_with} | null
    this.config = init?.config || null;
    this.defaults = init?.defaults || null;
    this.runs = [];                             // reports opened in this tab, newest first: [{id, label, source, from, model}]
    this.current = null;                        // the run on screen (app.jsx)
    this.seq = 0;
    // a restarted worker has what its storage kept, which is nothing when that is memory
    engine?.on?.("restarted", ({ init: i }) => { if (i) { this.baseline = i.state; this.config = i.config; } });
  }

  /** The settings that differ from those the baseline was built with: they wait for a new one. */
  get waiting() {
    const built = this.baseline?.built_with, form = (v) => (Array.isArray(v) ? [...new Set(v)].sort().join(" ") : v);
    return built && this.config ? Object.keys(built).filter((k) => form(built[k]) !== form(this.config[k])) : [];
  }

  has(m) { return !!this.engine && this.methods.has(m); }

  async call(method, args = {}, opts = {}) {
    if (!this.engine) throw new NotAvailable(method);
    return this.engine.call(method, args, opts);
  }

  /**
   * Open a report, marked with the analyst's allow-list (entries). A report that comes with marks
   * of its own (command line with --allowlist) keeps them. from: "splunk" | "files" | "demo", the source
   * of its mail, or null.
   */
  open(report, { label, source = "engine", entries = null, from = null }) {
    const ownMarks = !!report.allowlist;
    if (!ownMarks && entries?.length) apply(report, entries);
    const run = { id: `run-${++this.seq}`, label, source, from, ownMarks, model: new ReportModel(report, { label, source }), back: null };
    // an analysis of one address knows the full run it was started from, which is kept as long as it
    if (run.model.target) run.back = this.current?.model.target ? this.current.back : this.current?.id ?? null;
    const all = [run, ...this.runs], needed = new Set(all.slice(0, 8).map((r) => r.back));
    this.runs = all.filter((r, i) => i < 8 || needed.has(r.id) || r.id === all.find((x) => !x.model.target)?.id);
    return run;
  }
  openText(text, label, entries) { return this.open(parseReportText(text), { label, source: "imported", entries }); }

  /** Mark the open reports with a changed allow-list. */
  reapply(entries) {
    this.runs = this.runs.map((r) => {
      if (r.ownMarks) return r;
      apply(r.model.r, entries);
      return { ...r, model: new ReportModel(r.model.r, { label: r.label, source: r.source }) };
    });
    return this.runs;
  }

  /** req: {source: "splunk" | "files" | "demo", earliest, latest, files, append} */
  async buildBaseline(req, opts) { const r = await this.call("buildBaseline", req, opts); this.baseline = r.state; return r; }
  async tune(apply_, opts) {
    const r = await this.call("tune", { apply: apply_ }, opts);
    if (apply_) {
      this.config = (await this.call("getConfig")).config;
      if (this.baseline) this.baseline = { ...this.baseline, thresholds: { outlier: this.config.outlier_threshold, cluster: this.config.cluster_threshold } };
    }
    return r;
  }
  /** req also: learn, or target: {ips} with baseline: false for none. → {report, ingest, state?}. The allow-list is applied by open(), so scores never depend on it. */
  async detect(req, opts) { const r = await this.call("detect", req, opts); if (r.state) this.baseline = r.state; return r; }
  async setConfig(config, replace = true) {
    const r = await this.call("setConfig", { config, replace });
    this.config = r.config;
    if (r.state) this.baseline = r.state;
    return r.config;
  }
  async importState(data) { const r = await this.call("importState", { data }, { transfer: [data] }); this.baseline = r.state; this.config = r.config; return r; }
  async clear() { await this.call("clear", { scope: "all" }); this.baseline = null; this.config = this.defaults; }
}
