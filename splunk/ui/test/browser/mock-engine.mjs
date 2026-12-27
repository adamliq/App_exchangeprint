// A stand-in for engine.host.mjs in the Data and Graph specs: the RPC of src/worker/host.js with
// the hand-made report as its answer, so that the page is tested apart from the engine.
let config, summary = null;
const calls = [], cancelled = new Set();
const defaults = { own_domains: [], partner_domains: [], protected_domains: [], vips: [], known_senders: [], threat_senders: [], subject_mode: "redacted", outlier_threshold: 0.7, cluster_threshold: 0.97,
  pattern_flag_score: 0.8, cluster_min_entities: 3, burst_messages: 30, varied_wordings: 6, fanout_external: 50, min_history: 3 };
const METHODS = ["init", "setConfig", "getConfig", "plan", "buildBaseline", "tune", "detect", "importState", "exportState", "clear", "layoutGraph", "cancel"];
const fail = (name, message, detail = null) => { throw Object.assign(new Error(message), { name, detail }); };
const base = (n) => ({ sessions: n, from: "2026-02-24T00:00:00Z", to: "2026-03-10T00:00:00Z", days: 14, own_domains: { domains: ["contoso.com"], source: "inferred" }, thresholds: { outlier: config.outlier_threshold, cluster: 0.97 }, built_with: { own_domains: config.own_domains, subject_mode: config.subject_mode } });

const handlers = {
  init: () => { config = { ...defaults }; return { storage: "memory", state: null, config, defaults, methods: METHODS }; },
  getConfig: () => ({ config, defaults }),
  setConfig: ({ config: c }) => { if (!(c.outlier_threshold >= 0 && c.outlier_threshold <= 1)) fail("Error", "config: outlier_threshold must be a number, 0 or more"); config = { ...defaults, ...c }; return { config, state: summary }; },
  async buildBaseline(args, progress, id) {
    if (args.source === "splunk" && !args.cap && args.latest - args.earliest > 13 * 86400) {
      fail("RowCapError", "the window holds 2,400,000 events", { events: 2400000, cap: 1000000, choices: { newest: { earliest: args.latest - 5 * 86400, latest: args.latest, events: 980000 }, cap: 2400000 } });
    }
    for (let i = 0; i < (args.files?.[0]?.name.startsWith("slow") ? 100 : 3); i++) {
      progress({ stage: "read", done: i, total: 100, rows: i * 1000 });
      await new Promise((r) => setTimeout(r, 30));
      if (cancelled.has(id) && !args.files?.[0]?.name.startsWith("late")) fail("AbortError", "cancelled");
    }
    if (args.files?.[0]?.name.startsWith("late")) {                      // the result is being kept: a cancel comes too late
      progress({ stage: "save", done: 0, total: null, final: !args.append });
      for (let i = 0; i < 100 && !cancelled.has(id); i++) await new Promise((r) => setTimeout(r, 30));
    }
    summary = base(args.append ? summary.sessions + 100 : 1480);
    return { state: summary, ingest: {} };
  },
  tune: ({ apply }) => { if (apply) config = { ...config, outlier_threshold: 0.623456 }; return { suggested: 0.623456, current: 0.7, applied: !!apply }; },
  async detect(args, progress, id) {
    if (args.target?.ips.startsWith("198.51.100.99")) while (!cancelled.has(id)) { progress({ stage: "fetch", done: 1, total: 9, rows: 12 }); await new Promise((r) => setTimeout(r, 20)); }
    if (cancelled.has(id)) fail("AbortError", "cancelled");
    if (args.target && !args.cap && args.source === "splunk") fail("RowCapError", "More than 1000000 rows came from this source address", { over: true, cap: 1000000, rows: 1000250, choices: { newest: null, cap: 2000000 } });
    return { report: await (await fetch("/fixture-report.json")).json(), ingest: {} };
  },
  exportState: () => ({ name: "state.json.gz", data: new Uint8Array([0x1f, 0x8b]).buffer }),
  importState: () => { summary = base(77); return { state: summary, config }; },
  clear: () => { summary = null; config = { ...defaults }; return { cleared: "all" }; },
  layoutGraph: ({ n }) => ({ pos: Float32Array.from({ length: 2 * n }, (_, i) => (i % 2 ? Math.sin(i / 2) : Math.cos(i / 2)) * (1 + (i % 7))) }),
  cancel: ({ callId }) => { cancelled.add(callId); return { cancelled: 1 }; },
  recorded: () => ({ calls }),
};

export function start(scope) {
  scope.onmessage = async ({ data: { id, method, args } }) => {
    calls.push({ method, args: { ...args, files: args?.files?.map((f) => f.name) } });
    try { scope.postMessage({ id, ok: true, result: await handlers[method](args || {}, (p) => scope.postMessage({ type: "event", ev: { type: "progress", job: id, op: method, ...p } }), id) }); }
    catch (e) { scope.postMessage({ id, ok: false, error: { name: e.name, message: e.message, detail: e.detail ?? null } }); }
  };
  scope.postMessage({ type: "ready" });
}
