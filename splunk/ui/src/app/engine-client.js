// The page side of the engine RPC (methods: worker/host.js). Starts the engine worker from the
// app's own static folder (pages/engine.worker.mjs: Splunk Web serves .mjs untouched and a
// same-origin URL satisfies `worker-src 'self'`); falls back to the page thread when the worker
// does not start within 8 s. A crash after start rejects every pending call, restarts the worker
// and re-runs init, which reads the saved baseline again.

export class EngineCrash extends Error {
  constructor(m) { super(m); this.name = "EngineCrash"; }
}

export class EngineClient {
  constructor(base) {
    this.base = base;              // URL of appserver/static/pages/ (trailing slash)
    this.seq = 0;
    this.pending = new Map();
    this.listeners = new Map();    // event type ("*" = all) → Set(fn)
    this.mode = null;
    this.initArgs = null;
    this.restarts = 0;
  }

  async start({ timeoutMs = 8000, forceMainThread = false } = {}) {
    this.timeoutMs = timeoutMs;
    if (!forceMainThread && typeof Worker !== "undefined") {
      try {
        await this._startWorker(timeoutMs);
        this.mode = "worker";
        return this;
      } catch (e) {
        this._emit({ type: "log", level: "warn", message: `Engine worker unavailable (${e.message}); running on the page thread` });
      }
    }
    const mod = await import(/* webpackIgnore: true */ `${this.base}engine.host.mjs`);
    this.host = new mod.EngineHost((ev) => this._event(ev));
    this.mode = "main-thread";
    return this;
  }

  _startWorker(timeoutMs) {
    return new Promise((resolve, reject) => {
      let w;
      try { w = new Worker(`${this.base}engine.worker.mjs`, { type: "module", name: "engine" }); }
      catch (e) { reject(e); return; }
      const t = setTimeout(() => { w.terminate(); reject(new Error("worker did not start")); }, timeoutMs);
      w.onerror = (e) => { clearTimeout(t); w.terminate(); reject(new Error(e.message || "worker failed to load")); };
      w.onmessage = ({ data }) => {
        if (data?.type !== "ready") return;
        clearTimeout(t);
        w.onerror = (e) => { e.preventDefault?.(); this._crashed(e.message || "engine worker error"); };
        w.onmessage = ({ data: d }) => this._onMessage(d);
        this.worker = w;
        resolve();
      };
    });
  }

  async _crashed(why) {
    const err = new EngineCrash(`the engine stopped (${why}); restarting`);
    for (const p of this.pending.values()) p.reject(err);
    this.pending.clear();
    try { this.worker?.terminate(); } catch { /* gone */ }
    this._emit({ type: "log", level: "error", message: err.message });
    if (++this.restarts > 3) { this._emit({ type: "fatal", message: "the engine keeps crashing" }); return; }
    try {
      await this._startWorker(this.timeoutMs);
      if (this.initArgs) await this.call("init", this.initArgs);
      this._emit({ type: "restarted" });
    } catch (e) { this._emit({ type: "fatal", message: e.message }); }
  }

  _emit(ev) {
    for (const k of [ev.type, "*"]) for (const fn of this.listeners.get(k) || []) { try { fn(ev); } catch { /* listener */ } }
  }

  /** An engine event: progress goes to the onProgress of its call (ev.job is the call id), then
   * every event goes to the listeners. */
  _event(ev) {
    if (ev?.type === "progress") {
      const p = this.pending.get(ev.job);
      if (p?.onProgress) { try { p.onProgress(ev); } catch { /* caller */ } }
    }
    this._emit(ev);
  }

  _onMessage(msg) {
    if (msg?.type === "event") { this._event(msg.ev); return; }
    const p = this.pending.get(msg.id);
    if (!p) return;
    this.pending.delete(msg.id);
    if (msg.ok) p.resolve(msg.result);
    else { const e = new Error(msg.error.message); e.name = msg.error.name; e.detail = msg.error.detail; p.reject(e); }
  }

  /** on("progress" | "log" | "restarted" | "fatal" | "*", fn) */
  on(type, fn) {
    if (typeof type === "function") { fn = type; type = "*"; }
    if (!this.listeners.has(type)) this.listeners.set(type, new Set());
    this.listeners.get(type).add(fn);
    return () => this.listeners.get(type).delete(fn);
  }

  /** args as host.js init; kept, so a restarted worker is initialised the same way */
  init(args = {}) {
    this.initArgs = { ...args };
    return this.call("init", args);
  }

  call(method, args = {}, { transfer = null, onProgress = null, signal = null } = {}) {
    const id = ++this.seq;
    if (this.mode === "main-thread") {
      this.pending.set(id, { onProgress });
      return this.host.call(method, args, { signal, id }).finally(() => this.pending.delete(id));
    }
    const tr = transfer || [args?.data, ...(args?.files || []).map((f) => f?.data)].filter((x) => x instanceof ArrayBuffer);
    return new Promise((resolve, reject) => {
      if (signal?.aborted) { reject(Object.assign(new Error("cancelled"), { name: "AbortError" })); return; }
      this.pending.set(id, { resolve, reject, onProgress });
      // cancel this call in the engine (it stops at its next checkpoint, and the next build or
      // analysis starts only after that) and settle the caller now
      if (signal) signal.addEventListener("abort", () => {
        if (!this.pending.has(id)) return;
        this.worker?.postMessage({ id: ++this.seq, method: "cancel", args: { callId: id } });
        this.pending.delete(id);
        reject(Object.assign(new Error("cancelled"), { name: "AbortError" }));
      }, { once: true });
      this.worker.postMessage({ id, method, args }, tr);
    });
  }

  terminate() { this.worker?.terminate(); }
}

/** Test switches from the URL: ?xp_thread=page (no worker), ?xp_storage=memory */
export function urlOptions(search = typeof location !== "undefined" ? location.search : "") {
  const q = new URLSearchParams(search);
  return { forceMainThread: q.get("xp_thread") === "page", storage: q.get("xp_storage") === "memory" ? "memory" : "auto" };
}
