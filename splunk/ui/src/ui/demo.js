// The demo: build the baseline from the synthetic files, tune, analyse the live day, and compare
// the canonical report with the Python engine's digest (manifest.json). Without the browser engine
// it opens the Python report itself after checking its digest, and says so.
import { canonical } from "../engine/jsonio.js";
import { readText } from "../ingest/files.js";

export async function sha256Hex(text) {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
const get = async (url) => {
  const r = await fetch(url, { credentials: "same-origin" });
  if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`);
  return r;
};

/** base: URL of docs/demo/data/ (trailing slash). → {run, badge: {ok, text, detail}} */
export async function runDemo(api, base, { entries = null, signal = null, onProgress = () => {} } = {}) {
  const man = await (await get(`${base}manifest.json`)).json();
  const want = man.report.canonical_sha256;
  if (!api.has("detect")) {
    const text = await readText(await (await get(base + man.report.file)).arrayBuffer());
    const report = JSON.parse(text);
    const got = await sha256Hex(canonical(report));
    return { run: api.open(report, { label: "demo", source: "python", from: "demo" }), badge: got === want
      ? { ok: true, text: "Python report (verified)", detail: `The browser engine did not start, so the demo shows the Python engine's report. sha-256 ${got}` }
      : { ok: false, text: "report digest mismatch", detail: `got ${got}, manifest ${want}` } };
  }
  const opts = { signal, onProgress };
  if (man.config) await api.setConfig(await (await get(base + man.config)).json());
  await api.buildBaseline({ source: "demo" }, opts);
  await api.tune(man.flow?.tune_apply !== false, opts);
  const { report } = await api.detect({ source: "demo", learn: !!man.flow?.learn }, opts);
  onProgress({ stage: "verify" });
  const got = await sha256Hex(canonical(report));
  return { run: api.open(report, { label: "demo", entries, from: "demo" }), badge: got === want
    ? { ok: true, text: "identical to the Python engine", detail: `sha-256 ${got}` }
    : { ok: false, text: "differs from the Python engine", detail: `browser ${got}, Python ${want}` } };
}
