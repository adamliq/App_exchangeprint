// Page entry, built as a classic IIFE script (appserver/static/pages/exchangeprint.js).
//
// Splunk Web serves the "exchangeprint" view through its built-in pages/splunk_ui_app.html
// template, which loads /config ($C) and then this file into an otherwise empty body: we mount
// ourselves. The classic dashboard sets window.EXCHANGEPRINT_MANUAL and calls
// window.Exchangeprint.mount(). The demo sets window.EXCHANGEPRINT_SOURCE = "demo" first.
import { render } from "preact";
import css from "./style.css";
import { App } from "./app.jsx";
import { splunkEnv } from "./env.js";
import { Api } from "./model/api.js";
import { runDemo } from "./demo.js";
import { loadAllowlist } from "./model/allowlist.js";
import { EngineClient, urlOptions } from "../app/engine-client.js";

const SCRIPT_SRC = (typeof document !== "undefined" && document.currentScript && document.currentScript.src) || null;

function injectCss() {
  if (document.getElementById("exchangeprint-style")) return;
  const s = document.createElement("style");
  s.id = "exchangeprint-style";
  s.textContent = css;
  document.head.appendChild(s);
}
/** Where the demo files are, as a path the worker can fetch too. */
export const demoBase = () => new URL(globalThis.EXCHANGEPRINT_DEMO_DATA || "data/", location.href).pathname;

export async function mount(target, opts = {}) {
  injectCss();
  const root = typeof target === "string" ? document.querySelector(target) : target;
  if (!root) throw new Error("Exchangeprint.mount: target element not found");
  root.classList.add("ep-root");
  root.textContent = "Starting exchangeprint\u2026";
  const env = splunkEnv(opts.scriptSrc || SCRIPT_SRC);
  const test = urlOptions();                  // the test switches ?xp_thread=page and ?xp_storage=memory
  const boot = { engineError: null, badge: null, demoBase: demoBase(), allowlist: await loadAllowlist(env.user, test.storage) };
  let api;
  try {
    const engine = new EngineClient(env.staticBase);
    // the demo keeps nothing: it builds its own baseline on every load and must not replace a saved one
    await engine.start({ forceMainThread: test.forceMainThread });
    const init = await engine.init({ storage: env.source === "demo" ? "memory" : test.storage, user: env.user, demoBase: boot.demoBase, splunk: env.inSplunk ? { splunkdPath: env.splunkdPath, csrf: env.csrf, app: env.app } : null });
    api = new Api(engine, init);
  } catch (e) {
    boot.engineError = e?.message || String(e);
    api = new Api(null);
  }
  globalThis.__exchangeprint = { api, env };
  if (env.source === "demo") {
    root.textContent = "Analysing the demo mail trace in this browser\u2026";
    try { boot.badge = (await runDemo(api, boot.demoBase, { entries: boot.allowlist.entries })).badge; } catch (e) { boot.badge = { ok: false, text: "demo failed", detail: e?.message || String(e) }; }
  }
  root.textContent = "";
  render(<App api={api} env={env} boot={boot} />, root);
  globalThis.__exchangeprintReady = true;
}

if (typeof window !== "undefined") {
  window.Exchangeprint = { mount, version: __EP_VERSION__ };
  if (!window.EXCHANGEPRINT_MANUAL) {
    const boot = () => {
      let el = document.getElementById("exchangeprint-root");
      if (!el) {
        el = document.createElement("div");
        el.id = "exchangeprint-root";
        document.body.appendChild(el);
      }
      document.body.style.margin = "0";
      mount(el).catch((e) => { globalThis.__exchangeprintError = String(e?.stack || e); el.textContent = `exchangeprint could not start: ${e?.message || e}`; });
    };
    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot);
    else boot();
  }
}
