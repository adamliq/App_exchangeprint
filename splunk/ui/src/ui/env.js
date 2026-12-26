// Where is the page running? Inside Splunk Web (page template or classic dashboard) the /config
// script defines window.$C with the locale, user and splunkd proxy path. The demo sets
// window.EXCHANGEPRINT_SOURCE = "demo"; without either, the page works on files.

/** The CSRF token of Splunk Web's cookie for this port, or null. */
export function csrfFromCookie(cookie, port) {
  const pairs = String(cookie || "").split(/;\s*/).map((c) => { const i = c.indexOf("="); return [c.slice(0, i), c.slice(i + 1)]; });
  const hit = pairs.find(([k]) => k === `splunkweb_csrf_token_${port}`) || pairs.find(([k]) => k.startsWith("splunkweb_csrf_token_"));
  return hit ? decodeURIComponent(hit[1]) : null;
}

export function splunkEnv(scriptSrc, win = globalThis) {
  const C = win.$C || null;
  const loc = win.location || { pathname: "/", href: "http://localhost/", port: "" };
  const seg = loc.pathname.split("/").filter(Boolean);
  const locale = C?.LOCALE || (/^[a-z]{2}-[A-Z]{2}$/.test(seg[0] || "") ? seg[0] : "en-US");
  const root = C?.MRSPARKLE_ROOT_PATH || "";
  const splunkdPath = C?.SPLUNKD_PATH || `${root}/${locale}/splunkd/__raw`;
  const port = C?.MRSPARKLE_PORT_NUMBER || loc.port || "";
  const app = C?.APP || "exchangeprint";
  return {
    inSplunk: !!C, source: win.EXCHANGEPRINT_SOURCE || (C ? "splunk" : "files"), locale, root, port, app,
    user: C?.USERNAME || "anonymous",
    staticBase: win.EXCHANGEPRINT_STATIC_BASE || (scriptSrc ? scriptSrc.replace(/[^/]*$/, "") : `${root}/${locale}/static/app/exchangeprint/pages/`),
    splunkdPath: new URL(splunkdPath, loc.href).pathname.replace(/\/$/, ""),
    csrf: win.document ? csrfFromCookie(win.document.cookie, port) : null,
    /** A link that opens a search in this app. */
    searchUrl: (spl, earliest, latest) => {
      const q = new URLSearchParams({ q: spl });
      if (earliest !== undefined) q.set("earliest", String(earliest));
      if (latest !== undefined) q.set("latest", String(latest));
      return `${root}/${locale}/app/${app}/search?${q}`;
    },
  };
}

const quoted = (s) => `"${String(s).replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;

/** The SPL that shows an entity's raw events: the base macro and the literal parts of its key. */
export function rawEventsSpl(entity) {
  const e = String(entity || "");
  const id = e.replace(/^(snd|dom|net|rcp):/, "");
  let terms;
  if (e.startsWith("net:")) terms = [id.replace(/\.0\/24$/, ".").replace(/::\/64$/, ":").replace(/\/\d+$/, "")];
  else if (id === "<>") terms = ["postmaster@"];
  // "#" stands for digits or hex characters taken out of a rotating address: search the parts around it
  else terms = id.split("#").filter((x) => x.length > 1);
  return `\`exchangeprint_base\` ${terms.map(quoted).join(" ")}`.trim();
}
