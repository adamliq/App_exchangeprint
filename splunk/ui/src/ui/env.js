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

/** Mail without a sender: a blank or "<>" address, or the name of a mail system. */
const NULL_SENDER = 'eval s=lower(trim(coalesce(json_extract(_raw, "SenderAddress"), json_extract(_raw, "senderAddress"), "")))'
  + ' | where in(s, "", "<>", "null", "none", "-") OR match(s, "^(postmaster|mailer-daemon|microsoftexchange[0-9a-f]+)@")';

/** The events whose FromIP is this one address, with or without a port or brackets. An IPv6 address
 * can be written in several ways, so only its value is compared, not its text. */
const sourceSpl = (ip) => `\`exchangeprint_base\` ${ip.includes(":") ? "" : `${quoted(ip)} `}| eval ip=trim(coalesce(json_extract(_raw, "FromIP"), json_extract(_raw, "fromIP"), "")) | where `
  + (ip.includes(":") ? `cidrmatch(${quoted(`${ip}/128`)}, replace(ip, "^\\[|\\].*$", ""))` : `match(ip, ${quoted(`(^|[^0-9.])${ip.replace(/\./g, "[.]")}($|[^0-9.])`)})`);

/** The SPL that shows an entity's raw events: the base macro and the literal parts of its key. */
export function rawEventsSpl(entity) {
  const e = String(entity || "");
  // a rewritten (SRS) sender stands in the event as "...=<domain>=<user>@<forwarder>"
  const id = e.replace(/^(snd|dom|net|rcp|ip):/, "").replace(/^srs=/, "");
  let terms;
  if (e.startsWith("ip:")) return sourceSpl(id);
  if (e.startsWith("net:")) terms = [id.replace(/\.0\/24$/, ".").replace(/::\/64$/, ":").replace(/\/\d+$/, "")];
  else if (id === "<>") return `\`exchangeprint_base\` | ${NULL_SENDER}`;
  // "#" stands for digits or hex characters taken out of a rotating address: search the parts around
  // it. Splunk matches whole words, so a part that ends in a letter or digit there needs a wildcard.
  else terms = id.split("#").map((x, i, all) => (x.length < 2 ? "" : `${i && /^[a-z0-9]/i.test(x) ? "*" : ""}${x}${i < all.length - 1 && /[a-z0-9]$/i.test(x) ? "*" : ""}`)).filter(Boolean);
  return `\`exchangeprint_base\` ${terms.map(quoted).join(" ")}`.trim();
}
