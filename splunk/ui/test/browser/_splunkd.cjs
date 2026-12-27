// A mock splunkd for the browser specs: census, rows and the rows of one address from the demo's
// mail flow, by the export endpoint or by search jobs.
"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const zlib = require("node:zlib");
const { DEMO } = require("./_pw.cjs");

const EXPORT = "search/v2/jobs/export";
const gz = (name) => zlib.gunzipSync(fs.readFileSync(path.join(DEMO, name))).toString("utf8");
const inSplunk = { fn: () => {
  window.$C = { LOCALE: "en-US", USERNAME: "ana", APP: "exchangeprint", SPLUNKD_PATH: "/en-US/splunkd/__raw", MRSPARKLE_PORT_NUMBER: "8000" };
  document.cookie = "splunkweb_csrf_token_8000=tok";
} };

/** The events of the demo's CSV files, with the _time that Splunk would have given them. */
function demoEvents() {
  let header;
  const events = ["baseline.csv.gz", "live.csv.gz"].flatMap((f) => {
    const [head, ...lines] = gz(f).trimEnd().split("\n");
    header = head;
    return lines.filter((l) => !l.startsWith("~end")).map((l) => {
      const received = l.slice(0, l.indexOf(",")), time = Date.parse(`${received.slice(0, 23)}Z`) / 1000;
      return { time, line: `${received},${time}${l.slice(received.length + 1)}` };
    });
  });
  assert.ok(header.startsWith("received,time,org,"));
  return { header, events };
}

const v4 = (s) => s.split(".").reduce((n, x) => n * 256 + Number(x), 0);
/** What the cidrmatch clauses of a search let through (IPv4 only); a search without any lets all through. */
function inRanges(search, line) {
  const nets = [...search.matchAll(/cidrmatch\("([0-9.]+)\/([0-9]+)"/g)];
  if (!nets.length) return true;
  const ip = line.split(",").at(-3);                                   // the columns end in fromip,toip,size
  return /^[0-9.]+$/.test(ip) && nets.some(([, net, p]) => Math.floor(v4(ip) / 2 ** (32 - p)) === Math.floor(v4(net) / 2 ** (32 - p)));
}

/** routes of a splunkd with its export endpoint and search jobs; lose(event): rows a search leaves out. */
function splunkd({ header, events }, calls, state) {
  const jobs = [], send = (res, text, type = "application/json") => { res.writeHead(200, { "content-type": type }); res.end(text); return true; };
  return (req, res, url, body) => {
    if (!url.pathname.startsWith("/en-US/splunkd/__raw/")) return false;
    const form = new URLSearchParams(body), search = form.get("search") || "", from = Number(form.get("earliest_time")), to = Number(form.get("latest_time"));
    calls.push({ path: url.pathname, method: req.method, search, csrf: req.headers["x-splunk-form-key"] });
    const [, sid, results] = /\/jobs\/(\d+)(\/results)?$/.exec(url.pathname) || [];
    if (sid) {
      const [head, ...rows] = jobs[sid], from = Number(url.searchParams.get("offset")), n = Number(url.searchParams.get("count"));
      return results ? send(res, [head, ...rows.slice(from, from + n), ""].join("\n"), "text/csv")
        : send(res, JSON.stringify({ entry: [{ content: { dispatchState: "DONE", isDone: true, resultCount: rows.length } }] }));
    }
    const hit = events.filter((e) => e.time >= from && e.time < to), out = [];
    if (search.includes("`exchangeprint_census`")) {
      const hours = new Map();
      for (const e of hit) { const t = Math.floor(e.time / 3600) * 3600; hours.set(t, (hours.get(t) || 0) + 1); }
      out.push("t,count", ...[...hours].map(([t, n]) => `${t},${n}`), "~end,");
    } else out.push(header, ...hit.filter((e) => !state.lose(e) && inRanges(search, e.line)).map((e) => e.line), "~end,,,,,,,,,,,");
    return url.pathname.endsWith(EXPORT) ? send(res, `${out.join("\n")}\n`, "text/csv") : send(res, JSON.stringify({ sid: String(jobs.push(out) - 1) }));
  };
}

module.exports = { demoEvents, splunkd, inSplunk, gz, EXPORT };
