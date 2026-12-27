// A small static server for the browser specs (http://localhost is a secure context, so
// IndexedDB, module workers and crypto.subtle work). routes: a spec's mock splunkd.
"use strict";
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");

const TYPES = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".mjs": "text/javascript", ".json": "application/json", ".gz": "application/gzip" };

/** roots: {"/prefix/": dir}, the longest match first; routes(req, res, url, body) → true when it answered */
function serve({ roots, routes = null }) {
  const prefixes = Object.keys(roots).sort((a, b) => b.length - a.length);
  const file = (res, url) => {
    const rel = decodeURIComponent(url.pathname), prefix = prefixes.find((p) => rel.startsWith(p));
    const base = prefix && path.resolve(roots[prefix]);
    const f = base && path.join(base, rel.slice(prefix.length) || "index.html");
    if (!f || !f.startsWith(base) || !fs.existsSync(f) || !fs.statSync(f).isFile()) { res.writeHead(404).end("not found"); return; }
    res.writeHead(200, { "content-type": TYPES[path.extname(f)] || "application/octet-stream", "cache-control": "no-store" });
    fs.createReadStream(f).pipe(res);
  };
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, "http://localhost"), chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => { if (!routes?.(req, res, url, Buffer.concat(chunks).toString("utf8"))) file(res, url); });
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve({ url: `http://localhost:${server.address().port}`, close: () => new Promise((r) => { server.closeAllConnections(); server.close(r); }) })));
}
module.exports = { serve };
