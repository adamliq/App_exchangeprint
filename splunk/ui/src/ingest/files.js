// Files the user drops or picks: message trace events (CSV, NDJSON, a JSON array, {"value": []} or
// {"result": {}} exports), a saved baseline (state.json.gz) or a report. Any of them may be gzipped.
import { CsvRecords, csvCells } from "./spl.js";
import { chunksOf } from "./rest.js";

const CHUNK_CHARS = 8 << 20;
export const MAX_CHARS = 500 * 2 ** 20;         // a browser string cannot be much longer

export const isGzip = (b) => b.length > 2 && b[0] === 0x1f && b[1] === 0x8b;

async function pipe(bytes, transform) {
  const parts = [];
  let n = 0;
  for await (const p of chunksOf(new Blob([bytes]).stream().pipeThrough(transform))) { parts.push(p); n += p.length; }
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

export const gzip = (text) => pipe(new TextEncoder().encode(text), new CompressionStream("gzip"));

/** Decompressed bytes. A file of several gzip members back to back (`cat a.gz b.gz`), which
 * DecompressionStream refuses, is cut where a member that decompresses on its own ends. */
export async function gunzip(bytes) {
  try {
    return await pipe(bytes, new DecompressionStream("gzip"));
  } catch (whole) {
    for (let i = bytes.indexOf(0x1f, 18); i > 0; i = bytes.indexOf(0x1f, i + 1)) {
      if (bytes[i + 1] !== 0x8b || bytes[i + 2] !== 8) continue;
      let first;
      try { first = await pipe(bytes.subarray(0, i), new DecompressionStream("gzip")); } catch { continue; }
      const rest = await gunzip(bytes.subarray(i));
      const out = new Uint8Array(first.length + rest.length);
      out.set(first); out.set(rest, first.length);
      return out;
    }
    throw new Error(`the file is not a complete gzip file (${whole.message || "damaged data"})`);
  }
}

/** Text of a file's bytes: decompressed if gzipped, UTF-8 or UTF-16 by its byte order mark. */
export async function readText(data) {
  let b = data instanceof Uint8Array ? data : new Uint8Array(data);
  if (isGzip(b)) b = await gunzip(b);
  if (b.length > MAX_CHARS) throw new Error(`the file is larger than ${MAX_CHARS >> 20} MB; split it into several files`);
  const enc = b[0] === 0xff && b[1] === 0xfe ? "utf-16le" : b[0] === 0xfe && b[1] === 0xff ? "utf-16be" : "utf-8";
  return new TextDecoder(enc).decode(b);
}

const parse = (text) => { try { return JSON.parse(text); } catch { return undefined; } };
const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

/**
 * What a text is: {kind: "events", format: "ndjson" | "json" | "csv"}, {kind: "state"},
 * {kind: "report", json}, or {kind: "unknown"}.
 */
export function classify(text) {
  const t = text.trimStart();
  if (t[0] === "[" || t[0] === "{") {
    const nl = t.indexOf("\n");
    const first = parse(nl < 0 ? t : t.slice(0, nl));
    const lines = nl >= 0 && isObject(first) && t.slice(nl).trim() !== "";
    const doc = first === undefined ? parse(t) : first;
    if (doc === undefined) return { kind: "unknown" };
    if (isObject(doc)) {
      if (doc.exchangeprint_state !== undefined) return { kind: "state" };
      if (doc.exchangeprint !== undefined && Array.isArray(doc.anomalies)) return { kind: "report", json: doc };
    }
    return { kind: "events", format: lines ? "ndjson" : "json" };
  }
  const head = csvCells(t.split(/\r?\n/, 1)[0]).map((c) => c.trim().toLowerCase());
  const events = head.length > 1 && head.some((c) => ["recipient", "recipientaddress", "recipient_address", "_raw"].includes(c));
  return events ? { kind: "events", format: "csv" } : { kind: "unknown" };
}

/** Cuts a text of events into self-contained chunks (NDJSON by line, CSV by record with its header). */
export function chunkText(text, format, chunkChars = CHUNK_CHARS) {
  if (text.length <= chunkChars || format === "json") return [text];
  if (format === "ndjson") {
    const out = [];
    for (let a = 0; a < text.length;) {
      const nl = text.indexOf("\n", a + chunkChars);
      const b = nl < 0 ? text.length : nl + 1;
      out.push(text.slice(a, b));
      a = b;
    }
    return out;
  }
  const records = new CsvRecords(), out = [];
  let header = null, part = [], size = 0;
  const flush = () => { if (part.length) out.push([header, ...part, ""].join("\n")); part = []; size = 0; };
  const add = (r) => {
    if (header === null) { header = r; return; }
    part.push(r);
    size += r.length + 1;
    if (size >= chunkChars) flush();
  };
  for (let a = 0; a < text.length; a += chunkChars) records.push(text.slice(a, a + chunkChars)).forEach(add);
  records.end().forEach(add);
  flush();
  return out;
}

/** What the page should do with a dropped file: {name, kind, json?} (kind as in classify). */
export async function inspectFile(name, data) {
  const { kind, json } = classify(await readText(data));
  return { name, kind, ...(json ? { json } : {}) };
}

/** Event files → {chunks, ingest: {source, files}}. Any other file is an error that names it. */
export async function filesToChunks(files, { signal, onProgress = () => {} } = {}) {
  if (!files.length) throw new Error("Choose at least one file");
  const chunks = [];
  for (const [k, f] of files.entries()) {
    onProgress({ stage: "read", done: k, total: files.length, detail: f.name });
    if (signal?.aborted) throw Object.assign(new Error("cancelled"), { name: "AbortError" });
    let text;
    try { text = await readText(f.data); } catch (e) { throw new Error(`${f.name}: ${e.message}`, { cause: e }); }
    const { kind, format } = classify(text);
    if (kind !== "events") {
      const what = { state: "a saved baseline; import it as a baseline", report: "a report; open it as a report" }[kind];
      throw new Error(`${f.name} is ${what || "not a message trace export this app can read (CSV, NDJSON or JSON)"}`);
    }
    for (const c of chunkText(text, format)) chunks.push(c);
  }
  return { chunks, ingest: { source: "files", files: files.map((f) => f.name) } };
}
