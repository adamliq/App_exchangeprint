// Files the user drops or picks: message trace events (CSV, NDJSON, a JSON array, {"value": []} or
// {"result": {}} exports), a saved baseline (state.json.gz) or a report. Any of them may be gzipped.
import { CsvRecords, csvCells } from "./spl.js";
import { chunksOf } from "./rest.js";

const CHUNK_CHARS = 8 << 20;
export const MAX_CHARS = 500 * 2 ** 20;         // a browser string cannot be much longer

export const isGzip = (b) => b.length > 2 && b[0] === 0x1f && b[1] === 0x8b;

/** The unpacked file passes MAX_CHARS: never worth another try as several members. */
class TooLarge extends Error {
  constructor(limit) { super(`the file unpacks to more than ${Math.ceil(limit / 2 ** 20)} MB, the most this page can read; split it into several files`); this.name = "TooLarge"; }
}

/** `bytes` through a stream; more than `limit` bytes cancel the stream (a small file can unpack to
 * very much), so no more than the limit and one chunk is ever held. */
async function pipe(bytes, transform, limit = Infinity) {
  const parts = [];
  let n = 0;
  for await (const p of chunksOf(new Blob([bytes]).stream().pipeThrough(transform))) {
    n += p.length;
    if (n > limit) throw new TooLarge(limit);              // leaving the loop cancels the stream
    parts.push(p);
  }
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

export const gzip = (text) => pipe(new TextEncoder().encode(text), new CompressionStream("gzip"));

const concat = (a, b) => { const out = new Uint8Array(a.length + b.length); out.set(a); out.set(b, a.length); return out; };

/** Decompressed bytes, at most `limit`. A file of several gzip members back to back (`cat a.gz
 * b.gz`), which DecompressionStream refuses, is cut where a member that decompresses on its own ends. */
export async function gunzip(bytes, limit = MAX_CHARS) {
  try {
    return await pipe(bytes, new DecompressionStream("gzip"), limit);
  } catch (whole) {
    if (whole instanceof TooLarge) throw whole;
    for (let i = bytes.indexOf(0x1f, 18); i > 0; i = bytes.indexOf(0x1f, i + 1)) {
      if (bytes[i + 1] !== 0x8b || bytes[i + 2] !== 8) continue;
      let first;
      try { first = await pipe(bytes.subarray(0, i), new DecompressionStream("gzip"), limit); } catch (e) { if (e instanceof TooLarge) throw e; continue; }
      const rest = await gunzip(bytes.subarray(i), limit - first.length).catch((e) => { throw e instanceof TooLarge ? new TooLarge(limit) : e; });
      return concat(first, rest);
    }
    throw new Error(`the file is not a complete gzip file (${whole.message || "damaged data"})`);
  }
}

/** Text of a file's bytes: decompressed if gzipped, UTF-8 or UTF-16 by its byte order mark. */
export async function readText(data, limit = MAX_CHARS) {
  let b = data instanceof Uint8Array ? data : new Uint8Array(data);
  if (isGzip(b)) b = await gunzip(b, limit);
  if (b.length > limit) throw new Error(`the file is larger than ${Math.ceil(limit / 2 ** 20)} MB; split it into several files`);
  const enc = b[0] === 0xff && b[1] === 0xfe ? "utf-16le" : b[0] === 0xfe && b[1] === 0xff ? "utf-16be" : "utf-8";
  return new TextDecoder(enc).decode(b);
}

const parse = (text) => { try { return JSON.parse(text); } catch { return undefined; } };
const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

/** The lines of a text that are not blank, one at a time: [text, start] */
function* linesOf(text, from = 0) {
  for (let at = from; at < text.length;) {
    const nl = text.indexOf("\n", at), end = nl < 0 ? text.length : nl;
    const line = text.slice(at, end).trim();
    if (line) yield [line, at];
    at = end + 1;
  }
}
/** Is this text JSON lines whose first line is damaged? The engine's rule (parser.js lineRecords):
 * the first line does not simply go on, and the next one starts a record. One of the next lines
 * must also be a whole record, so that no broken document passes for events. */
function damagedLines(text) {
  const lines = linesOf(text), first = lines.next().value?.[0], next = [];
  for (const [l] of lines) { next.push(l); if (next.length === 20) break; }
  if (!next.length || next[0][0] !== "{" || /[[{,:]$/.test(first)) return false;
  return next.some((l) => isObject(parse(l)));
}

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
    // damaged input: the engine counts the bad records, and refuses an array that ends in the middle
    if (doc === undefined) return t[0] === "{" && damagedLines(t) ? { kind: "events", format: "ndjson" } : /^\[\s*\{/.test(t) ? { kind: "events", format: "json" } : { kind: "unknown" };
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

/** Cuts a text of events into self-contained chunks (NDJSON by line, CSV by record with its header).
 * The engine tells what a chunk is from its first line, so a chunk never starts with a damaged one. */
export function chunkText(text, format, chunkChars = CHUNK_CHARS) {
  if (text.length <= chunkChars || format === "json") return [text];
  if (format === "ndjson") {
    const out = [];
    for (let a = 0; a < text.length;) {
      const nl = text.indexOf("\n", a + chunkChars);
      let b = text.length;
      if (nl >= 0) for (const [l, at] of linesOf(text, nl + 1)) if (isObject(parse(l))) { b = at; break; }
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
export async function filesToChunks(files, { signal, onProgress = () => {}, limit = MAX_CHARS } = {}) {
  if (!files.length) throw new Error("Choose at least one file");
  const chunks = [];
  for (const [k, f] of files.entries()) {
    onProgress({ stage: "read", done: k, total: files.length, detail: f.name });
    if (signal?.aborted) throw Object.assign(new Error("cancelled"), { name: "AbortError" });
    let text;
    try { text = await readText(f.data, limit); } catch (e) { throw new Error(`${f.name}: ${e.message}`, { cause: e }); }
    const { kind, format } = classify(text);
    if (kind !== "events") {
      const what = { state: "a saved baseline; import it as a baseline", report: "a report; open it as a report" }[kind];
      throw new Error(`${f.name} is ${what || "not a message trace export this app can read (CSV, NDJSON or JSON)"}`);
    }
    for (const c of chunkText(text, format)) chunks.push(c);
  }
  return { chunks, ingest: { source: "files", files: files.map((f) => f.name) } };
}
