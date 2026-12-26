// Message trace rows from Splunk: count the window (census), refuse one that is too large, cut it
// into slices, fetch each slice and check that it arrived whole.
//
// Slices cut the window by _time without gaps or overlap; the first and last reach an hour
// further, because _time can differ from Received. A row outside the window by Received is
// dropped. Every search ends in a sentinel row: a slice without it is incomplete and is fetched
// again, and after three tries the whole request fails. A partial result is never passed on.
import { SplunkError, chunksOf, isTransient, sleep } from "./rest.js";
import { CENSUS_SEARCH, ROWS_SEARCH, SENTINEL, CsvRecords, csvCells, epochOf, parseCensus } from "./spl.js";

export const DEFAULTS = Object.freeze({ cap: 1_000_000, dayRows: 200_000, pad: 3600, concurrency: 2, tries: 3, backoffMs: 1000,
  minSplit: 600, chunkChars: 4 << 20 });
const HOUR = 3600, DAY = 86400;

/** The window holds more events than the row cap; detail is the plan with the choices. */
export class RowCapError extends Error {
  constructor(plan) {
    super(`This window holds ${plan.events} events, more than the limit of ${plan.cap}. Choose a shorter window or raise the limit.`);
    this.name = "RowCapError";
    this.detail = plan;
  }
}

/**
 * census: [[hour, events]] → {window, events, cap, over, hours, slices, choices}. Slices are whole
 * UTC days, or hours on a day with more than `dayRows` events. When the window is over the cap,
 * choices = {newest: {earliest, latest, events} | null, cap}: the newest whole hours that fit, and
 * the cap that would allow all of it.
 */
export function planSlices(census, { earliest, latest, cap = DEFAULTS.cap, dayRows = DEFAULTS.dayRows, pad = DEFAULTS.pad }) {
  if (!(latest > earliest)) throw new Error("The window is empty: its end must be after its start");
  const hours = census.filter(([t]) => t + HOUR > earliest && t < latest);
  const events = hours.reduce((n, [, c]) => n + c, 0);
  const perDay = new Map();
  for (const [t, c] of hours) perDay.set(Math.floor(t / DAY), (perDay.get(Math.floor(t / DAY)) || 0) + c);

  const slices = [];
  for (let a = earliest; a < latest;) {
    const span = (perDay.get(Math.floor(a / DAY)) || 0) > dayRows ? HOUR : DAY;
    const b = Math.min(latest, (Math.floor(a / span) + 1) * span);
    slices.push({ earliest: a, latest: b });
    a = b;
  }
  slices[0].earliest -= pad;
  slices.at(-1).latest += pad;

  const over = events > cap;
  let choices = null;
  if (over) {
    let n = 0, from = latest;
    for (const [t, c] of hours.toReversed()) { if (n + c > cap) break; n += c; from = Math.max(t, earliest); }
    choices = { newest: n ? { earliest: from, latest, events: n } : null, cap: Math.ceil(events / 100_000) * 100_000 };
  }
  return { window: [earliest, latest], pad, events, cap, over, hours, slices, choices };
}

/** Reads one slice's CSV: keeps the rows of the window as self-contained CSV chunks. */
export class SliceReader {
  constructor([from, to], chunkChars = DEFAULTS.chunkChars) {
    Object.assign(this, { from, to, chunkChars, records: new CsvRecords(), header: null, chunks: [], part: [], size: 0,
      rows: 0, outside: 0, complete: false });
  }

  push(text) { for (const r of this.records.push(text)) this.record(r); }

  end() {
    for (const r of this.records.end()) this.record(r);
    this.flush();
    return this;
  }

  record(r) {
    if (this.header === null) {
      const cols = csvCells(r);
      this.received = cols.indexOf("received");
      this.time = cols.indexOf("time");
      if (this.received < 0 || this.time < 0) throw new Error("The search did not return the expected columns: check the macro exchangeprint_rows");
      this.header = r;
      return;
    }
    if (this.complete || r === this.header) return;
    const cells = csvCells(r, Math.max(this.received, this.time) + 1);
    if (cells[this.received] === SENTINEL) { this.complete = true; return; }
    let t = epochOf(cells[this.received]);
    if (Number.isNaN(t)) t = epochOf(cells[this.time]);
    if (t < this.from || t >= this.to) { this.outside++; return; }     // no readable time at all: the engine counts it
    this.rows++;
    this.part.push(r);
    this.size += r.length + 1;
    if (this.size >= this.chunkChars) this.flush();
  }

  flush() {
    if (this.part.length) this.chunks.push([this.header, ...this.part, ""].join("\n"));
    this.part = []; this.size = 0;
  }
}

export class SplunkSource {
  /** opts: DEFAULTS, and warn(message) for things the user should know */
  constructor(client, { warn = () => {}, ...opts } = {}) {
    this.client = client;
    this.warn = warn;
    this.opts = { ...DEFAULTS, ...opts };
    this.mode = "export";
    this.retries = 0;
  }

  /** {earliest, latest: epoch seconds or Splunk time modifiers, cap?} → the plan of planSlices */
  async plan({ earliest, latest, cap }, { signal } = {}) {
    const given = [earliest, latest];
    const words = given.filter((t) => typeof t !== "number");
    if (words.some((t) => !t)) throw new Error("Choose a start and an end for the window");
    const parsed = words.length ? await this.client.parseTimes(words, { signal }) : [];
    const [a, b] = given.map((t) => (typeof t === "number" ? t : parsed.shift()));
    const reader = { text: "", push(t) { this.text += t; } };
    await this.stream(CENSUS_SEARCH, { earliest: a, latest: b }, reader, signal);
    return planSlices(parseCensus(reader.text), { ...this.opts, earliest: a, latest: b, cap: cap ?? this.opts.cap });
  }

  /** One search's CSV into `reader`, by export or, once export has failed here, by a job. */
  async stream(search, range, reader, signal, onProgress) {
    let body = null;
    if (this.mode === "export") {
      try {
        body = await this.client.exportCsv(search, { ...range, signal });
      } catch (e) {
        if (!this.useJobs(e)) throw e;
      }
    }
    body ??= this.client.jobCsv(search, { ...range, signal, onProgress });
    const decoder = new TextDecoder();
    for await (const bytes of chunksOf(body)) {
      signal?.throwIfAborted();
      reader.push(decoder.decode(bytes, { stream: true }));
    }
    reader.push(decoder.decode());
  }

  /** Export is blocked here (a proxy, a policy): use search jobs from now on. */
  useJobs(e) {
    const blocked = e instanceof TypeError || (e instanceof SplunkError && [400, 403, 404, 405, 501, 502, 503, 504].includes(e.status));
    if (this.mode !== "export" || !blocked) return false;
    this.mode = "job";
    this.warn(`Export is not usable here (${String(e.message).slice(0, 80)}); using search jobs, which is slower`);
    return true;
  }

  /** A slice → [SliceReader]; a search that Splunk ended early is cut in half (two readers or more). */
  async slice(s, window, signal, onJob) {
    const { tries, backoffMs, minSplit, chunkChars } = this.opts;
    let last;
    for (let attempt = 0; attempt < tries; attempt++) {
      if (attempt) { this.retries++; await sleep(backoffMs * 2 ** (attempt - 1), signal); }
      const reader = new SliceReader(window, chunkChars);
      try {
        await this.stream(ROWS_SEARCH, s, reader, signal, onJob);
        reader.end();
        if (reader.complete) return [reader];
        last = new Error("the result ended early");
        // twice in a row: something closes long responses, and a job pages instead
        if (attempt && this.mode === "export") { this.mode = "job"; this.warn("Exports end early here; using search jobs, which is slower"); }
      } catch (e) {
        if (e?.name === "AbortError") throw e;
        if (e?.finalized && s.latest - s.earliest >= 2 * minSplit) {
          const mid = Math.floor((s.earliest + s.latest) / 2);
          return [...await this.slice({ ...s, latest: mid }, window, signal, onJob), ...await this.slice({ ...s, earliest: mid }, window, signal, onJob)];
        }
        if (!isTransient(e)) throw e;
        last = e;
      }
    }
    const at = new Date(s.earliest * 1000).toISOString().slice(0, 16) + "Z";
    throw new Error(`The part of the window from ${at} could not be fetched whole after ${tries} tries (${last.message}). Nothing was analysed.`, { cause: last });
  }

  /** The rows of a window: {chunks: [CSV text], ingest: {source, window, events, rows, outside, slices, retries, mode}} */
  async collect(range, { signal, onProgress = () => {} } = {}) {
    onProgress({ stage: "plan", done: 0, total: null });
    const plan = await this.plan(range, { signal });
    if (plan.over) throw new RowCapError(plan);
    if (!plan.events) throw new Error("No message trace events in this window. Check the window and the macros exchangeprint_index and exchangeprint_sourcetype.");

    const results = new Array(plan.slices.length);
    const total = plan.slices.length;
    let next = 0, done = 0, rows = 0;
    const stop = new AbortController();             // one failed slice stops the others
    const both = signal ? AbortSignal.any([signal, stop.signal]) : stop.signal;
    const report = (detail) => onProgress({ stage: "fetch", done, total, rows, ...(detail ? { detail } : {}) });
    report();
    const worker = async () => {
      while (next < total) {
        const k = next++;
        results[k] = await this.slice(plan.slices[k], plan.window, both,
          (j) => report(`search job ${j.state || ""} ${Math.round(100 * (j.progress || 0))} %`));
        done++;
        rows += results[k].reduce((n, r) => n + r.rows, 0);
        report();
      }
    };
    try {
      await Promise.all(Array.from({ length: this.opts.concurrency }, worker));
    } catch (e) { stop.abort(); throw signal?.aborted ? Object.assign(new Error("cancelled"), { name: "AbortError" }) : e; }

    const readers = results.flat();
    const outside = readers.reduce((n, r) => n + r.outside, 0);
    // an hour of padding at both ends is expected to bring some rows of the neighbouring hours
    if (outside > rows) this.warn(`${outside} of ${outside + rows} events were received outside the window, although Splunk filed them in it (_time differs from Received)`);
    return { chunks: readers.flatMap((r) => r.chunks),
      ingest: { source: "splunk", window: plan.window, events: plan.events, rows, outside, slices: total, retries: this.retries, mode: this.mode } };
  }
}
