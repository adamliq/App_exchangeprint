// Message trace rows from Splunk: count the window (census), refuse one that is too large, cut it
// into slices, fetch each slice and check that it arrived whole.
//
// Slices cut the window by _time without gaps or overlap; the first and last reach an hour
// further, because _time can differ from Received. Where the rows show a larger difference, the ends
// are read that much further, up to a day. A row outside the window by Received is dropped.
//
// Every search ends in a sentinel row. A slice without it, with fewer events than the census counted
// for it, or whose job says that events are missing is fetched again, and after three tries the
// whole request fails: a result that is known to be partial is never passed on.
//
// With a `target` (the CIDRs of a targeted run, DESIGN.md 16.7) Splunk returns only the rows of those
// source addresses. The census still counts all events, so it sets the slices, but neither the row cap
// nor the number of rows that must arrive.
import { SplunkError, chunksOf, isTransient, sleep } from "./rest.js";
import { CENSUS_SEARCH, ROWS_SEARCH, SENTINEL, CsvRecords, csvCells, epochOf, parseCensus, targetSearch, targetTerms } from "./spl.js";

export const DEFAULTS = Object.freeze({ cap: 1_000_000, dayRows: 200_000, pad: 3600, concurrency: 2, tries: 3, backoffMs: 1000,
  minSplit: 600, chunkChars: 4 << 20, maxPad: 86400,
  targetDays: 7, targetEvents: 2_000_000 });       // what one slice of a targeted run may read through
const HOUR = 3600, DAY = 86400;
const CUT = new Error("the result ended early");
const WRONG_DATE = 400 * DAY;              // further off is a wrong date, which the engine drops (bad_time)

/** The window holds more events than the row cap; detail is the plan with the choices. For a targeted run,
 * which cannot count beforehand: more rows arrived than the cap allows. */
export class RowCapError extends Error {
  constructor(plan) {
    super(plan.target ? `More than ${plan.cap} rows came from this source address in the window, the limit. Choose a shorter window or raise the limit.` :
      `This window holds ${plan.events} events, more than the limit of ${plan.cap}. Choose a shorter window or raise the limit.`);
    this.name = "RowCapError";
    this.detail = plan;
  }
}

/** [from, to) cut at UTC days, or at hours on a day that is busy(day number) */
function cut(from, to, busy) {
  const out = [];
  for (let a = from; a < to;) {
    const span = busy(Math.floor(a / DAY)) ? HOUR : DAY;
    const b = Math.min(to, (Math.floor(a / span) + 1) * span);
    out.push({ earliest: a, latest: b });
    a = b;
  }
  return out;
}
const hoursText = (secs) => `${(secs / HOUR).toFixed(1)} h`;

/**
 * census: [[hour, events]] → {window, events, cap, over, hours, slices, choices}. Slices are whole
 * UTC days, or hours on a day with more than `dayRows` events; `counted` is a slice's range without
 * padding and its events. When the window is over the cap, choices = {newest: {earliest, latest,
 * events} | null, cap}: the newest whole hours that fit, and the cap that would allow all of it.
 */
export function planSlices(census, { earliest, latest, cap = DEFAULTS.cap, dayRows = DEFAULTS.dayRows, pad = DEFAULTS.pad }) {
  if (!(latest > earliest)) throw new Error("The window is empty: its end must be after its start");
  const hours = census.filter(([t]) => t + HOUR > earliest && t < latest);
  const events = hours.reduce((n, [, c]) => n + c, 0);
  const perDay = new Map();
  for (const [t, c] of hours) perDay.set(Math.floor(t / DAY), (perDay.get(Math.floor(t / DAY)) || 0) + c);

  const busy = (day) => (perDay.get(day) || 0) > dayRows;
  // An hour counts for the slice that holds all of it. Where the user's time zone is not on the full
  // hour, the hours of Splunk's count can lie across a cut: those are not checked.
  const counted = ({ earliest: a, latest: b }) => hours.reduce((n, [t, c]) => n + (Math.max(t, earliest) >= a && Math.min(t + HOUR, latest) <= b ? c : 0), 0);
  const slices = cut(earliest, latest, busy).map((s) => ({ ...s, counted: { from: s.earliest, to: s.latest, events: counted(s) } }));
  slices[0].earliest -= pad;
  slices.at(-1).latest += pad;

  const over = events > cap;
  let choices = null;
  if (over) {
    let n = 0, from = latest;
    for (const [t, c] of hours.toReversed()) { if (n + c > cap) break; n += c; from = Math.max(t, earliest); }
    choices = { newest: n ? { earliest: from, latest, events: n } : null, cap: Math.ceil(events / 100_000) * 100_000 };
  }
  return { window: [earliest, latest], pad, events, cap, over, hours, slices, choices, busiest: Math.max(0, ...perDay.values()) };
}

/**
 * The plan of a targeted run: as planSlices, with {target, prefilter}. `events` is all mail that is read
 * through, so it is never `over`; no slice has a `counted`. With `prefilter` (the index finds the address)
 * a slice joins whole days; else it is as for a full run. The ends reach a whole day further, because
 * the few rows of one address do not show how far _time is from Received.
 */
export function planTarget(census, target, opts) {
  const o = { ...DEFAULTS, ...opts }, prefilter = targetTerms(target) !== "";
  const plan = planSlices(census, { ...o, pad: o.maxPad, dayRows: prefilter ? Infinity : o.dayRows });
  let slices = plan.slices.map(({ earliest, latest, counted }) => ({ earliest, latest, events: counted.events }));
  if (prefilter) {
    const days = slices;
    slices = [];
    for (const d of days) {
      const last = slices.at(-1);
      if (!last || last.days >= o.targetDays || last.events + d.events > o.targetEvents) slices.push({ ...d, days: 1 });
      else Object.assign(last, { latest: d.latest, events: last.events + d.events, days: last.days + 1 });
    }
  }
  return { ...plan, over: false, choices: null, target, prefilter, slices: slices.map(({ earliest, latest }) => ({ earliest, latest })) };
}

/** Reads one slice's CSV: keeps the rows of the window as self-contained CSV chunks. */
export class SliceReader {
  /** counted {from, to}: the _time range whose events the census counted (`counted` counts them here) */
  constructor([from, to], chunkChars = DEFAULTS.chunkChars, counted = null) {
    Object.assign(this, { from, to, chunkChars, range: counted, counted: 0, records: new CsvRecords(), header: null, chunks: [], part: [], size: 0,
      rows: 0, outside: 0, skew: 0, complete: false });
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
      if (this.received < 0 || this.time < 0) throw new Error("The search did not return the expected columns: check the macro exchangeprint_rows or exchangeprint_columns");
      this.header = r;
      return;
    }
    if (this.complete || r === this.header) return;
    const cells = csvCells(r, Math.max(this.received, this.time) + 1);
    if (cells[this.received] === SENTINEL) { this.complete = true; return; }
    const time = epochOf(cells[this.time]);
    let t = epochOf(cells[this.received]);
    if (Number.isNaN(t)) t = time;
    else if (Math.abs(time - t) < WRONG_DATE) this.skew = Math.max(this.skew, Math.abs(time - t));
    if (this.range && !(time < this.range.from || time >= this.range.to)) this.counted++;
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
    const said = new Set();                       // each slice's job may say the same
    this.warn = (m) => { if (!said.has(m)) { said.add(m); warn(m); } };
    this.opts = { ...DEFAULTS, ...opts };
    this.mode = "export";
    this.retries = 0;
  }

  /** {earliest, latest: epoch seconds or Splunk time modifiers, cap?, target?: [CIDR]} → the plan of
   * planSlices or planTarget */
  async plan({ earliest, latest, cap, target = null }, { signal } = {}) {
    const given = [earliest, latest];
    const words = given.filter((t) => typeof t !== "number");
    if (words.some((t) => !t)) throw new Error("Choose a start and an end for the window");
    const parsed = words.length ? await this.client.parseTimes(words, { signal }) : [];
    const [a, b] = given.map((t) => (typeof t === "number" ? t : parsed.shift()));
    const census = await this.whole(async () => {
      const reader = { text: "", push(t) { this.text += t; } };
      await this.stream(CENSUS_SEARCH, { earliest: a, latest: b }, reader, signal);
      return parseCensus(reader.text) ?? CUT;
    }, "The count of the events in this window", signal);
    const opts = { ...this.opts, earliest: a, latest: b, cap: cap ?? this.opts.cap };
    return target ? planTarget(census, target, opts) : planSlices(census, opts);
  }

  /** The result of `fetch`, tried again while it is an Error (what is missing) or throws a fault that may pass. */
  async whole(fetch, what, signal) {
    const { tries, backoffMs } = this.opts;
    let last;
    for (let attempt = 0; attempt < tries; attempt++) {
      if (attempt) { this.retries++; await sleep(backoffMs * 2 ** (attempt - 1), signal); }
      try {
        last = await fetch();
        if (!(last instanceof Error)) return last;
        // twice in a row: something closes long responses, and a job pages instead and says more
        if (attempt && this.mode === "export") { this.mode = "job"; this.warn("Exports do not arrive whole here; using search jobs, which is slower"); }
      } catch (e) {
        if (e?.name === "AbortError" || !isTransient(e)) throw e;
        last = e;
      }
    }
    throw new Error(`${what} could not be fetched whole after ${tries} tries (${last.message}). Nothing was analysed.`, { cause: last });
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
    body ??= this.client.jobCsv(search, { ...range, signal, onProgress, onWarning: this.warn });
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
  async slice(s, window, signal, onJob, search = ROWS_SEARCH) {
    const { minSplit, chunkChars } = this.opts;
    const at = `${new Date(s.earliest * 1000).toISOString().slice(0, 16)}Z`;
    return this.whole(async () => {
      const reader = new SliceReader(window, chunkChars, s.counted);
      let readers = [reader];
      try {
        await this.stream(search, s, reader, signal, onJob);
        reader.end();
        if (!reader.complete) return CUT;
      } catch (e) {
        if (!e?.finalized || s.latest - s.earliest < 2 * minSplit) throw e;
        const mid = Math.floor((s.earliest + s.latest) / 2);
        const half = (range) => this.slice({ ...s, ...range, ...(s.counted ? { counted: { ...s.counted, events: 0 } } : {}) }, window, signal, onJob, search);
        readers = [...await half({ latest: mid }), ...await half({ earliest: mid })];
      }
      const got = readers.reduce((n, r) => n + r.counted, 0), want = s.counted?.events ?? 0;
      return got < want ? new Error(`only ${got} of the ${want} events that Splunk counted arrived`) : readers;
    }, `The part of the window from ${at}`, signal);
  }

  /** The rows of a window: {chunks: [CSV text], ingest: {source, window, events, rows, outside, slices, retries, mode}}.
   * With range.target the ingest also has {target, prefilter}, and `events` are those of all mail in the window. */
  async collect(range, { signal, onProgress = () => {} } = {}) {
    onProgress({ stage: "plan", done: 0, total: null });
    const plan = await this.plan(range, { signal });
    if (plan.over) throw new RowCapError(plan);
    if (!plan.events) throw new Error("No message trace events in this window. Check the window and the macros exchangeprint_index and exchangeprint_sourcetype.");

    let next = 0, done = 0, rows = 0;
    const slices = [...plan.slices], results = [];
    const search = plan.target ? targetSearch(plan.target) : ROWS_SEARCH;
    const stop = new AbortController();             // one failed slice stops the others
    const both = signal ? AbortSignal.any([signal, stop.signal]) : stop.signal;
    const report = (detail) => onProgress({ stage: "fetch", done, total: slices.length, rows, ...(detail ? { detail } : {}) });
    const worker = async () => {
      while (next < slices.length) {
        const k = next++;
        results[k] = await this.slice(slices[k], plan.window, both,
          (j) => report(`search job ${j.state || ""} ${Math.round(100 * (j.progress || 0))} %`), search);
        done++;
        rows += results[k].reduce((n, r) => n + r.rows, 0);
        if (plan.target && rows > plan.cap) throw new RowCapError({ ...plan, over: true, rows, choices: { newest: null, cap: 2 * plan.cap } });
        report();
      }
    };
    const fetchAll = async () => {
      report();
      try {
        await Promise.all(Array.from({ length: this.opts.concurrency }, worker));
      } catch (e) { stop.abort(); throw signal?.aborted ? Object.assign(new Error("cancelled"), { name: "AbortError" }) : e; }
    };
    const skew = () => results.flat().reduce((m, r) => Math.max(m, r.skew), 0);
    await fetchAll();
    let { pad } = plan;
    if (skew() > pad) {
      // _time is further from Received than the padding (another time zone, or the time of collection)
      const wide = Math.min(this.opts.maxPad, Math.ceil(skew() / HOUR) * HOUR), [from, to] = plan.window;
      const busy = () => plan.busiest > this.opts.dayRows;          // nothing was counted out there
      slices.push(...cut(from - wide, from - pad, busy), ...cut(to + pad, to + wide, busy));
      pad = wide;
      await fetchAll();
    }
    if (skew() > pad) {
      this.warn(`Splunk filed some of these events up to ${hoursText(skew())} from the time they were received (_time differs from Received). The search goes ${hoursText(pad)} beyond each end of the window, so mail near its ends may be missing: check the time zone settings of the input`);
    }

    const readers = results.flat();
    return { chunks: readers.flatMap((r) => r.chunks),
      ingest: { source: "splunk", window: plan.window, events: plan.events, rows, outside: readers.reduce((n, r) => n + r.outside, 0),
        slices: slices.length, retries: this.retries, mode: this.mode,
        ...(plan.target ? { target: plan.target, prefilter: plan.prefilter } : {}) } };
  }
}
