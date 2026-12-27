// The demo's data (docs/demo/data): files of a synthetic organisation, fetched from the page's own
// origin. The manifest names the baseline and live files, their sha-256 and the Python report's
// canonical digest, which the demo compares with the browser engine's:
//   {config, baseline: [name], live: [name], files: {name: {sha256}}, report: {file, canonical_sha256}}
import { filesToChunks, readText } from "./files.js";

export async function sha256Hex(bytes) {
  const d = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export class DemoSource {
  /** base: relative URL of the data directory */
  constructor({ base = "data/", fetchImpl = (...a) => fetch(...a) } = {}) {
    if (/^[a-z][a-z0-9+.-]*:/i.test(base) || base.startsWith("//")) throw new Error("the demo base must be a relative path");
    this.base = base.endsWith("/") ? base : base + "/";
    this.fetch = fetchImpl;
  }

  /** A file's bytes, checked against the manifest's sha-256 where it has one. */
  async bytes(name, signal) {
    if (!/^[A-Za-z0-9_-][A-Za-z0-9_.-]*$/.test(name)) throw new Error(`bad demo file name ${name}`);
    const res = await this.fetch(this.base + name, { credentials: "same-origin", signal });
    if (!res.ok) throw new Error(`demo file ${name}: HTTP ${res.status}`);
    const data = new Uint8Array(await res.arrayBuffer());
    const want = this.manifest?.files?.[name]?.sha256;
    if (want && await sha256Hex(data) !== want) throw new Error(`demo file ${name}: its sha-256 differs from the manifest`);
    return data;
  }

  async json(name, signal) { return JSON.parse(await readText(await this.bytes(name, signal))); }

  async load(signal) { return (this.manifest ??= await this.json("manifest.json", signal)); }

  async config(signal) { return this.json((await this.load(signal)).config, signal); }

  /** purpose "baseline" | "live" | "all" (both) → {chunks, ingest} as filesToChunks */
  async collect(purpose, { signal, onProgress } = {}) {
    const man = await this.load(signal), names = purpose === "all" ? [...man.baseline, ...man.live] : man[purpose];
    if (!names?.length) throw new Error(`the demo has no ${purpose} files`);
    const files = await Promise.all([names].flat().map(async (name) => ({ name, data: await this.bytes(name, signal) })));
    const r = await filesToChunks(files, { signal, onProgress });
    return { ...r, ingest: { ...r.ingest, source: "demo" } };
  }
}
