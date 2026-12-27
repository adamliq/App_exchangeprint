// What a dropped file is, from its name and first characters.
const REPORT = /^\s*\{(?:\s*"(?:allowlist|anomalies)"\s*:|[\s\S]{0,4000}?"exchangeprint"\s*:)/;
// a field of a message trace: such a file is events, whatever its name ("message trace report.json")
const TRACE = /"(?:message_?trace_?id|recipient_?address)\\?"\s*:/i;

/** "report" | "state" | "config" | "allowlist" | "events" | "unknown" */
export function classifyFile(name, head = "") {
  const n = String(name).toLowerCase();
  if (/^state.*\.json(\.gz)?$/.test(n) || head.includes('"exchangeprint_state"')) return "state";
  if (!REPORT.test(head) && TRACE.test(head)) return "events";
  if (/(allow|white)[-_. ]?list/.test(n) && /\.(csv|txt|json)$/.test(n)) return "allowlist";
  if (/config.*\.json$/.test(n)) return "config";
  if (REPORT.test(head) || /report.*\.json(\.gz)?$/.test(n)) return "report";
  if (/\.(json|jsonl|ndjson|csv|log|txt)(\.gz)?$/.test(n)) return "events";
  return "unknown";
}
/** The first characters of a file, gunzipped when needed (enough to tell a report from events). */
export async function headOf(file, n = 4096) {
  const raw = new Uint8Array(await file.slice(0, 65536).arrayBuffer());
  if (raw[0] !== 0x1f || raw[1] !== 0x8b) return new TextDecoder().decode(raw.subarray(0, n));
  const reader = new Blob([raw]).stream().pipeThrough(new DecompressionStream("gzip")).getReader();
  try { return new TextDecoder().decode((await reader.read()).value?.subarray(0, n)); } catch { return ""; } finally { reader.cancel().catch(() => {}); }
}
