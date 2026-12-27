// The analyst's allow-list in the page: kept in the browser's IndexedDB per Splunk user (never in
// web storage, never sent anywhere), checked and merged by the engine's own rules.
import { openStore } from "../../worker/store.js";
import { canonical } from "../../engine/allowlist.js";

const KEY = "allowlist";

/** → {entries, store}: an unreadable list is an empty one. */
export async function loadAllowlist(user, storage = "auto") {
  const store = await openStore(user, storage);
  let entries = [];
  try { entries = canonical((await store.get(KEY)) || []); } catch { /* a list from another version */ }
  return { entries, store };
}
export async function saveAllowlist(store, entries) {
  if (entries.length) await store.set(KEY, entries); else await store.remove(KEY);
}
/** YYYY-MM-DD, n days from today: for the form only, never part of a result. */
export const dayPlus = (n, now = Date.now()) => new Date(now + n * 86400e3).toISOString().slice(0, 10);
