// Where the baseline and the configuration are kept between visits: one IndexedDB store, a key
// prefix per Splunk user. Falls back to memory (private window, policy). Browser storage is shared
// by everyone who uses the same browser profile: it is a convenience, not an access boundary.

const DB = "exchangeprint", STORE = "kv";

const done = (req) => new Promise((resolve, reject) => {
  req.onsuccess = () => resolve(req.result);
  req.onerror = () => reject(req.error);
});

class IdbStore {
  constructor(db, prefix) { this.kind = "indexeddb"; this.db = db; this.prefix = prefix; }

  /** Runs one request in its own transaction and waits until the transaction is committed. */
  async tx(mode, fn) {
    const t = this.db.transaction(STORE, mode);
    const committed = new Promise((resolve, reject) => {
      t.oncomplete = resolve;
      t.onabort = t.onerror = () => reject(t.error || new Error("browser storage failed"));
    });
    const [value] = await Promise.all([done(fn(t.objectStore(STORE))), committed]);
    return value;
  }

  get(key) { return this.tx("readonly", (s) => s.get(this.prefix + key)); }
  set(key, value) { return this.tx("readwrite", (s) => s.put(value, this.prefix + key)); }
  remove(key) { return this.tx("readwrite", (s) => s.delete(this.prefix + key)); }
}

export class MemoryStore {
  constructor() { this.kind = "memory"; this.map = new Map(); }
  async get(key) { return this.map.get(key); }
  async set(key, value) { this.map.set(key, value); }
  async remove(key) { this.map.delete(key); }
}

export async function openStore(user, storage = "auto") {
  if (storage === "memory" || typeof indexedDB === "undefined") return new MemoryStore();
  try {
    const req = indexedDB.open(DB, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    return new IdbStore(await done(req), `${user}/`);
  } catch {
    return new MemoryStore();
  }
}
