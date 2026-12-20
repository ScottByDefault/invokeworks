// Same-machine experiment only. Use a private scratch directory; never a network filesystem.
import { DatabaseSync } from 'node:sqlite';
import { openSync, closeSync, lstatSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { randomUUID } from 'node:crypto';
function identity(path) {
  const stat = lstatSync(path, { bigint: true });
  if (!stat.isFile() || stat.nlink !== 1n) throw Error('Not a private store');
  return `${stat.dev}:${stat.ino}:${stat.birthtimeNs}`;
}
function initialize(db, id) {
  db.exec(`BEGIN IMMEDIATE;
 CREATE TABLE generation(id TEXT PRIMARY KEY);
 CREATE TABLE cohort(id INTEGER PRIMARY KEY CHECK(id=1), challenges INTEGER NOT NULL, scans INTEGER NOT NULL, deadline INTEGER);

 CREATE TABLE stopped(id INTEGER PRIMARY KEY);
 CREATE TABLE slots(id INTEGER PRIMARY KEY AUTOINCREMENT);
 CREATE TABLE budget(kind TEXT, client TEXT, at INTEGER);
 CREATE TABLE proof(id TEXT PRIMARY KEY,client TEXT,host TEXT,expires INTEGER,payload TEXT);
 INSERT INTO cohort VALUES(1,0,0,NULL);`);
  db.prepare('INSERT INTO generation VALUES(?)').run(id);
  db.exec('COMMIT');
}
// Bootstrap exactly once. Keep this descriptor outside the DB across restarts.
export function initializeHealthStore(file) {
  const path = resolve(file);
  closeSync(openSync(path, 'wx', 0o600));
  const store = { path, fileId: identity(path), generation: randomUUID() };
  const db = new DatabaseSync(path);
  try {
    initialize(db, store.generation);
  } finally {
    db.close();
  }
  return store;
}
const unavailable = () => {
  throw Error('Store unavailable');
};
const closed = {
  enabled: () => false,
  reserve: unavailable,
  take: unavailable,
  save: unavailable,
  stop: unavailable,
};
export function healthState(store) {
  const memory = store === ':memory:';
  let db;
  function matchesStore() {
    if (memory) return true;
    return (
      identity(store.path) === store.fileId &&
      db.prepare('SELECT id FROM generation').get()?.id === store.generation
    );
  }
  function valid() {
    try {
      return matchesStore();
    } catch {
      return false;
    }
  }
  try {
    if (!memory && (!store?.generation || identity(store.path) !== store.fileId)) return closed;
    db = new DatabaseSync(memory ? ':memory:' : pathToFileURL(store.path).href + '?mode=rw');
    db.exec(`PRAGMA busy_timeout=100; PRAGMA secure_delete=ON;`);
    if (memory) initialize(db, randomUUID());
    if (!valid()) return unavailable();
  } catch {
    db?.close();
    return closed;
  }
  function transaction(fn, check = valid) {
    if (!check()) unavailable();
    db.exec('BEGIN IMMEDIATE');
    try {
      const result = fn();
      db.exec('COMMIT');
      return result;
    } catch (e) {
      db.exec('ROLLBACK');
      throw e;
    }
  }
  // A peer can write and exit even when this handle saw an empty store.
  // Use one unreferenced timer; idle reconciliation only reads.
  const reconcileMs = 1000;
  let timer;
  function arm(delay) {
    globalThis.clearTimeout(timer);
    timer = setTimeout(sweep, Math.max(1, Math.min(delay, memory ? 2147483647 : reconcileMs)));
    timer.unref();
  }
  function nextExpiry() {
    return db
      .prepare(
        `SELECT min(expiry) next FROM (
      SELECT min(expires) expiry FROM proof UNION ALL SELECT min(at)+60000 FROM budget
    )`,
      )
      .get().next;
  }
  function schedule(next = nextExpiry()) {
    if (next != null) arm(next - Date.now());
    else if (!memory) arm(reconcileMs);
  }
  function sweep() {
    try {
      if (!matchesStore()) return;
      const next = nextExpiry();
      if (next == null || next > Date.now()) return schedule(next);
      transaction(() => {
        const now = Date.now();
        db.prepare('DELETE FROM proof WHERE expires<=?').run(now);
        db.prepare('DELETE FROM budget WHERE at<=?').run(now - 60000);
        schedule();
      }, matchesStore);
    } catch (error) {
      // SQLite can block the generation read itself. Revalidate on the next attempt.
      const code = error.errcode & 0xff;
      if (code === 5 || code === 6) arm(reconcileMs); // SQLITE_BUSY or SQLITE_LOCKED
    }
  }
  sweep();
  const enabled = () => valid() && !db.prepare('SELECT 1 FROM stopped').get();
  return {
    enabled,
    stop: () => transaction(() => db.exec('INSERT OR IGNORE INTO stopped VALUES(1)')),
    reserve(key, kind) {
      return transaction(() => {
        if (!enabled()) throw Error('Stopped');
        const now = Date.now();
        db.prepare('DELETE FROM proof WHERE expires<=?').run(now);
        db.prepare('DELETE FROM budget WHERE at<=?').run(now - 60000);
        const { total, personal } = db
          .prepare(
            'SELECT count(*) AS total,count(*) FILTER (WHERE client=?) AS personal FROM budget WHERE kind=?',
          )
          .get(key, kind);
        if (
          db.prepare('SELECT count(*) AS n FROM slots').get().n >= 2 ||
          total >= 12 ||
          personal >= 3
        )
          return false;
        if (kind !== 'challenge' && kind !== 'scan') return false;
        const admitted = db
          .prepare(
            `UPDATE cohort SET challenges=challenges+?, scans=scans+?, deadline=coalesce(deadline,?)
          WHERE id=1 AND challenges<100 AND scans<100 AND (deadline IS NULL OR deadline>?)`,
          )
          .run(Number(kind === 'challenge'), Number(kind === 'scan'), now + 14 * 86400000, now);
        if (!admitted.changes) return false;
        db.prepare('INSERT INTO budget VALUES(?,?,?)').run(kind, key, now);
        schedule();
        const id = db.prepare('INSERT INTO slots DEFAULT VALUES').run().lastInsertRowid;
        return () => transaction(() => db.prepare('DELETE FROM slots WHERE id=?').run(id));
      });
    },
    save(key, host, data) {
      return transaction(() => {
        db.prepare('DELETE FROM proof WHERE expires<=?').run(Date.now());
        const saved =
          db
            .prepare(
              'INSERT OR IGNORE INTO proof SELECT ?,?,?,?,? WHERE (SELECT count(*) FROM proof)<64',
            )
            .run(data.challengeHex, key, host, data.expiresAtUnix * 1000, JSON.stringify(data))
            .changes === 1;
        if (saved) schedule();
        return saved;
      });
    },
    take(key, host, id) {
      return transaction(() => {
        const found = db
          .prepare('SELECT payload FROM proof WHERE id=? AND client=? AND host=? AND expires>?')
          .get(id, key, host, Date.now());
        if (!found?.payload) return;
        db.prepare('UPDATE proof SET payload=NULL, host=NULL, client=NULL WHERE id=?').run(id);
        return JSON.parse(found.payload);
      });
    },
  };
}
