// Same-machine experiment only. Use a private scratch directory; never a network filesystem.
import { DatabaseSync } from 'node:sqlite';
export function healthState(path) {
  const db = new DatabaseSync(path);
  db.exec(`PRAGMA busy_timeout=100; PRAGMA secure_delete=ON;
 CREATE TABLE IF NOT EXISTS stopped(id INTEGER PRIMARY KEY);
 CREATE TABLE IF NOT EXISTS slots(id INTEGER PRIMARY KEY AUTOINCREMENT);
 CREATE TABLE IF NOT EXISTS budget(kind TEXT, client TEXT, at INTEGER);
 CREATE TABLE IF NOT EXISTS proof(id TEXT PRIMARY KEY,client TEXT,host TEXT,expires INTEGER,payload TEXT);`);
  function transaction(fn) {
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
  const enabled = () => !db.prepare('SELECT 1 FROM stopped').get();
  return {
    enabled,
    stop: () => db.exec('INSERT OR IGNORE INTO stopped VALUES(1)'),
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
        db.prepare('INSERT INTO budget VALUES(?,?,?)').run(kind, key, now);
        const id = db.prepare('INSERT INTO slots DEFAULT VALUES').run().lastInsertRowid;
        return () => db.prepare('DELETE FROM slots WHERE id=?').run(id);
      });
    },
    save(key, host, data) {
      return transaction(() => {
        db.prepare('DELETE FROM proof WHERE expires<=?').run(Date.now());
        return (
          db
            .prepare(
              'INSERT OR IGNORE INTO proof SELECT ?,?,?,?,? WHERE (SELECT count(*) FROM proof)<64',
            )
            .run(data.challengeHex, key, host, data.expiresAtUnix * 1000, JSON.stringify(data))
            .changes === 1
        );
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
