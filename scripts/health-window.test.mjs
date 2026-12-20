import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { execPath } from 'node:process';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { healthState, initializeHealthStore } from './health-state.mjs';
function store(t) {
  const dir = mkdtempSync(tmpdir() + '/window-');
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return initializeHealthStore(dir + '/state.db');
}
test('bootstrap is exclusive and a bare path or wrong generation cannot reopen', (t) => {
  const storeRef = store(t);
  assert.throws(() => initializeHealthStore(storeRef.path), { code: 'EEXIST' });
  for (const ref of [storeRef.path, { ...storeRef, generation: 'different' }])
    assert.equal(healthState(ref).enabled(), false);
  assert.equal(healthState(storeRef).enabled(), true);
});
for (const kind of ['challenge', 'scan'])
  test(`100 ${kind} admissions close both paths across reopens`, (t) => {
    const path = store(t);
    let time = Date.now();
    t.mock.method(Date, 'now', () => time);
    const open = () => healthState(path);
    const a = open(),
      b = open();
    for (let i = 0; i < 100; i++) {
      time += 61000;
      if (i === 50) a.reserve('peer', kind === 'challenge' ? 'scan' : 'challenge')();
      const release = (i % 2 ? a : b).reserve('peer', kind);
      assert.equal(typeof release, 'function', `admission ${i + 1}`);
      release();
    }
    time += 61000;
    assert.equal(open().reserve('peer', kind), false);
    assert.equal(a.reserve('peer', kind === 'challenge' ? 'scan' : 'challenge'), false);
  });
test('14 days from first admission is a permanent cutoff', (t) => {
  const path = store(t);
  let time = Date.now();
  t.mock.method(Date, 'now', () => time);
  const a = healthState(path);
  time += 60000;
  a.reserve('peer', 'challenge')();
  time += 14 * 86400000 - 1;
  healthState(path).reserve('peer', 'scan')();
  time++;
  assert.equal(a.reserve('peer', 'scan'), false);
  time += 86400000;
  assert.equal(healthState(path).reserve('peer', 'challenge'), false);
});
test('idle store erases proof and client rows at independent deadlines even after stop', (t) => {
  const path = store(t);
  const now = 1700000000000;
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now });
  const a = healthState(path);
  const db = new DatabaseSync(path.path);
  t.after(() => db.close());
  a.reserve('peer', 'challenge')();
  assert.ok(
    a.save('peer', 'example.com', { challengeHex: 'example', expiresAtUnix: now / 1000 + 5 }),
  );
  a.stop();
  const counts = () =>
    ['proof', 'budget'].map((table) => db.prepare(`SELECT count(*) n FROM ${table}`).get().n);
  t.mock.timers.tick(4999);
  assert.deepEqual(counts(), [1, 1]);
  t.mock.timers.tick(1);
  assert.deepEqual(counts(), [0, 1]);
  t.mock.timers.tick(55000);
  assert.deepEqual(counts(), [0, 0]);
  assert.equal(a.enabled(), false);
});
test('idle expiry retries after an exclusive lock blocks generation validation', (t) => {
  const path = store(t);
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: 1700000000000 });
  healthState(path).reserve('peer', 'scan')();
  const db = new DatabaseSync(path.path);
  t.after(() => db.close());
  db.exec('BEGIN EXCLUSIVE');
  t.mock.timers.tick(60000);
  db.exec('COMMIT');
  const count = () => db.prepare('SELECT count(*) n FROM budget').get().n;
  assert.equal(count(), 1);
  t.mock.timers.tick(1000);
  assert.equal(count(), 0);
});
test('an idle worker opened empty expires rows after the writer exits', (t) => {
  const path = store(t);
  const now = 1700000000000;
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now });
  assert.ok(healthState(path).enabled());
  const writer = `
    import { healthState } from './health-state.mjs';
    Date.now = () => ${now};
    const state = healthState(JSON.parse(process.argv[1]));
    state.reserve('peer', 'challenge')();
    state.save('peer', 'example.com', { challengeHex: 'example', expiresAtUnix: ${now / 1000 + 5} });
  `;
  execFileSync(execPath, ['--input-type=module', '-e', writer, JSON.stringify(path)], {
    cwd: import.meta.dirname,
    timeout: 3000,
  });
  const db = new DatabaseSync(path.path);
  t.after(() => db.close());
  const counts = () =>
    ['proof', 'budget'].map((table) => db.prepare(`SELECT count(*) n FROM ${table}`).get().n);
  assert.deepEqual(counts(), [1, 1]);
  t.mock.timers.tick(5000);
  assert.deepEqual(counts(), [0, 1]);
  t.mock.timers.tick(55000);
  assert.deepEqual(counts(), [0, 0]);
});
test('opening a store after downtime purges overdue rows before first request', (t) => {
  const path = store(t);
  let now = Date.now();
  t.mock.method(Date, 'now', () => now);
  const a = healthState(path);
  a.reserve('peer', 'scan')();
  now += 61000;
  healthState(path);
  const db = new DatabaseSync(path.path);
  t.after(() => db.close());
  assert.equal(db.prepare('SELECT count(*) n FROM budget').get().n, 0);
});
test('missing counters cannot replenish a used store on restart', (t) => {
  const path = store(t);
  healthState(path).reserve('peer', 'challenge')();
  const db = new DatabaseSync(path.path);
  db.exec('DELETE FROM cohort');
  db.close();
  assert.equal(healthState(path).reserve('peer', 'scan'), false);
});
