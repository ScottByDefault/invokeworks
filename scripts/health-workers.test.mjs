import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Worker, isMainThread, parentPort, workerData } from 'node:worker_threads';
import { once } from 'node:events';
import { renameSync, existsSync, copyFileSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import { initializeHealthStore } from './health-state.mjs';
import { preview } from './health-preview.mjs';
const origin = 'http://127.0.0.1:43817';
const issue = '/free/website-health/challenge',
  scan = '/free/website-health';
if (!isMainThread) {
  const app = preview(origin, undefined, workerData);
  parentPort.on(
    'message',
    async ({ path, proof = '', peer = '127.0.0.1', forward = '127.0.0.1' }) => {
      const res = await app.request(
        path,
        {
          method: 'POST',
          headers: {
            origin,
            'content-type': 'application/json',
            'x-iw-proof': proof,
            'x-forwarded-for': forward,
          },
          body: JSON.stringify({ hostname: 'example.com' }),
        },
        { incoming: { socket: { remoteAddress: peer } } },
      );
      parentPort.postMessage({ status: res.status, data: await res.json() });
    },
  );
  parentPort.postMessage('ready');
} else {
  test(
    'two stalled operations deny another worker until settlement',
    { timeout: 3000 },
    async (t) => {
      const { a, b, path } = await pair(t);
      const gate = Promise.withResolvers(),
        started = Promise.withResolvers();
      let count = 0;
      const app = preview(
        origin,
        async () => {
          if (++count === 2) started.resolve();
          await gate.promise;
          throw Error('offline');
        },
        path,
      );
      const send = () =>
        app.request(issue, {
          method: 'POST',
          headers: { origin, 'content-type': 'application/json' },
          body: JSON.stringify({ hostname: 'example.com' }),
        });
      const jobs = [send(), send()];
      await started.promise;
      try {
        assert.equal((await a(issue)).status, 429);
        assert.equal((await b(scan)).status, 429);
      } finally {
        gate.resolve();
        await Promise.all(jobs);
      }
      assert.equal((await b(issue)).status, 200);
    },
  );
  test(
    'operator stop interrupts pending proof transport and closes all workers',
    { timeout: 3000 },
    async (t) => {
      const { a, b, path } = await pair(t);
      const started = Promise.withResolvers(),
        gate = Promise.withResolvers();
      const app = preview(
        origin,
        async (req) => {
          started.resolve(req.signal);
          await gate.promise;
          throw Error('offline');
        },
        path,
      );
      const job = app.request(issue, {
        method: 'POST',
        headers: { origin, 'content-type': 'application/json' },
        body: JSON.stringify({ hostname: 'example.com' }),
      });
      const signal = await started.promise;
      try {
        preview(origin, undefined, path).stop?.();
        assert.equal((await a(issue)).status, 503);
        assert.equal((await b(scan)).status, 503);
        assert.equal((await job).status, 503);
        assert.ok(signal.aborted);
        const db = new DatabaseSync(path.path);
        try {
          assert.equal(db.prepare('SELECT count(*) n FROM slots').get().n, 1);
        } finally {
          db.close();
        }
      } finally {
        gate.resolve();
      }
    },
  );
  test('redemption retains only replay ID and expiry', async (t) => {
    const { a, b, path } = await pair(t);
    const proof = solve((await a(issue)).data);
    assert.equal((await b(scan, { proof })).status, 200);
    const db = new DatabaseSync(path.path);
    try {
      assert.equal(
        db
          .prepare(
            'SELECT count(*) n FROM proof WHERE payload IS NULL AND host IS NULL AND client IS NULL',
          )
          .get().n,
        1,
      );
      assert.equal((await a(scan, { proof })).status, 403);
    } finally {
      db.close();
    }
  });
  test('a new admission prunes expired proof data without another issuance', async (t) => {
    const { a, b, path } = await pair(t);
    assert.equal((await a(issue)).status, 200);
    const db = new DatabaseSync(path.path);
    try {
      db.exec('UPDATE proof SET expires=0');
      assert.equal((await b(scan)).status, 403);
      assert.equal(db.prepare('SELECT count(*) n FROM proof').get().n, 0);
    } finally {
      db.close();
    }
  });
  for (const scenario of ['missing', 'copied', 'different'])
    test(`workers close on ${scenario} store without resetting quota`, async (t) => {
      const { a, b, path } = await pair(t);
      const file = path.path;
      assert.equal((await a(issue)).status, 200);
      renameSync(file, file + '.old');
      if (scenario === 'copied') copyFileSync(file + '.old', file);
      if (scenario === 'different') initializeHealthStore(file);
      const reopened = preview(origin, undefined, path);
      for (const route of [issue, scan]) {
        assert.equal((await a(route)).status, 503);
        assert.equal((await b(route)).status, 503);
        assert.equal(
          (
            await reopened.request(route, {
              method: 'POST',
              headers: { origin, 'content-type': 'application/json' },
              body: JSON.stringify({ hostname: 'renew.example.com' }),
            })
          ).status,
          503,
        );
      }
      assert.equal(existsSync(file), scenario !== 'missing');
    });
  async function pair(t) {
    const dir = mkdtempSync(tmpdir() + '/iw-pair-'),
      path = initializeHealthStore(dir + '/health.db');
    const workers = [];
    t.after(async () => {
      await Promise.all(workers.map((w) => w.terminate()));
      rmSync(dir, { recursive: true, force: true });
    });
    async function start() {
      const worker = new Worker(new URL(import.meta.url), { workerData: path });
      workers.push(worker);
      await once(worker, 'message');
      return async (route, opts = {}) => {
        worker.postMessage({ path: route, ...opts });
        return (await once(worker, 'message'))[0];
      };
    }
    return { a: await start(), b: await start(), path };
  }
  function solve({ challengeHex, targetHex, projectPublicKey }) {
    let n = 1;
    while (
      createHash('sha256').update(`${projectPublicKey}:${challengeHex}:${n}`).digest('hex') >
      targetHex
    )
      n++;
    return `${challengeHex}:${n}`;
  }
  test('a challenge issued by one worker is redeemable on the other only once', async (t) => {
    const { a, b } = await pair(t);
    const proof = solve((await a(issue)).data);
    assert.equal((await b(scan, { proof })).status, 200);
    assert.equal((await a(scan, { proof })).status, 403);
  });
  test('simultaneous redemption admits exactly one worker', async (t) => {
    const { a, b } = await pair(t);
    const proof = solve((await a(issue)).data);
    assert.deepEqual(
      (await Promise.all([a(scan, { proof }), b(scan, { proof })])).map((r) => r.status).sort(),
      [200, 403],
    );
  });
  for (const route of [issue, scan])
    test('shared peer quota ignores forwarded headers: ' + route, async (t) => {
      const { a, b } = await pair(t);
      const results = [];
      for (const worker of [a, b, a, b])
        results.push((await worker(route, { forward: `192.0.2.${results.length}` })).status);
      const ok = route === issue ? 200 : 403;
      assert.deepEqual(results, [ok, ok, ok, 429]);
    });
  test('only the originating socket peer can redeem; missing peer fails closed', async (t) => {
    const { a, b } = await pair(t);
    const proof = solve((await a(issue)).data);
    assert.equal((await b(scan, { proof, peer: '127.0.0.2' })).status, 403);
    assert.equal((await b(scan, { proof })).status, 200);
    assert.equal((await a(issue, { peer: null })).status, 503);
  });
  test('only one worker wins the final challenge admission and further scans are denied', async (t) => {
    const { a, b, path } = await pair(t);
    const db = new DatabaseSync(path.path);
    try {
      db.exec('UPDATE cohort SET challenges=99');
      const results = await Promise.all([a(issue), b(issue)]);
      assert.deepEqual(results.map((r) => r.status).sort(), [200, 429]);
      assert.equal((await b(scan)).status, 429);
      assert.equal(db.prepare('SELECT count(*) n FROM proof').get().n, 1);
    } finally {
      db.close();
    }
  });
  for (const route of [issue, scan])
    test('shared global ceiling across different peers ' + route, async (t) => {
      const { a, b } = await pair(t);
      for (let i = 0; i < 13; i++) {
        const worker = i % 2 ? a : b;
        assert.equal(
          (await worker(route, { peer: `127.0.0.${i + 1}` })).status,
          i === 12 ? 429 : route === issue ? 200 : 403,
        );
      }
    });
  test('locked database denies both operations and recovers without losing the pending proof', async (t) => {
    const { a, b, path } = await pair(t);
    const proof = solve((await a(issue)).data);
    const db = new DatabaseSync(path.path);
    try {
      db.exec('BEGIN IMMEDIATE');
      for (const result of await Promise.all([a(issue), b(scan, { proof })]))
        assert.deepEqual(result, { status: 503, data: { error: 'disabled' } });
    } finally {
      db.close();
    }
    assert.equal((await b(scan, { proof })).status, 200);
  });
}
