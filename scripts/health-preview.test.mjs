import { test } from 'node:test';
import assert from 'node:assert/strict';
import { preview } from './health-preview.mjs';
const origin = 'http://127.0.0.1:43817';
import { createHash } from 'node:crypto';
const post = async (app, hostname, source = origin) => {
  const challenge = await app.request('/free/website-health/challenge', {
    method: 'POST',
    headers: { origin: source, 'content-type': 'application/json' },
    body: JSON.stringify({ hostname }),
  });
  if (!challenge.ok) return challenge;
  const { challengeHex, targetHex, projectPublicKey } = await challenge.json();
  let nonce = 1;
  while (
    createHash('sha256').update(`${projectPublicKey}:${challengeHex}:${nonce}`).digest('hex') >
    targetHex
  )
    nonce++;
  return app.request('/free/website-health', {
    method: 'POST',
    headers: {
      'x-iw-proof': `${challengeHex}:${nonce}`,
      origin: source,
      'content-type': 'application/json',
    },
    body: JSON.stringify({ hostname }),
  });
};
test('local preview serves a simulated renewal through the free handler', async () => {
  const app = preview(origin);
  const result = await post(app, 'RENEW.example.com');
  assert.equal(result.status, 200);
  const report = await result.json();
  assert.equal(report.hostname, 'renew.example.com');
  assert.equal(report.complete, true);
  assert.match(report.nextStep, /Renew/);
});
test('only allows same-origin fixture runs, never MCP or arbitrary domains', async () => {
  const app = preview(origin);
  assert.equal((await post(app, 'example.com', 'https://other.example')).status, 403);
  assert.equal((await app.request('/mcp')).status, 404);
  assert.equal((await post(app, 'other.com')).status, 422);
  const result = await post(app, 'offline.example.com');
  assert.equal((await result.json()).complete, false);
  assert.equal((await post(app, 'example.com')).status, 200);
  assert.equal((await post(app, 'example.com')).status, 429);
});
test('landing page describes the simulated website check without inviting indexing', async () => {
  const html = await (await preview(origin).request('/')).text();
  assert.ok(
    html.includes('name="description"') &&
      html.includes('Free Website Health Check') &&
      html.includes('name="robots" content="noindex"'),
  );
});
test('monitoring choices start hidden and disclose that no alerts are active', async () => {
  const html = await (await preview(origin).request('/')).text();
  assert.ok(
    html.includes('<details id="monitor" hidden') &&
      html.indexOf('id="monitor"') > html.indexOf('Copy JSON'),
  );
  assert.ok(
    html.includes('Monitor this site · not yet available') &&
      html.includes('No alerts will be sent.') &&
      html.includes('Certificate expiry'),
  );
});
test('built preview opts in to the domain form only on the local server', async () => {
  const html = await (await preview(origin).request('/')).text();
  assert.ok(
    html.includes('data-mode="fixture"') && html.includes('<form') && html.includes('x-iw-proof'),
  );
});
