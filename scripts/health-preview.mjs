import { isIPv4 } from 'node:net';
import { healthState } from './health-state.mjs';
/* global Request, Response */
import { freeHealth } from '../apps/server/dist/free-health.js';
import { serve } from '@hono/node-server';
import { readFileSync } from 'node:fs';

const headers = {
  'strict-transport-security': 'max-age=31536000',
  'content-security-policy': "default-src 'none'; frame-ancestors 'none'",
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer',
  'permissions-policy': 'camera=()',
  server: 'fixture',
  'set-cookie': 'secret',
};
const tls = async ({ hostname, port }) => ({
  data: {
    hostname,
    port,
    protocol: 'TLSv1.3',
    hostnameValid: true,
    cipher: { name: 'test', version: 'TLSv1.3' },
    certificate: {
      subject: { CN: hostname },
      issuer: { CN: 'Fixture CA' },
      sans: [hostname],
      validFrom: '2026-01-01',
      validUntil: '2027-01-01',
      daysRemaining: hostname === 'renew.example.com' ? 7 : 100,
      fingerprint256: 'fixture',
    },
    chain: [],
  },
});

import { healthPow } from '../apps/server/dist/health-pow.js';
import { randomBytes, createHash } from 'node:crypto';
// Offline protocol fixture only. The server adapter independently checks the target.
const projectPublicKey = 'demo_pk_test';
async function fixtureTransport(req) {
  if (req.method === 'GET')
    return Response.json({
      projectPublicKey,
      challengeHex: randomBytes(16).toString('hex'),
      targetHex: '000' + 'f'.repeat(61),
      difficultyBits: 12,
      sig: '0'.repeat(64),
      expiresAtUnix: Math.floor(Date.now() / 1000) + 120,
    });
  const { challengeHex, nonce, hashHex } = await req.json();
  const verified =
    createHash('sha256').update(`${projectPublicKey}:${challengeHex}:${nonce}`).digest('hex') ===
      hashHex && hashHex.startsWith('000');
  return Response.json({ verified, token: verified ? 'fixture' : null, fallback: null });
}
export function preview(origin, transport = fixtureTransport, store) {
  const state = healthState(arguments.length < 3 ? ':memory:' : store);
  const route = freeHealth({
    reserve: state.reserve,
    pow: healthPow('https://local.invalid', projectPublicKey, transport, state),
    enabled: state.enabled,
    clientKey: (_, peer) => (isIPv4(peer) && peer.startsWith('127.') ? peer : null),
    resolver: {
      lookup: async (host) => {
        if (!['example.com', 'renew.example.com', 'offline.example.com'].includes(host))
          throw Error('Not a fixture');
        return [{ address: '93.184.216.34', family: 4 }];
      },
    },
    dns: async ({ hostname, recordType }) => ({
      data: { hostname, recordType, records: ['fixture'] },
    }),
    tls,
    fetcher: async (url) => {
      if (new URL(url).hostname === 'offline.example.com') throw Error('Simulated outage');
      return { status: 200, headers: new Headers(headers), body: null };
    },
  });

  const page = readFileSync(
    new URL('../apps/web/dist/website-health/index.html', import.meta.url),
    'utf8',
  ).replace('data-mode="offline"', 'data-mode="fixture"');
  async function handle(req, env) {
    const url = new URL(req.url);
    if (url.origin !== origin || (req.headers.has('host') && req.headers.get('host') !== url.host))
      return new Response(null, { status: 403 });
    if (url.pathname === '/' && req.method === 'GET')
      return new Response(page, {
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
          'Content-Security-Policy':
            "default-src 'none'; connect-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; form-action 'none'; base-uri 'none'",
        },
      });
    if (
      !['/free/website-health', '/free/website-health/challenge'].includes(url.pathname) ||
      req.method !== 'POST'
    )
      return new Response(null, { status: 404 });
    if (req.headers.get('origin') !== origin) return new Response(null, { status: 403 });
    return route.request(
      url.pathname.endsWith('/challenge') ? '/challenge' : '/',
      {
        method: 'POST',
        headers: req.headers,
        body: req.body,
        duplex: 'half',
      },
      env?.incoming?.socket?.remoteAddress ?? null,
    );
  }
  return {
    stop: state.stop,
    fetch: handle,
    request: (path, init, env = { incoming: { socket: { remoteAddress: '127.0.0.1' } } }) =>
      handle(new Request(origin + path, init), env),
  };
}
if (import.meta.main) {
  const port = 43817,
    hostname = '127.0.0.1',
    origin = `http://${hostname}:${port}`;
  serve({ hostname, port, fetch: preview(origin).fetch }, () =>
    console.log('Fixture preview:', origin),
  );
}
