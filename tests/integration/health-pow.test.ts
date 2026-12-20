import { it, expect, vi } from 'vitest';
import { healthPow } from '../../apps/server/src/health-pow.js';
import { createHash } from 'node:crypto';
const project = 'demo_pk_test';
function fixture() {
  const data = {
    projectPublicKey: project,
    challengeHex: 'ab'.repeat(16),
    difficultyBits: 8,
    targetHex: '00' + 'ff'.repeat(31),
    expiresAtUnix: Math.floor(Date.now() / 1000) + 300,
    sig: 'ef'.repeat(32),
  };
  const transport = vi.fn(async (request: Request) => {
    expect(request.headers.get('X-LW-Public')).toBe(project);
    expect(request.redirect).toBe('error');
    if (request.method === 'GET') {
      expect(request.url).toBe('https://local.invalid/api/public/pow/challenge');
      return Response.json(data);
    }
    expect(request.url).toBe('https://local.invalid/api/public/pow/verify');
    const { nonce, hashHex, ...rest } = await request.json();
    expect(rest).toEqual({
      challengeHex: data.challengeHex,
      sig: data.sig,
      difficultyBits: 8,
      expiresAtUnix: data.expiresAtUnix,
    });
    expect(hashHex).toBe(hash(nonce));
    return Response.json({ verified: true, token: 'local-test', fallback: null });
  });
  function hash(n: number) {
    return createHash('sha256').update(`${project}:${data.challengeHex}:${n}`).digest('hex');
  }
  let n = 1;
  while (hash(n) > data.targetHex) n++;
  return { gate: healthPow('https://local.invalid', project, transport), data, transport, n };
}
it('redeems once with LiveAuth without sending the scan host or exposing signature or token', async () => {
  const { gate, n, transport } = fixture();
  const { data, status } = await gate.challenge('client', 'example.com');
  expect(status).toBe(200);
  expect(data).not.toHaveProperty('sig');
  const proof = `${data!.challengeHex}:${n}`;
  expect(
    await Promise.all([
      gate.verify('client', 'example.com', proof),
      gate.verify('client', 'example.com', proof),
    ]),
  ).toEqual([200, 403]);
  expect(transport).toHaveBeenCalledTimes(2);
});
it.each(['host', 'client', 'expired', 'invalid'])('rejects %s before verify', async (mode) => {
  const { gate, n, transport } = fixture();
  const { data } = await gate.challenge('client', 'example.com');
  if (mode === 'expired') vi.setSystemTime(Date.now() + 301000);
  try {
    expect(
      await gate.verify(
        mode === 'client' ? 'other' : 'client',
        mode === 'host' ? 'other.com' : 'example.com',
        `${data!.challengeHex}:${mode === 'invalid' ? n + 100 : n}`,
      ),
    ).toBe(403);
    expect(transport).toHaveBeenCalledTimes(1);
  } finally {
    vi.useRealTimers();
  }
});
it.each([{ projectPublicKey: 'wrong' }, { expiresAtUnix: 0 }, { targetHex: 'f'.repeat(64) }])(
  'rejects inconsistent challenge',
  async (change) => {
    const { gate, data } = fixture();
    Object.assign(data, change);
    expect((await gate.challenge('x', 'example.com')).status).toBe(503);
  },
);
it.each([
  { verified: false, token: 'x' },
  { verified: true, token: null, fallback: 'captcha' },
  { verified: true, token: 'x', fallback: 'captcha' },
])('does not accept fallback', async (decision) => {
  const { gate, transport, n } = fixture();
  const { data } = await gate.challenge('x', 'example.com');
  transport.mockResolvedValueOnce(Response.json(decision));
  expect(await gate.verify('x', 'example.com', `${data!.challengeHex}:${n}`)).toBe(403);
});
it('blocks reissued IDs until the original redemption expires', async () => {
  const { gate, data, n } = fixture();
  const expiry = data.expiresAtUnix;
  expect((await gate.challenge('x', 'example.com')).status).toBe(200);
  const proof = `${data.challengeHex}:${n}`;
  expect(await gate.verify('x', 'example.com', proof)).toBe(200);
  data.expiresAtUnix += 300;
  try {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(expiry * 1000 - 1);
    expect((await gate.challenge('y', 'other.com')).status).toBe(503);
    expect(await gate.verify('y', 'other.com', proof)).toBe(403);
    vi.setSystemTime(expiry * 1000);
    expect((await gate.challenge('y', 'other.com')).status).toBe(200);
  } finally {
    vi.useRealTimers();
  }
});
it('counts redeemed IDs against the 64-entry cap until expiry', async () => {
  const { gate, data, n, transport } = fixture();
  const expiry = data.expiresAtUnix;
  await gate.challenge('x', 'example.com');
  expect(await gate.verify('x', 'example.com', `${data.challengeHex}:${n}`)).toBe(200);
  data.expiresAtUnix += 300;
  for (let i = 1; i < 64; i++) {
    data.challengeHex = i.toString(16).padStart(32, '0');
    expect((await gate.challenge('x', 'example.com')).status).toBe(200);
  }
  data.challengeHex = 'cd'.repeat(16);
  expect((await gate.challenge('x', 'example.com')).status).toBe(429);
  expect(transport).toHaveBeenCalledTimes(65);
  try {
    vi.setSystemTime(expiry * 1000);
    expect((await gate.challenge('x', 'example.com')).status).toBe(200);
  } finally {
    vi.useRealTimers();
  }
});
it('rejects a challenge that expires while reading the response body', async () => {
  const { gate, data, transport } = fixture();
  const response = Response.json(data);
  const read = response.json.bind(response);
  response.json = async () => {
    const body = await read();
    vi.setSystemTime(data.expiresAtUnix * 1000);
    return body;
  };
  transport.mockResolvedValueOnce(response);
  try {
    expect((await gate.challenge('x', 'example.com')).status).toBe(503);
  } finally {
    vi.useRealTimers();
  }
});
it('propagates throttling at either step', async () => {
  const { gate, transport, n } = fixture();
  const limited = new Response(null, { status: 429 });
  transport.mockResolvedValueOnce(limited);
  expect((await gate.challenge('x', 'example.com')).status).toBe(429);
  const { data } = await gate.challenge('x', 'example.com');
  transport.mockResolvedValueOnce(limited);
  expect(await gate.verify('x', 'example.com', `${data!.challengeHex}:${n}`)).toBe(429);
});
