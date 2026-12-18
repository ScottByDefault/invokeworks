import { expect, it, vi } from 'vitest';
import { createDnsLookup } from './dns.js';

it('normalizes and resolves DNS records', async () => {
  const resolve = vi.fn(async () => ['203.0.113.2']);
  const result = await createDnsLookup({ dns: { resolve } }).handler(
    { hostname: 'Example.COM.', recordType: 'A' },
    { correlationId: 'test' },
  );
  expect(resolve).toHaveBeenCalledWith('example.com', 'A');
  expect(result.data).toMatchObject({ hostname: 'example.com', records: ['203.0.113.2'] });
});
it.each([true, false])('rejects cancelled DNS before or during lookup: %s', async (before) => {
  const ac = new AbortController();
  if (before) ac.abort();
  const resolve = vi.fn(async () => {
    ac.abort();
    return [];
  });
  await expect(
    createDnsLookup({ dns: { resolve } }).handler(
      { hostname: 'example.com', recordType: 'A' },
      { correlationId: 'fixture', signal: ac.signal },
    ),
  ).rejects.toThrow();
  expect(resolve).toHaveBeenCalledTimes(before ? 0 : 1);
});
