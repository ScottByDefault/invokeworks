import { test, expect } from 'vitest';
import * as checker from '../apps/web/src/header-report';
test('an HTTPS response yields fixed guidance without values or private names', () => {
  const report = checker.analyze(
    `HTTP/2 200\r\nX-Private: secret\r\nSet-Cookie: secret\r\nContent-Security-Policy: frame-ancestors 'none'\r\nX-Content-Type-Options: nosniff\r\n`,
  );
  expect(report?.missing).toEqual([
    'strict-transport-security',
    'referrer-policy',
    'permissions-policy',
  ]);
  expect(JSON.stringify(report)).not.toMatch(/secret|private|cookie|none/i);
});
test.each([
  '',
  'GET / HTTP/1.1\nHost: secret',
  'HTTP/2 200\n',
  'HTTP/2 200\nBad',
  'HTTP/2 301\nLocation: /\n\nHTTP/2 200\nDate: now',
  'HTTP/2 200\nDate: ' + 'a'.repeat(32768),
  'HTTP/2 200\nX-Frame-Options: DENY\nx-frame-options: SAMEORIGIN',
])('refuse ambiguous or invalid input %#', (raw) => expect(checker.analyze(raw)).toBeNull());
