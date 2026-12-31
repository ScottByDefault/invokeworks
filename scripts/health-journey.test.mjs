import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
const page = (path) =>
  readFileSync(new URL(`../apps/web/dist/${path}index.html`, import.meta.url), 'utf8');
test('visitors can reach the free checker from home and continue to paid automation', () => {
  const home = page('');
  assert.ok(home.split('</nav>')[0].includes('href="/tools/"'), 'navigation');
  assert.ok(
    page('tools/').split('<main>')[1].split('</section>')[0].includes('href="/security-headers/"'),
    'developer tools hero',
  );
  const free = page('security-headers/');
  for (const marker of ['<textarea', '/website-health/', '/tools/site_audit/', '5 sats'])
    assert.ok(free.includes(marker), marker);
  assert.ok(!free.includes('noindex'));
  assert.ok(page('website-health/').includes('href="/security-headers/"'));
});
