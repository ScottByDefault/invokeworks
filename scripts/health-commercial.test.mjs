import { readFileSync, existsSync } from 'node:fs';
import { test } from 'node:test';
import assert from 'node:assert/strict';

const dist = new URL('../apps/web/dist/', import.meta.url);
const read = (path) => readFileSync(new URL(path, dist), 'utf8');
const page = (path) => read(path + 'index.html');

test('commercial pages link to a clear inquiry state and printable resources', () => {
  const home = page('');
  for (const path of [
    '/workflow-check/#request',
    '/sample-report/',
    '/checklist/',
    '/security-headers/',
  ])
    assert.ok(home.includes('href="' + path + '"'));
  const service = page('workflow-check/');
  assert.match(service, /id="request"/);
  assert.match(service, /credentials/);
  assert.notEqual(
    service.includes('mailto:'),
    service.includes('inquiries are currently unavailable'),
  );
  const checklist = page('checklist/');
  assert.equal(checklist.match(/type="checkbox"/g)?.length, 15);
  assert.match(checklist, /<progress/);
  assert.match(checklist, /id="reset"/);
  const report = page('sample-report/');
  assert.match(report, /Fictional sample assessment/);
  assert.match(report, /Retest acceptance criteria/);
  for (const html of [report, checklist]) assert.match(html, /window.print/);
});

test('indexed pages have unique metadata, valid local links and assets', () => {
  const urls = [...read('sitemap.xml').matchAll(/<loc>(.*?)<\/loc>/g)].map((m) => new URL(m[1]));
  assert.ok(urls.length >= 19);
  const descriptions = new Set();
  for (const url of urls) {
    const html = page(url.pathname.slice(1));
    assert.ok(html.includes('rel="canonical" href="' + url.href + '"'), url.href);
    assert.match(html, /property="og:image"/);
    descriptions.add(html.match(/name="description" content="([^"]+)"/)[1]);
    for (const [, href] of html.matchAll(/(?:href|src)="([/#][^"]*)"/g)) {
      const target = new URL(href, url);
      const path = target.pathname.slice(1);
      if (target.pathname.endsWith('/')) {
        const dest = page(path);
        if (target.hash) assert.ok(dest.includes('id="' + target.hash.slice(1) + '"'), href);
      } else assert.ok(existsSync(new URL(path, dist)), href);
    }
  }
  assert.equal(descriptions.size, urls.length);
});
