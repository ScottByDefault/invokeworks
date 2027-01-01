import { readFileSync, existsSync } from 'node:fs';
import { test } from 'node:test';
import assert from 'node:assert/strict';

import { assertInquiryLink, commercialAddress, inquiryAddress } from '../apps/web/src/inquiry.mjs';

test('commercial releases reject absent, malformed and preview addresses', () => {
  for (const value of [
    undefined,
    ' ',
    'broken',
    'foo..bar@example.org',
    'a@-bad.domain',
    'a@b.domain?cc=x',
    'a@b.domain\r\nCc: other',
  ]) {
    assert.equal(inquiryAddress(value), null);
    assert.throws(() => commercialAddress(value), /PUBLIC_WORKFLOW_EMAIL/);
  }
  for (const value of [
    'review@example.invalid',
    'a@demo.test',
    'a@example.com',
    'a@sub.example.org',
  ]) {
    assert.equal(inquiryAddress(value), value);
    assert.throws(() => commercialAddress(value), /PUBLIC_WORKFLOW_EMAIL/);
  }
  // Exercise syntax only. Never configure or contact a mailbox in this test.
  const fixture = 'team+review@unit.fixture';
  assert.equal(commercialAddress('  ' + fixture + '  '), fixture);
});

test('release check requires the configured destination inside the request section', () => {
  const mailbox = 'review@example.invalid';
  const link = '<a href="mailto:' + mailbox + '?subject=Workflow">Open draft</a>';
  const section = '<section id="request">' + link + '</section>';
  assertInquiryLink(section, mailbox);
  assert.throws(() => assertInquiryLink(section, 'other@example.invalid'));
  assert.throws(() => assertInquiryLink(link + '<section id="request"></section>', mailbox));
});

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
  for (const html of [home, service]) {
    assert.match(html, /No production access required/);
    assert.match(html, /without your authorization/);
    assert.doesNotMatch(html, /12-hour|emergency support|on-call support/i);
  }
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
