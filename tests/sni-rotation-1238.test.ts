import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  PANEL_VERSION,
  normalizeSniRotationList,
  nextRotatedSni,
  sniRotationDue,
  normalizeStoredInbound,
} from '../server/core.ts';

test('version is 1.2.40', () => {
  assert.equal(PANEL_VERSION, '1.2.52');
});

test('ticked rotation list keeps only valid deduped hostnames, capped at 4', () => {
  const list = normalizeSniRotationList([
    'WWW.Microsoft.COM', 'www.microsoft.com', 'bad host!', 'dl.google.com',
    'a.example.com', 'b.example.com', 'c.example.com', 'd.example.com',
    'e.example.com', 'f.example.com', 'g.example.com', 42, null,
  ]);
  assert.equal(list[0], 'www.microsoft.com');
  assert.equal(list.length, 4);
  assert.ok(!list.includes('bad host!'));
});

test('rotation advances only through ticked SNIs and wraps', () => {
  const list = ['www.microsoft.com', 'dl.google.com', 'www.amazon.com'];
  assert.equal(nextRotatedSni(list, 'www.microsoft.com'), 'dl.google.com');
  assert.equal(nextRotatedSni(list, 'www.amazon.com'), 'www.microsoft.com');
  // current dest not ticked -> first ticked wins
  assert.equal(nextRotatedSni(list, 'unticked.example.com'), 'www.microsoft.com');
  assert.equal(nextRotatedSni(['only.example.com'], 'only.example.com'), null);
  assert.equal(nextRotatedSni([], 'x.example.com'), null);
});

test('auto rotation is due only when enabled, ticked >=2 and interval elapsed', () => {
  const now = Date.parse('2026-12-21T10:00:00Z');
  const base = {
    enabled: true,
    sniList: ['www.microsoft.com', 'dl.google.com'],
    sniRotationEnabled: true,
    sniRotationIntervalMin: 60,
    sniRotatedAt: '2026-12-21T08:59:00Z',
    updatedAt: '2026-12-21T08:00:00Z',
  };
  assert.equal(sniRotationDue(base, now), true);
  assert.equal(sniRotationDue({ ...base, sniRotatedAt: '2026-12-21T09:30:00Z' }, now), false);
  assert.equal(sniRotationDue({ ...base, sniRotationEnabled: false }, now), false);
  assert.equal(sniRotationDue({ ...base, enabled: false }, now), false);
  assert.equal(sniRotationDue({ ...base, sniList: ['www.microsoft.com'] }, now), false);
});

test('stored inbound keeps rotation fields through normalization', () => {
  const tpl = normalizeStoredInbound({
    id: 'inb-test123', name: 'VLESS Reality · Direct', protocol: 'vless',
    port: 0, enabled: true, outboundId: 'direct',
    sni: 'www.microsoft.com',
    sniList: ['www.microsoft.com', 'dl.google.com', 'bad host'],
    sniRotationEnabled: true, sniRotationIntervalMin: 30,
    sniRotatedAt: '2026-12-21T09:00:00Z',
    insecure: true, isDefault: true,
    createdAt: '2026-12-21T00:00:00Z', updatedAt: '2026-12-21T00:00:00Z',
  });
  assert.ok(tpl);
  assert.deepEqual(tpl.sniList, ['www.microsoft.com', 'dl.google.com']);
  assert.equal(tpl.sniRotationEnabled, true);
  assert.equal(tpl.sniRotationIntervalMin, 30);
  assert.equal(tpl.sniRotatedAt, '2026-12-21T09:00:00Z');
});
