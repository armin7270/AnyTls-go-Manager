// 1.2.44: Google Stitch design applied; performance + brand laws kept.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { PANEL_VERSION } from '../server/core.ts';

const css = readFileSync(new URL('../src/index.css', import.meta.url), 'utf8');
const app = readFileSync(new URL('../src/App.tsx', import.meta.url), 'utf8');
const layer = css.slice(css.indexOf('TipUI 1.2.44'));

test('version 1.2.44', () => assert.equal(PANEL_VERSION, '1.2.47'));
test('stitch tokens light soft + dark navy', () => {
  assert.ok(layer.includes('--bg: #ecf2fa'));
  assert.ok(layer.includes('--bg: #071124'));
  assert.ok(layer.includes('#f2f6fc') && layer.includes('#0e1e3d'));
  assert.ok(layer.includes('#0057c0') && layer.includes('#f97316'));
});
test('no heavy backdrop blur in stitch layer (scroll stays smooth)', () => {
  const blurs = [...layer.matchAll(/backdrop-filter: blur\((\d+)px\)/g)].map((m) => Number(m[1]));
  assert.ok(blurs.every((b) => b <= 8), `blurs: ${blurs}`);
  assert.ok(layer.includes('background-attachment: scroll'));
});
test('stitch breakpoints phone/tablet/desktop/TV', () => {
  for (const q of ['max-width: 640px', 'min-width: 641px', 'max-width: 1080px', 'min-width: 1081px', 'min-width: 1600px'])
    assert.ok(layer.includes(q), q);
});
test('brand wordmark never truncated, stat cards separate', () => {
  assert.ok(!app.includes('wordmark block truncate'));
  assert.ok(app.includes('stat-card'));
  assert.ok(layer.includes('white-space: nowrap'));
});
