// 1.2.46: real Stitch layout, not just color tokens (Armin device verdict).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { PANEL_VERSION } from '../server/core.ts';

const app = readFileSync(new URL('../src/App.tsx', import.meta.url), 'utf8');
const css = readFileSync(new URL('../src/index.css', import.meta.url), 'utf8');
const sw = readFileSync(new URL('../public/sw.js', import.meta.url), 'utf8');
const index = readFileSync(new URL('../index.html', import.meta.url), 'utf8');

test('version 1.2.46', () => assert.equal(PANEL_VERSION, '1.2.56'));
test('hero banner and orb removed from dashboard', () => {
  assert.ok(!app.includes('HeroBanner'));
  assert.ok(!app.includes("t('heroTitle')"));
});
test('six-item stitch nav, extras grouped under settings', () => {
  for (const k of ['navDashboard', 'navInbounds', 'navUsers', 'navLocations', 'navLogs', 'settings'])
    assert.ok(app.includes(`t('${k}')`), k);
  assert.ok(app.includes('settings-hub'));
  for (const sec of ['tls', 'routing', 'template', 'botpwa', 'nodes', 'amneziawg', 'plans'])
    assert.ok(app.includes(`goSection('${sec}')`), sec);
});
test('dashboard: 4 stat cards, donuts, traffic, locations, activity', () => {
  for (const k of ['statActiveUsers', 'statOnlineUsers', 'statActiveConfigs', 'statInbounds',
    'resourcesTitle', 'traffic24Title', 'locationsStatus', 'recentActivity'])
    assert.ok(app.includes(`t('${k}')`), k);
  assert.ok(app.includes('className="donut"') || app.includes('donut-arc'));
  assert.ok(css.includes('.stitch-stats') && css.includes('.traffic-bars'));
});
test('cache bust: SW cache bumped and versioned registration', () => {
  assert.ok(sw.includes('tipui-shell-1.2.56'));
  assert.ok(sw.includes('skipWaiting') && sw.includes('clients.claim'));
  assert.ok(index.includes('sw.js?v=1.2.56'));
});
