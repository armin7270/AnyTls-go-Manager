// 1.2.11: customer-facing branding is TipPro everywhere; the legacy
// technical subscription identifiers (deep-link scheme and format path)
// stay unchanged for compatibility.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { PANEL_VERSION, buildDiagnosticReport } from '../server/core.ts';

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');

test('panel version is 1.2.14', () => {
  assert.equal(PANEL_VERSION, '1.2.41');
});

test('customer-facing UI texts say TipPro, never the old client name', () => {
  for (const file of ['src/lib/i18n.ts', 'src/App.tsx', 'bin/tip-ui', 'README.md', 'ROADMAP.md']) {
    const text = read(file);
    assert.ok(!/Hiddify|هیدیفای/.test(text), `${file} still mentions the old client name`);
  }
  const i18n = read('src/lib/i18n.ts');
  assert.match(i18n, /اشتراک برای TipPro/);
  assert.match(i18n, /Subscription for TipPro/);
  assert.match(i18n, /افزودن به TipPro/);
  const app = read('src/App.tsx');
  assert.match(app, /name: 'TipPro'/);
  assert.match(app, /https:\/\/github\.com\/armin7270\/TipClient\/releases/);
});

test('technical subscription compatibility is preserved', () => {
  const formatters = read('src/lib/formatters.ts');
  assert.match(formatters, /hiddify:\/\/import\//);
  assert.match(formatters, /\/api\/sub\/\$\{subToken\}\/hiddify/);
  const server = read('server.ts');
  // New display format alias plus the legacy format both accepted.
  assert.match(server, /format === 'tippro' \|\| format === 'tipclient' \|\| format === 'hiddify'/);
  assert.match(server, /tipPro: `\$\{origin\}\/api\/sub\/\$\{cfg\.subToken\}\/tippro`/);
  assert.match(server, /tipClient: `\$\{origin\}\/api\/sub\/\$\{cfg\.subToken\}\/tipclient`/);
});

test('diagnostic checklist is branded TipPro', () => {
  const report = buildDiagnosticReport({
    generatedAt: '2026-12-18T10:00:00Z',
    panelVersion: PANEL_VERSION,
    coreVersion: 'unknown',
    coreInstalled: false,
    standalone: true,
    osInfo: 'Linux test',
    uptimeSeconds: 3600,
    publicHost: '',
    panelPort: 3000,
    panelListening: true,
    egress: { ipv4: null, country: null, city: null, source: 'ipapi.co', error: null },
    serverIpv4: [],
    serverIpv6: [],
    dnsResolvers: [],
    trafficAccounting: { enabled: true, method: 'nftables', lastSyncAt: null, error: null },
    processes: [],
    recentErrors: [],
  }, 'fa');
  assert.match(report, /TipPro/);
  assert.ok(!/Hiddify|هیدیفای/.test(report));
});
