// 1.2.49 regressions from Armin's 2026-12-22 diagnostic on 1.2.47:
// self-test FAIL "panel listening port 3000" while the panel served the
// diagnostic via Caddy HTTPS 2053, and hidden-path lines contradicted
// (panelPathSet=true + masked /n*** vs "not set (root)").
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { PANEL_VERSION, buildDiagnosticReport } from '../server/core.ts';

function report(over: Record<string, unknown> = {}) {
  return buildDiagnosticReport({
    generatedAt: '2026-12-22T23:18:37.508Z',
    panelVersion: PANEL_VERSION,
    coreVersion: 'v0.0.13', coreInstalled: true,
    standalone: true, osInfo: 'Linux (x64)', uptimeSeconds: 117811,
    publicHost: 'data.example.ir',
    // Armin's exact shape: settings panelPort=3000, Caddy HTTPS=2053,
    // panel itself on the internal backend 127.0.0.1:12053.
    panelPort: 3000, panelListening: true,
    panelListenPort: 12053, panelBindHost: '127.0.0.1', panelBackendPort: 12053,
    ssl: { domain: 'data.example.ir', status: 'active', provider: 'caddy', httpsPort: 2053, expiresAt: null, lastError: null },
    secretPathMasked: '/n***',
    panelUrlMasked: 'https://data.example.ir:2053/n***',
    egress: { ipv4: '203.0.113.10', country: 'Germany', city: null, source: 'ipapi.co', error: null },
    serverIpv4: ['203.0.113.10'], serverIpv6: [], dnsResolvers: ['127.0.0.53'],
    trafficAccounting: { enabled: true, method: 'nftables', lastSyncAt: null, error: null },
    processes: [], recentErrors: [],
    ...over,
  } as any, 'fa');
}

test('version is 1.2.49', () => assert.equal(PANEL_VERSION, '1.2.57'));

test('report shows actual backend listen port, settings and public HTTPS separately', () => {
  const fa = report();
  assert.match(fa, /پورت گوش‌دادن پنل: 127\.0\.0\.1:12053 \(در حال گوش‌دادن\)/);
  assert.match(fa, /پورت تنظیمات=3000/);
  assert.match(fa, /HTTPS عمومی=2053/);
  assert.ok(!fa.includes('پورت پنل: 3000 (گوش نمی‌دهد)'));
});

test('hidden-path line agrees with masked login URL even without secretPathSet', () => {
  const fa = report(); // secretPathSet omitted, as the old caller did
  assert.match(fa, /مسیر مخفی پنل: تنظیم شده \(ماسک‌شده\) \/n\*\*\*/);
  assert.ok(!fa.includes('تنظیم نشده (ریشه)'));
  const none = report({ secretPathSet: false, secretPathMasked: '(none)', panelUrlMasked: 'https://data.example.ir:2053' });
  assert.match(none, /مسیر مخفی پنل: تنظیم نشده \(ریشه\)/);
});

test('server diagnostics probe actual PORT and pass secretPathSet', () => {
  const serverTs = fs.readFileSync(new URL('../server.ts', import.meta.url), 'utf8');
  assert.ok(serverTs.includes('checkPortListening(PORT)'));
  assert.ok(!serverTs.includes('checkPortListening(appData.panelPort)'));
  assert.ok(serverTs.includes('secretPathSet: Boolean(basePath())'));
  assert.ok(serverTs.includes('panelListenPort: PORT'));
});
