import { test } from 'node:test';
import assert from 'node:assert/strict';
import { PANEL_VERSION, buildDiagnosticReport, sanitizeDiagnosticText } from '../server/core.ts';

const FAKE = {
  password: 'FakePass-12345',
  token: 'tipui_FakeToken1234567890abcd',
  uuid: '123e4567-e89b-12d3-a456-426614174000',
  subToken: 'FakeSubToken987654321',
  privateKey: 'FakePrivateKeyBase64Value123456',
  hiddenPath: '/hidden-secret-path-xyz',
};

function report(lang: 'fa' | 'en') {
  return buildDiagnosticReport({
    generatedAt: '2026-12-21T09:00:00.000Z',
    panelVersion: PANEL_VERSION,
    coreVersion: 'v0.0.13',
    coreInstalled: true,
    xrayInstalled: true, xrayVersion: '26.1.1',
    singboxInstalled: true, singboxVersion: '1.12.0',
    standalone: true,
    osInfo: 'Linux 6.8 (x64)',
    uptimeSeconds: 12345,
    publicHost: 'vpn.example.com',
    panelPort: 2053,
    panelListening: true,
    egress: { ipv4: '203.0.113.10', country: 'Germany', city: 'Frankfurt', source: 'ipapi.co', error: null },
    serverIpv4: ['203.0.113.10'], serverIpv6: [], dnsResolvers: ['1.1.1.1'],
    trafficAccounting: { enabled: true, method: 'nft', lastSyncAt: '2026-12-21T08:59:00.000Z', error: null },
    secretPathSet: true, secretPathMasked: '/h***', panelUrlMasked: 'https://vpn.example.com:2053/h***',
    processes: [],
    recentErrors: [`[2026-12-21T08:58:00.000Z] [error] [Panel] token=${FAKE.token}`],
    ana: {
      recentActions: [
        { t: '2026-12-21T08:57:00.000Z', action: 'config.create', detail: `uuid=${FAKE.uuid} password=${FAKE.password} sub=/sub/${FAKE.subToken}` },
      ],
      stuckPoint: `1 config not running, privateKey=${FAKE.privateKey}`,
      lastError: { code: 'error', text: `connect failed token=${FAKE.token}`, at: '2026-12-21T08:58:00.000Z' },
      network: { pingMs: 42, pingTarget: '1.1.1.1:443', pingError: null },
      settingsMasked: {
        firewallAuto: true, panelPort: 2053, secretPath: FAKE.hiddenPath,
        adminPassword: FAKE.password, apiToken: FAKE.token, tuicUuid: FAKE.uuid,
      },
      selfTest: [
        { name: 'panel listening', ok: true, detail: 'port 2053' },
        { name: 'network ping', ok: true, detail: '1.1.1.1:443 42ms' },
      ],
      counts: { inbounds: 3, configs: 12, users: 2, enabledConfigs: 11, byProtocol: { vless: 5, anytls: 4, tuic: 3 } },
    },
  }, lang);
}

test('version is 1.2.40', () => assert.equal(PANEL_VERSION, '1.2.45'));

test('diagnostic-for-Ana report carries required sections fa+en', () => {
  const fa = report('fa');
  assert.match(fa, /گزارش تشخیصی برای آنا/);
  assert.match(fa, /آخرین اقدام‌ها/);
  assert.match(fa, /نقطه گیر فعلی/);
  assert.match(fa, /آخرین خطا: \[2026-12-21T08:58:00\.000Z\] code=error/);
  assert.match(fa, /ping 1\.1\.1\.1:443 = 42ms/);
  assert.match(fa, /IP خروجی: 203\.0\.113\.10/);
  assert.match(fa, /خودآزمایی:/);
  assert.match(fa, /OK panel listening/);
  assert.match(fa, /اینباند=3 کانفیگ=12/);
  assert.match(fa, /vless=5/);
  assert.match(fa, /2026-12-21T08:57:00\.000Z/);
  const en = report('en');
  assert.match(en, /Diagnostic report for Ana/);
  assert.match(en, /Recent actions:/);
  assert.match(en, /Current stuck point:/);
});

test('diagnostic-for-Ana report leaks no fake secrets', () => {
  for (const lang of ['fa', 'en'] as const) {
    const text = report(lang);
    for (const secret of Object.values(FAKE)) {
      assert.ok(!text.includes(secret), `${lang} leaked ${secret}`);
    }
    assert.match(text, /\*\*\*\*\*\*/);
  }
});

test('sanitizeDiagnosticText masks uuid/token/sub path', () => {
  const out = sanitizeDiagnosticText(`u=${FAKE.uuid} t=${FAKE.token} /sub/${FAKE.subToken}`);
  assert.ok(!out.includes(FAKE.uuid));
  assert.ok(!out.includes(FAKE.token));
  assert.ok(!out.includes(FAKE.subToken));
});
