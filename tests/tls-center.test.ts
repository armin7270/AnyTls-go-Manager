// TLS center (1.2.0) + safe-migration tests.
import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  PANEL_VERSION,
  normalizeTlsCenter,
  validateTlsCenterInput,
  resolveTlsLinkParams,
  buildTlsCenterView,
  validateConfigInput,
  validateBackup,
  generateHysteria2Link,
  generateTrojanLink,
  generateClashMulti,
  singBoxOutbounds,
  defaultTlsCenter,
  type StoredConfig,
  type SslState,
} from '../server/core.ts';

const sslActive: SslState = {
  domain: 'panel.example.com',
  provider: 'caddy',
  status: 'active',
  httpsPort: 8443,
  expiresAt: '2027-01-18T00:00:00.000Z',
  issuer: "Let's Encrypt",
  issuedAt: '2026-12-18T00:00:00.000Z',
  certDomains: ['panel.example.com'],
  lastError: null,
  updatedAt: '2026-12-18T00:00:00.000Z',
};
const sslNone: SslState = { ...sslActive, domain: '', status: 'none', expiresAt: null };

function cfg(partial: Partial<StoredConfig>): StoredConfig {
  return {
    id: 'cfg-1',
    remark: 'khodam.mobile',
    protocol: 'anytls',
    port: 20000,
    password: 'secret-password-1',
    sni: 'cloudflare.com',
    sniList: ['cloudflare.com'],
    trafficLimitGB: 50,
    trafficUsedBytes: 0,
    expireDays: 30,
    expireAt: null,
    createdAt: '2026-12-18T00:00:00.000Z',
    status: 'active',
    insecure: true,
    notes: '',
    tags: [],
    subToken: 'token-token-token-token',
    ...partial,
  };
}

test('1.2.0 tls center: catalog seeding merges in-use dests/SNIs, keeps user catalog', () => {
  assert.equal(PANEL_VERSION, '1.2.31');
  const configs = [
    cfg({ id: 'a', protocol: 'vless', sni: 'www.example.org', sniList: ['www.example.org'] }),
    cfg({ id: 'b', protocol: 'anytls', sni: 'cdn.example.net', sniList: ['cdn.example.net', 'zoom.us'] }),
    cfg({ id: 'c', protocol: 'hysteria2', sni: 'panel.example.com' }),
  ];
  const seeded = normalizeTlsCenter(undefined, configs);
  assert.ok(seeded.realityDests.includes('www.microsoft.com'));
  assert.ok(seeded.realityDests.includes('www.example.org'));
  assert.ok(seeded.anytlsSnis.includes('cloudflare.com'));
  assert.ok(seeded.anytlsSnis.includes('cdn.example.net'));
  // Hysteria2 server_name is not an AnyTLS camouflage SNI.
  assert.ok(!seeded.anytlsSnis.includes('panel.example.com'));

  // A stored catalog is respected: a removed preset stays removed
  // unless a config actually uses it.
  const stored = normalizeTlsCenter(
    { realityDests: ['www.apple.com'], anytlsSnis: ['zoom.us'] },
    [cfg({ protocol: 'anytls', sni: 'zoom.us', sniList: ['zoom.us'] })],
  );
  assert.deepEqual(stored.realityDests, ['www.apple.com']);
  assert.deepEqual(stored.anytlsSnis, ['zoom.us']);

  // Garbage entries are dropped, duplicates deduped, cap enforced.
  const cleaned = normalizeTlsCenter(
    { realityDests: ['WWW.APPLE.COM', 'www.apple.com', 'not a host!', 42], anytlsSnis: 'nope' },
    [],
  );
  assert.deepEqual(cleaned.realityDests, ['www.apple.com']);
  assert.deepEqual(cleaned.anytlsSnis, defaultTlsCenter().anytlsSnis);
});

test('1.2.0 tls center: catalog update validation', () => {
  const ok = validateTlsCenterInput({
    realityDests: ['www.microsoft.com', 'www.microsoft.com'],
    anytlsSnis: ['cloudflare.com'],
  });
  assert.ok(ok.ok);
  assert.deepEqual(ok.value.realityDests, ['www.microsoft.com']);
  assert.equal(validateTlsCenterInput({ realityDests: [], anytlsSnis: ['a.com'] }).ok, false);
  assert.equal(validateTlsCenterInput({ realityDests: ['bad host'], anytlsSnis: ['a.com'] }).ok, false);
  assert.equal(validateTlsCenterInput({ anytlsSnis: ['a.com'] }).ok, false);
  assert.equal(
    validateTlsCenterInput({
      realityDests: Array.from({ length: 25 }, (_, i) => `h${i}.example.com`),
      anytlsSnis: ['a.com'],
    }).ok,
    false,
  );
});

test('1.2.0 tls source resolution: auto = legacy, panel/self-signed are explicit', () => {
  const pin = 'ab'.repeat(32);
  // auto + active SSL + no pin -> panel domain (legacy).
  let r = resolveTlsLinkParams({ protocol: 'hysteria2', sni: '', tlsSource: 'auto' }, sslActive);
  assert.equal(r.certMode, 'domain');
  assert.equal(r.serverName, 'panel.example.com');
  // auto + pin -> pin wins while present (legacy).
  r = resolveTlsLinkParams(
    { protocol: 'hysteria2', sni: 'hysteria2.local', certPinSha256: pin, tlsSource: 'auto' },
    sslActive,
  );
  assert.equal(r.certMode, 'pinSHA256');
  assert.equal(r.serverName, 'hysteria2.local');
  // auto + no SSL -> nothing yet, self-signed on start.
  r = resolveTlsLinkParams({ protocol: 'trojan', sni: '', tlsSource: 'auto' }, sslNone);
  assert.equal(r.certMode, 'none');
  // panel: stale pin never emitted.
  r = resolveTlsLinkParams(
    { protocol: 'trojan', sni: 'trojan.local', certPinSha256: pin, tlsSource: 'panel' },
    sslActive,
  );
  assert.equal(r.certMode, 'domain');
  assert.equal(r.certPinSha256, undefined);
  assert.equal(r.serverName, 'panel.example.com');
  // panel without SSL: honest none, no silent self-signed.
  r = resolveTlsLinkParams({ protocol: 'trojan', sni: '', tlsSource: 'panel' }, sslNone);
  assert.equal(r.certMode, 'none');
  assert.equal(r.certPinSha256, undefined);
  // self-signed: panel domain never emitted, chosen name kept.
  r = resolveTlsLinkParams(
    { protocol: 'hysteria2', sni: 'zoom.us', certPinSha256: pin, tlsSource: 'self-signed' },
    sslActive,
  );
  assert.equal(r.certMode, 'pinSHA256');
  assert.equal(r.serverName, 'zoom.us');
  assert.equal(r.certDomain, undefined);
  // self-signed with leftover panel-domain name -> local default name.
  r = resolveTlsLinkParams(
    { protocol: 'trojan', sni: 'panel.example.com', certPinSha256: pin, tlsSource: 'self-signed' },
    sslActive,
  );
  assert.equal(r.serverName, 'trojan.local');
  // missing tlsSource (pre-1.2.0 row) = auto.
  r = resolveTlsLinkParams({ protocol: 'hysteria2', sni: '' }, sslActive);
  assert.equal(r.tlsSource, 'auto');
  assert.equal(r.certMode, 'domain');
});

test('1.2.0 config input: tlsSource stored, self-signed name from center, defaults safe', () => {
  const def = validateConfigInput({ remark: 'x', protocol: 'hysteria2', port: 21000 });
  assert.ok(def.ok);
  assert.equal(def.value.tlsSource, 'auto');
  assert.equal(def.value.sni, '');

  const selfSigned = validateConfigInput({
    remark: 'x', protocol: 'trojan', port: 21001,
    tlsSource: 'self-signed', sni: 'Zoom.US',
  });
  assert.ok(selfSigned.ok);
  assert.equal(selfSigned.value.tlsSource, 'self-signed');
  assert.equal(selfSigned.value.sni, 'zoom.us');
  assert.deepEqual(selfSigned.value.sniList, ['zoom.us']);

  const panel = validateConfigInput({
    remark: 'x', protocol: 'hysteria2', port: 21002,
    tlsSource: 'panel', sni: 'zoom.us',
  });
  assert.ok(panel.ok);
  assert.equal(panel.value.sni, '');

  assert.equal(
    validateConfigInput({ remark: 'x', protocol: 'trojan', port: 21003, tlsSource: 'bogus' }).ok,
    false,
  );
  assert.equal(
    validateConfigInput({
      remark: 'x', protocol: 'trojan', port: 21004,
      tlsSource: 'self-signed', sni: 'bad host',
    }).ok,
    false,
  );
  // AnyTLS/Reality keep their central SNI/dest selection untouched.
  const any = validateConfigInput({ remark: 'x', protocol: 'anytls', port: 21005, sni: 'zoom.us' });
  assert.ok(any.ok);
  assert.equal(any.value.sni, 'zoom.us');
  const reality = validateConfigInput({ remark: 'x', protocol: 'vless', port: 21006, sni: 'www.apple.com' });
  assert.ok(reality.ok);
  assert.equal(reality.value.sni, 'www.apple.com');
});

test('1.2.0 outputs honour the chosen TLS source (links, sing-box, clash)', () => {
  const pin = 'cd'.repeat(32);
  const hy2Self = {
    host: '203.0.113.10', protocol: 'hysteria2' as const, port: 22000,
    password: 'hy2-secret-123', remark: 'u', sni: 'zoom.us',
    certPinSha256: pin, certDomain: 'panel.example.com', tlsSource: 'self-signed' as const,
  };
  const link = generateHysteria2Link(hy2Self);
  assert.ok(link.includes('sni=zoom.us'), link);
  assert.ok(link.includes(`pinSHA256=${pin}`), link);
  assert.ok(link.includes('insecure=1'), link);
  assert.ok(!link.includes('panel.example.com'), link);

  const hy2Panel = { ...hy2Self, sni: 'panel.example.com', tlsSource: 'panel' as const };
  const panelLink = generateHysteria2Link(hy2Panel);
  assert.ok(panelLink.includes('sni=panel.example.com'), panelLink);
  assert.ok(!panelLink.includes('pinSHA256'), panelLink);
  assert.ok(!panelLink.includes('insecure=1'), panelLink);

  const trojanPanel = {
    host: 'panel.example.com', protocol: 'trojan' as const, port: 22001,
    password: 'trojan-secret-1', remark: 'u', sni: 'panel.example.com',
    certPinSha256: pin, certDomain: 'panel.example.com', tlsSource: 'panel' as const,
  };
  assert.ok(generateTrojanLink(trojanPanel).includes('allowInsecure=0'));
  const trojanSelf = { ...trojanPanel, sni: 'zoom.us', tlsSource: 'self-signed' as const };
  const trojanSelfLink = generateTrojanLink(trojanSelf);
  assert.ok(trojanSelfLink.includes('sni=zoom.us'), trojanSelfLink);
  assert.ok(trojanSelfLink.includes('allowInsecure=1'), trojanSelfLink);

  const outbound: any = singBoxOutbounds(hy2Panel)[0];
  assert.equal(outbound.tls.server_name, 'panel.example.com');
  assert.equal(outbound.tls.insecure, false);
  const outboundSelf: any = singBoxOutbounds(hy2Self)[0];
  assert.equal(outboundSelf.tls.server_name, 'zoom.us');
  assert.equal(outboundSelf.tls.insecure, true);

  const clashPanel = generateClashMulti([hy2Panel]);
  assert.match(clashPanel, /skip-cert-verify: false/);
  assert.ok(!clashPanel.includes('fingerprint:'));
  const clashSelf = generateClashMulti([hy2Self]);
  assert.match(clashSelf, /skip-cert-verify: true/);
  assert.ok(clashSelf.includes(`fingerprint: "${pin}"`) || clashSelf.includes(pin));
});

test('1.2.0 tls center view: panel cert, usage, selections, no secrets', () => {
  const configs = [
    cfg({ id: 'a', protocol: 'anytls', sni: 'zoom.us', sniList: ['zoom.us', 'cloudflare.com'] }),
    cfg({ id: 'b', protocol: 'vless', port: 20001, sni: 'www.apple.com', sniList: ['www.apple.com'] }),
    cfg({
      id: 'c', protocol: 'hysteria2', port: 20002, sni: 'panel.example.com',
      tlsSource: 'panel',
    }),
    cfg({
      id: 'd', protocol: 'trojan', port: 20003, sni: 'zoom.us',
      tlsSource: 'self-signed', certPinSha256: 'ef'.repeat(32),
    }),
    cfg({ id: 'e', protocol: 'ssh', port: 20004, sni: '' }),
  ];
  const view = buildTlsCenterView({
    ssl: sslActive,
    tlsCenter: undefined,
    configs,
    now: new Date('2026-12-18T00:00:00.000Z'),
  });
  assert.equal(view.panelCert.domain, 'panel.example.com');
  assert.equal(view.panelCert.active, true);
  assert.equal(view.panelCert.issuer, "Let's Encrypt");
  assert.equal(view.panelCert.daysLeft, 31);
  assert.match(view.panelCert.acmeMethod, /HTTP-01/);
  assert.equal(
    view.realityDests.find((e) => e.domain === 'www.apple.com')?.usedBy.length,
    1,
  );
  assert.equal(view.anytlsSnis.find((e) => e.domain === 'zoom.us')?.usedBy.length, 1);
  assert.equal(view.selections.length, 4);
  const hy2 = view.selections.find((x) => x.protocol === 'hysteria2');
  assert.equal(hy2?.tlsSource, 'panel');
  assert.equal(hy2?.certMode, 'domain');
  const trojan = view.selections.find((x) => x.protocol === 'trojan');
  assert.equal(trojan?.tlsSource, 'self-signed');
  assert.equal(trojan?.serverName, 'zoom.us');
  assert.equal(trojan?.certMode, 'pinSHA256');
  assert.ok(!JSON.stringify(view).includes('secret-password-1'));
});

test('1.2.0 migration: legacy data keeps SSL/configs, center seeded, choice round-trips', () => {
  const legacy = {
    admin: { username: 'admin', passwordHash: 'x'.repeat(64), salt: 'aa', passwordAlgo: 'scrypt', mustChangePassword: false },
    serverIp: '203.0.113.10',
    panelPort: 3000,
    publicHost: 'panel.example.com',
    ssl: sslActive,
    settings: { firewallAuto: false, trafficAccounting: true },
    configs: [
      cfg({ id: 'a', protocol: 'anytls', sni: 'www.amazon.com', sniList: ['www.amazon.com'] }),
      cfg({ id: 'b', protocol: 'hysteria2', port: 20010, sni: 'panel.example.com' }),
      cfg({ id: 'c', protocol: 'vless', port: 20011, sni: 'dl.google.com', sniList: ['dl.google.com'], password: '123e4567-e89b-12d3-a456-426614174000' }),
    ],
    auditLog: [],
    migrations: ['1.0.2-sni-insecure'],
  };
  const migrated = validateBackup(legacy);
  assert.ok(migrated.ok, migrated.error);
  assert.equal(migrated.value.ssl?.domain, 'panel.example.com');
  assert.equal(migrated.value.ssl?.status, 'active');
  assert.equal(migrated.value.configs.length, 3);
  assert.equal(migrated.value.configs[0].sni, 'www.amazon.com');
  assert.equal(migrated.value.configs[0].subToken, 'token-token-token-token');
  assert.equal(migrated.value.configs[1].port, 20010);
  assert.ok(migrated.value.tlsCenter?.anytlsSnis.includes('www.amazon.com'));
  assert.ok(migrated.value.tlsCenter?.realityDests.includes('dl.google.com'));

  // Explicit choices survive a backup round-trip.
  const withChoice = {
    ...legacy,
    tlsCenter: { realityDests: ['www.apple.com'], anytlsSnis: ['zoom.us'] },
    configs: [
      cfg({
        id: 't', protocol: 'trojan', port: 20020, sni: 'zoom.us',
        tlsSource: 'self-signed', certPinSha256: 'ab'.repeat(32),
      }),
    ],
  };
  const roundTrip = validateBackup(withChoice);
  assert.ok(roundTrip.ok, roundTrip.error);
  assert.equal(roundTrip.value.configs[0].tlsSource, 'self-signed');
  assert.equal(roundTrip.value.configs[0].sni, 'zoom.us');
  assert.deepEqual(roundTrip.value.tlsCenter?.realityDests, ['www.apple.com']);
  assert.deepEqual(roundTrip.value.tlsCenter?.anytlsSnis, ['zoom.us']);
});
