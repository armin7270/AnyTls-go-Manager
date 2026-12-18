import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'crypto';

import {
  validateConfigInput,
  hashPasswordScrypt,
  verifyPassword,
  isExpired,
  daysRemaining,
  generateAnyTlsLink,
  generateHysteria2Link,
  generateDirectLink,
  buildHysteria2ServerYaml,
  buildSshdConfig,
  generateSshLink,
  generateVlessRealityLink,
  generateVlessWsLink,
  generateVlessGrpcLink,
  generateVmessLink,
  buildXrayServerConfig,
  generateTrojanLink,
  generateSs2022Link,
  buildSingBoxServerConfig,
  generateSs2022Key,
  isValidSs2022Key,
  SINGBOX_VERSION,
  SINGBOX_SHA256,
  buildXrayRealityServerConfig,
  generateRealityKeyPair,
  generateRealityShortId,
  isValidUuid,
  XRAY_VERSION,
  DEFAULT_REALITY_SNI,
  generateHiddifySingBoxMulti,
  generateClashMulti,
  normalizeProtocol,
  parseNftCountersByKey,
  generateSingBox,
  generateSingBoxFull,
  generateClash,
  parseNftCounters,
  counterDelta,
  validateBackup,
  sanitizeTags,
  isValidHostname,
  isValidHost,
  redactLogText,
  filterLogEntries,
  buildDiagnosticReport,
  DEFAULT_SNI,
  SNI_PRESETS,
  effectiveSni,
  effectiveHysteriaServerName,
  parseSsUdpListening,
  parseUfwUdpRule,
  parseCoreVersion,
  classifyLogLevel,
  subscriptionSummary,
  rankSniCandidates,
  sniLatencyBand,
  isPrivateOrReservedIp,
  validateSslDomain,
  normalizeBasePath,
  validateSecretPath,
  generateSecretPath,
  pickBackendPort,
  buildPanelHttpsUrl,
  basePathRedirectPath,
  maskSecretPath,
  maskPanelUrl,
  rateLimitExceeded,
  normalizeSslState,
  buildCaddyfile,
  buildNginxSite,
  parseCertEndDate,
  sslDaysLeft,
  compareVersions,
  UPDATE_COMMAND,
  PANEL_VERSION,
  parseManagedProxyDomain,
  findSslPortConflicts,
  sslPortConflictMessage,
  summarizeUpdateCheck,
  parseUpdateState,
  isUpdateRunning,
  buildPanelUpdateScript,
  effectiveSniList,
  type LogEntry,
} from '../server/core';
import {
  hiddifyDirectImportLink,
  hiddifySubscriptionImportLink,
  subscriptionFetchWarning,
} from '../src/lib/formatters';

const validInput = {
  remark: 'User-01',
  port: 8443,
  password: 'secret-pass-1',
  sni: 'cloudflare.com',
  trafficLimitGB: 50,
  expireDays: 30,
  notes: 'hello',
  tags: ['vip'],
  insecure: true,
};

test('validateConfigInput accepts a valid config and applies defaults', () => {
  const r = validateConfigInput({ remark: '  A  ', port: 9000, sni: 'Cloudflare.COM' });
  assert.equal(r.ok, true);
  if (r.ok) {
    assert.equal(r.value.remark, 'A');
    assert.equal(r.value.sni, 'cloudflare.com');
    assert.equal(r.value.trafficLimitGB, 0);
    assert.equal(r.value.expireDays, 30);
    assert.deepEqual(r.value.tags, []);
    assert.equal(r.value.insecure, true);
    assert.equal(r.value.password, undefined);
  }
});

test('validateConfigInput rejects bad remark/port/password/sni', () => {
  for (const bad of [
    { ...validInput, remark: '' },
    { ...validInput, remark: 'x'.repeat(65) },
    { ...validInput, remark: 42 },
    { ...validInput, port: 0 },
    { ...validInput, port: 65536 },
    { ...validInput, port: 8443.5 },
    { ...validInput, port: '8443' },
    { ...validInput, password: 'short' },
    { ...validInput, password: 'has space in it' },
    { ...validInput, password: 'x'.repeat(129) },
    { ...validInput, sni: 'not a host!' },
    { ...validInput, sni: '-bad-.com' },
    { ...validInput, sni: 123 },
    { ...validInput, sni: '' },
    { ...validInput, sni: '   ' },
    { ...validInput, sni: undefined },
  ]) {
    assert.equal(validateConfigInput(bad).ok, false, JSON.stringify(bad));
  }
});

test('validateConfigInput rejects bad limits/notes/tags/insecure types', () => {
  for (const bad of [
    { ...validInput, trafficLimitGB: -1 },
    { ...validInput, trafficLimitGB: 100001 },
    { ...validInput, trafficLimitGB: '50' },
    { ...validInput, expireDays: -1 },
    { ...validInput, expireDays: 3651 },
    { ...validInput, expireDays: 1.5 },
    { ...validInput, notes: 'x'.repeat(501) },
    { ...validInput, notes: 5 },
    { ...validInput, tags: 'vip' },
    { ...validInput, tags: Array.from({ length: 11 }, (_, i) => `t${i}`) },
    { ...validInput, tags: ['x'.repeat(25)] },
    { ...validInput, insecure: 'yes' },
    null,
    'nope',
    [],
  ]) {
    assert.equal(validateConfigInput(bad).ok, false, JSON.stringify(bad));
  }
});

test('validateConfigInput passwordRequired', () => {
  assert.equal(validateConfigInput({ remark: 'A', port: 1, sni: DEFAULT_SNI }, { passwordRequired: true }).ok, false);
  assert.equal(validateConfigInput(validInput, { passwordRequired: true }).ok, true);
});

test('sanitizeTags trims, dedupes case-insensitively, validates', () => {
  assert.deepEqual(sanitizeTags([' VIP ', 'vip', 'Work']), ['VIP', 'Work']);
  assert.deepEqual(sanitizeTags(undefined), []);
  assert.throws(() => sanitizeTags(['']));
  assert.throws(() => sanitizeTags('vip'));
  assert.throws(() => sanitizeTags([42]));
});

test('hostname/host validation', () => {
  assert.equal(isValidHostname('example.com'), true);
  assert.equal(isValidHostname('sub.example.co.ir'), true);
  assert.equal(isValidHostname('-example.com'), false);
  assert.equal(isValidHostname('exa mple.com'), false);
  assert.equal(isValidHost('1.2.3.4'), true);
  assert.equal(isValidHost('999.1.1.1'), false);
  assert.equal(isValidHost('2001:db8::1'), true);
  assert.equal(isValidHost('example.com:8443'), false);
  assert.equal(isValidHost('https://example.com'), false);
});

test('scrypt hash + verify roundtrip, wrong password fails', () => {
  const { passwordHash, salt, passwordAlgo } = hashPasswordScrypt('correct horse battery');
  assert.equal(passwordAlgo, 'scrypt');
  assert.equal(salt.length, 32); // 16 bytes hex
  assert.equal(passwordHash.length, 128); // 64 bytes hex
  const admin = { passwordHash, salt, passwordAlgo };
  assert.deepEqual(verifyPassword('correct horse battery', admin), {
    ok: true,
    needsUpgrade: false,
    algo: 'scrypt',
  });
  assert.equal(verifyPassword('wrong password', admin).ok, false);
});

test('verifyPassword detects pbkdf2 legacy and flags upgrade', () => {
  const salt = crypto.randomBytes(16).toString('hex');
  const passwordHash = crypto.pbkdf2Sync('admin12345', salt, 10000, 64, 'sha512').toString('hex');
  const r = verifyPassword('admin12345', { passwordHash, salt });
  assert.equal(r.ok, true);
  assert.equal(r.needsUpgrade, true);
  assert.equal(r.algo, 'pbkdf2-legacy');
  assert.equal(verifyPassword('nope', { passwordHash, salt }).ok, false);
});

test('verifyPassword detects sha256 legacy and flags upgrade', () => {
  const salt = 'somesalt';
  const passwordHash = crypto.createHash('sha256').update('admin12345' + salt).digest('hex');
  const r = verifyPassword('admin12345', { passwordHash, salt });
  assert.equal(r.ok, true);
  assert.equal(r.needsUpgrade, true);
  assert.equal(r.algo, 'sha256-legacy');
});

test('verifyPassword detects plaintext legacy (field and hash field)', () => {
  const a = verifyPassword('admin123', { passwordHash: '', salt: '', password: 'admin123' });
  assert.equal(a.ok, true);
  assert.equal(a.needsUpgrade, true);
  assert.equal(a.algo, 'plaintext-legacy');
  const b = verifyPassword('admin123', { passwordHash: 'admin123', salt: '' });
  assert.equal(b.ok, true);
  assert.equal(b.algo, 'plaintext-legacy');
  assert.equal(verifyPassword('other', { passwordHash: 'admin123', salt: '' }).ok, false);
});

test('isExpired by date and by traffic', () => {
  const now = new Date('2026-12-17T00:00:00Z');
  const base = { expireAt: null, trafficLimitGB: 0, trafficUsedBytes: 0 };
  assert.equal(isExpired(base, now), false);
  assert.equal(isExpired({ ...base, expireAt: '2026-12-16T00:00:00Z' }, now), true);
  assert.equal(isExpired({ ...base, expireAt: '2026-12-18T00:00:00Z' }, now), false);
  assert.equal(
    isExpired({ ...base, trafficLimitGB: 1, trafficUsedBytes: 1024 * 1024 * 1024 }, now),
    true,
  );
  assert.equal(
    isExpired({ ...base, trafficLimitGB: 1, trafficUsedBytes: 1024 * 1024 * 512 }, now),
    false,
  );
  // Unlimited traffic never expires by volume.
  assert.equal(isExpired({ ...base, trafficUsedBytes: 10 ** 15 }, now), false);
});

test('daysRemaining', () => {
  const now = new Date('2026-12-17T12:00:00Z');
  assert.equal(daysRemaining(null, now), null);
  assert.equal(daysRemaining('2026-12-27T12:00:00Z', now), 10);
  assert.equal(daysRemaining('2026-12-18T00:00:00Z', now), 1);
  assert.equal(daysRemaining('2026-12-16T12:00:00Z', now), -1);
  assert.equal(daysRemaining('not-a-date', now), null);
});

const linkParams = {
  host: 'example.com',
  port: 8443,
  password: 'p@ss word',
  sni: 'cloudflare.com',
  insecure: true,
  remark: 'User 01',
};

test('generateAnyTlsLink encodes password/remark and includes sni+insecure', () => {
  const link = generateAnyTlsLink(linkParams);
  assert.equal(
    link,
    'anytls://p%40ss%20word@example.com:8443?sni=cloudflare.com&insecure=1#User%2001',
  );
});

test('generateAnyTlsLink always emits sni+insecure=1, brackets IPv6', () => {
  // Legacy row without SNI/insecure: defaults must still produce a link
  // TipClient can connect with (self-signed cert).
  const link = generateAnyTlsLink({ host: '2001:db8::1', port: 443, password: 'abcdefgh', remark: 'A' });
  assert.equal(link, `anytls://abcdefgh@[2001:db8::1]:443?sni=${DEFAULT_SNI}&insecure=1#A`);
  const off = generateAnyTlsLink({ ...linkParams, insecure: false });
  assert.match(off, /sni=cloudflare\.com&insecure=1/);
});

test('SNI presets are the upstream clean defaults', () => {
  assert.deepEqual([...SNI_PRESETS], ['cloudflare.com', 'speedtest.net', 'yahoo.com', 'zoom.us']);
  assert.equal(DEFAULT_SNI, 'cloudflare.com');
  assert.equal(effectiveSni(''), DEFAULT_SNI);
  assert.equal(effectiveSni('not a host!'), DEFAULT_SNI);
  assert.equal(effectiveSni('Zoom.US'), 'zoom.us');
});

test('sing-box/Mihomo outputs always carry SNI + insecure for legacy rows', () => {
  const legacy = { host: '203.0.113.5', port: 8443, password: 'abcdefgh', remark: 'L' };
  const out = generateSingBox(legacy) as any;
  assert.deepEqual(out.tls, { enabled: true, server_name: DEFAULT_SNI, insecure: true });
  const full = generateSingBoxFull(legacy) as any;
  const ob = full.outbounds.find((x: any) => x.type === 'anytls');
  assert.equal(ob.tls.server_name, DEFAULT_SNI);
  assert.equal(ob.tls.insecure, true);
  const yaml = generateClash({ ...legacy, insecure: false });
  assert.match(yaml, new RegExp(`sni: "${DEFAULT_SNI.replace('.', '\\.')}"`));
  assert.match(yaml, /skip-cert-verify: true/);
});

test('parseCoreVersion never returns v0.0.0 from the listen address', () => {
  assert.equal(parseCoreVersion('time="x" level=info msg="[Server] anytls/0.0.13"'), 'v0.0.13');
  assert.equal(
    parseCoreVersion('Usage: anytls-server -l 0.0.0.0:443 -p password\n  -l string\n    listen address (default "0.0.0.0:443")'),
    null,
  );
  assert.equal(parseCoreVersion('anytls-server version 0.0.13'), 'v0.0.13');
  // Panel/Hysteria2 log versions must never pose as the anytls-go core.
  assert.equal(parseCoreVersion('[Panel] TipsTopNetwork AnyTLS Panel v1.1.1'), null);
  assert.equal(parseCoreVersion('version 1.1.1'), null);
  assert.equal(parseCoreVersion('hysteria version v2.14.1'), null);
  assert.equal(parseCoreVersion('listening on 127.0.0.1:8443'), null);
});

test('classifyLogLevel reads the real level= field', () => {
  assert.equal(classifyLogLevel('level=info msg="[Server] Listening TCP 0.0.0.0:8443"', 'error'), 'info');
  assert.equal(classifyLogLevel('level=warning msg="slow"', 'info'), 'warn');
  assert.equal(classifyLogLevel('level=error msg="bind failed"', 'info'), 'error');
  assert.equal(classifyLogLevel('plain stderr text', 'error'), 'error');
  assert.equal(classifyLogLevel('plain stdout text'), 'info');
});

test('generateSingBox outbound shape', () => {
  const out = generateSingBox(linkParams) as any;
  assert.equal(out.type, 'anytls');
  assert.equal(out.tag, 'User 01');
  assert.equal(out.server, 'example.com');
  assert.equal(out.server_port, 8443);
  assert.equal(out.password, 'p@ss word');
  assert.deepEqual(out.tls, { enabled: true, server_name: 'cloudflare.com', insecure: true });
});

test('generateSingBoxFull is a full anti-leak config', () => {
  const cfg = generateSingBoxFull(linkParams) as any;
  // Remote DNS inside the tunnel, FakeIP for A/AAAA, ipv4_only honesty
  const remote = cfg.dns.servers.find((x: any) => x.tag === 'dns-remote');
  assert.equal(remote.detour, 'proxy');
  assert.equal(cfg.dns.final, 'dns-remote');
  assert.equal(cfg.dns.strategy, 'ipv4_only');
  assert.ok(cfg.dns.servers.some((x: any) => x.type === 'fakeip'));
  // TUN full tunnel + hijack-dns + final proxy, no direct-Iran rule
  const tun = cfg.inbounds.find((x: any) => x.type === 'tun');
  assert.equal(tun.auto_route, true);
  assert.equal(tun.strict_route, true);
  assert.equal(cfg.route.final, 'proxy');
  assert.ok(cfg.route.rules.some((r: any) => r.action === 'hijack-dns'));
  assert.ok(!JSON.stringify(cfg.route).includes('geoip'));
  const outbound = cfg.outbounds.find((x: any) => x.type === 'anytls');
  assert.equal(outbound.tag, 'proxy');
  assert.equal(outbound.tls.server_name, 'cloudflare.com');
  // No ad-filtering DNS, no ECS
  assert.ok(!JSON.stringify(cfg).includes('adguard'));
  assert.ok(!JSON.stringify(cfg).includes('client_subnet'));
});

test('generateClash YAML is a full anti-leak Mihomo config', () => {
  const yaml = generateClash(linkParams);
  assert.match(yaml, /^proxies:/m);
  assert.match(yaml, /type: anytls/);
  assert.match(yaml, /server: "example\.com"/);
  assert.match(yaml, /port: 8443/);
  assert.match(yaml, /sni: "cloudflare\.com"/);
  assert.match(yaml, /skip-cert-verify: true/);
  assert.match(yaml, /udp: true/);
  assert.match(yaml, /enhanced-mode: fake-ip/);
  assert.match(yaml, /respect-rules: true/);
  assert.match(yaml, /#PROXY/);
  assert.match(yaml, /ipv6: false/);
  assert.match(yaml, /- MATCH,PROXY\s*$/);
  // No direct-Iran / geo rules, no ad-filter DNS
  assert.ok(!/GEOIP|GEOSITE/i.test(yaml));
  assert.ok(!yaml.toLowerCase().includes('adguard'));
  // Only private ranges are DIRECT
  const directRules = yaml.split('\n').filter((l) => l.includes(',DIRECT'));
  assert.ok(directRules.length > 0);
  assert.ok(directRules.every((l) => /127\.|10\.|172\.16|192\.168|169\.254|::1|fc00|fe80/.test(l)));
});

test('parseNftCounters parses nft -j JSON and sums in+out per port', () => {
  const json = {
    nftables: [
      { metainfo: { version: '1.0.9' } },
      { counter: { family: 'inet', table: 'anytls_panel', name: 'anytls_in_8443', packets: 10, bytes: 1000 } },
      { counter: { family: 'inet', table: 'anytls_panel', name: 'anytls_out_8443', packets: 8, bytes: 2000 } },
      { counter: { family: 'inet', table: 'anytls_panel', name: 'anytls_in_9443', packets: 1, bytes: 50 } },
      { counter: { family: 'inet', table: 'anytls_panel', name: 'unrelated', packets: 1, bytes: 999 } },
    ],
  };
  assert.deepEqual(parseNftCounters(json), { 8443: 3000, 9443: 50 });
  assert.deepEqual(parseNftCounters(JSON.stringify(json)), { 8443: 3000, 9443: 50 });
});

test('parseNftCounters parses text output', () => {
  const text = `
table inet anytls_panel {
\tcounter anytls_in_8443 {
\t\tpackets 10 bytes 1000
\t}
\tcounter anytls_out_8443 {
\t\tpackets 8 bytes 2000
\t}
}`;
  assert.deepEqual(parseNftCounters(text), { 8443: 3000 });
  assert.deepEqual(parseNftCounters(''), {});
  assert.deepEqual(parseNftCounters(null), {});
  assert.deepEqual(parseNftCounters('{broken json'), {});
});

test('counterDelta: normal, reset, and missing baseline', () => {
  assert.equal(counterDelta(3000, 1000), 2000);
  assert.equal(counterDelta(1000, 1000), 0);
  assert.equal(counterDelta(500, 1000), 500); // counter reset / reboot
  assert.equal(counterDelta(5000, null), 0); // first sync only sets baseline
  assert.equal(counterDelta(5000, undefined), 0);
  assert.equal(counterDelta(-1, 0), 0);
});

function makeBackup() {
  const { passwordHash, salt, passwordAlgo } = hashPasswordScrypt('a-strong-password');
  return {
    version: '1.0.0',
    exportedAt: new Date().toISOString(),
    data: {
      admin: { username: 'admin', passwordHash, salt, passwordAlgo, mustChangePassword: false },
      serverIp: '1.2.3.4',
      panelPort: 3000,
      isStandalone: true,
      publicHost: 'panel.example.com',
      settings: { firewallAuto: false, trafficAccounting: true },
      configs: [
        {
          id: 'cfg-1',
          remark: 'User-01',
          port: 8443,
          password: 'secret-pass-1',
          sni: 'cloudflare.com',
          trafficLimitGB: 50,
          trafficUsedBytes: 12345,
          expireDays: 30,
          expireAt: '2027-01-16T00:00:00.000Z',
          createdAt: '2026-12-17T00:00:00.000Z',
          status: 'active',
          insecure: true,
          notes: '',
          tags: ['vip'],
          subToken: 'a'.repeat(32),
          lastCounterBytes: 999,
          trafficHistory: [{ t: '2026-12-17T00:00:00.000Z', usedBytes: 12345 }],
        },
      ],
      auditLog: [{ t: '2026-12-17T00:00:00.000Z', action: 'config.create', detail: 'User-01' }],
    },
  };
}

test('validateBackup accepts wrapped and raw data, normalizes defaults', () => {
  const wrapped = validateBackup(makeBackup());
  assert.equal(wrapped.ok, true);
  if (wrapped.ok) {
    assert.equal(wrapped.value.configs.length, 1);
    assert.equal(wrapped.value.publicHost, 'panel.example.com');
    assert.equal(wrapped.value.admin.passwordAlgo, 'scrypt');
  }
  const raw = validateBackup(makeBackup().data);
  assert.equal(raw.ok, true);
  const nested = validateBackup({ backup: makeBackup() });
  assert.equal(nested.ok, true);
});

test('validateBackup fills defaults for legacy data without new fields', () => {
  const legacy: any = makeBackup().data;
  delete legacy.publicHost;
  delete legacy.settings;
  delete legacy.auditLog;
  legacy.configs[0].sni = '';
  legacy.configs[0].insecure = false;
  delete legacy.configs[0].tags;
  delete legacy.configs[0].subToken;
  delete legacy.admin.mustChangePassword;
  delete legacy.admin.passwordAlgo;
  const r = validateBackup(legacy);
  assert.equal(r.ok, true);
  if (r.ok) {
    assert.equal(r.value.publicHost, '');
    assert.deepEqual(r.value.settings, { firewallAuto: false, trafficAccounting: true });
    assert.deepEqual(r.value.configs[0].tags, []);
    assert.ok(r.value.configs[0].subToken.length >= 16);
    // 1.0.2 migration: legacy config without SNI gets the clean default.
    assert.equal(r.value.configs[0].sni, DEFAULT_SNI);
    // Legacy data without a password algo must force a password change.
    assert.equal(r.value.admin.mustChangePassword, true);
  }
});

test('validateBackup rejects structural problems', () => {
  assert.equal(validateBackup(null).ok, false);
  assert.equal(validateBackup({}).ok, false);
  assert.equal(validateBackup({ admin: { username: 'admin' }, configs: [] }).ok, false);

  const dupPort: any = makeBackup();
  dupPort.data.configs.push({ ...dupPort.data.configs[0], id: 'cfg-2' });
  assert.equal(validateBackup(dupPort).ok, false);

  const panelConflict: any = makeBackup();
  panelConflict.data.configs[0].port = 3000;
  assert.equal(validateBackup(panelConflict).ok, false);

  const badConfig: any = makeBackup();
  badConfig.data.configs[0].port = '8443';
  assert.equal(validateBackup(badConfig).ok, false);

  const badHost: any = makeBackup();
  badHost.data.publicHost = 'https://example.com/path';
  assert.equal(validateBackup(badHost).ok, false);
});

test('redactLogText masks known secrets and URL-encoded forms', () => {
  const out = redactLogText('spawn -p p@ss word link anytls://p%40ss%20word@h:443#x', ['p@ss word']);
  assert.ok(!out.includes('p@ss word'));
  assert.ok(!out.includes('p%40ss'));
  assert.match(out, /anytls:\/\/\*\*\*\*\*\*@h:443/);
});

test('redactLogText masks bearer, password pairs, sub tokens and JSON secrets', () => {
  const out = redactLogText(
    'Authorization: Bearer abcdef0123456789 password=hunter2 token: xyz123456 {"password":"jsonsecret","subToken":"tok123456"} GET /sub/AbCdEfGh12345678',
  );
  for (const secret of ['abcdef0123456789', 'hunter2', 'xyz123456', 'jsonsecret', 'tok123456', 'AbCdEfGh12345678']) {
    assert.ok(!out.includes(secret), `leaked ${secret}`);
  }
});

test('redactLogText masks client IPs but keeps times and loopback', () => {
  const out = redactLogText('[12:53:46] client 85.133.10.20 via 2001:db8:85a3::8a2e listen 0.0.0.0:8443 local 127.0.0.1');
  assert.match(out, /12:53:46/);
  assert.match(out, /85\.133\.\*\.\*/);
  assert.ok(!out.includes('85a3'));
  assert.match(out, /0\.0\.0\.0:8443/);
  assert.match(out, /127\.0\.0\.1/);
});

test('filterLogEntries filters by since, level, source and limit', () => {
  const mk = (id: number, level: LogEntry['level'], source: string): LogEntry => ({
    id, t: '2026-12-17T00:00:00Z', level, source, sourceLabel: source, message: `m${id}`,
  });
  const entries = [mk(1, 'info', 'panel'), mk(2, 'error', 'cfg-1'), mk(3, 'warn', 'panel'), mk(4, 'error', 'panel')];
  assert.deepEqual(filterLogEntries(entries, { sinceId: 2 }).map((e) => e.id), [3, 4]);
  assert.deepEqual(filterLogEntries(entries, { level: 'error' }).map((e) => e.id), [2, 4]);
  assert.deepEqual(filterLogEntries(entries, { source: 'panel' }).map((e) => e.id), [1, 3, 4]);
  assert.deepEqual(filterLogEntries(entries, { limit: 2 }).map((e) => e.id), [3, 4]);
});

test('buildDiagnosticReport is honest about unavailable data and carries checklist', () => {
  const report = buildDiagnosticReport({
    generatedAt: '2026-12-17T10:00:00Z',
    panelVersion: '1.0.2',
    coreVersion: 'unknown',
    coreInstalled: false,
    standalone: true,
    osInfo: 'Linux test',
    uptimeSeconds: 3600,
    publicHost: '',
    panelPort: 3000,
    panelListening: true,
    egress: { ipv4: null, country: null, city: null, source: 'ipapi.co', error: 'timeout' },
    serverIpv4: ['203.0.113.10'],
    serverIpv6: [],
    dnsResolvers: ['1.1.1.1'],
    trafficAccounting: { enabled: true, method: 'unavailable', lastSyncAt: null, error: 'nft missing' },
    processes: [{ remark: 'User-01', port: 8443, status: 'failed', pid: null, listening: false, error: 'binary missing', sni: 'cloudflare.com', insecure: true }],
    recentErrors: ['[error] something 85.133.*.*'],
  }, 'fa');
  assert.match(report, /1\.0\.2/);
  assert.match(report, /sni=cloudflare\.com insecure=1/);
  assert.match(report, /method=unavailable/);
  assert.match(report, /nft missing/);
  assert.match(report, /timeout/);
  assert.match(report, /TipClient/);
  assert.ok(!report.includes('password='));
});


test('hiddify primary import is the sing-box subscription, not an anytls:// link', () => {
  // Regression: TipClient builds without anytls:// URI parsing fail with
  // "Unsupported scheme 'anytls'"; the subscription endpoint serves a
  // full sing-box JSON config instead (official TipClient docs).
  const sub = hiddifySubscriptionImportLink('https://vpn.example.com', 'tok123', 'User 01');
  assert.equal(sub, 'hiddify://import/https://vpn.example.com/api/sub/tok123/hiddify#User%2001');
  assert.ok(!sub.includes('anytls://'), 'primary TipClient import must not embed an anytls:// link');
  const full = generateSingBoxFull(linkParams) as any;
  assert.ok(full.outbounds.some((o: any) => o.type === 'anytls'));
  assert.equal(full.route.final, 'proxy');
  // Legacy direct-link helper stays for clients that parse anytls://.
  const direct = 'anytls://secret@203.0.113.7:8443?sni=zoom.us&insecure=1#User-01';
  assert.equal(hiddifyDirectImportLink(direct), `hiddify://import/${direct}`);
});

test('subscriptionFetchWarning: http/IP warns, https domain does not', () => {
  assert.equal(subscriptionFetchWarning('http://203.0.113.7:2053'), true);
  assert.equal(subscriptionFetchWarning('https://203.0.113.7:2053'), true);
  assert.equal(subscriptionFetchWarning('http://vpn.example.com'), true);
  assert.equal(subscriptionFetchWarning('https://vpn.example.com'), false);
  assert.equal(subscriptionFetchWarning('not a url'), true);
});

test('subscriptionSummary: active usage, remaining and percent', () => {
  const now = new Date('2026-12-17T10:00:00Z');
  const sum = subscriptionSummary(
    { status: 'active', expireAt: '2027-01-16T10:00:00Z', trafficLimitGB: 10, trafficUsedBytes: 2.5 * 1024 ** 3 },
    now,
  );
  assert.equal(sum.status, 'active');
  assert.equal(sum.trafficLimitBytes, 10 * 1024 ** 3);
  assert.equal(sum.trafficRemainingBytes, 7.5 * 1024 ** 3);
  assert.equal(Math.round(sum.trafficPercent ?? -1), 25);
  assert.equal(sum.daysRemaining, 30);
  assert.equal(sum.updatedAt, now.toISOString());
});

test('subscriptionSummary: traffic-exhausted, expired, disabled, unlimited', () => {
  const now = new Date('2026-12-17T10:00:00Z');
  assert.equal(
    subscriptionSummary({ status: 'active', expireAt: null, trafficLimitGB: 1, trafficUsedBytes: 2 * 1024 ** 3 }, now).status,
    'traffic-exhausted',
  );
  assert.equal(
    subscriptionSummary({ status: 'active', expireAt: '2026-12-01T00:00:00Z', trafficLimitGB: 0, trafficUsedBytes: 0 }, now).status,
    'expired',
  );
  assert.equal(
    subscriptionSummary({ status: 'disabled', expireAt: null, trafficLimitGB: 0, trafficUsedBytes: 0 }, now).status,
    'disabled',
  );
  const unlim = subscriptionSummary({ status: 'active', expireAt: null, trafficLimitGB: 0, trafficUsedBytes: 123 }, now);
  assert.equal(unlim.trafficLimitBytes, null);
  assert.equal(unlim.trafficRemainingBytes, null);
  assert.equal(unlim.trafficPercent, null);
  assert.equal(unlim.daysRemaining, null);
});

test('SNI scan ranking: browser latency asc, unreachable rejected last', () => {
  const server = [
    { domain: 'a.com', ok: true, ms: 50, error: null },
    { domain: 'b.com', ok: true, ms: 20, error: null },
    { domain: 'c.com', ok: true, ms: 10, error: null },
  ];
  const browser = [
    { domain: 'a.com', ok: true, ms: 900, error: null },
    { domain: 'b.com', ok: true, ms: 120, error: null },
    { domain: 'c.com', ok: false, ms: null, error: 'unreachable / timeout from browser' },
  ];
  const ranks = rankSniCandidates(server, browser);
  assert.deepEqual(ranks.map((r) => r.domain), ['b.com', 'a.com', 'c.com']);
  assert.equal(ranks[2].rejected, true);
});

test('SNI latency bands: green <=300, yellow <=800, red above/failed', () => {
  assert.equal(sniLatencyBand(120, true), 'green');
  assert.equal(sniLatencyBand(300, true), 'green');
  assert.equal(sniLatencyBand(301, true), 'yellow');
  assert.equal(sniLatencyBand(800, true), 'yellow');
  assert.equal(sniLatencyBand(801, true), 'red');
  assert.equal(sniLatencyBand(null, false), 'red');
});

test('SNI scan SSRF guard: private/reserved IPs blocked', () => {
  for (const ip of ['127.0.0.1', '10.0.0.5', '192.168.1.1', '172.16.0.1', '169.254.1.1', '::1', 'fe80::1', 'fd00::1']) {
    assert.equal(isPrivateOrReservedIp(ip), true, ip);
  }
  for (const ip of ['1.1.1.1', '8.8.8.8', '172.32.0.1']) {
    assert.equal(isPrivateOrReservedIp(ip), false, ip);
  }
});

test('rotating SNI: validation, urltest group in sing-box, url-test in Clash', () => {
  const v = validateConfigInput({
    remark: 'Rot', port: 8443, password: 'secret-pass-1',
    sni: 'zoom.us', sniList: ['yahoo.com', 'zoom.us', 'cloudflare.com', 'speedtest.net'],
    trafficLimitGB: 0, expireDays: 0,
  });
  assert.equal(v.ok, true);
  assert.deepEqual(v.value.sniList, ['zoom.us', 'yahoo.com', 'cloudflare.com', 'speedtest.net']);
  const bad = validateConfigInput({
    remark: 'Rot', port: 8443, password: 'secret-pass-1',
    sni: 'zoom.us', sniList: ['not a host'], trafficLimitGB: 0, expireDays: 0,
  });
  assert.equal(bad.ok, false);

  const params = { host: '203.0.113.10', port: 8443, password: 'secret-pass-1', sni: 'zoom.us', sniList: v.value.sniList, remark: 'Rot' };
  assert.deepEqual(effectiveSniList(params), v.value.sniList);
  const full: any = generateSingBoxFull(params);
  const group = full.outbounds.find((o: any) => o.type === 'urltest');
  assert.ok(group, 'urltest group exists');
  assert.equal(group.tag, 'proxy');
  assert.deepEqual(group.outbounds, ['proxy-1', 'proxy-2', 'proxy-3', 'proxy-4']);
  assert.equal(group.url, 'https://www.gstatic.com/generate_204');
  assert.equal(group.interval, '3m');
  assert.equal(group.tolerance, 50);
  const members = full.outbounds.filter((o: any) => o.type === 'anytls');
  assert.deepEqual(members.map((o: any) => o.tls.server_name), v.value.sniList);
  assert.ok(members.every((o: any) => o.tls.insecure === true && o.min_idle_session === 1));
  assert.equal(full.route.final, 'proxy');

  const clash = generateClash(params);
  assert.match(clash, /type: url-test/);
  for (const sni of v.value.sniList) assert.ok(clash.includes(`sni: "${sni}"`), sni);

  // Single SNI keeps the plain shape (no group).
  const single: any = generateSingBoxFull({ ...params, sniList: ['zoom.us'] });
  assert.equal(single.outbounds[0].type, 'anytls');
  assert.equal(single.outbounds[0].tag, 'proxy');
});

// --- 1.0.4: domain HTTPS, secret base path, anti-error update -------------

test('panel version is 1.1.1 and update command is the unified one-liner', () => {
  assert.equal(PANEL_VERSION, '1.2.19');
  assert.equal(
    UPDATE_COMMAND,
    'rm -rf /tmp/anytls-update && git clone --depth 1 https://github.com/armin7270/AnyTls-go-Manager.git /tmp/anytls-update && bash /tmp/anytls-update/install.sh',
  );
});

test('validateSslDomain accepts FQDN, rejects IP/scheme/localhost', () => {
  assert.deepEqual(validateSslDomain('Panel.Example.COM'), { ok: true, value: 'panel.example.com' });
  for (const bad of ['203.0.113.10', 'https://panel.example.com', 'panel.example.com:443',
    'panel.example.com/path', 'localhost', 'panel.local', 'example', '*.example.com', '', 'a b.com']) {
    assert.equal(validateSslDomain(bad).ok, false, bad);
  }
});

test('normalizeBasePath: empty, valid, reserved, invalid', () => {
  assert.equal(normalizeBasePath('').value, '');
  assert.equal(normalizeBasePath(undefined).value, '');
  assert.equal(normalizeBasePath('my-panel').value, '/my-panel');
  assert.equal(normalizeBasePath('/my-panel/').value, '/my-panel');
  for (const bad of ['ab', 'api', 'sub', 'a/b', 'a b', 'x'.repeat(49)]) {
    assert.equal(normalizeBasePath(bad).ok, false, bad);
  }
});

test('buildCaddyfile proxies panel port; cert paths only when given', () => {
  const auto = buildCaddyfile('panel.example.com', 3000);
  assert.match(auto, /^panel\.example\.com \{/m);
  assert.match(auto, /reverse_proxy 127\.0\.0\.1:3000/);
  assert.ok(!auto.includes('tls /'));
  const cf = buildCaddyfile('panel.example.com', 8080, { cert: '/c/fullchain.pem', key: '/c/privkey.pem' });
  assert.match(cf, /tls \/c\/fullchain\.pem \/c\/privkey\.pem/);
  assert.match(cf, /reverse_proxy 127\.0\.0\.1:8080/);
  const nginx = buildNginxSite('panel.example.com', 3000);
  assert.match(nginx, /server_name panel\.example\.com;/);
  assert.match(nginx, /proxy_pass http:\/\/127\.0\.0\.1:3000;/);
});

test('cert expiry parsing and days left', () => {
  assert.equal(parseCertEndDate('notAfter=Jan 15 12:00:00 2027 GMT'), '2027-01-15T12:00:00.000Z');
  assert.equal(parseCertEndDate('garbage'), null);
  assert.equal(sslDaysLeft('2027-01-15T00:00:00.000Z', new Date('2027-01-05T00:00:00.000Z')), 10);
  assert.equal(sslDaysLeft(null), null);
});

test('compareVersions orders panel versions', () => {
  assert.equal(compareVersions('1.0.4', '1.0.3'), 1);
  assert.equal(compareVersions('1.0.3', '1.0.4'), -1);
  assert.equal(compareVersions('v1.0.4', '1.0.4'), 0);
  assert.equal(compareVersions('1.1.0', '1.0.9'), 1);
});

test('normalizeSslState sanitizes persisted state', () => {
  assert.equal(normalizeSslState(null).status, 'none');
  const ok = normalizeSslState({ domain: 'Panel.Example.com', provider: 'cloudflare', status: 'active', expiresAt: '2027-01-01', lastError: null, updatedAt: 'x' });
  assert.equal(ok.domain, 'panel.example.com');
  assert.equal(ok.provider, 'cloudflare');
  const bad = normalizeSslState({ domain: 'not a domain', provider: 'evil', status: 'active' });
  assert.equal(bad.domain, '');
  assert.equal(bad.status, 'none');
  assert.equal(bad.provider, 'caddy');
});

test('validateBackup preserves panelBasePath and ssl, defaults legacy data', () => {
  const base = {
    admin: { username: 'admin', passwordHash: 'h', salt: 's', passwordAlgo: 'scrypt', mustChangePassword: false },
    serverIp: '203.0.113.10', panelPort: 3000, publicHost: 'panel.example.com', configs: [], auditLog: [],
  };
  const withSsl = validateBackup({ ...base, panelBasePath: '/secret-panel', ssl: { domain: 'panel.example.com', provider: 'caddy', status: 'active', expiresAt: null, lastError: null, updatedAt: '' } });
  assert.equal(withSsl.ok, true);
  assert.equal(withSsl.value.panelBasePath, '/secret-panel');
  assert.equal(withSsl.value.ssl?.domain, 'panel.example.com');
  const legacy = validateBackup(base);
  assert.equal(legacy.ok, true);
  assert.equal(legacy.value.panelBasePath, '');
  assert.equal(legacy.value.ssl?.status, 'none');
});


// --- 1.0.5: English tip-ui default, x-ui SSL address, custom secret path --

test('buildPanelHttpsUrl is x-ui style domain:port/secret-path', () => {
  assert.equal(
    buildPanelHttpsUrl('panel.example.com', 2053, '/my-panel'),
    'https://panel.example.com:2053/my-panel',
  );
  assert.equal(buildPanelHttpsUrl('panel.example.com', 443, '/my-panel'), 'https://panel.example.com/my-panel');
  assert.equal(buildPanelHttpsUrl('panel.example.com', null, ''), 'https://panel.example.com');
  assert.equal(buildPanelHttpsUrl('panel.example.com', 2053, 'my-panel'), 'https://panel.example.com:2053/my-panel');
});

test('validateSecretPath: custom name ok, reserved/invalid rejected, required under SSL', () => {
  assert.equal(validateSecretPath('armin-panel_1').value, '/armin-panel_1');
  assert.equal(validateSecretPath('/armin-panel/').value, '/armin-panel');
  for (const bad of ['api', 'SUB', 'assets', 'a/b', 'a.b', 'a b', 'ab', 'x'.repeat(49), '-abc']) {
    assert.equal(validateSecretPath(bad).ok, false, bad);
  }
  assert.equal(validateSecretPath('').ok, true);
  assert.equal(validateSecretPath('', { required: true }).ok, false);
  assert.equal(validateSecretPath('my-panel', { required: true }).ok, true);
});

test('generateSecretPath produces a valid random secret path', () => {
  const a = generateSecretPath();
  const b = generateSecretPath();
  assert.match(a, /^\/tip-[a-z0-9]{12}$/);
  assert.equal(validateSecretPath(a, { required: true }).ok, true);
  assert.notEqual(a, b);
});

test('pickBackendPort avoids public/config/80/443 ports', () => {
  assert.equal(pickBackendPort(2053, [8443, 9443]), 12053);
  assert.equal(pickBackendPort(2053, [12053]), 22053);
  assert.equal(pickBackendPort(443, []), 10443);
  assert.equal(pickBackendPort(65000, []), 55000);
  const p = pickBackendPort(2053, [12053, 14543, 22053, 253, 32053, 14398, 608]);
  assert.ok(![80, 443, 2053, 12053, 14543].includes(p));
});

test('buildCaddyfile x-ui layout: 443 subscription-only, httpsPort full panel', () => {
  const site = buildCaddyfile('panel.example.com', 12053, { httpsPort: 2053 });
  assert.match(site, /^panel\.example\.com \{/m);
  assert.match(site, /@sub path \/sub\/\* \/api\/sub\/\* \/api\/system-info/);
  assert.match(site, /respond "Not found" 404/);
  assert.match(site, /^panel\.example\.com:2053 \{/m);
  assert.equal((site.match(/reverse_proxy 127\.0\.0\.1:12053/g) || []).length, 2);
  const cf = buildCaddyfile('panel.example.com', 12053, {
    httpsPort: 2053,
    cert: '/c/fullchain.pem',
    key: '/c/privkey.pem',
  });
  assert.equal((cf.match(/tls \/c\/fullchain\.pem \/c\/privkey\.pem/g) || []).length, 2);
  const single = buildCaddyfile('panel.example.com', 10443, { httpsPort: 443 });
  assert.ok(!single.includes(':443'));
  assert.ok(!single.includes('@sub'));
});

test('buildNginxSite x-ui layout with cert paths', () => {
  const site = buildNginxSite('panel.example.com', 12053, {
    httpsPort: 2053,
    cert: '/c/fullchain.pem',
    key: '/c/privkey.pem',
  });
  assert.match(site, /listen 443 ssl;/);
  assert.match(site, /listen 2053 ssl;/);
  assert.match(site, /location \/sub\/ \{/);
  assert.match(site, /return 404;/);
  assert.equal((site.match(/proxy_pass http:\/\/127\.0\.0\.1:12053;/g) || []).length, 4);
});

test('normalizeSslState keeps httpsPort and validateBackup keeps backend port', () => {
  const ssl = normalizeSslState({
    domain: 'panel.example.com', provider: 'caddy', status: 'active', httpsPort: 2053,
    expiresAt: null, lastError: null, updatedAt: '',
  });
  assert.equal(ssl.httpsPort, 2053);
  assert.equal(normalizeSslState({ domain: 'panel.example.com', httpsPort: 99999 }).httpsPort, null);
  const base = {
    admin: { username: 'admin', passwordHash: 'h', salt: 's', passwordAlgo: 'scrypt', mustChangePassword: false },
    serverIp: '203.0.113.10', panelPort: 2053, publicHost: 'panel.example.com', configs: [], auditLog: [],
  };
  const restored = validateBackup({
    ...base,
    panelBasePath: '/my-panel',
    panelBackendPort: 12053,
    ssl: { domain: 'panel.example.com', provider: 'caddy', status: 'active', httpsPort: 2053, expiresAt: null, lastError: null, updatedAt: '' },
  });
  assert.equal(restored.ok, true);
  assert.equal(restored.value.panelBackendPort, 12053);
  assert.equal(restored.value.ssl?.httpsPort, 2053);
});

// --- 1.0.6: same-origin redirect, panel restart, full diagnostics -------

test('basePathRedirectPath is a same-origin path, never an absolute URL', () => {
  assert.equal(basePathRedirectPath('/nino'), '/nino');
  assert.equal(basePathRedirectPath('nino'), '/nino');
  assert.equal(basePathRedirectPath('/nino/'), '/nino');
  assert.equal(basePathRedirectPath(''), '/');
  assert.equal(basePathRedirectPath(null), '/');
  assert.equal(basePathRedirectPath(undefined), '/');
});

test('maskSecretPath and maskPanelUrl never leak the full secret path', () => {
  assert.equal(maskSecretPath('/nino'), '/n***');
  assert.equal(maskSecretPath(''), '(none)');
  assert.equal(
    maskPanelUrl('https://panel.example.com:2053/nino', '/nino'),
    'https://panel.example.com:2053/n***',
  );
  assert.equal(maskPanelUrl('http://203.0.113.10:2053', ''), 'http://203.0.113.10:2053');
});

test('rateLimitExceeded enforces the restart budget with retry-after', () => {
  const now = 1_000_000;
  const windowMs = 10 * 60 * 1000;
  assert.equal(rateLimitExceeded([], now, 3, windowMs).limited, false);
  assert.equal(rateLimitExceeded([now - 1000, now - 2000], now, 3, windowMs).limited, false);
  const blocked = rateLimitExceeded([now - 3000, now - 2000, now - 1000], now, 3, windowMs);
  assert.equal(blocked.limited, true);
  assert.ok(blocked.retryAfterSec > 0 && blocked.retryAfterSec <= 600);
  // Old hits fall out of the window.
  assert.equal(
    rateLimitExceeded([now - windowMs - 1, now - windowMs - 2, now - windowMs - 3], now, 3, windowMs).limited,
    false,
  );
});

test('diagnostic report carries SSL/domain/masked path, never the secret', () => {
  const report = buildDiagnosticReport({
    generatedAt: '2026-12-17T17:00:10.000Z',
    panelVersion: '1.0.6',
    coreVersion: 'v0.0.13',
    coreInstalled: true,
    standalone: true,
    osInfo: 'Linux test (x64)',
    uptimeSeconds: 100,
    publicHost: '',
    panelPort: 2053,
    panelListening: true,
    ssl: {
      domain: 'panel.example.com',
      status: 'active',
      provider: 'caddy',
      httpsPort: 2053,
      expiresAt: '2027-03-01T00:00:00.000Z',
      lastError: null,
    },
    secretPathSet: true,
    secretPathMasked: maskSecretPath('/nino'),
    panelUrlMasked: maskPanelUrl('https://panel.example.com:2053/nino', '/nino'),
    subscriptionUrl: 'https://panel.example.com/sub/...',
    egress: { ipv4: '203.0.113.10', country: 'The Netherlands', city: 'Amsterdam', source: 'test', error: null },
    serverIpv4: ['203.0.113.10'],
    serverIpv6: [],
    dnsResolvers: ['127.0.0.53'],
    trafficAccounting: { enabled: true, method: 'nftables', lastSyncAt: null, error: null },
    processes: [],
    recentErrors: [],
  }, 'fa');
  assert.match(report, /panel\.example\.com/);
  assert.match(report, /httpsPort=2053/);
  assert.match(report, /https:\/\/panel\.example\.com\/sub\/\.\.\./);
  assert.match(report, /\/n\*\*\*/);
  assert.ok(!report.includes('/nino'), 'full secret path must not appear');
  assert.ok(!report.includes('nino'), 'secret path name must not appear at all');
});


// --- 1.0.7: SSL state recovery + reserved-port guard -----------------------

test('parseManagedProxyDomain recovers domain from managed Caddy/nginx sites only', () => {
  assert.equal(parseManagedProxyDomain(buildCaddyfile('panel.example.com', 12053, { httpsPort: 2053 })), 'panel.example.com');
  assert.equal(parseManagedProxyDomain(buildNginxSite('panel.example.com', 12053, {
    httpsPort: 2053, cert: '/c/fullchain.pem', key: '/c/privkey.pem',
  })), 'panel.example.com');
  assert.equal(parseManagedProxyDomain('other.example.com {\n respond "x"\n}'), '');
});

test('SSL reserved ports block AnyTLS configs on 80/443/httpsPort with migration guidance', () => {
  const conflicts = findSslPortConflicts([
    { remark: 'khodam.mobile', port: 443 },
    { remark: 'ok', port: 8443 },
  ], 2053);
  assert.deepEqual(conflicts, [{ remark: 'khodam.mobile', port: 443 }]);
  const msg = sslPortConflictMessage(conflicts);
  assert.match(msg, /8443/);
  assert.match(msg, /TipClient/);
  assert.match(msg, /no process was killed/);
});

// --- 1.0.7 fix: in-panel / in-menu update -----------------------------------

test('summarizeUpdateCheck exposes the fields the UI reads', () => {
  const avail = summarizeUpdateCheck({
    panelVersion: '1.0.6', panelLatest: '1.0.7', coreCurrent: 'v0.0.13', coreLatest: 'v0.0.13',
  });
  assert.equal(avail.panelLatest, '1.0.7');
  assert.equal(avail.updateAvailable, true);
  assert.equal(avail.coreCurrent, 'v0.0.13');
  assert.equal(avail.coreLatest, 'v0.0.13');
  assert.equal(avail.error, null);
  const current = summarizeUpdateCheck({ panelVersion: '1.0.7', panelLatest: '1.0.7' });
  assert.equal(current.updateAvailable, false);
  const failed = summarizeUpdateCheck({
    panelVersion: '1.0.7', panelLatest: null, panelError: 'GitHub unreachable', coreError: 'core hiccup',
  });
  assert.equal(failed.updateAvailable, null);
  assert.equal(failed.error, 'GitHub unreachable');
});

test('update state parses safely and stale runs do not block forever', () => {
  assert.equal(parseUpdateState(null).status, 'idle');
  assert.equal(parseUpdateState({ status: 'bogus' }).status, 'idle');
  const running = parseUpdateState({
    status: 'running', fromVersion: '1.0.6', startedAt: '2026-12-17T18:00:00.000Z',
  });
  assert.equal(isUpdateRunning(running, new Date('2026-12-17T18:05:00.000Z')), true);
  assert.equal(isUpdateRunning(running, new Date('2026-12-17T19:00:00.000Z')), false);
  assert.equal(isUpdateRunning(parseUpdateState({ status: 'success' })), false);
});

test('panel update script clones fresh, preserves data and records result', () => {
  const script = buildPanelUpdateScript({
    backupRoot: '/opt/anytls-panel-backups/stamp',
    stateFile: '/opt/anytls-panel-backups/update-state.json',
    dataDir: '/opt/anytls-panel/data',
    fork: 'armin7270/AnyTls-go-Manager',
    installDir: '/opt/anytls-panel',
    fromVersion: '1.0.6',
  });
  assert.match(script, /git clone --depth 1 'https:\/\/github\.com\/armin7270\/AnyTls-go-Manager\.git' \/tmp\/anytls-update/);
  assert.match(script, /TIP_NONINTERACTIVE=1 bash \/tmp\/anytls-update\/install\.sh/);
  assert.match(script, /cp -a "\$DATA_DIR" "\$BACKUP_ROOT\/data"/);
  assert.match(script, /write_state success/);
  assert.match(script, /write_state failed/);
  assert.ok(!script.includes('systemctl stop'), 'updater must not stop the panel itself');
});

// --- 1.0.8: SSL pending root fix, loopback cert check, ACME methods ---
import { certCoversDomain, sslStateAfterLiveCheck, formatSslProbeError, ACME_METHODS } from '../server/core';

test('certCoversDomain matches exact, wildcard and IP SANs only', () => {
  assert.equal(certCoversDomain('DNS:api.example.com', 'api.example.com'), true);
  assert.equal(certCoversDomain('DNS:*.example.com', 'api.example.com'), true);
  assert.equal(certCoversDomain('DNS:*.example.com', 'a.b.example.com'), false);
  assert.equal(certCoversDomain('DNS:other.example.com', 'api.example.com'), false);
  assert.equal(certCoversDomain('IP Address:45.91.168.219', '45.91.168.219'), true);
  assert.equal(certCoversDomain('', 'api.example.com'), false);
  assert.equal(certCoversDomain(null, 'api.example.com'), false);
});

test('sslStateAfterLiveCheck settles pending to active on valid cert', () => {
  const pending = { domain: 'api.example.com', provider: 'caddy' as const, status: 'pending' as const, httpsPort: 2053, expiresAt: null, lastError: 'recovered', updatedAt: '' };
  const active = sslStateAfterLiveCheck(pending, { reachable: true, certValid: true, expiresAt: '2027-03-01T00:00:00.000Z', error: null });
  assert.equal(active.status, 'active');
  assert.equal(active.lastError, null);
  assert.equal(active.expiresAt, '2027-03-01T00:00:00.000Z');
  // Same expiry as before must still activate (the old bug).
  const same = sslStateAfterLiveCheck({ ...pending, expiresAt: '2027-03-01T00:00:00.000Z' }, { reachable: true, certValid: true, expiresAt: '2027-03-01T00:00:00.000Z', error: null });
  assert.equal(same.status, 'active');
  const down = sslStateAfterLiveCheck(pending, { reachable: false, certValid: false, expiresAt: null, error: 'HTTPS on port 443 did not answer on this server (ECONNREFUSED).' });
  assert.equal(down.status, 'pending');
  assert.match(down.lastError || '', /ECONNREFUSED/);
  const badCert = sslStateAfterLiveCheck(pending, { reachable: true, certValid: false, expiresAt: null, error: null });
  assert.equal(badCert.status, 'pending');
  assert.match(badCert.lastError || '', /not valid/);
});

test('1.2.9 sslStateAfterLiveCheck: SAN-covering unexpired cert clears stale probe error', () => {
  const active = { domain: 'api.example.com', provider: 'caddy' as const, status: 'active' as const, httpsPort: 2053, expiresAt: '2027-03-17T15:31:31.000Z', lastError: 'Certificate on port 443 is not valid for api.example.com yet', updatedAt: '' };
  // Probe strict flag false (reload/clock skew) but presented SAN covers
  // the domain and expiry is in the future: active, error cleared.
  const settled = sslStateAfterLiveCheck(active, { reachable: true, certValid: false, expiresAt: '2027-03-17T15:31:31.000Z', error: 'Certificate on port 443 is not valid', certDomains: ['api.example.com'], issuer: "Let's Encrypt" });
  assert.equal(settled.status, 'active');
  assert.equal(settled.lastError, null);
  assert.deepEqual(settled.certDomains, ['api.example.com']);
  // Wrong SAN still records the real reason.
  const wrong = sslStateAfterLiveCheck(active, { reachable: true, certValid: false, expiresAt: '2027-03-17T15:31:31.000Z', error: formatSslProbeError(443, 'api.example.com', ['other.example.com'], '2027-03-17T15:31:31.000Z'), certDomains: ['other.example.com'] });
  assert.match(wrong.lastError || '', /presented SAN: other\.example\.com/);
  assert.match(formatSslProbeError(443, 'api.example.com', [], null), /none presented/);
});

test('normalizeSslState keeps acme-ip IP domain, ACME methods listed', () => {
  const ip = normalizeSslState({ domain: '45.91.168.219', provider: 'acme-ip', status: 'active', httpsPort: 2053, expiresAt: null, lastError: null, updatedAt: '' });
  assert.equal(ip.domain, '45.91.168.219');
  assert.equal(ip.status, 'active');
  assert.deepEqual(ACME_METHODS.map((m) => m.id), ['caddy', 'cloudflare', 'certbot', 'acme-ip']);
});

// --- 1.0.9: TipClient dns-bootstrap root fix, live SSL steps, cert info ---
import {
  generateHiddifySingBox,
  createSslJob,
  sslJobStep,
  sslJobLog,
  sslJobFinish,
  parseOpensslCertInfo,
} from '../server/core';

test('hiddify subscription has no dangling dns-bootstrap reference (regression)', () => {
  const params = {
    host: 'api.example.com', port: 8443, password: 'x', remark: 'khodam.mobile',
    sni: 'www.amazon.com', sniList: ['www.amazon.com', 'cloudflare.com', 'zoom.us'],
  } as any;
  const hiddify: any = generateHiddifySingBox(params);
  // Simulate TipClient's parser: keep only outbounds, drop dns/route.
  const kept = { outbounds: hiddify.outbounds };
  const text = JSON.stringify(kept);
  assert.ok(!text.includes('dns-bootstrap'), 'outbounds must not reference dropped dns server');
  assert.ok(!text.includes('domain_resolver'));
  // SNI rotation survives: urltest + one outbound per SNI.
  assert.equal(hiddify.outbounds[0].type, 'urltest');
  assert.equal(hiddify.outbounds.filter((o: any) => o.type === 'anytls').length, 3);
  // Full sing-box format keeps the bootstrap resolver for manual paste.
  const full: any = generateSingBoxFull(params);
  assert.equal(full.outbounds[1].domain_resolver.server, 'dns-bootstrap');
  assert.equal(full.route.default_domain_resolver.server, 'dns-bootstrap');
  assert.ok(full.dns.servers.some((d: any) => d.tag === 'dns-bootstrap'));
});

test('ssl job steps advance with real timestamps and elapsed log timer', () => {
  const t0 = new Date('2026-12-17T20:00:00.000Z');
  const job = createSslJob('api.example.com', 'caddy', t0);
  assert.deepEqual(job.steps.map((x) => x.id), ['dns', 'proxy', 'acme', 'wait', 'install', 'verify']);
  sslJobStep(job, 'dns', 'running', null, t0);
  sslJobLog(job, 'DNS check', new Date(t0.getTime() + 65000));
  assert.match(job.log[0], /^\[01:05\] DNS check$/);
  sslJobStep(job, 'dns', 'done', 'api.example.com -> 45.91.168.219', new Date(t0.getTime() + 66000));
  assert.equal(job.steps[0].finishedAt, '2026-12-17T20:01:06.000Z');
  sslJobStep(job, 'acme', 'running', null, new Date(t0.getTime() + 70000));
  sslJobFinish(job, false, new Date(t0.getTime() + 80000));
  assert.equal(job.status, 'error');
  assert.equal(job.steps.find((x) => x.id === 'acme')?.status, 'error');
  assert.equal(job.steps.find((x) => x.id === 'wait')?.status, 'skipped');
});

test('parseOpensslCertInfo reads issuer, dates and SAN domains', () => {
  const info = parseOpensslCertInfo([
    'issuer=C = US, O = Let\'s Encrypt, CN = R12',
    'notBefore=Dec 17 15:31:32 2026 GMT',
    'notAfter=Mar 17 15:31:31 2027 GMT',
    'X509v3 Subject Alternative Name:',
    '    DNS:api.example.com, DNS:www.example.com',
  ].join('\n'));
  assert.equal(info.issuer, "Let's Encrypt");
  assert.equal(info.issuedAt, '2026-12-17T15:31:32.000Z');
  assert.equal(info.expiresAt, '2027-03-17T15:31:31.000Z');
  assert.deepEqual(info.certDomains, ['api.example.com', 'www.example.com']);
});

test('diagnostic report carries certificate issuer/issued/domains', () => {
  const report = buildDiagnosticReport({
    generatedAt: '2026-12-17T20:00:00.000Z', panelVersion: '1.0.9', coreVersion: 'v0.0.13',
    coreInstalled: true, standalone: true, osInfo: 'Linux', uptimeSeconds: 1,
    publicHost: 'api.example.com', panelPort: 2053, panelListening: true,
    egress: { ipv4: null, country: null, city: null, source: 'test', error: null },
    serverIpv4: [], serverIpv6: [], dnsResolvers: [],
    trafficAccounting: { enabled: true, method: 'nftables', lastSyncAt: null, error: null },
    ssl: {
      domain: 'api.example.com', status: 'active', provider: 'caddy', httpsPort: 2053,
      expiresAt: '2027-03-17T15:31:31.000Z', issuer: "Let's Encrypt",
      issuedAt: '2026-12-17T15:31:32.000Z', certDomains: ['api.example.com'], lastError: null,
    },
    processes: [], recentErrors: [],
  } as any, 'en');
  assert.match(report, /issuer=Let's Encrypt/);
  assert.match(report, /issued=2026-12-17/);
  assert.match(report, /domains=api\.example\.com/);
});


test('1.1.0 protocol validation: legacy missing = anytls, bad value rejected', () => {
  const legacy = validateConfigInput({ remark: 'a', port: 8443, sni: 'cloudflare.com' });
  assert.ok(legacy.ok && legacy.value.protocol === 'anytls');
  const hy2 = validateConfigInput({ remark: 'h', protocol: 'hysteria2', port: 8444 });
  assert.ok(hy2.ok && hy2.value.protocol === 'hysteria2' && hy2.value.sni === '' && hy2.value.sniList.length === 0);
  // 1.1.3: a user-supplied Hysteria2 SNI is ignored, never stored.
  const hy2sni = validateConfigInput({ remark: 'h', protocol: 'hysteria2', port: 8445, sni: 'www.amazon.com', sniList: ['www.amazon.com'] });
  assert.ok(hy2sni.ok && hy2sni.value.sni === '' && hy2sni.value.sniList.length === 0);
  const bad = validateConfigInput({ remark: 'x', protocol: 'not-a-protocol', port: 8445, sni: 'cloudflare.com' }); // unknown protocol rejected (amneziawg is real since 1.2.12)
  assert.ok(!bad.ok);
  assert.equal(normalizeProtocol(undefined), 'anytls');
  assert.equal(normalizeProtocol('hysteria2'), 'hysteria2');
});

test('hysteria2 link carries sni/pin and direct link dispatches by protocol', () => {
  const link = generateHysteria2Link({
    host: '203.0.113.7', protocol: 'hysteria2', port: 8444, password: 'p@ss',
    sni: 'api.example.com', insecure: false, remark: 'hy user',
    certPinSha256: 'ab'.repeat(32),
  });
  assert.match(link, /^hysteria2:\/\/p%40ss@203\.0\.113\.7:8444\/\?/);
  assert.match(link, /sni=api\.example\.com/);
  assert.match(link, /pinSHA256=/);
  assert.match(link, /insecure=1/);
  assert.match(link, /#hy%20user$/);
  const any = generateDirectLink({ host: 'h', port: 1, password: 'x', sni: 'cloudflare.com', remark: 'r' });
  assert.match(any, /^anytls:\/\//);
});

test('hysteria2 server yaml has listen/tls/auth/masquerade and quoted password', () => {
  const yaml = buildHysteria2ServerYaml({
    port: 8444, password: 'a"b\\c', certFile: '/tmp/c.pem', keyFile: '/tmp/k.pem',
  });
  assert.match(yaml, /listen: ":8444"/);
  assert.match(yaml, /cert: "\/tmp\/c\.pem"/);
  assert.match(yaml, /type: password/);
  assert.match(yaml, /masquerade:/);
  assert.ok(!yaml.includes('a"b\\c') || yaml.includes(JSON.stringify('a"b\\c')));
});

test('hysteria2 sing-box/clash/hiddify outputs have no undefined dns reference', () => {
  const params = {
    host: '203.0.113.7', protocol: 'hysteria2' as const, port: 8444,
    password: 'secret123', sni: 'api.example.com', insecure: true, remark: 'hy',
    certPinSha256: 'cd'.repeat(32),
  };
  const outbound: any = generateSingBox(params);
  assert.equal(outbound.type, 'hysteria2');
  assert.equal(outbound.tls.server_name, 'api.example.com');
  const hiddify: any = generateHiddifySingBox(params);
  assert.ok(!JSON.stringify(hiddify.outbounds).includes('dns-bootstrap'));
  assert.ok(!JSON.stringify(hiddify.route).includes('dns-bootstrap'));
  assert.equal(hiddify.outbounds[0].type, 'hysteria2');
  const full: any = generateSingBoxFull(params);
  assert.equal(full.outbounds[0].type, 'hysteria2');
  assert.equal(full.route.final, 'proxy');
  const clash = generateClash(params);
  assert.match(clash, /type: hysteria2/);
  assert.match(clash, /fingerprint:/);
  assert.match(clash, /MATCH,PROXY/);
});

test('nft counters split anytls tcp and hy2 udp by protocol key', () => {
  const json = JSON.stringify({ nftables: [
    { counter: { name: 'anytls_in_8443', bytes: 100 } },
    { counter: { name: 'anytls_out_8443', bytes: 50 } },
    { counter: { name: 'hy2_in_8443', bytes: 1000 } },
    { counter: { name: 'hy2_out_8443', bytes: 500 } },
  ]});
  const byKey = parseNftCountersByKey(json);
  assert.equal(byKey['anytls:8443'], 150);
  assert.equal(byKey['hysteria2:8443'], 1500);
  assert.equal(parseNftCounters(json)[8443], 150);
});

test('backup migration keeps legacy anytls and hysteria2 rows apart', () => {
  const data: any = makeBackup().data;
  const hy = { ...data.configs[0], id: 'cfg-2', remark: 'hy', protocol: 'hysteria2', sni: '', sniList: [], subToken: 'b'.repeat(32) };
  delete data.configs[0].protocol;
  data.configs.push(hy);
  const res = validateBackup(data);
  assert.ok(res.ok);
  if (res.ok) {
    assert.equal(res.value.configs[0].protocol, 'anytls');
    assert.equal(res.value.configs[1].protocol, 'hysteria2');
    assert.equal(res.value.configs[1].sni, '');
    assert.equal(res.value.configs[0].port, res.value.configs[1].port);
  }
});

test('redact masks hysteria2 links', () => {
  const out = redactLogText('link hysteria2://secret123@host:8444/?sni=x#r end', []);
  assert.ok(!out.includes('secret123'));
});

// --- 1.1.1: multi-protocol group, conversion guard, hy2 log level ---
import {
  generateSingBoxFullMulti,
  directLinksFor,
  groupMembers,
  configGroupKey,
  subscriptionGroupSummary,
  stripAnsi,
} from '../server/core';

const groupParams = [
  { host: 'api.example.com', protocol: 'anytls', port: 14464, password: 'x', remark: 'khodam.mobile', sni: 'www.amazon.com', sniList: ['www.amazon.com'] },
  { host: 'api.example.com', protocol: 'hysteria2', port: 14464, password: 'x', remark: 'khodam.mobile', sni: 'api.example.com' },
] as any[];

test('1.1.1 group subscription carries AnyTLS and Hysteria2 side by side', () => {
  const hiddify: any = generateHiddifySingBoxMulti(groupParams);
  const types = hiddify.outbounds.map((o: any) => o.type);
  assert.ok(types.includes('selector') && types.includes('anytls') && types.includes('hysteria2'));
  const selector = hiddify.outbounds.find((o: any) => o.type === 'selector');
  assert.deepEqual(selector.outbounds, ['khodam.mobile · AnyTLS', 'khodam.mobile · Hysteria2']);
  assert.ok(!JSON.stringify(hiddify.outbounds).includes('dns-bootstrap'));
  assert.equal(hiddify.route.final, 'proxy');
  const full: any = generateSingBoxFullMulti(groupParams);
  assert.ok(full.outbounds.some((o: any) => o.type === 'hysteria2'));
  const clash = generateClashMulti(groupParams);
  assert.match(clash, /type: anytls/);
  assert.match(clash, /type: hysteria2/);
  assert.match(clash, /khodam\.mobile · AnyTLS/);
  assert.match(clash, /khodam\.mobile · Hysteria2/);
  assert.match(clash, /type: select/);
  const links = groupParams.flatMap((x) => directLinksFor(x));
  assert.ok(links[0].startsWith('anytls://') && links[1].startsWith('hysteria2://'));
  // Single member keeps the old shape (no selector).
  const single: any = generateHiddifySingBoxMulti([groupParams[0]]);
  assert.ok(!single.outbounds.some((o: any) => o.type === 'selector'));
});

test('1.1.1 groupMembers: same remark or groupId is one user, anytls first', () => {
  const cfgs: any[] = [
    { id: 'a', remark: 'khodam.mobile', protocol: 'hysteria2' },
    { id: 'b', remark: 'khodam.mobile', protocol: 'anytls' },
    { id: 'c', remark: 'other', protocol: 'anytls' },
    { id: 'd', remark: 'renamed', protocol: 'hysteria2', groupId: 'b' },
  ];
  assert.deepEqual(groupMembers(cfgs, cfgs[0]).map((c) => c.id), ['b', 'a']);
  assert.equal(configGroupKey(cfgs[3]), 'g:b');
  const summary = subscriptionGroupSummary([
    { status: 'active', expireAt: null, trafficLimitGB: 50, trafficUsedBytes: 100 },
    { status: 'active', expireAt: null, trafficLimitGB: 50, trafficUsedBytes: 200 },
  ] as any);
  assert.equal(summary.trafficUsedBytes, 300);
  assert.equal(summary.trafficLimitBytes, 100 * 1024 ** 3);
  assert.equal(summary.status, 'active');
});

test('1.1.1 classifyLogLevel: hysteria2 INFO on stderr is not an error', () => {
  const line = '2026-12-17T21:10:24Z\t\x1b[34mINFO\x1b[0m\tserver up and running\t{"listen": ":14464"}';
  assert.equal(classifyLogLevel(line, 'error'), 'info');
  assert.equal(classifyLogLevel('2026-12-17T21:10:24Z\tERROR\tbind failed', 'info'), 'error');
  assert.equal(classifyLogLevel('WARN slow client', 'error'), 'warn');
  assert.equal(stripAnsi(line).includes('\x1b'), false);
  // Words containing INFO inside other text must not misclassify.
  assert.equal(classifyLogLevel('plain stderr text', 'error'), 'error');
});

test('1.1.3 group profile: anytls default, hy2 domain server_name and alpn h3', () => {
  const hy = { host: 'api.example.com', protocol: 'hysteria2' as const, port: 46437, password: 'x', remark: 'u', sni: '', insecure: true };
  const any = { host: 'api.example.com', protocol: 'anytls' as const, port: 20000, password: 'x', remark: 'u', sni: 'cloudflare.com' };
  const cfg: any = generateHiddifySingBoxMulti([hy, any]);
  assert.equal(cfg.outbounds[0].type, 'selector');
  assert.equal(cfg.outbounds[0].default, 'u · AnyTLS');
  const hyOut = cfg.outbounds.find((o: any) => o.type === 'hysteria2');
  assert.equal(hyOut.tls.server_name, 'api.example.com');
  assert.deepEqual(hyOut.tls.alpn, ['h3']);
  assert.equal(hyOut.tls.insecure, false);
  assert.match(directLinksFor(hy)[0], /sni=api\.example\.com/);
  assert.match(directLinksFor(hy)[0], /alpn=h3/);
});


test('1.1.3 hy2 certDomain wins over empty or leftover camouflage SNI in every output', () => {
  const hy = {
    host: '203.0.113.10', protocol: 'hysteria2' as const, port: 46437,
    password: 'x', remark: 'u', sni: 'www.amazon.com', insecure: true,
    certDomain: 'api.example.com',
  };
  const any = {
    host: 'api.example.com', protocol: 'anytls' as const, port: 20000,
    password: 'x', remark: 'u', sni: 'cloudflare.com',
  };
  assert.equal(effectiveHysteriaServerName(hy), 'api.example.com');
  assert.equal(effectiveHysteriaServerName({ ...hy, sni: '' }), 'api.example.com');
  const cfg: any = generateHiddifySingBoxMulti([hy, any]);
  const selector = cfg.outbounds.find((o: any) => o.type === 'selector');
  assert.deepEqual(selector.outbounds, ['u · AnyTLS', 'u · Hysteria2']);
  assert.equal(selector.default, 'u · AnyTLS');
  const hyOut = cfg.outbounds.find((o: any) => o.type === 'hysteria2');
  assert.equal(hyOut.server, '203.0.113.10');
  assert.equal(hyOut.server_port, 46437);
  assert.equal(hyOut.tls.server_name, 'api.example.com');
  assert.equal(hyOut.tls.insecure, false);
  assert.ok(!JSON.stringify(cfg.outbounds).includes('dns-bootstrap'));
  assert.match(directLinksFor(hy)[0], /sni=api\.example\.com/);
  assert.doesNotMatch(directLinksFor(hy)[0], /insecure=1/);
  const clash = generateClashMulti([any, hy]);
  assert.match(clash, /sni: "api\.example\.com"/);
  assert.match(clash, /skip-cert-verify: false/);
  // A self-signed pin keeps its own certificate name, not the panel domain.
  assert.equal(
    effectiveHysteriaServerName({ ...hy, sni: 'hysteria2.local', certPinSha256: 'ab'.repeat(32) }),
    'hysteria2.local',
  );
});

test('1.1.3 diagnostic UDP firewall facts stay local-only with provider warning', () => {
  assert.equal(parseSsUdpListening('UNCONN 0 0 0.0.0.0:46437 0.0.0.0:*', 46437), true);
  assert.equal(parseSsUdpListening('UNCONN 0 0 0.0.0.0:46438 0.0.0.0:*', 46437), false);
  assert.deepEqual(
    parseUfwUdpRule('Status: active\n46437/udp ALLOW Anywhere', 46437),
    { ufwStatus: 'active', ufwRule: 'allowed' },
  );
  assert.deepEqual(
    parseUfwUdpRule('Status: active\n22/tcp ALLOW Anywhere', 46437),
    { ufwStatus: 'active', ufwRule: 'not-found' },
  );
  const report = buildDiagnosticReport({
    generatedAt: '2026-12-18T00:00:00.000Z', panelVersion: '1.1.3', coreVersion: 'v0.0.13',
    coreInstalled: true, hysteriaVersion: 'v2.14.1', hysteriaInstalled: true,
    standalone: true, osInfo: 'Linux', uptimeSeconds: 1, publicHost: 'api.example.com',
    panelPort: 2053, panelListening: true,
    ssl: { domain: 'api.example.com', status: 'active', provider: 'caddy', httpsPort: 2053, expiresAt: null, lastError: null },
    egress: { ipv4: null, country: null, city: null, source: 'test', error: null },
    serverIpv4: [], serverIpv6: [], dnsResolvers: [],
    trafficAccounting: { enabled: true, method: 'nftables', lastSyncAt: null, error: null },
    processes: [{
      remark: 'u', protocol: 'hysteria2', port: 46437, status: 'running', pid: 1,
      listening: true, sni: 'api.example.com', insecure: false, certMode: 'domain', error: '',
      udpFirewall: { localListening: true, ufwStatus: 'active', ufwRule: 'allowed', providerCheckRequired: true },
    }],
    recentErrors: [],
  }, 'fa');
  assert.match(report, /server_name=api\.example\.com insecure=0/);
  assert.match(report, /46437\/udp local_ss=listening ufw=active ufw_rule=allowed provider_firewall=check-required/);
  assert.match(report, /فایروال ارائه‌دهنده\/VPS/);
});

test('1.1.4 salamander + port hopping in every output, anytls stays default', () => {
  const hy = {
    host: 'api.example.com', protocol: 'hysteria2' as const, port: 46437,
    password: 'x', remark: 'u', sni: '', certDomain: 'api.example.com',
    obfsPassword: 'obfs-secret-123', portRangeEnd: 46536, hopIntervalSec: 30,
  };
  const any = {
    host: 'api.example.com', protocol: 'anytls' as const, port: 20000,
    password: 'x', remark: 'u', sni: 'cloudflare.com',
  };
  const link = generateHysteria2Link(hy);
  assert.match(link, /@api\.example\.com:46437-46536\//);
  assert.match(link, /obfs=salamander/);
  assert.match(link, /obfs-password=obfs-secret-123/);
  assert.match(link, /mport=46437-46536/);
  const yaml = buildHysteria2ServerYaml({ port: 46437, password: 'x', certFile: 'c', keyFile: 'k', obfsPassword: 'obfs-secret-123' });
  assert.match(yaml, /obfs:\n  type: salamander\n  salamander:\n    password: "obfs-secret-123"/);
  const cfg: any = generateHiddifySingBoxMulti([hy, any]);
  const selector = cfg.outbounds.find((o: any) => o.type === 'selector');
  assert.equal(selector.default, 'u · AnyTLS');
  const hyOut = cfg.outbounds.find((o: any) => o.type === 'hysteria2');
  assert.deepEqual(hyOut.server_ports, ['46437:46536']);
  assert.equal(hyOut.hop_interval, '30s');
  assert.equal(hyOut.server_port, undefined);
  assert.deepEqual(hyOut.obfs, { type: 'salamander', password: 'obfs-secret-123' });
  assert.ok(!JSON.stringify(cfg.outbounds).includes('dns-bootstrap'));
  const clash = generateClashMulti([any, hy]);
  assert.match(clash, /ports: "46437-46536"/);
  assert.match(clash, /hop-interval: 30/);
  assert.match(clash, /obfs: salamander/);
  assert.match(clash, /obfs-password: "obfs-secret-123"/);
  // Redaction masks the obfs password everywhere.
  assert.ok(!redactLogText(`link ${link}`, []).includes('obfs-secret-123'));
  assert.ok(!redactLogText('obfs-password=obfs-secret-123', []).includes('obfs-secret-123'));
});

test('1.1.4 validation: obfs default on, hopping range rules, anytls ignores both', () => {
  const hy = validateConfigInput({ remark: 'h', protocol: 'hysteria2', port: 46437 });
  assert.ok(hy.ok && hy.value.obfsEnabled === true && hy.value.portHopping === false);
  const hop = validateConfigInput({ remark: 'h', protocol: 'hysteria2', port: 46437, portHopping: true });
  assert.ok(hop.ok && hop.value.portRangeEnd === 46536 && hop.value.hopIntervalSec === 30);
  assert.equal(validateConfigInput({ remark: 'h', protocol: 'hysteria2', port: 46437, portHopping: true, portRangeEnd: 46437 }).ok, false);
  assert.equal(validateConfigInput({ remark: 'h', protocol: 'hysteria2', port: 46437, portHopping: true, portRangeEnd: 48000 }).ok, false);
  assert.equal(validateConfigInput({ remark: 'h', protocol: 'hysteria2', port: 443, portHopping: true }).ok, false);
  assert.equal(validateConfigInput({ remark: 'h', protocol: 'hysteria2', port: 46437, obfsPassword: 'short' }).ok, false);
  assert.equal(validateConfigInput({ remark: 'h', protocol: 'hysteria2', port: 46437, hopIntervalSec: 3 }).ok, false);
  const any = validateConfigInput({ remark: 'a', protocol: 'anytls', port: 20000, sni: 'cloudflare.com', obfsEnabled: true, portHopping: true });
  assert.ok(any.ok && any.value.obfsEnabled === false && any.value.portHopping === false && !any.value.portRangeEnd);
});

test('1.1.5 ssh engine: no-shell sshd config, outputs, group default', () => {
  const cfg = buildSshdConfig({ port: 22022, username: 'tip-ab12', hostKeyFile: '/data/ssh/host_key', pidFile: '/data/ssh/sshd.pid' });
  for (const line of ['Port 22022','AllowUsers tip-ab12','ForceCommand /bin/false','PermitTTY no','X11Forwarding no','AllowAgentForwarding no','AllowTcpForwarding local','GatewayPorts no','PermitTunnel no','MaxSessions 0','PermitRootLogin no']) {
    assert.ok(cfg.includes(line), line);
  }
  assert.ok(!cfg.includes('AllowTcpForwarding yes'));
  const ssh = { host: 'api.example.com', protocol: 'ssh' as const, port: 22022, password: 'ssh-secret-123', remark: 'u', sshUsername: 'tip-ab12', sshHostKey: 'ssh-ed25519 AAAA test' };
  const any = { host: 'api.example.com', protocol: 'anytls' as const, port: 20000, password: 'any-secret-123', remark: 'u', sni: 'cloudflare.com' };
  assert.equal(generateSshLink(ssh), 'ssh://tip-ab12:ssh-secret-123@api.example.com:22022#u');
  assert.equal(generateDirectLink(ssh), generateSshLink(ssh));
  const out: any = generateSingBox(ssh);
  assert.equal(out.type, 'ssh'); assert.equal(out.user, 'tip-ab12'); assert.deepEqual(out.host_key, ['ssh-ed25519 AAAA test']);
  const group: any = generateHiddifySingBoxMulti([ssh, any]);
  const selector = group.outbounds.find((o: any) => o.type === 'selector');
  assert.equal(selector.default, 'u · AnyTLS');
  assert.ok(selector.outbounds.includes('u · SSH'));
  assert.ok(!JSON.stringify(group.outbounds).includes('dns-bootstrap'));
  const clash = generateClashMulti([any, ssh]);
  assert.match(clash, /type: ssh/); assert.match(clash, /username: "tip-ab12"/); assert.match(clash, /udp: false/);
  assert.ok(!redactLogText(`link ${generateSshLink(ssh)}`, []).includes('ssh-secret-123'));
  const counters = parseNftCountersByKey('table inet anytls_panel { counter ssh_in_22022 { packets 1 bytes 100 } counter ssh_out_22022 { packets 1 bytes 50 } }');
  assert.equal(counters['ssh:22022'], 150);
});

test('1.1.5 validation: ssh needs no sni and ignores hy2 options', () => {
  const v = validateConfigInput({ remark: 's', protocol: 'ssh', port: 22022, sni: 'cloudflare.com', obfsEnabled: true, portHopping: true });
  assert.ok(v.ok && v.value.protocol === 'ssh' && v.value.sni === '' && v.value.sniList.length === 0 && !v.value.obfsEnabled && !v.value.portHopping);
  assert.equal(normalizeProtocol('ssh'), 'ssh');
  assert.equal(validateConfigInput({ remark: 's', protocol: 'amneziawg', port: 51821 }).ok, true); // real since 1.2.12
});

test('1.1.6 vless reality: keys, link, server config, group outputs', () => {
  assert.equal(XRAY_VERSION, 'v26.11.9');
  assert.equal(DEFAULT_REALITY_SNI, 'www.microsoft.com');
  const keys = generateRealityKeyPair();
  assert.match(keys.privateKey, /^[A-Za-z0-9_-]{43}$/);
  assert.match(keys.publicKey, /^[A-Za-z0-9_-]{43}$/);
  assert.notEqual(keys.privateKey, keys.publicKey);
  assert.match(generateRealityShortId(), /^[0-9a-f]{8}$/);
  const uuid = crypto.randomUUID();
  assert.ok(isValidUuid(uuid)); assert.ok(!isValidUuid('not-a-uuid'));
  const vless = { host: 'api.example.com', protocol: 'vless' as const, port: 24443, password: uuid, remark: 'u', sni: 'www.microsoft.com', realityPublicKey: keys.publicKey, realityShortId: '0123456789abcdef' };
  const link = generateVlessRealityLink(vless);
  assert.ok(link.startsWith(`vless://${uuid}@api.example.com:24443?`));
  for (const part of ['encryption=none','flow=xtls-rprx-vision','security=reality','sni=www.microsoft.com','fp=chrome',`pbk=${keys.publicKey}`,'sid=0123456789abcdef','type=tcp']) assert.ok(link.includes(part), part);
  assert.equal(generateDirectLink(vless), link);
  const serverCfg: any = buildXrayRealityServerConfig({ port: 24443, uuid, sni: 'www.microsoft.com', privateKey: keys.privateKey, shortId: '0123456789abcdef' });
  const inbound = serverCfg.inbounds[0];
  assert.equal(inbound.protocol, 'vless'); assert.equal(inbound.port, 24443);
  assert.equal(inbound.settings.clients[0].id, uuid);
  assert.equal(inbound.settings.clients[0].flow, 'xtls-rprx-vision');
  assert.equal(inbound.streamSettings.security, 'reality');
  assert.equal(inbound.streamSettings.realitySettings.dest, 'www.microsoft.com:443');
  assert.deepEqual(inbound.streamSettings.realitySettings.serverNames, ['www.microsoft.com']);
  const out: any = generateSingBox(vless);
  assert.equal(out.type, 'vless'); assert.equal(out.uuid, uuid); assert.equal(out.flow, 'xtls-rprx-vision');
  assert.equal(out.tls.reality.public_key, keys.publicKey);
  assert.equal(out.tls.utls.fingerprint, 'chrome');
  const any = { host: 'api.example.com', protocol: 'anytls' as const, port: 20000, password: 'any-secret-123', remark: 'u', sni: 'cloudflare.com' };
  const ssh = { host: 'api.example.com', protocol: 'ssh' as const, port: 22022, password: 'ssh-secret-123', remark: 'u', sshUsername: 'tip-ab12' };
  const hy2 = { host: 'api.example.com', protocol: 'hysteria2' as const, port: 46437, password: 'hy-secret-123', remark: 'u', sni: 'api.example.com' };
  const group: any = generateHiddifySingBoxMulti([hy2, ssh, vless, any]);
  const selector = group.outbounds.find((o: any) => o.type === 'selector');
  assert.equal(selector.default, 'u · AnyTLS');
  for (const tag of ['u · AnyTLS','u · VLESS Reality','u · SSH','u · Hysteria2']) assert.ok(selector.outbounds.includes(tag), tag);
  assert.ok(!JSON.stringify(group.outbounds).includes('dns-bootstrap'));
  const clash = generateClashMulti([any, vless]);
  assert.match(clash, /type: vless/); assert.match(clash, /reality-opts/); assert.match(clash, new RegExp(keys.publicKey.replace(/[-]/g, '\\-')));
  const counters = parseNftCountersByKey('table inet anytls_panel { counter vless_in_24443 { packets 1 bytes 200 } counter vless_out_24443 { packets 1 bytes 100 } }');
  assert.equal(counters['vless:24443'], 300);
  assert.ok(!redactLogText(`link ${link}`, []).includes(uuid));
});

test('1.1.6 validation: vless uuid + reality sni defaults', () => {
  const v = validateConfigInput({ remark: 'v', protocol: 'vless', port: 24443 });
  assert.ok(v.ok && v.value.protocol === 'vless' && v.value.sni === 'www.microsoft.com' && v.value.sniList.length === 1);
  assert.equal(validateConfigInput({ remark: 'v', protocol: 'vless', port: 24443, password: 'not-uuid' }).ok, false);
  assert.ok(validateConfigInput({ remark: 'v', protocol: 'vless', port: 24443, password: crypto.randomUUID(), sni: 'www.apple.com' }).ok);
  assert.equal(normalizeProtocol('vless'), 'vless');
});


test('1.1.8 vless-ws/grpc/vmess: links, server config, group outputs, counters', () => {
  const uuid = crypto.randomUUID();
  const ws = { host: 'api.example.com', protocol: 'vless-ws' as const, port: 25001, password: uuid, remark: 'u', wsPath: '/tip-abc123' };
  const grpc = { host: 'api.example.com', protocol: 'vless-grpc' as const, port: 25002, password: uuid, remark: 'u', grpcServiceName: 'tip-abc123' };
  const vmess = { host: 'api.example.com', protocol: 'vmess' as const, port: 25003, password: uuid, remark: 'u' };
  assert.ok(generateVlessWsLink(ws).includes('type=ws'));
  assert.ok(generateVlessWsLink(ws).includes('path=%2Ftip-abc123'));
  assert.ok(generateVlessGrpcLink(grpc).includes('serviceName=tip-abc123'));
  const vmessPayload = JSON.parse(Buffer.from(generateVmessLink(vmess).replace('vmess://', ''), 'base64').toString('utf8'));
  assert.equal(vmessPayload.id, uuid); assert.equal(vmessPayload.aid, '0'); assert.equal(vmessPayload.net, 'tcp');
  for (const [proto, net] of [['vless-ws', 'ws'], ['vless-grpc', 'grpc'], ['vmess', 'tcp']] as const) {
    const cfg: any = buildXrayServerConfig({ protocol: proto, port: 25001, uuid, wsPath: '/tip-abc123', grpcServiceName: 'tip-abc123' });
    assert.equal(cfg.inbounds[0].streamSettings.network, net);
    assert.equal(cfg.inbounds[0].settings.clients[0].id, uuid);
  }
  const any = { host: 'api.example.com', protocol: 'anytls' as const, port: 20000, password: 'any-secret-123', remark: 'u', sni: 'cloudflare.com' };
  const group: any = generateHiddifySingBoxMulti([any, ws, grpc, vmess]);
  const selector = group.outbounds.find((o: any) => o.type === 'selector');
  assert.equal(selector.default, 'u · AnyTLS');
  for (const tag of ['u · VLESS WebSocket', 'u · VLESS gRPC', 'u · VMess']) assert.ok(selector.outbounds.includes(tag), tag);
  const wsOut = group.outbounds.find((o: any) => o.tag === 'u · VLESS WebSocket');
  assert.equal(wsOut.transport.type, 'ws'); assert.equal(wsOut.transport.path, '/tip-abc123');
  const grpcOut = group.outbounds.find((o: any) => o.tag === 'u · VLESS gRPC');
  assert.equal(grpcOut.transport.type, 'grpc'); assert.equal(grpcOut.transport.service_name, 'tip-abc123');
  const vmessOut = group.outbounds.find((o: any) => o.tag === 'u · VMess');
  assert.equal(vmessOut.type, 'vmess'); assert.equal(vmessOut.alter_id, 0);
  const clash = generateClashMulti([any, ws, grpc, vmess]);
  assert.match(clash, /network: ws/); assert.match(clash, /network: grpc/); assert.match(clash, /type: vmess/);
  const counters = parseNftCountersByKey('counter vws_in_25001 { bytes 10 } counter vgrpc_out_25002 { bytes 20 } counter vmess_in_25003 { bytes 30 }');
  assert.equal(counters['vless-ws:25001'], 10);
  assert.equal(counters['vless-grpc:25002'], 20);
  assert.equal(counters['vmess:25003'], 30);
  for (const proto of ['vless-ws', 'vless-grpc', 'vmess'] as const) {
    assert.ok(validateConfigInput({ remark: 'x', protocol: proto, port: 25001 }).ok, proto);
    assert.equal(validateConfigInput({ remark: 'x', protocol: proto, port: 25001, password: 'not-uuid' }).ok, false, proto);
    assert.equal(normalizeProtocol(proto), proto);
  }
});

test('1.1.8 reality rotation: three dests collapse into one urltest group', () => {
  const uuid = crypto.randomUUID();
  const keys = generateRealityKeyPair();
  const mk = (port: number, sni: string) => ({
    host: 'api.example.com', protocol: 'vless' as const, port, password: uuid,
    remark: 'u', sni, realityPublicKey: keys.publicKey, realityShortId: '0123456789abcdef',
  });
  const any = { host: 'api.example.com', protocol: 'anytls' as const, port: 20000, password: 'any-secret-123', remark: 'u', sni: 'cloudflare.com' };
  const members = [any, mk(24443, 'www.microsoft.com'), mk(24444, 'www.apple.com'), mk(24445, 'www.amazon.com')];
  const group: any = generateHiddifySingBoxMulti(members);
  const selector = group.outbounds.find((o: any) => o.type === 'selector');
  assert.equal(selector.default, 'u · AnyTLS');
  assert.ok(selector.outbounds.includes('u · VLESS Reality (rotating)'));
  const urltest = group.outbounds.find((o: any) => o.type === 'urltest');
  assert.equal(urltest.outbounds.length, 3);
  const clash = generateClashMulti(members);
  assert.match(clash, /VLESS Reality \(rotating\)/);
  assert.match(clash, /type: url-test/);
  const v = validateConfigInput({
    remark: 'u', protocol: 'vless', port: 24443, sni: 'www.microsoft.com',
    sniList: ['www.microsoft.com', 'www.apple.com', 'www.amazon.com'],
  });
  assert.ok(v.ok && v.value.sniList.length === 3);
});


test('1.1.9 sing-box trojan + ss2022: links, server config, group outputs, counters', () => {
  assert.equal(SINGBOX_VERSION, 'v1.14.9');
  assert.match(SINGBOX_SHA256.amd64, /^[0-9a-f]{64}$/);
  const key = generateSs2022Key();
  assert.ok(isValidSs2022Key(key));
  assert.ok(!isValidSs2022Key('not-a-key!!'));
  const trojan = { host: 'api.example.com', protocol: 'trojan' as const, port: 26001, password: 'trojan-secret-1', remark: 'u', sni: 'api.example.com' };
  const ss = { host: 'api.example.com', protocol: 'ss2022' as const, port: 26002, password: key, remark: 'u' };
  assert.ok(generateTrojanLink(trojan).startsWith('trojan://'));
  assert.ok(generateTrojanLink(trojan).includes('sni=api.example.com'));
  assert.ok(generateTrojanLink(trojan).includes('allowInsecure=0'));
  assert.ok(generateSs2022Link(ss).startsWith('ss://'));
  const trojanCfg: any = buildSingBoxServerConfig({ protocol: 'trojan', port: 26001, password: 'x', certFile: '/c.pem', keyFile: '/k.pem', serverName: 'api.example.com' });
  assert.equal(trojanCfg.inbounds[0].type, 'trojan');
  assert.equal(trojanCfg.inbounds[0].tls.certificate_path, '/c.pem');
  const ssCfg: any = buildSingBoxServerConfig({ protocol: 'ss2022', port: 26002, password: key });
  assert.equal(ssCfg.inbounds[0].type, 'shadowsocks');
  assert.equal(ssCfg.inbounds[0].method, '2022-blake3-aes-128-gcm');
  assert.deepEqual(ssCfg.inbounds[0].network, ['tcp', 'udp']);
  const any = { host: 'api.example.com', protocol: 'anytls' as const, port: 20000, password: 'any-secret-123', remark: 'u', sni: 'cloudflare.com' };
  const group: any = generateHiddifySingBoxMulti([any, trojan, ss]);
  const selector = group.outbounds.find((o: any) => o.type === 'selector');
  assert.equal(selector.default, 'u · AnyTLS');
  for (const tag of ['u · Trojan', 'u · Shadowsocks 2022']) assert.ok(selector.outbounds.includes(tag), tag);
  const clash = generateClashMulti([any, trojan, ss]);
  assert.match(clash, /type: trojan/);
  assert.match(clash, /cipher: 2022-blake3-aes-128-gcm/);
  const counters = parseNftCountersByKey('counter trojan_in_26001 { bytes 10 } counter ss2022_out_26002 { bytes 20 }');
  assert.equal(counters['trojan:26001'], 10);
  assert.equal(counters['ss2022:26002'], 20);
  assert.ok(validateConfigInput({ remark: 'x', protocol: 'trojan', port: 26001 }).ok);
  assert.ok(validateConfigInput({ remark: 'x', protocol: 'ss2022', port: 26002 }).ok);
  assert.equal(validateConfigInput({ remark: 'x', protocol: 'ss2022', port: 26002, password: 'not-a-key!!' }).ok, false);
});
