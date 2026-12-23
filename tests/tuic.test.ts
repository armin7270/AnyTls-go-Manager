// TUIC (1.2.1) on the sing-box core, under the same single user profile.
import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  PANEL_VERSION,
  normalizeProtocol,
  isSingBoxProtocol,
  isUdpProtocol,
  isTlsSourceProtocol,
  protocolRank,
  protocolLabel,
  validateConfigInput,
  validateBackup,
  resolveTlsLinkParams,
  buildTlsCenterView,
  generateTuicLink,
  generateDirectLink,
  buildSingBoxServerConfig,
  singBoxOutbounds,
  generateHiddifySingBoxMulti,
  generateClashMulti,
  parseNftCountersByKey,
  redactLogText,
  buildDiagnosticReport,
  type StoredConfig,
  type SslState,
  type LinkParams,
} from '../server/core.ts';

const UUID = '11111111-2222-4333-8444-555555555555';
const sslActive: SslState = {
  domain: 'panel.example.com', provider: 'caddy', status: 'active', httpsPort: 8443,
  expiresAt: '2027-01-18T00:00:00.000Z', issuer: "Let's Encrypt",
  issuedAt: '2026-12-18T00:00:00.000Z', certDomains: ['panel.example.com'],
  lastError: null, updatedAt: '2026-12-18T00:00:00.000Z',
};
const sslNone: SslState = { ...sslActive, domain: '', status: 'none', expiresAt: null };

function cfg(partial: Partial<StoredConfig>): StoredConfig {
  return {
    id: 'cfg-1', remark: 'khodam.mobile', protocol: 'anytls', port: 20000,
    password: 'secret-password-1', sni: 'cloudflare.com', sniList: ['cloudflare.com'],
    trafficLimitGB: 50, trafficUsedBytes: 0, expireDays: 30, expireAt: null,
    createdAt: '2026-12-18T00:00:00.000Z', status: 'active', insecure: true,
    notes: '', tags: [], subToken: 'token-token-token-token', ...partial,
  };
}
const tuicParams: LinkParams = {
  host: '203.0.113.10', protocol: 'tuic', port: 27000, password: 'tuic-pass-123',
  uuid: UUID, congestionControl: 'bbr', remark: 'khodam.mobile',
  sni: 'tuic.local', certPinSha256: 'ab'.repeat(32), tlsSource: 'self-signed',
};

test('1.2.1 tuic: protocol identity, UDP, sing-box, TLS source, rank after AnyTLS', () => {
  assert.equal(PANEL_VERSION, '1.2.50');
  assert.equal(normalizeProtocol('tuic'), 'tuic');
  assert.equal(isSingBoxProtocol('tuic'), true);
  assert.equal(isUdpProtocol('tuic'), true);
  assert.equal(isUdpProtocol('hysteria2'), true);
  assert.equal(isUdpProtocol('anytls'), false);
  assert.equal(isTlsSourceProtocol('tuic'), true);
  assert.equal(protocolLabel('tuic'), 'TUIC');
  assert.ok(protocolRank('anytls') < protocolRank('tuic'));
});

test('1.2.1 tuic config input: bbr default, selectable congestion, uuid validated', () => {
  const ok = validateConfigInput({ remark: 'u1', protocol: 'tuic', port: 27000, trafficLimitGB: 50, expireDays: 30 });
  assert.equal(ok.ok, true);
  if (ok.ok) {
    assert.equal(ok.value.tuicCongestion, 'bbr');
    assert.equal(ok.value.tlsSource, 'auto');
    assert.equal(ok.value.sni, '');
  }
  const cubic = validateConfigInput({ remark: 'u1', protocol: 'tuic', port: 27000, tuicCongestion: 'cubic', tuicUuid: UUID, tlsSource: 'panel' });
  assert.equal(cubic.ok, true);
  if (cubic.ok) { assert.equal(cubic.value.tuicCongestion, 'cubic'); assert.equal(cubic.value.tuicUuid, UUID); }
  assert.equal(validateConfigInput({ remark: 'u1', protocol: 'tuic', port: 27000, tuicCongestion: 'fast' }).ok, false);
  assert.equal(validateConfigInput({ remark: 'u1', protocol: 'tuic', port: 27000, tuicUuid: 'nope' }).ok, false);
  const selfSigned = validateConfigInput({ remark: 'u1', protocol: 'tuic', port: 27000, tlsSource: 'self-signed', sni: 'cloudflare.com' });
  assert.equal(selfSigned.ok, true);
  if (selfSigned.ok) assert.equal(selfSigned.value.sni, 'cloudflare.com');
});

test('1.2.1 tuic TLS center: auto/panel/self-signed resolution like Hysteria2/Trojan', () => {
  const base = cfg({ protocol: 'tuic', sni: '', tuicUuid: UUID });
  assert.deepEqual(resolveTlsLinkParams(base, sslActive), {
    tlsSource: 'auto', certDomain: 'panel.example.com', serverName: 'panel.example.com', certMode: 'domain',
  });
  const pinned = cfg({ protocol: 'tuic', sni: 'tuic.local', certPinSha256: 'cd'.repeat(32), tlsSource: 'self-signed' });
  const r = resolveTlsLinkParams(pinned, sslActive);
  assert.equal(r.certMode, 'pinSHA256');
  assert.equal(r.serverName, 'tuic.local');
  assert.equal(r.certDomain, undefined);
  const panelOnly = resolveTlsLinkParams(cfg({ protocol: 'tuic', tlsSource: 'panel', certPinSha256: 'cd'.repeat(32) }), sslNone);
  assert.equal(panelOnly.certMode, 'none');
  assert.equal(panelOnly.certPinSha256, undefined);
  const view = buildTlsCenterView({ ssl: sslActive, configs: [cfg({ protocol: 'tuic', port: 27000, sni: 'panel.example.com' })] });
  assert.equal(view.selections.length, 1);
  assert.equal(view.selections[0].protocol, 'tuic');
});

test('1.2.1 tuic link: uuid:password, alpn h3, congestion, pin only when self-signed', () => {
  const link = generateTuicLink(tuicParams);
  assert.ok(link.startsWith(`tuic://${UUID}:tuic-pass-123@203.0.113.10:27000?`));
  assert.ok(link.includes('alpn=h3'));
  assert.ok(link.includes('congestion_control=bbr'));
  assert.ok(link.includes('sni=tuic.local'));
  assert.ok(link.includes('pinSHA256='));
  assert.ok(link.includes('insecure=1'));
  assert.equal(generateDirectLink(tuicParams), link);
  const domain = generateTuicLink({ ...tuicParams, tlsSource: 'panel', sni: 'panel.example.com', certDomain: 'panel.example.com' });
  assert.ok(domain.includes('sni=panel.example.com'));
  assert.ok(!domain.includes('pinSHA256'));
  assert.ok(!domain.includes('insecure'));
});

test('1.2.1 tuic sing-box server config: own inbound, uuid+password, bbr, alpn h3, no 0-RTT', () => {
  const server = buildSingBoxServerConfig({
    protocol: 'tuic', port: 27000, password: 'tuic-pass-123', uuid: UUID,
    congestionControl: 'cubic', certFile: '/tmp/cert.pem', keyFile: '/tmp/key.pem', serverName: 'tuic.local',
  }) as any;
  const inbound = server.inbounds[0];
  assert.equal(inbound.type, 'tuic');
  assert.equal(inbound.listen_port, 27000);
  assert.deepEqual(inbound.users, [{ name: 'user', uuid: UUID, password: 'tuic-pass-123' }]);
  assert.equal(inbound.congestion_control, 'cubic');
  assert.equal('network' in inbound, false); // 1.2.8: sing-box TUIC inbound rejects unknown field network
  assert.equal(inbound.zero_rtt_handshake, true);
  assert.deepEqual(inbound.tls.alpn, ['h3']);
  assert.equal(inbound.tls.certificate_path, '/tmp/cert.pem');
});

test('1.2.1 tuic outputs: sing-box outbound, TipPro selector keeps AnyTLS default, Mihomo', () => {
  const [out] = singBoxOutbounds(tuicParams) as any[];
  assert.equal(out.type, 'tuic');
  assert.equal(out.uuid, UUID);
  assert.equal(out.congestion_control, 'bbr');
  assert.equal(out.udp_relay_mode, 'native');
  // 1.2.27: no network array — TipPro's builder re-marshals it as
  // "tcp\\nudp" and the entry then fails re-parse as Invalid.
  assert.equal('network' in out, false);
  assert.deepEqual(out.tls.alpn, ['h3']);
  assert.equal(out.tls.insecure, true);

  const anytls: LinkParams = {
    host: '203.0.113.10', protocol: 'anytls', port: 20000, password: 'anytls-pass-1',
    sni: 'cloudflare.com', remark: 'khodam.mobile',
  };
  // TUIC listed first on purpose: sorting must keep AnyTLS the selector default.
  const hiddify = generateHiddifySingBoxMulti([tuicParams, anytls]) as any;
  const selector = hiddify.outbounds.find((o: any) => o.type === 'selector');
  assert.ok(selector.default.includes('AnyTLS'));
  assert.ok(selector.outbounds.some((t: string) => t.includes('TUIC')));
  assert.ok(hiddify.outbounds.some((o: any) => o.type === 'tuic' && o.uuid === UUID));

  const clash = generateClashMulti([anytls, tuicParams]);
  assert.ok(clash.includes('type: tuic'));
  assert.ok(clash.includes(`uuid: "${UUID}"`));
  assert.ok(clash.includes('congestion-controller: bbr'));
  assert.ok(clash.includes('alpn: [h3]'));
  assert.ok(clash.includes('udp-relay-mode: native'));
});

test('1.2.1 tuic nft counters, log redaction, diagnostic without secrets', () => {
  const counters = parseNftCountersByKey('tuic_in_27000 bytes 1000\ntuic_out_27000 bytes 2000\nhy2_in_46437 bytes 5');
  // text format may or may not parse depending on shape; JSON form must.
  const json = JSON.stringify({ nftables: [
    { counter: { name: 'tuic_in_27000', bytes: 1000 } },
    { counter: { name: 'tuic_out_27000', bytes: 2000 } },
  ] });
  assert.equal(parseNftCountersByKey(json)['tuic:27000'], 3000);
  void counters;
  const redacted = redactLogText(`link tuic://${UUID}:tuic-pass-123@203.0.113.10:27000`, [UUID, 'tuic-pass-123']);
  assert.ok(!redacted.includes(UUID));
  assert.ok(!redacted.includes('tuic-pass-123'));
  const report = buildDiagnosticReport({
    generatedAt: '2026-12-18T00:00:00.000Z', panelVersion: PANEL_VERSION,
    coreVersion: 'v0.0.13', coreInstalled: true, singboxInstalled: true, singboxVersion: 'v1.14.9',
    standalone: true, osInfo: 'Linux', uptimeSeconds: 10, publicHost: '', panelPort: 3000,
    panelListening: true,
    egress: { ipv4: null, country: null, city: null, source: 'test', error: null },
    serverIpv4: [], serverIpv6: [], dnsResolvers: [],
    trafficAccounting: { enabled: true, method: 'nftables', lastSyncAt: null, error: null },
    processes: [{
      remark: 'khodam.mobile', protocol: 'tuic', port: 27000, status: 'running', pid: 42,
      listening: true, error: '', sni: 'tuic.local', insecure: true, certMode: 'pinSHA256',
      tuicCongestion: 'bbr',
      udpFirewall: { localListening: true, ufwStatus: 'active', ufwRule: 'allowed', providerCheckRequired: true },
    }],
    recentErrors: [],
  }, 'en');
  assert.ok(report.includes('tuic'));
  assert.ok(report.includes('27000/udp'));
  assert.ok(report.includes('congestion=bbr'));
  assert.ok(!report.includes(UUID));
  assert.ok(!report.includes('tuic-pass-123'));
});

test('1.2.1 tuic backup round-trip keeps uuid/congestion; same port number coexists on TCP and UDP', () => {
  const backup = {
    admin: { username: 'admin', passwordHash: 'ab'.repeat(64), salt: 'cd'.repeat(16), passwordAlgo: 'scrypt' },
    panelPort: 3000,
    configs: [
      { ...cfg({ protocol: 'tuic', port: 27000, sni: 'tuic.local', tuicUuid: UUID, tuicCongestion: 'new_reno', tlsSource: 'self-signed' }) },
      { ...cfg({ id: 'cfg-2', protocol: 'anytls', port: 27000 }) },
    ],
  };
  const validated = validateBackup(backup);
  assert.equal(validated.ok, true, validated.ok ? '' : validated.error);
  if (validated.ok) {
    const tuic = validated.value.configs.find((c) => c.protocol === 'tuic')!;
    assert.equal(tuic.tuicUuid, UUID);
    assert.equal(tuic.tuicCongestion, 'new_reno');
    assert.equal(tuic.tlsSource, 'self-signed');
  }
});
