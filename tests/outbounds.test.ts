// Outbounds + routing (1.2.5): chained SOCKS/HTTP, WARP/WireGuard,
// domain/IP/protocol rules, default outbound, honest engine matrix.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'crypto';

import {
  PANEL_VERSION,
  defaultOutboundSettings,
  normalizeOutboundSettings,
  validateOutboundSettingsInput,
  buildOutboundView,
  outboundEngineSupport,
  outboundEngineMatrix,
  isOutboundRoutingActive,
  isValidWireGuardKey,
  normalizeIpRule,
  normalizeDomainRule,
  buildSingBoxServerConfig,
  buildXrayServerConfig,
  buildHysteria2ServerYaml,
  validateBackup,
  redactLogText,
  outboundSecrets,
  type OutboundSettings,
} from '../server/core.ts';

function wgKey(): string {
  return crypto.randomBytes(32).toString('base64');
}
const PRIV = wgKey();
const PEER = wgKey();

function settings(): OutboundSettings {
  const checked = validateOutboundSettingsInput({
    outbounds: [
      { id: 'direct', name: 'Direct', type: 'direct', enabled: true },
      {
        id: 'ob-chain', name: 'Chain', type: 'socks', enabled: true,
        host: 'proxy.example.com', port: 1080, username: 'u1', password: 'chain-secret-1',
      },
      {
        id: 'ob-http', name: 'HttpChain', type: 'http', enabled: true,
        host: '203.0.113.5', port: 8080,
      },
      {
        id: 'ob-warp', name: 'WARP', type: 'warp', enabled: true,
        privateKey: PRIV, peerPublicKey: PEER,
        endpointHost: 'engage.cloudflareclient.com', endpointPort: 2408,
        localAddress: '172.16.0.2/32', reserved: '1,2,3', mtu: 1280,
      },
    ],
    defaultOutboundId: 'ob-warp',
    rules: [
      {
        id: 'rule-video', name: 'Video', enabled: true, outboundId: 'ob-chain',
        domains: ['*.Video.Example'], ips: ['203.0.113.9'], protocols: ['tls', 'dns'],
        network: 'tcp',
      },
      {
        id: 'rule-udp', name: 'UDP direct', enabled: true, outboundId: 'direct',
        domains: [], ips: [], protocols: [], network: 'udp',
      },
      {
        id: 'rule-off', name: 'Off', enabled: false, outboundId: 'ob-http',
        domains: ['off.example'], ips: [], protocols: [], network: 'any',
      },
    ],
  });
  assert.equal(checked.ok, true, checked.error);
  return checked.value;
}

test('panel version 1.2.15; factory default is direct-only, routing inactive', () => {
  assert.equal(PANEL_VERSION, '1.2.27');
  const s = defaultOutboundSettings();
  assert.equal(s.defaultOutboundId, 'direct');
  assert.equal(s.outbounds.length, 1);
  assert.equal(s.rules.length, 0);
  assert.equal(isOutboundRoutingActive(s), false);
  assert.equal(isOutboundRoutingActive(null), false);
  assert.equal(isOutboundRoutingActive(settings()), true);
});

test('migration: missing/garbage settings become direct-only; references fall back', () => {
  for (const raw of [undefined, null, 'x', {}, { outbounds: 'no' }]) {
    const s = normalizeOutboundSettings(raw);
    assert.equal(s.defaultOutboundId, 'direct');
    assert.deepEqual(s.outbounds.map((o) => o.id), ['direct']);
    assert.equal(s.rules.length, 0);
  }
  const broken = normalizeOutboundSettings({
    outbounds: [
      { id: 'ob-bad', name: 'Bad', type: 'warp', enabled: true, privateKey: 'nope' },
      { id: 'ob-off', name: 'Off', type: 'socks', enabled: false, host: 'a.example', port: 1080 },
    ],
    defaultOutboundId: 'ob-off',
    rules: [
      { id: 'r1', name: 'R', enabled: true, outboundId: 'ob-bad', domains: ['x.example'], ips: [], protocols: [], network: 'any' },
    ],
  });
  assert.deepEqual(broken.outbounds.map((o) => o.id), ['direct', 'ob-off']);
  assert.equal(broken.defaultOutboundId, 'direct');
  assert.equal(broken.rules[0].outboundId, 'direct');
});

test('validation: warp keys, endpoint, CIDRs, domains, limits, references', () => {
  assert.equal(isValidWireGuardKey(PRIV), true);
  assert.equal(isValidWireGuardKey('short'), false);
  assert.equal(normalizeIpRule('203.0.113.9'), '203.0.113.9/32');
  assert.equal(normalizeIpRule('203.0.113.9/24'), '203.0.113.0/24');
  assert.equal(normalizeIpRule('2001:db8::1'), '2001:db8::1/128');
  assert.equal(normalizeIpRule('999.1.1.1'), null);
  assert.equal(normalizeIpRule('10.0.0.0/33'), null);
  assert.equal(normalizeDomainRule('*.Example.COM.'), 'example.com');
  assert.equal(normalizeDomainRule('not a domain'), null);

  const base = settings();
  const badWarp = validateOutboundSettingsInput({
    outbounds: [
      { id: 'direct', type: 'direct' },
      { id: 'ob-w', name: 'W', type: 'warp', privateKey: 'x', peerPublicKey: PEER, endpointHost: 'engage.cloudflareclient.com' },
    ],
    defaultOutboundId: 'direct', rules: [],
  });
  assert.equal(badWarp.ok, false);
  const badRuleTarget = validateOutboundSettingsInput({
    outbounds: base.outbounds, defaultOutboundId: 'direct',
    rules: [{ id: 'r', name: 'R', enabled: true, outboundId: 'missing', domains: ['x.example'], ips: [], protocols: [], network: 'any' }],
  });
  assert.equal(badRuleTarget.ok, false);
  const emptyRule = validateOutboundSettingsInput({
    outbounds: base.outbounds, defaultOutboundId: 'direct',
    rules: [{ id: 'r', name: 'R', enabled: true, outboundId: 'direct', domains: [], ips: [], protocols: [], network: 'any' }],
  });
  assert.equal(emptyRule.ok, false);
  const disabledDefault = validateOutboundSettingsInput({
    outbounds: [
      { id: 'direct', type: 'direct' },
      { id: 'ob-s', name: 'S', type: 'socks', enabled: false, host: 'a.example', port: 1080 },
    ],
    defaultOutboundId: 'ob-s', rules: [],
  });
  assert.equal(disabledDefault.ok, false);
  const dupName = validateOutboundSettingsInput({
    outbounds: [
      { id: 'direct', type: 'direct' },
      { id: 'ob-a', name: 'Same', type: 'socks', host: 'a.example', port: 1080 },
      { id: 'ob-b', name: 'same', type: 'http', host: 'b.example', port: 8080 },
    ],
    defaultOutboundId: 'direct', rules: [],
  });
  assert.equal(dupName.ok, false);
});

test('secrets are write-only: empty keeps stored, view never leaks them', () => {
  const before = settings();
  const again = validateOutboundSettingsInput({
    outbounds: before.outbounds.map((o) => ({ ...o, password: '', privateKey: '' })),
    defaultOutboundId: before.defaultOutboundId,
    rules: before.rules,
  }, before);
  assert.equal(again.ok, true, again.error);
  assert.equal(again.value.outbounds.find((o) => o.id === 'ob-chain')?.password, 'chain-secret-1');
  assert.equal(again.value.outbounds.find((o) => o.id === 'ob-warp')?.privateKey, PRIV);

  const view = buildOutboundView(before);
  const text = JSON.stringify(view);
  assert.equal(text.includes('chain-secret-1'), false);
  assert.equal(text.includes(PRIV), false);
  assert.equal(view.outbounds.find((o) => o.id === 'ob-chain')?.hasPassword, true);
  assert.equal(view.outbounds.find((o) => o.id === 'ob-warp')?.hasPrivateKey, true);
  assert.deepEqual(outboundSecrets(before).sort(), ['chain-secret-1', PRIV].sort());
  const log = redactLogText(`"private_key": "${PRIV}" password: chain-secret-1`, outboundSecrets(before));
  assert.equal(log.includes(PRIV), false);
  assert.equal(log.includes('chain-secret-1'), false);
});

test('engine matrix is honest: anytls on consolidated sing-box, sshd direct, hysteria no warp/protocol', () => {
  assert.equal(outboundEngineSupport('anytls', false).directOnly, false);
  assert.equal(outboundEngineSupport('anytls', false).engine, 'sing-box');
  assert.equal(outboundEngineSupport('anytls', true).engine, 'sing-box');
  assert.equal(outboundEngineSupport('anytls', true).warp, true);
  assert.equal(outboundEngineSupport('ssh').directOnly, true);
  const hy = outboundEngineSupport('hysteria2');
  assert.equal(hy.chain, true);
  assert.equal(hy.warp, false);
  assert.deepEqual(hy.protocolRouting, []);
  assert.deepEqual(outboundEngineSupport('vless').protocolRouting, ['http', 'tls', 'quic', 'bittorrent']);
  assert.equal(outboundEngineSupport('trojan').protocolRouting.length, 9);
  assert.equal(outboundEngineMatrix().length, 13); // one row per protocol (1.2.27: AnyTLS single sing-box row)
});

test('factory settings reproduce the 1.2.4 core configs exactly', () => {
  const ss: any = buildSingBoxServerConfig({
    protocol: 'ss2022', port: 26002, password: crypto.randomBytes(16).toString('base64'),
    outboundSettings: defaultOutboundSettings(),
  });
  assert.deepEqual(ss.outbounds, [{ type: 'direct', tag: 'direct' }]);
  assert.deepEqual(ss.route, { final: 'direct', auto_detect_interface: true });
  assert.equal(ss.endpoints, undefined);

  const xray: any = buildXrayServerConfig({
    protocol: 'vless-ws', port: 25001, uuid: '11111111-2222-4333-8444-555555555555',
    wsPath: '/tip-abc', outboundSettings: defaultOutboundSettings(),
  });
  assert.deepEqual(xray.outbounds.map((o: any) => o.tag), ['direct', 'block']);
  assert.deepEqual(xray.routing.rules, [{ type: 'field', ip: ['geoip:private'], outboundTag: 'block' }]);

  const yaml = buildHysteria2ServerYaml({
    port: 46437, password: 'x', certFile: 'c', keyFile: 'k',
    outboundSettings: defaultOutboundSettings(),
  });
  assert.equal(yaml.includes('outbounds:'), false);
  assert.equal(yaml.includes('acl:'), false);
});

test('sing-box: chain + warp endpoint + split OR rules + private reject + final', () => {
  const cfg: any = buildSingBoxServerConfig({
    protocol: 'trojan', port: 26001, password: 'x', certFile: '/c.pem', keyFile: '/k.pem',
    serverName: 'api.example.com', outboundSettings: settings(),
  });
  const tags = cfg.outbounds.map((o: any) => o.tag);
  assert.deepEqual(tags, ['direct', 'ob-chain']); // http only used by a disabled rule: not emitted
  const socks = cfg.outbounds.find((o: any) => o.tag === 'ob-chain');
  assert.equal(socks.type, 'socks');
  assert.equal(socks.server, 'proxy.example.com');
  assert.equal(socks.version, '5');
  assert.equal(cfg.endpoints.length, 1);
  const warp = cfg.endpoints[0];
  assert.equal(warp.type, 'wireguard');
  assert.equal(warp.tag, 'ob-warp');
  assert.deepEqual(warp.address, ['172.16.0.2/32']);
  assert.equal(warp.peers[0].address, 'engage.cloudflareclient.com');
  assert.equal(warp.peers[0].port, 2408);
  assert.deepEqual(warp.peers[0].reserved, [1, 2, 3]);
  const rules = cfg.route.rules;
  assert.deepEqual(rules[0], { action: 'sniff', timeout: '1s' });
  assert.deepEqual(rules[1], { domain_suffix: ['video.example'], network: 'tcp', outbound: 'ob-chain' });
  assert.deepEqual(rules[2], { ip_cidr: ['203.0.113.9/32'], network: 'tcp', outbound: 'ob-chain' });
  assert.deepEqual(rules[3], { protocol: ['tls', 'dns'], network: 'tcp', outbound: 'ob-chain' });
  assert.deepEqual(rules[4], { network: 'udp', outbound: 'direct' });
  assert.deepEqual(rules[5], { ip_is_private: true, action: 'reject' });
  assert.equal(cfg.route.final, 'ob-warp');
  assert.equal(cfg.route.auto_detect_interface, false);
  assert.equal(JSON.stringify(rules).includes('off.example'), false);
});

test('xray: default first, wireguard outbound, protocol subset, private block last', () => {
  const cfg: any = buildXrayServerConfig({
    protocol: 'vless', port: 25002, uuid: '11111111-2222-4333-8444-555555555555',
    sni: 'www.microsoft.com', privateKey: 'k', shortId: 'abcd',
    outboundSettings: settings(),
  });
  assert.equal(cfg.outbounds[0].tag, 'ob-warp');
  assert.equal(cfg.outbounds[0].protocol, 'wireguard');
  assert.equal(cfg.outbounds[0].settings.peers[0].endpoint, 'engage.cloudflareclient.com:2408');
  assert.deepEqual(cfg.outbounds[0].settings.reserved, [1, 2, 3]);
  assert.equal(cfg.outbounds[cfg.outbounds.length - 1].tag, 'block');
  const socks = cfg.outbounds.find((o: any) => o.tag === 'ob-chain');
  assert.equal(socks.settings.servers[0].users[0].user, 'u1');
  const rules = cfg.routing.rules;
  assert.deepEqual(rules[0], { type: 'field', domain: ['domain:video.example'], network: 'tcp', outboundTag: 'ob-chain' });
  assert.deepEqual(rules[1], { type: 'field', ip: ['203.0.113.9/32'], network: 'tcp', outboundTag: 'ob-chain' });
  // dns is not sniffable by Xray: only the supported subset applies.
  assert.deepEqual(rules[2], { type: 'field', protocol: ['tls'], network: 'tcp', outboundTag: 'ob-chain' });
  assert.deepEqual(rules[rules.length - 1], { type: 'field', ip: ['geoip:private'], outboundTag: 'block' });
});

test('hysteria: socks/http ACL applied, warp default honestly falls back to direct', () => {
  const yaml = buildHysteria2ServerYaml({
    port: 46437, password: 'x', certFile: 'c', keyFile: 'k', outboundSettings: settings(),
  });
  assert.equal(yaml.includes('type: socks5'), true);
  assert.equal(yaml.includes('addr: "proxy.example.com:1080"'), true);
  assert.equal(yaml.includes('type: http'), false); // only used by a disabled rule: not emitted
  assert.equal(yaml.includes('wireguard'), false);
  assert.equal(yaml.includes(PRIV), false);
  // Default was WARP, which Hysteria cannot do: ACL final line is direct.
  assert.equal(yaml.includes('"tip_direct(all)"'), true);
  assert.equal(yaml.includes('"tip_ob_chain(suffix:video.example, tcp)"'), true);
  assert.equal(yaml.includes('"tip_ob_chain(203.0.113.9/32, tcp)"'), true);
  assert.equal(yaml.includes('off.example'), false);
});

test('backup: outbound settings round-trip; old backup gets direct default', () => {
  const data: any = {
    admin: { username: 'admin', passwordHash: 'h'.repeat(64), salt: 's', passwordAlgo: 'scrypt', mustChangePassword: false },
    panelPort: 3000, configs: [], outboundSettings: settings(),
  };
  const ok = validateBackup({ version: '1.2.5', data });
  assert.equal(ok.ok, true, ok.error);
  assert.equal(ok.value.outboundSettings?.defaultOutboundId, 'ob-warp');
  assert.equal(ok.value.outboundSettings?.rules.length, 3);
  assert.equal(
    ok.value.outboundSettings?.outbounds.find((o) => o.id === 'ob-warp')?.privateKey,
    PRIV,
  );
  const old = validateBackup({ version: '1.2.4', data: { ...data, outboundSettings: undefined } });
  assert.equal(old.ok, true, old.error);
  assert.equal(old.value.outboundSettings?.defaultOutboundId, 'direct');
});

// --- Location outbounds: Tor + Psiphon (1.2.13) ---------------------------
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  normalizeCountryCode,
  allocateLocationPorts,
  buildTorrc,
  buildPsiphonConfig,
  parseTorBootstrap,
  parsePsiphonNotice,
  outboundSettingsForConfig,
  validateConfigInput,
  LOCATION_OUTBOUND_PORT_MIN,
  LOCATION_OUTBOUND_PORT_MAX,
} from '../server/core.ts';
import { LocationSidecars, socks5HttpGet, debianTorIds, torInstanceDir } from '../server/sidecars.ts';

const PSIPHON_BASE = JSON.stringify({
  PropagationChannelId: 'test-channel',
  SponsorId: 'test-sponsor',
  EgressRegion: 'US',
  LocalSocksProxyPort: 1,
});

function locationSettings(): OutboundSettings {
  const checked = validateOutboundSettingsInput({
    outbounds: [
      { id: 'direct', name: 'Direct', type: 'direct', enabled: true },
      { id: 'ob-tor-nl', name: 'Tor NL', type: 'tor', enabled: true, country: 'nl' },
      { id: 'ob-psi-de', name: 'Psiphon DE', type: 'psiphon', enabled: true, country: 'DE' },
    ],
    defaultOutboundId: 'ob-tor-nl',
    psiphonBaseConfig: PSIPHON_BASE,
    rules: [
      { id: 'r-udp', name: 'UDP via Tor', enabled: true, outboundId: 'ob-tor-nl', domains: [], ips: [], protocols: [], network: 'udp' },
    ],
  });
  assert.equal(checked.ok, true, checked.error);
  return checked.value;
}

test('tor/psiphon: country validation, unique server ports, cap of 8 active each', () => {
  assert.equal(normalizeCountryCode('nl'), 'NL');
  assert.equal(normalizeCountryCode('NLD'), null);
  assert.equal(normalizeCountryCode('XX'), null);
  assert.equal(normalizeCountryCode(''), null);
  const s = locationSettings();
  const ports = s.outbounds.filter((o) => o.localPort).map((o) => o.localPort as number);
  assert.equal(new Set(ports).size, 2);
  for (const port of ports) {
    assert.ok(port >= LOCATION_OUTBOUND_PORT_MIN && port <= LOCATION_OUTBOUND_PORT_MAX);
  }
  // Ports survive a re-save (cores keep pointing at the same SOCKS).
  const again = validateOutboundSettingsInput({
    outbounds: s.outbounds, defaultOutboundId: s.defaultOutboundId, rules: s.rules,
  }, s);
  assert.equal(again.ok, true, again.error);
  assert.deepEqual(
    again.value.outbounds.filter((o) => o.localPort).map((o) => o.localPort).sort(),
    [...ports].sort(),
  );
  // Client-supplied localPort is ignored (server allocates).
  const spoof = validateOutboundSettingsInput({
    outbounds: [
      { id: 'direct', type: 'direct' },
      { id: 'ob-t', name: 'T', type: 'tor', country: 'US', localPort: 1080 },
    ],
    defaultOutboundId: 'direct', rules: [],
  });
  assert.equal(spoof.ok, true, spoof.error);
  assert.ok((spoof.value.outbounds[1].localPort as number) >= LOCATION_OUTBOUND_PORT_MIN);
  // Bad country + cap.
  assert.equal(validateOutboundSettingsInput({
    outbounds: [{ id: 'direct', type: 'direct' }, { id: 'ob-t', name: 'T', type: 'tor', country: 'ZZZ' }],
    defaultOutboundId: 'direct', rules: [],
  }).ok, false);
  const many = validateOutboundSettingsInput({
    outbounds: [
      { id: 'direct', type: 'direct' },
      ...Array.from({ length: 9 }, (_, i) => ({ id: `ob-tor-${i}`, name: `Tor ${i}`, type: 'tor', country: 'NL', enabled: true })),
    ],
    defaultOutboundId: 'direct', rules: [],
  });
  assert.equal(many.ok, false);
  assert.match(many.error || '', /At most 8 active Tor/);
  // Disabled extras are fine.
  const manyOff = validateOutboundSettingsInput({
    outbounds: [
      { id: 'direct', type: 'direct' },
      ...Array.from({ length: 9 }, (_, i) => ({ id: `ob-tor-${i}`, name: `Tor ${i}`, type: 'tor', country: 'NL', enabled: i < 8 })),
    ],
    defaultOutboundId: 'direct', rules: [],
  });
  assert.equal(manyOff.ok, true, manyOff.error);
  const allocated = allocateLocationPorts([
    { id: 'a', name: 'A', type: 'tor', enabled: true, country: 'NL', localPort: 19000 },
    { id: 'b', name: 'B', type: 'psiphon', enabled: true, country: 'DE', localPort: 19000 },
  ]);
  assert.notEqual(allocated[0].localPort, allocated[1].localPort);
});

test('psiphon base config is write-only; view shows only hasPsiphonBaseConfig', () => {
  const s = locationSettings();
  const view = buildOutboundView(s);
  assert.equal(view.hasPsiphonBaseConfig, true);
  assert.equal(JSON.stringify(view).includes('test-channel'), false);
  assert.equal(outboundSecrets(s).includes(s.psiphonBaseConfig as string), true);
  // Empty keeps, null clears, garbage rejected.
  const kept = validateOutboundSettingsInput(
    { outbounds: s.outbounds, defaultOutboundId: s.defaultOutboundId, rules: [], psiphonBaseConfig: '' }, s,
  );
  assert.equal(kept.ok, true, kept.error);
  assert.equal(kept.value.psiphonBaseConfig, s.psiphonBaseConfig);
  const cleared = validateOutboundSettingsInput(
    { outbounds: s.outbounds, defaultOutboundId: s.defaultOutboundId, rules: [], psiphonBaseConfig: null }, s,
  );
  assert.equal(cleared.ok, true, cleared.error);
  assert.equal(cleared.value.psiphonBaseConfig, undefined);
  assert.equal(validateOutboundSettingsInput(
    { outbounds: s.outbounds, defaultOutboundId: 'direct', rules: [], psiphonBaseConfig: 'not json' }, s,
  ).ok, false);
  // UDP rule to a TCP-only exit warns honestly.
  assert.equal(view.warnings.length, 1);
  assert.match(view.warnings[0], /TCP-only/);
});

test('torrc + psiphon config generation and notice parsing', () => {
  const torrc = buildTorrc({
    country: 'NL', localPort: 19001, controlPort: 20001,
    dataDir: '/data/tor/ob-tor-nl', cookieAuthFile: '/data/tor/ob-tor-nl/cookie',
  });
  assert.match(torrc, /SocksPort 127\.0\.0\.1:19001/);
  assert.match(torrc, /SocksPolicy accept 127\.0\.0\.1/);
  assert.match(torrc, /ExitNodes \{NL\}/);
  assert.match(torrc, /GeoIPExcludeUnknown 1/);
  assert.match(torrc, /ClientOnly 1/);
  assert.match(torrc, /DataDirectory \/data\/tor\/ob-tor-nl/);
  const cfg = buildPsiphonConfig(PSIPHON_BASE, 'DE', 19002, '/data/psiphon/ob-psi-de');
  assert.equal(cfg?.EgressRegion, 'DE');
  assert.equal(cfg?.LocalSocksProxyPort, 19002);
  assert.equal(cfg?.ListenInterface, 'lo');
  assert.equal(cfg?.DataRootDirectory, '/data/psiphon/ob-psi-de');
  assert.equal(cfg?.PropagationChannelId, 'test-channel');
  // 1.2.18: no pasted base config -> built-in automatic one.
  const auto = buildPsiphonConfig(null, 'NL', 19003, '/data/psiphon/auto');
  assert.equal(auto?.PropagationChannelId, 'FFFFFFFFFFFFFFFF');
  assert.match(String(auto?.RemoteServerListUrl), /server_list_compressed/);
  assert.equal(auto?.ListenInterface, 'lo');
  assert.equal(buildPsiphonConfig('nope', 'DE', 19004, '/x')?.EgressRegion, 'DE');
  assert.equal(parseTorBootstrap('[notice] Bootstrapped 85% (conn_pt): Connecting'), 85);
  assert.equal(parseTorBootstrap('250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done'), 100);
  assert.equal(parseTorBootstrap('nothing'), null);
  assert.deepEqual(
    parsePsiphonNotice('{"noticeType":"ConnectedServerRegion","data":{"region":"DE"}}'),
    { type: 'ConnectedServerRegion', region: 'DE' },
  );
  assert.deepEqual(
    parsePsiphonNotice('{"noticeType":"AvailableEgressRegions","data":{"regions":["US","DE","US"]}}')?.regions,
    ['DE', 'US'],
  );
  assert.equal(parsePsiphonNotice('plain log line'), null);
  assert.equal(debianTorIds('root:x:0:0::/root:/bin/bash\ndebian-tor:x:111:112::/var/lib/tor:/bin/false\n')?.uid, 111);
  assert.equal(debianTorIds('root:x:0:0::/root:/bin/bash\n'), null);
});

test('builders: tor/psiphon become local SOCKS (tcp) on sing-box/xray/hysteria', () => {
  const s = locationSettings();
  const torPort = s.outbounds.find((o) => o.id === 'ob-tor-nl')?.localPort;
  const ss: any = buildSingBoxServerConfig({
    protocol: 'trojan', port: 26001, password: 'x', certFile: '/c.pem', keyFile: '/k.pem',
    serverName: 'api.example.com', outboundSettings: s,
  });
  const torOb = ss.outbounds.find((o: any) => o.tag === 'ob-tor-nl');
  assert.deepEqual(
    { type: torOb.type, server: torOb.server, port: torOb.server_port, network: torOb.network, version: torOb.version },
    { type: 'socks', server: '127.0.0.1', port: torPort, network: 'tcp', version: '5' },
  );
  assert.equal(ss.route.final, 'ob-tor-nl');
  const xray: any = buildXrayServerConfig({
    protocol: 'vless', port: 25002, uuid: '11111111-2222-4333-8444-555555555555',
    sni: 'www.microsoft.com', privateKey: 'k', shortId: 'abcd', outboundSettings: s,
  });
  assert.equal(xray.outbounds[0].tag, 'ob-tor-nl');
  assert.equal(xray.outbounds[0].protocol, 'socks');
  assert.equal(xray.outbounds[0].settings.servers[0].address, '127.0.0.1');
  assert.equal(xray.outbounds[0].settings.servers[0].port, torPort);
  const yaml = buildHysteria2ServerYaml({
    port: 46437, password: 'x', certFile: 'c', keyFile: 'k', outboundSettings: s,
  });
  assert.equal(yaml.includes(`addr: "127.0.0.1:${torPort}"`), true);
  assert.equal(yaml.includes('"tip_ob_tor_nl(all)"'), true);
  // Engine matrix honesty.
  assert.equal(outboundEngineSupport('trojan').tor, true);
  assert.equal(outboundEngineSupport('vless').psiphon, true);
  assert.equal(outboundEngineSupport('hysteria2').tor, true);
  assert.equal(outboundEngineSupport('anytls', false).tor, true);
  assert.equal(outboundEngineSupport('anytls', true).psiphon, true);
  assert.equal(outboundEngineSupport('ssh').psiphon, false);
  assert.equal(outboundEngineSupport('wireguard').tor, false);
  assert.equal(outboundEngineSupport('amneziawg').psiphon, false);
  // Per-config pick overrides the global default for that inbound.
  const perConfig = outboundSettingsForConfig(s, 'ob-psi-de');
  assert.equal(perConfig.defaultOutboundId, 'ob-psi-de');
  assert.equal(outboundSettingsForConfig(s, 'missing').defaultOutboundId, 'ob-tor-nl');
  assert.equal(outboundSettingsForConfig(s, undefined).defaultOutboundId, 'ob-tor-nl');
  const ss2: any = buildSingBoxServerConfig({
    protocol: 'trojan', port: 26001, password: 'x', certFile: '/c.pem', keyFile: '/k.pem',
    serverName: 'api.example.com', outboundSettings: perConfig,
  });
  assert.equal(ss2.route.final, 'ob-psi-de');
  // Config input carries outboundId.
  const cfgIn = validateConfigInput({
    remark: 'x', protocol: 'trojan', port: 26001, outboundId: 'ob-psi-de',
  });
  assert.equal(cfgIn.ok, true, cfgIn.error);
  assert.equal(cfgIn.value.outboundId, 'ob-psi-de');
});

test('backup: location settings + config outboundId round-trip', () => {
  const s = locationSettings();
  const data: any = {
    admin: { username: 'admin', passwordHash: 'h'.repeat(64), salt: 's', passwordAlgo: 'scrypt', mustChangePassword: false },
    panelPort: 3000,
    configs: [{
      id: 'cfg-1', remark: 'u1', protocol: 'trojan', port: 26001, password: 'secret123',
      sni: '', trafficLimitGB: 0, trafficUsedBytes: 0, expireDays: 0, expireAt: null,
      createdAt: new Date().toISOString(), status: 'active', insecure: true,
      notes: '', tags: [], subToken: 'x'.repeat(24), outboundId: 'ob-psi-de',
    }],
    outboundSettings: s,
  };
  const ok = validateBackup({ version: '1.2.13', data });
  assert.equal(ok.ok, true, ok.error);
  assert.equal(ok.value.configs[0].outboundId, 'ob-psi-de');
  assert.equal(ok.value.outboundSettings?.psiphonBaseConfig, s.psiphonBaseConfig);
  assert.equal(
    ok.value.outboundSettings?.outbounds.find((o) => o.id === 'ob-tor-nl')?.country, 'NL',
  );
});

// Stub sidecar: a tiny SOCKS5 server speaking just enough for the exit
// probe, printing Tor bootstrap / Psiphon notices like the real cores.
function writeStubSidecar(dir: string): string {
  const file = path.join(dir, 'stub-sidecar.cjs');
  fs.writeFileSync(file, `
const fs = require('fs');
const net = require('net');
const args = process.argv.slice(2);
let port = 0; let country = 'NL';
if (args[0] === '-f') {
  const torrc = fs.readFileSync(args[1], 'utf8');
  port = Number(/SocksPort 127\\.0\\.0\\.1:(\\d+)/.exec(torrc)[1]);
  country = /ExitNodes \\{([A-Z]{2})\\}/.exec(torrc)[1];
  console.log('[notice] Bootstrapped 100% (done): Done');
} else {
  const cfg = JSON.parse(fs.readFileSync(args[1], 'utf8'));
  port = cfg.LocalSocksProxyPort;
  country = cfg.EgressRegion;
  console.log(JSON.stringify({ noticeType: 'AvailableEgressRegions', data: { regions: ['DE', 'NL', 'US'] } }));
  console.log(JSON.stringify({ noticeType: 'ConnectedServerRegion', data: { region: country } }));
}
const server = net.createServer((socket) => {
  let stage = 0; let buf = Buffer.alloc(0);
  socket.on('data', (data) => {
    if (stage === 2) {
      if (String(data).includes('rate-limited')) {
        socket.end('HTTP/1.1 429 Too Many Requests\\r\\nContent-Length: 0\\r\\nConnection: close\\r\\n\\r\\n');
        return;
      }
      const body = JSON.stringify({ status: 'success', countryCode: country, query: '203.0.113.77' });
      socket.end('HTTP/1.1 200 OK\\r\\nContent-Type: application/json\\r\\nContent-Length: ' + body.length + '\\r\\nConnection: close\\r\\n\\r\\n' + body);
      return;
    }
    buf = Buffer.concat([buf, data]);
    if (stage === 0 && buf.length >= 3) {
      socket.write(Buffer.from([0x05, 0x00]));
      buf = buf.subarray(3); stage = 1;
    }
    if (stage === 1 && buf.length >= 5) {
      const atyp = buf[3];
      const addrLen = atyp === 1 ? 4 : atyp === 4 ? 16 : 1 + buf[4];
      if (buf.length < 4 + addrLen + 2) return;
      socket.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
      stage = 2;
    }
  });
});
server.listen(port, '127.0.0.1');
`);
  return file;
}

test('sidecar smoke: enabled tor/psiphon always run and reach ready with real exit', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tipui-sidecar-'));
  const stub = writeStubSidecar(dir);
  const manager = new LocationSidecars({
    dataDir: dir,
    torBinary: () => process.execPath,
    psiphonBinary: () => process.execPath,
    log: () => {},
    mask: (t) => t,
    exitCheck: { host: 'example.com', port: 80, path: '/json' },
  });
  // Point the stub through node: wrap via env-independent shim script.
  const shim = path.join(dir, 'shim.sh');
  fs.writeFileSync(shim, `#!/bin/sh\nexec "${process.execPath}" "${stub}" "$@"\n`, { mode: 0o755 });
  const mgr = new LocationSidecars({
    dataDir: dir,
    torBinary: () => shim,
    psiphonBinary: () => shim,
    log: () => {},
    mask: (t) => t,
    exitCheck: { host: 'example.com', port: 80, path: '/json' },
  });
  void manager;
  const s = locationSettings();
  // 1.2.16: every enabled location exit runs, used or not.
  mgr.reconcile(s, LocationSidecars.usedOutboundIds(s, []));
  const torTest = await mgr.test('ob-tor-nl', 8000);
  assert.equal(torTest?.state, 'ready');
  assert.equal(torTest?.exitIp, '203.0.113.77');
  assert.equal(torTest?.exitCountry, 'NL');
  assert.ok((torTest?.latencyMs ?? -1) >= 0);
  // Psiphon is not wired to any config, yet it runs and its test
  // result stays visible after later reconciles (regression: the
  // old used-only rule overwrote it with 'Not used yet').
  const psiTest = await mgr.test('ob-psi-de', 8000);
  assert.equal(psiTest?.state, 'ready');
  assert.equal(psiTest?.exitCountry, 'DE');
  assert.deepEqual(psiTest?.availableRegions, ['DE', 'NL', 'US']);
  mgr.reconcile(s, LocationSidecars.usedOutboundIds(s, []));
  assert.equal(mgr.runtime()['ob-psi-de']?.state, 'ready');
  assert.equal(mgr.runtime()['ob-psi-de']?.exitIp, '203.0.113.77');
  // Direct SOCKS probe helper against the running Tor stub.
  const torPort = s.outbounds.find((o) => o.id === 'ob-tor-nl')?.localPort as number;
  const probe = await socks5HttpGet(torPort, 'example.com', 80, '/json');
  assert.equal(probe.status, 200);
  assert.match(probe.body, /203\.0\.113\.77/);
  mgr.stopAll();
  fs.rmSync(dir, { recursive: true, force: true });
});

test('1.2.25 exit probe: HTTP 429 on first host falls back to second host', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tipui-sidecar-429-'));
  const stub = writeStubSidecar(dir);
  const shim = path.join(dir, 'shim.sh');
  fs.writeFileSync(shim, `#!/bin/sh\nexec "${process.execPath}" "${stub}" "$@"\n`, { mode: 0o755 });
  const mgr = new LocationSidecars({
    dataDir: dir,
    torBinary: () => shim,
    psiphonBinary: () => shim,
    log: () => {},
    mask: (t) => t,
    exitCheck: [
      { host: 'example.com', port: 80, path: '/rate-limited' },
      { host: 'example.com', port: 80, path: '/json' },
    ],
  });
  const s = locationSettings();
  mgr.reconcile(s, LocationSidecars.usedOutboundIds(s, []));
  const torTest = await mgr.test('ob-tor-nl', 8000);
  assert.equal(torTest?.state, 'ready');
  assert.equal(torTest?.exitIp, '203.0.113.77');
  mgr.stopAll();
  fs.rmSync(dir, { recursive: true, force: true });
});

test('sidecar honesty: missing binary = down; psiphon base config is automatic', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tipui-sidecar-'));
  const s = locationSettings();
  const noBinary = new LocationSidecars({
    dataDir: dir, torBinary: () => null, psiphonBinary: () => null,
    log: () => {}, mask: (t) => t,
  });
  noBinary.reconcile(s, LocationSidecars.usedOutboundIds(s, ['ob-psi-de']));
  assert.equal(noBinary.runtime()['ob-tor-nl']?.state, 'down');
  assert.match(noBinary.runtime()['ob-tor-nl']?.reason || '', /not installed/);
  assert.deepEqual(noBinary.binaries(), { tor: false, psiphon: false });
  const noBase = { ...s, psiphonBaseConfig: undefined };
  const mgr = new LocationSidecars({
    dataDir: dir, torBinary: () => '/bin/true', psiphonBinary: () => '/bin/true',
    log: () => {}, mask: (t) => t,
  });
  mgr.reconcile(noBase, LocationSidecars.usedOutboundIds(noBase, ['ob-psi-de']));
  // No pasted base config must NOT be down anymore (automatic base).
  assert.equal(/base config is required/i.test(mgr.runtime()['ob-psi-de']?.reason || ''), false);
  mgr.stopAll();
  noBinary.stopAll();
  fs.rmSync(dir, { recursive: true, force: true });
});

test('tor dir: debian-tor drop uses dedicated tree outside root-700 data dir', () => {
  assert.equal(torInstanceDir('/opt/anytls-panel/data', 'ob1', true), '/var/lib/anytls-panel/tor/ob1');
  assert.equal(torInstanceDir('/tmp/data', 'ob1', false), '/tmp/data/tor/ob1');
});

test('sidecar crash: reason carries stderr and reconcile honours backoff', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tipui-sidecar-crash-'));
  const crash = path.join(dir, 'crash.sh');
  const count = path.join(dir, 'count');
  fs.writeFileSync(crash, `#!/bin/sh\necho x >> "${count}"\necho "[warn] DataDirectory is not accessible: Permission denied" >&2\nexit 1\n`, { mode: 0o755 });
  const logs: string[] = [];
  const mgr = new LocationSidecars({
    dataDir: dir, torBinary: () => crash, psiphonBinary: () => crash,
    log: (_l, m) => logs.push(m), mask: (t) => t,
  });
  const s = locationSettings();
  mgr.reconcile(s, LocationSidecars.usedOutboundIds(s, []));
  await new Promise((r) => setTimeout(r, 400));
  const rt = mgr.runtime()['ob-tor-nl'];
  assert.equal(rt?.state, 'down');
  assert.match(rt?.reason || '', /Permission denied/);
  assert.ok(logs.some((l) => /Permission denied/.test(l)));
  // Repeated reconciles during backoff must not respawn (restart
  // loop). Both enabled exits (Tor + Psiphon) spawned exactly once.
  for (let i = 0; i < 5; i++) mgr.reconcile(s, LocationSidecars.usedOutboundIds(s, []));
  await new Promise((r) => setTimeout(r, 300));
  assert.equal(fs.readFileSync(count, 'utf8').trim().split('\n').length, 2);
  mgr.stopAll();
  fs.rmSync(dir, { recursive: true, force: true });
});
