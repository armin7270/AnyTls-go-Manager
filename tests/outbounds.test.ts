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

test('panel version 1.2.12; factory default is direct-only, routing inactive', () => {
  assert.equal(PANEL_VERSION, '1.2.12');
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

test('engine matrix is honest: anytls-go/sshd direct, hysteria no warp/protocol', () => {
  assert.equal(outboundEngineSupport('anytls', false).directOnly, true);
  assert.equal(outboundEngineSupport('anytls', false).engine, 'anytls-go');
  assert.equal(outboundEngineSupport('anytls', true).engine, 'sing-box');
  assert.equal(outboundEngineSupport('anytls', true).warp, true);
  assert.equal(outboundEngineSupport('ssh').directOnly, true);
  const hy = outboundEngineSupport('hysteria2');
  assert.equal(hy.chain, true);
  assert.equal(hy.warp, false);
  assert.deepEqual(hy.protocolRouting, []);
  assert.deepEqual(outboundEngineSupport('vless').protocolRouting, ['http', 'tls', 'quic', 'bittorrent']);
  assert.equal(outboundEngineSupport('trojan').protocolRouting.length, 9);
  assert.equal(outboundEngineMatrix().length, 14); // + WireGuard (1.2.7) + AmneziaWG (1.2.12) kernel rows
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
