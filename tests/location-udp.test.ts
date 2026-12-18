// 1.2.28: dead location/UDP entries on the live server.
import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  supportsLocationEgress,
  isImpossibleLocationTwin,
  kernelEndpointHost,
  kernelPeerVerdict,
  generateWireGuardClientConfig,
  generateHiddifySingBoxMulti,
  type LinkParams,
} from '../server/core.ts';

test('UDP-native protocols get no location twin; TCP carriers keep theirs', () => {
  assert.equal(supportsLocationEgress('tuic'), false);
  assert.equal(supportsLocationEgress('hysteria2'), false);
  for (const p of ['anytls', 'vless', 'vmess', 'trojan', 'ss2022', 'shadowtls']) {
    assert.equal(supportsLocationEgress(p), true, p);
  }
  assert.equal(isImpossibleLocationTwin('tuic', true), true);
  assert.equal(isImpossibleLocationTwin('hysteria2', true), true);
  assert.equal(isImpossibleLocationTwin('tuic', false), false);
  assert.equal(isImpossibleLocationTwin('shadowtls', true), false);
});

const wgParams: LinkParams = {
  host: 'data.example.com', protocol: 'wireguard', port: 51820, password: 'x',
  remark: 'khodam.mobile', kernelEndpointHost: '203.0.113.7',
  wgPrivateKey: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
  wgServerPublicKey: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
  wgPresharedKey: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
  wgAddress: '10.66.0.2/32', wgDns: ['8.8.8.8'], wgMtu: 1420,
};

test('kernel endpoint is the public IPv4 literal, not the panel domain', () => {
  assert.equal(kernelEndpointHost(wgParams), '203.0.113.7');
  assert.equal(kernelEndpointHost({ ...wgParams, kernelEndpointHost: 'not-an-ip' }), 'data.example.com');
  const conf = generateWireGuardClientConfig(wgParams);
  assert.ok(conf.includes('Endpoint = 203.0.113.7:51820'), conf);
  const sub: any = generateHiddifySingBoxMulti([wgParams]);
  const ep = (sub.endpoints || []).find((e: any) => e.type === 'wireguard');
  assert.ok(ep, 'wireguard endpoint emitted');
  assert.equal(ep.peers[0].address, '203.0.113.7');
  assert.equal(ep.peers[0].port, 51820);
});

test('kernel peer verdict separates no-handshake from handshake-no-traffic', () => {
  const now = new Date('2026-12-19T00:00:00Z').getTime();
  assert.equal(kernelPeerVerdict({ lastHandshakeAt: null, rxBytes: 0, txBytes: 0 }, now), 'no-handshake');
  assert.equal(
    kernelPeerVerdict({ lastHandshakeAt: '2026-12-18T23:59:00Z', rxBytes: 0, txBytes: 0 }, now),
    'handshake-no-traffic',
  );
  assert.equal(
    kernelPeerVerdict({ lastHandshakeAt: '2026-12-18T23:59:00Z', rxBytes: 100, txBytes: 200 }, now),
    'traffic',
  );
  assert.equal(
    kernelPeerVerdict({ lastHandshakeAt: '2026-12-18T20:00:00Z', rxBytes: 100, txBytes: 200 }, now),
    'stale-handshake',
  );
});

import {
  buildSingBoxOutboundParts,
  buildXrayOutboundParts,
  buildConsolidatedSingBoxServerConfig,
  type OutboundSettings,
} from '../server/core.ts';

const locationSettings: OutboundSettings = {
  outbounds: [
    { id: 'direct', name: 'Direct', type: 'direct', enabled: true },
    { id: 'ob-tor', name: 'Tor FR', type: 'tor', enabled: true, country: 'FR', localPort: 19000 },
  ],
  defaultOutboundId: 'ob-tor',
  rules: [],
};

test('location default: UDP falls back direct after private-reject, TCP stays location', () => {
  const parts: any = buildSingBoxOutboundParts(locationSettings);
  const rules = parts.route.rules;
  const priv = rules.findIndex((r: any) => r.ip_is_private === true && r.action === 'reject');
  const udp = rules.findIndex((r: any) => r.network === 'udp' && r.outbound === 'direct');
  assert.ok(priv >= 0 && udp > priv, JSON.stringify(rules));
  assert.equal(parts.route.final, 'ob-tor');
  const xray: any = buildXrayOutboundParts(locationSettings);
  const xrules = xray.routing.rules;
  const xpriv = xrules.findIndex((r: any) => r.outboundTag === 'block');
  const xudp = xrules.findIndex((r: any) => r.network === 'udp' && r.outboundTag === 'direct');
  assert.ok(xpriv >= 0 && xudp > xpriv, JSON.stringify(xrules));
});

test('consolidated: UDP fallback is inbound-scoped, not global', () => {
  const cfg: any = buildConsolidatedSingBoxServerConfig([
    {
      key: 'in-loc', protocol: 'ss2022', port: 25000, password: 'AAAAAAAAAAAAAAAAAAAAAA==',
      outboundSettings: locationSettings,
    } as never,
    {
      key: 'in-direct', protocol: 'ss2022', port: 25100, password: 'AAAAAAAAAAAAAAAAAAAAAA==',
    } as never,
  ]);
  const rules = cfg.route.rules;
  const udp = rules.filter((r: any) => r.network === 'udp' && r.outbound === 'direct');
  assert.equal(udp.length, 1, JSON.stringify(rules));
  assert.deepEqual(udp[0].inbound, ['in-loc']);
  const udpIdx = rules.indexOf(udp[0]);
  const locIdx = rules.findIndex((r: any) => r.outbound === 'ob-tor');
  assert.ok(udpIdx >= 0 && locIdx > udpIdx, JSON.stringify(rules));
});

test('AWG/WG subscription endpoints carry known IPv4 peer and IPv4-only allowed IPs', () => {
  const awgParams: LinkParams = {
    ...wgParams, protocol: 'amneziawg', port: 51821,
    awgPrivateKey: wgParams.wgPrivateKey, awgServerPublicKey: wgParams.wgServerPublicKey,
    awgPresharedKey: wgParams.wgPresharedKey, awgAddress: '10.67.0.2/32', awgMtu: 1420,
    awgObfuscation: { jc: 4, jmin: 40, jmax: 70, s1: 15, s2: 15, h1: 1, h2: 2, h3: 3, h4: 4 },
  };
  const sub: any = generateHiddifySingBoxMulti([wgParams, awgParams]);
  for (const type of ['wireguard', 'awg']) {
    const ep = (sub.endpoints || []).find((e: any) => e.type === type);
    assert.ok(ep, `${type} endpoint emitted`);
    assert.equal(ep.peers[0].address, '203.0.113.7', type);
    assert.ok(ep.peers[0].port > 0, type);
    assert.deepEqual(ep.peers[0].allowed_ips, ['0.0.0.0/0'], type);
    assert.ok(ep.address.every((a: string) => !a.includes(':')), `${type} IPv4-only local address`);
  }
});

import { buildSingBoxServerConfig } from '../server/core.ts';

test('ShadowTLS location: handshake SNI dials direct before private-reject', () => {
  const cfg: any = buildSingBoxServerConfig({
    protocol: 'shadowtls', port: 25900, password: 'pw',
    shadowtlsInnerKey: 'inner', shadowtlsInnerPort: 35900,
    handshakeServer: 'www.microsoft.com', outboundSettings: locationSettings,
  });
  const rules = cfg.route.rules;
  const hs = rules.findIndex((r: any) => Array.isArray(r.domain) && r.domain.includes('www.microsoft.com') && r.outbound === 'direct');
  const priv = rules.findIndex((r: any) => r.ip_is_private === true);
  const udp = rules.findIndex((r: any) => r.network === 'udp' && r.outbound === 'direct');
  assert.ok(hs >= 0 && priv > hs && udp > priv, JSON.stringify(rules));
  assert.equal(cfg.route.final, 'ob-tor');
});
