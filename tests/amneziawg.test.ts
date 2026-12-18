// AmneziaWG kernel interface (1.2.12): obfuscation parameter generation
// and validation, inert migration defaults, unique tunnel IP allocation
// separate from WireGuard, exact per-peer counting, server/client .conf
// with Jc/Jmin/Jmax/S1/S2/H1-H4, unified TipPro subscription endpoint
// type "awg" with string obfuscation values, honest Clash omission,
// backup healing and secret masking.
import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  PANEL_VERSION,
  AWG_INTERFACE,
  AWG_INBOUND_ID,
  AWG_DEFAULT_PORT,
  AWG_DEFAULT_SUBNET,
  WG_DEFAULT_SUBNET,
  defaultAmneziaWgSettings,
  normalizeAmneziaWgSettings,
  validateAmneziaWgSettingsInput,
  isValidAmneziaObfuscation,
  generateAmneziaObfuscation,
  buildAmneziaWgView,
  allocateAmneziaWgAddress,
  buildAmneziaWgServerConfig,
  applyAmneziaWgTraffic,
  generateWireGuardKeyPair,
  generateWireGuardPresharedKey,
  generateAmneziaWgClientConfig,
  generateDirectLink,
  directLinksFor,
  generateHiddifySingBoxMulti,
  generateClashMulti,
  outboundEngineMatrix,
  validateConfigInput,
  validateBackup,
  redactLogText,
  buildDiagnosticReport,
  type StoredConfig,
  type LinkParams,
} from '../server/core.ts';

function cfg(overrides: Partial<StoredConfig> = {}): StoredConfig {
  return {
    id: 'cfg-awg1',
    remark: 'ali',
    protocol: 'amneziawg',
    port: AWG_DEFAULT_PORT,
    password: 'peer-public-key-mirror',
    sni: '',
    trafficLimitGB: 0,
    trafficUsedBytes: 0,
    expireDays: 30,
    expireAt: null,
    createdAt: '2026-12-18T00:00:00.000Z',
    status: 'active',
    insecure: true,
    notes: '',
    tags: [],
    subToken: 'sub-secret-token-123456',
    inboundId: AWG_INBOUND_ID,
    awgAddress: '10.67.0.2/32',
    awgLastRxBytes: 0,
    awgLastTxBytes: 0,
    ...overrides,
  };
}

const serverKeys = generateWireGuardKeyPair();
const clientKeys = generateWireGuardKeyPair();
const preshared = generateWireGuardPresharedKey();
const obfuscation = generateAmneziaObfuscation();

function awgParams(overrides: Partial<LinkParams> = {}): LinkParams {
  return {
    host: '203.0.113.10',
    protocol: 'amneziawg',
    port: AWG_DEFAULT_PORT,
    password: 'peer-public-key-mirror',
    remark: 'ali',
    awgPrivateKey: clientKeys.privateKey,
    awgServerPublicKey: serverKeys.publicKey,
    awgPresharedKey: preshared,
    awgAddress: '10.67.0.2/32',
    awgDns: ['1.1.1.1', '1.0.0.1'],
    awgMtu: 1420,
    awgObfuscation: obfuscation,
    ...overrides,
  };
}

test('1.2.15 version, constants, defaults carry no key/params (migration inert)', () => {
  assert.equal(PANEL_VERSION, '1.2.27');
  assert.equal(AWG_INTERFACE, 'tipawg0');
  assert.equal(AWG_INBOUND_ID, 'amneziawg-tipawg0');
  assert.equal(AWG_DEFAULT_PORT, 51821);
  assert.equal(AWG_DEFAULT_SUBNET, '10.67.0.0/24');
  assert.notEqual(AWG_DEFAULT_SUBNET, WG_DEFAULT_SUBNET);
  const d = defaultAmneziaWgSettings();
  assert.equal(d.port, 51821);
  assert.equal(d.subnet, AWG_DEFAULT_SUBNET);
  assert.equal(d.serverPrivateKey, undefined);
  assert.equal(d.serverPublicKey, undefined);
  assert.equal(d.obfuscation, undefined);
  for (const raw of [undefined, null, 'x', 42, {}, { port: 'no', subnet: '8.8.8.0/24', dns: ['bad'], mtu: 1 }]) {
    const s = normalizeAmneziaWgSettings(raw);
    assert.equal(s.port, AWG_DEFAULT_PORT);
    assert.equal(s.subnet, AWG_DEFAULT_SUBNET);
    assert.deepEqual(s.dns, ['1.1.1.1', '1.0.0.1']);
    assert.equal(s.mtu, 1420);
    assert.equal(s.serverPrivateKey, undefined);
    assert.equal(s.obfuscation, undefined);
  }
});

test('obfuscation generation: always valid, unique large H, size rule', () => {
  for (let i = 0; i < 200; i++) {
    const o = generateAmneziaObfuscation();
    assert.equal(isValidAmneziaObfuscation(o), true, JSON.stringify(o));
    assert.ok(o.jc >= 1 && o.jc <= 128);
    assert.ok(o.jmin >= 0 && o.jmin < o.jmax && o.jmax <= 1280);
    assert.notEqual(148 + o.s1, 92 + o.s2);
    const hs = [o.h1, o.h2, o.h3, o.h4];
    assert.equal(new Set(hs).size, 4);
    for (const h of hs) {
      assert.ok(h > 4, `H must never be a standard WireGuard type: ${h}`);
      assert.ok(h >= 100_000_000);
    }
  }
  // Invalid sets are rejected honestly.
  const good = generateAmneziaObfuscation();
  assert.equal(isValidAmneziaObfuscation({ ...good, jc: 0 }), false);
  assert.equal(isValidAmneziaObfuscation({ ...good, jmin: good.jmax }), false);
  assert.equal(isValidAmneziaObfuscation({ ...good, s1: 0, s2: 56 }), false); // 148 == 92+56
  assert.equal(isValidAmneziaObfuscation({ ...good, h2: good.h1 }), false);
  assert.equal(isValidAmneziaObfuscation({ ...good, h1: 1, h2: 2, h3: 3, h4: 4 }), false);
  assert.equal(isValidAmneziaObfuscation(null), false);
  assert.equal(isValidAmneziaObfuscation('x'), false);
});

test('stored key + params preserved, public re-derived, invalid params dropped', () => {
  const s = normalizeAmneziaWgSettings({
    port: 51899,
    subnet: '10.68.0.0/24',
    dns: ['9.9.9.9'],
    mtu: 1280,
    serverPrivateKey: serverKeys.privateKey,
    serverPublicKey: clientKeys.publicKey, // hand-edited mismatch
    obfuscation,
  });
  assert.equal(s.port, 51899);
  assert.equal(s.serverPrivateKey, serverKeys.privateKey);
  assert.equal(s.serverPublicKey, serverKeys.publicKey);
  assert.deepEqual(s.obfuscation, obfuscation);
  const bad = normalizeAmneziaWgSettings({
    serverPrivateKey: serverKeys.privateKey,
    obfuscation: { ...obfuscation, h1: 1 },
  });
  assert.equal(bad.serverPrivateKey, serverKeys.privateKey);
  assert.equal(bad.obfuscation, undefined); // regenerated on ensure
  // View: public key + params only, never the private key.
  const view = buildAmneziaWgView(s, [cfg(), cfg({ id: 'cfg-awg2', status: 'disabled', awgAddress: '10.67.0.3/32' })]);
  assert.equal(view.serverPublicKey, serverKeys.publicKey);
  assert.deepEqual(view.obfuscation, obfuscation);
  assert.equal(view.peerCount, 2);
  assert.equal(view.activePeerCount, 1);
  assert.equal(view.counting, 'per-peer');
  assert.equal(JSON.stringify(view).includes(serverKeys.privateKey), false);
});

test('settings input validation incl. optional obfuscation', () => {
  const ok = validateAmneziaWgSettingsInput({ port: 51821, subnet: '10.67.0.0/24', dns: ['1.1.1.1'], mtu: 1420, obfuscation });
  assert.equal(ok.ok, true, ok.error);
  const badParams = validateAmneziaWgSettingsInput({
    port: 51821, subnet: '10.67.0.0/24', dns: ['1.1.1.1'], mtu: 1420,
    obfuscation: { ...obfuscation, s1: 0, s2: 56 },
  });
  assert.equal(badParams.ok, false);
  const badPort = validateAmneziaWgSettingsInput({ port: 0, subnet: '10.67.0.0/24', dns: ['1.1.1.1'], mtu: 1420 });
  assert.equal(badPort.ok, false);
});

test('address allocation: unique, lowest-first, separate from WireGuard', () => {
  const settings = defaultAmneziaWgSettings();
  assert.equal(allocateAmneziaWgAddress(settings, []), '10.67.0.2/32');
  assert.equal(
    allocateAmneziaWgAddress(settings, [cfg(), cfg({ id: 'x', awgAddress: '10.67.0.4/32' })]),
    '10.67.0.3/32',
  );
  // A WireGuard peer never consumes an AmneziaWG address.
  const wgPeer = cfg({ id: 'wg', protocol: 'wireguard', wgAddress: '10.67.0.2/32', awgAddress: undefined });
  assert.equal(allocateAmneziaWgAddress(settings, [wgPeer]), '10.67.0.2/32');
  // Full subnet -> null (honest failure, no wrap-around).
  const tiny = { ...settings, subnet: '10.67.0.0/30' };
  assert.equal(allocateAmneziaWgAddress(tiny, [cfg()]), null);
});

test('server config carries interface params and peers', () => {
  const settings = {
    ...defaultAmneziaWgSettings(),
    serverPrivateKey: serverKeys.privateKey,
    serverPublicKey: serverKeys.publicKey,
    obfuscation,
  };
  const text = buildAmneziaWgServerConfig(settings, [
    { publicKey: clientKeys.publicKey, presharedKey: preshared, address: '10.67.0.2/32', remark: 'ali' },
  ]);
  assert.ok(text.includes('[Interface]'));
  assert.ok(text.includes(`PrivateKey = ${serverKeys.privateKey}`));
  assert.ok(text.includes(`ListenPort = ${AWG_DEFAULT_PORT}`));
  for (const line of [
    `Jc = ${obfuscation.jc}`, `Jmin = ${obfuscation.jmin}`, `Jmax = ${obfuscation.jmax}`,
    `S1 = ${obfuscation.s1}`, `S2 = ${obfuscation.s2}`,
    `H1 = ${obfuscation.h1}`, `H2 = ${obfuscation.h2}`, `H3 = ${obfuscation.h3}`, `H4 = ${obfuscation.h4}`,
  ]) assert.ok(text.includes(line), line);
  assert.ok(text.includes('[Peer]'));
  assert.ok(text.includes(`PublicKey = ${clientKeys.publicKey}`));
  assert.ok(text.includes(`PresharedKey = ${preshared}`));
  assert.ok(text.includes('AllowedIPs = 10.67.0.2/32'));
});

test('per-peer counting incl. counter reset', () => {
  const c = cfg({ awgLastRxBytes: 100, awgLastTxBytes: 50, trafficUsedBytes: 1000 });
  const delta = applyAmneziaWgTraffic(c, 300, 150);
  assert.equal(delta, 300);
  assert.equal(c.trafficUsedBytes, 1300);
  assert.equal(c.awgLastRxBytes, 300);
  // Interface restart: counters go backwards -> count from zero.
  const delta2 = applyAmneziaWgTraffic(c, 10, 5);
  assert.equal(delta2, 15);
  assert.equal(c.trafficUsedBytes, 1315);
});

test('config input validation: amneziawg + awgAddress shape', () => {
  const ok = validateConfigInput({
    remark: 'ali', protocol: 'amneziawg', port: AWG_DEFAULT_PORT,
    password: '', sni: '', awgAddress: '10.67.0.9/32',
  }, { passwordRequired: false });
  assert.equal(ok.ok, true, ok.error);
  assert.equal(ok.value.protocol, 'amneziawg');
  assert.equal(ok.value.awgAddress, '10.67.0.9/32');
  const bad = validateConfigInput({
    remark: 'ali', protocol: 'amneziawg', port: AWG_DEFAULT_PORT,
    password: '', sni: '', awgAddress: '10.67.0.9',
  }, { passwordRequired: false });
  assert.equal(bad.ok, false);
});

test('client .conf carries all params; direct link is the .conf; list omits it', () => {
  const conf = generateAmneziaWgClientConfig(awgParams());
  for (const line of [
    '[Interface]', `PrivateKey = ${clientKeys.privateKey}`, 'Address = 10.67.0.2/32',
    `Jc = ${obfuscation.jc}`, `Jmin = ${obfuscation.jmin}`, `Jmax = ${obfuscation.jmax}`,
    `S1 = ${obfuscation.s1}`, `S2 = ${obfuscation.s2}`,
    `H1 = ${obfuscation.h1}`, `H2 = ${obfuscation.h2}`, `H3 = ${obfuscation.h3}`, `H4 = ${obfuscation.h4}`,
    '[Peer]', `PublicKey = ${serverKeys.publicKey}`, `PresharedKey = ${preshared}`,
    `Endpoint = 203.0.113.10:${AWG_DEFAULT_PORT}`, 'AllowedIPs = 0.0.0.0/0',
  ]) assert.ok(conf.includes(line), line);
  // No standard share link exists: the direct form is honestly the .conf,
  // and the one-link-per-line list omits the multi-line text.
  assert.equal(generateDirectLink(awgParams()), conf);
  assert.deepEqual(directLinksFor(awgParams()), []);
});

test('TipPro subscription: awg endpoint, numeric jc/jmin/jmax/s1/s2, preshared_key (1.2.27)', () => {
  const anytls: LinkParams = {
    host: '203.0.113.10', protocol: 'anytls', port: 8443,
    password: 'secret-anytls', remark: 'ali', sni: 'cloudflare.com',
  };
  const full = generateHiddifySingBoxMulti([anytls, awgParams()]) as any;
  assert.ok(Array.isArray(full.endpoints), 'awg must land in endpoints[]');
  const ep = full.endpoints.find((e: any) => e.type === 'awg');
  assert.ok(ep, 'awg endpoint missing');
  assert.equal(ep.private_key, clientKeys.privateKey);
  assert.deepEqual(ep.address, ['10.67.0.2/32']);
  assert.equal(ep.mtu, 1420);
  assert.equal(ep.peers[0].address, '203.0.113.10');
  assert.equal(ep.peers[0].port, AWG_DEFAULT_PORT);
  assert.equal(ep.peers[0].public_key, serverKeys.publicKey);
  assert.equal(ep.peers[0].preshared_key, preshared);
  assert.equal('pre_shared_key' in ep.peers[0], false); // unknown field in TipPro awg schema
  for (const k of ['jc', 'jmin', 'jmax', 's1', 's2'] as const) {
    assert.equal(typeof ep.awg[k], 'number', `awg.${k} must be an integer for TipPro core`);
    assert.equal(ep.awg[k], obfuscation[k]);
  }
  for (const k of ['h1', 'h2', 'h3', 'h4'] as const) {
    assert.equal(typeof ep.awg[k], 'string', `awg.${k} must be a string`);
    assert.equal(ep.awg[k], String(obfuscation[k]));
  }
  // Selector can actually pick the endpoint tag.
  const selector = (full.outbounds || []).find((o: any) => o.type === 'selector');
  assert.ok(selector?.outbounds?.includes(ep.tag), 'selector must include awg tag');
  // The endpoint never leaks into outbounds[].
  assert.equal((full.outbounds || []).some((o: any) => o.type === 'awg'), false);
});

test('Clash: AmneziaWG omitted honestly, no fake WireGuard proxy', () => {
  const yaml = generateClashMulti([awgParams()]);
  assert.ok(yaml.includes('proxies: []'));
  assert.equal(yaml.includes('type: wireguard'), false);
  assert.equal(yaml.includes(clientKeys.privateKey), false);
  assert.ok(/amneziawg/i.test(yaml));
});

test('outbound matrix: amneziawg-kernel, direct only', () => {
  const entry = outboundEngineMatrix().find((e) => e.protocol === 'amneziawg');
  assert.ok(entry);
  assert.equal(entry.engine, 'amneziawg-kernel');
  assert.equal(entry.directOnly, true);
  assert.equal(entry.chain, false);
  assert.equal(entry.warp, false);
  assert.equal(entry.tailscale, false);
});

test('backup: settings + peer preserved and healed; duplicates rejected', () => {
  const peer = cfg({
    awgPrivateKey: clientKeys.privateKey,
    awgPublicKey: 'stale-public-key',
    awgPresharedKey: preshared,
    inboundId: 'wrong-inbound',
    port: 9999,
  });
  const data = {
    admin: { username: 'admin', passwordHash: 'x'.repeat(64), salt: 'y', mustChangePassword: false },
    serverIp: '127.0.0.1',
    panelPort: 3000,
    publicHost: '',
    settings: { firewallAuto: false, trafficAccounting: true },
    auditLog: [],
    configs: [peer],
    amneziawg: {
      ...defaultAmneziaWgSettings(),
      serverPrivateKey: serverKeys.privateKey,
      obfuscation,
    },
  };
  const checked = validateBackup({ data });
  assert.equal(checked.ok, true, checked.error);
  assert.equal(checked.value.amneziawg?.serverPrivateKey, serverKeys.privateKey);
  assert.deepEqual(checked.value.amneziawg?.obfuscation, obfuscation);
  const restored = checked.value.configs[0];
  assert.equal(restored.awgPrivateKey, clientKeys.privateKey);
  assert.equal(restored.awgPublicKey, clientKeys.publicKey); // re-derived
  assert.equal(restored.inboundId, AWG_INBOUND_ID);
  assert.equal(restored.port, AWG_DEFAULT_PORT);
  assert.equal(restored.awgAddress, '10.67.0.2/32');
  // Legacy backup without amneziawg -> inert defaults, no key/params.
  const legacy = validateBackup({ data: { ...data, configs: [], amneziawg: undefined } });
  assert.equal(legacy.ok, true, legacy.error);
  assert.equal(legacy.value.amneziawg?.serverPrivateKey, undefined);
  assert.equal(legacy.value.amneziawg?.obfuscation, undefined);
  assert.equal(legacy.value.amneziawg?.port, AWG_DEFAULT_PORT);
  // Duplicate peer address/key is a hard error.
  const dup = validateBackup({
    data: { ...data, configs: [peer, { ...peer, id: 'cfg-dup', subToken: 'other-token-123456' }] },
  });
  assert.equal(dup.ok, false);
});

test('redaction masks awg private/preshared keys', () => {
  const line = `awgPrivateKey=${clientKeys.privateKey} awgPresharedKey=${preshared} PrivateKey = ${serverKeys.privateKey}`;
  const redacted = redactLogText(line, [serverKeys.privateKey]);
  assert.equal(redacted.includes(clientKeys.privateKey), false);
  assert.equal(redacted.includes(preshared), false);
  assert.equal(redacted.includes(serverKeys.privateKey), false);
});

test('diagnostic report: tipawg0 status + honest missing-tool warning, no secrets', () => {
  const base = {
    generatedAt: '2026-12-18T00:00:00.000Z',
    panelVersion: PANEL_VERSION,
    coreVersion: 'v0.0.13',
    coreInstalled: true,
    standalone: true,
    osInfo: 'Linux',
    uptimeSeconds: 60,
    publicHost: '',
    panelPort: 3000,
    panelListening: true,
    egress: { ipv4: '203.0.113.10', country: null, city: null, source: 'test', error: null },
    serverIpv4: ['203.0.113.10'],
    serverIpv6: [],
    dnsResolvers: ['1.1.1.1'],
    trafficAccounting: { enabled: true, method: 'nftables', lastSyncAt: null, error: null },
    processes: [],
    recentErrors: [],
  };
  const missing = buildDiagnosticReport(
    {
      ...base,
      amneziawg: {
        installed: false, moduleLoaded: false, interfaceUp: false,
        port: AWG_DEFAULT_PORT, subnet: AWG_DEFAULT_SUBNET,
        peerCount: 1, activePeerCount: 1, hasObfuscation: true,
      },
    },
    'en',
  );
  assert.ok(missing.includes('AmneziaWG (tipawg0)'));
  assert.ok(missing.includes('counting=per-peer'));
  assert.ok(missing.includes('official amnezia PPA'));
  assert.equal(missing.includes(serverKeys.privateKey), false);
  assert.equal(missing.includes(clientKeys.privateKey), false);
  const fa = buildDiagnosticReport(
    {
      ...base,
      amneziawg: {
        installed: true, moduleLoaded: true, interfaceUp: true,
        port: AWG_DEFAULT_PORT, subnet: AWG_DEFAULT_SUBNET,
        peerCount: 2, activePeerCount: 2, hasObfuscation: true,
      },
    },
    'fa',
  );
  assert.ok(fa.includes('AmneziaWG (tipawg0)'));
  assert.ok(fa.includes('counting=per-peer'));
});
