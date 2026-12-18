// WireGuard kernel interface + Tailscale endpoint (1.2.7): keypair and
// client/server config generation, unique tunnel IP allocation, exact
// per-peer traffic counting, unified TipPro subscription endpoint,
// link/.conf/QR payload, write-only Tailscale auth key masking,
// Headscale/exit-node validation, safe migration and backup healing.
import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  PANEL_VERSION,
  WG_INTERFACE,
  WG_INBOUND_ID,
  WG_DEFAULT_PORT,
  WG_DEFAULT_SUBNET,
  defaultWireGuardSettings,
  normalizeWireGuardSettings,
  validateWireGuardSettingsInput,
  normalizeWireGuardSubnet,
  wireGuardServerAddress,
  buildWireGuardView,
  generateWireGuardKeyPair,
  generateWireGuardPresharedKey,
  wireGuardPublicKeyFromPrivate,
  isValidWireGuardKey,
  isValidWireGuardAddress,
  allocateWireGuardAddress,
  buildWireGuardServerConfig,
  parseWireGuardTransfer,
  parseWireGuardHandshakes,
  applyWireGuardTraffic,
  generateWireGuardLink,
  generateWireGuardClientConfig,
  generateDirectLink,
  generateHiddifySingBoxMulti,
  generateClashMulti,
  outboundFromLink,
  validateConfigInput,
  validateOutboundSettingsInput,
  normalizeOutboundSettings,
  buildOutboundView,
  outboundSecrets,
  outboundEngineSupport,
  outboundEngineMatrix,
  buildSingBoxServerConfig,
  buildXrayServerConfig,
  validateBackup,
  redactLogText,
  buildDiagnosticReport,
  isExpired,
  type StoredConfig,
  type LinkParams,
} from '../server/core.ts';

function cfg(overrides: Partial<StoredConfig> = {}): StoredConfig {
  return {
    id: 'cfg-wg1',
    remark: 'ali',
    protocol: 'wireguard',
    port: WG_DEFAULT_PORT,
    password: 'peer-public',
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
    inboundId: WG_INBOUND_ID,
    wgAddress: '10.66.0.2/32',
    wgLastRxBytes: 0,
    wgLastTxBytes: 0,
    ...overrides,
  };
}

const serverKeys = generateWireGuardKeyPair();
const clientKeys = generateWireGuardKeyPair();
const preshared = generateWireGuardPresharedKey();

function wgParams(overrides: Partial<LinkParams> = {}): LinkParams {
  return {
    host: '203.0.113.10',
    protocol: 'wireguard',
    port: WG_DEFAULT_PORT,
    password: clientKeys.publicKey,
    remark: 'ali',
    wgPrivateKey: clientKeys.privateKey,
    wgServerPublicKey: serverKeys.publicKey,
    wgPresharedKey: preshared,
    wgAddress: '10.66.0.2/32',
    wgDns: ['1.1.1.1', '1.0.0.1'],
    wgMtu: 1420,
    ...overrides,
  };
}

test('1.2.15 version, defaults carry no server key (migration is inert)', () => {
  assert.equal(PANEL_VERSION, '1.2.26');
  assert.equal(WG_INTERFACE, 'tipwg0');
  const d = defaultWireGuardSettings();
  assert.equal(d.port, 51820);
  assert.equal(d.subnet, WG_DEFAULT_SUBNET);
  assert.equal(d.serverPrivateKey, undefined);
  assert.equal(d.serverPublicKey, undefined);
  // Pre-1.2.7 data (missing/garbage) -> defaults, still no key.
  for (const raw of [undefined, null, 'x', 42, {}, { port: 'no', subnet: '8.8.8.0/24', dns: ['bad'], mtu: 1 }]) {
    const s = normalizeWireGuardSettings(raw);
    assert.equal(s.port, WG_DEFAULT_PORT);
    assert.equal(s.subnet, WG_DEFAULT_SUBNET);
    assert.deepEqual(s.dns, ['1.1.1.1', '1.0.0.1']);
    assert.equal(s.mtu, 1420);
    assert.equal(s.serverPrivateKey, undefined);
  }
});

test('stored server keypair is preserved; public key re-derived, never trusted', () => {
  const s = normalizeWireGuardSettings({
    port: 51821,
    subnet: '10.77.0.0/24',
    dns: ['9.9.9.9'],
    mtu: 1280,
    serverPrivateKey: serverKeys.privateKey,
    serverPublicKey: clientKeys.publicKey, // hand-edited mismatch
  });
  assert.equal(s.port, 51821);
  assert.equal(s.subnet, '10.77.0.0/24');
  assert.equal(s.serverPrivateKey, serverKeys.privateKey);
  assert.equal(s.serverPublicKey, serverKeys.publicKey);
  // View exposes only the public key.
  const view = buildWireGuardView(s, [cfg(), cfg({ id: 'cfg-wg2', status: 'disabled', wgAddress: '10.66.0.3/32' })]);
  assert.equal(view.serverPublicKey, serverKeys.publicKey);
  assert.equal(view.hasServerKey, true);
  assert.equal(view.peerCount, 2);
  assert.equal(view.activePeerCount, 1);
  assert.equal(view.counting, 'per-peer');
  assert.equal(view.serverAddress, '10.77.0.1/24');
  assert.equal(JSON.stringify(view).includes(serverKeys.privateKey), false);
  const empty = buildWireGuardView(null, []);
  assert.equal(empty.serverPublicKey, null);
  assert.equal(empty.hasServerKey, false);
});

test('keypair generation: real X25519, clamped, unique, round-trips', () => {
  const a = generateWireGuardKeyPair();
  const b = generateWireGuardKeyPair();
  for (const kp of [a, b]) {
    assert.equal(isValidWireGuardKey(kp.privateKey), true);
    assert.equal(isValidWireGuardKey(kp.publicKey), true);
    assert.equal(wireGuardPublicKeyFromPrivate(kp.privateKey), kp.publicKey);
    const raw = Buffer.from(kp.privateKey, 'base64');
    assert.equal(raw.length, 32);
    assert.equal(raw[0] & 7, 0); // wg genkey clamping
    assert.equal(raw[31] & 192, 64);
  }
  // Published WireGuard example vector: derivation must match wg pubkey.
  assert.equal(
    wireGuardPublicKeyFromPrivate('yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk='),
    'HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=',
  );
  assert.notEqual(a.privateKey, b.privateKey);
  assert.notEqual(a.publicKey, b.publicKey);
  assert.equal(isValidWireGuardKey(generateWireGuardPresharedKey()), true);
  for (const bad of ['', 'short', 'A'.repeat(44), null, undefined, 42]) {
    assert.equal(isValidWireGuardKey(bad), false);
    assert.equal(wireGuardPublicKeyFromPrivate(bad), null);
  }
});

test('subnet validation: private IPv4 network only, prefix 16-28', () => {
  assert.equal(normalizeWireGuardSubnet('10.66.0.0/24'), '10.66.0.0/24');
  assert.equal(normalizeWireGuardSubnet('172.20.0.0/16'), '172.20.0.0/16');
  assert.equal(normalizeWireGuardSubnet('192.168.50.0/28'), '192.168.50.0/28');
  for (const bad of [
    '8.8.8.0/24', // public
    '10.66.0.1/24', // host bits set
    '10.66.0.0/15',
    '10.66.0.0/29',
    '10.66.0.0',
    '172.32.0.0/16', // outside private range
    'fd00::/64',
    '',
    null,
  ]) {
    assert.equal(normalizeWireGuardSubnet(bad), null, String(bad));
  }
  assert.equal(wireGuardServerAddress(defaultWireGuardSettings()), '10.66.0.1/24');
});

test('tunnel IP allocation: unique, lowest-free, skips server/network/broadcast', () => {
  const settings = defaultWireGuardSettings();
  assert.equal(isValidWireGuardAddress(settings, '10.66.0.2/32'), true);
  assert.equal(isValidWireGuardAddress(settings, '10.66.0.254/32'), true);
  for (const bad of ['10.66.0.0/32', '10.66.0.1/32', '10.66.0.255/32', '10.66.1.2/32', '10.66.0.2/24', '10.66.0.2', 'x']) {
    assert.equal(isValidWireGuardAddress(settings, bad), false, bad);
  }
  const existing = [
    cfg({ id: 'a', wgAddress: '10.66.0.2/32' }),
    cfg({ id: 'b', wgAddress: '10.66.0.3/32' }),
    cfg({ id: 'c', protocol: 'anytls', wgAddress: '10.66.0.4/32' }), // not a peer: ignored
  ];
  assert.equal(allocateWireGuardAddress(settings, existing), '10.66.0.4/32');
  // Excluding self frees its own address (edit/keep flow).
  assert.equal(allocateWireGuardAddress(settings, existing, 'a'), '10.66.0.2/32');
  // Sequential allocation never duplicates.
  const many: StoredConfig[] = [];
  for (let i = 0; i < 20; i++) {
    const addr = allocateWireGuardAddress(settings, many);
    assert.ok(addr);
    assert.equal(many.some((c) => c.wgAddress === addr), false);
    many.push(cfg({ id: `u${i}`, wgAddress: addr as string }));
  }
  // Full subnet -> null (honest failure, no wrap-around reuse).
  const small = { ...settings, subnet: '10.66.0.0/28' }; // .2-.14 = 13 peers
  const full = Array.from({ length: 13 }, (_, i) =>
    cfg({ id: `f${i}`, wgAddress: `10.66.0.${i + 2}/32` }),
  );
  assert.equal(allocateWireGuardAddress(small, full), null);
});

test('settings input validation is strict', () => {
  const ok = validateWireGuardSettingsInput({ port: 51820, subnet: '10.66.0.0/24', dns: '1.1.1.1, 9.9.9.9', mtu: 1420 });
  assert.equal(ok.ok, true, ok.error);
  assert.deepEqual(ok.value.dns, ['1.1.1.1', '9.9.9.9']);
  for (const bad of [
    { port: 0 }, { port: 65536 }, { port: 1.5 },
    { subnet: '1.2.3.0/24' }, { subnet: '10.0.0.1/24' },
    { dns: [] }, { dns: ['not-an-ip'] }, { dns: ['1.1.1.1', '1.1.1.1', '8.8.8.8', '9.9.9.9', '4.4.4.4'] },
    { mtu: 100 }, { mtu: 9000 },
    'nope',
  ]) {
    assert.equal(validateWireGuardSettingsInput(bad).ok, false, JSON.stringify(bad));
  }
});

test('config input: wireguard protocol + wgAddress shape', () => {
  const ok = validateConfigInput({ remark: 'ali', protocol: 'wireguard', port: 51820, wgAddress: '10.66.0.9/32' });
  assert.equal(ok.ok, true, ok.error);
  assert.equal(ok.value.wgAddress, '10.66.0.9/32');
  assert.equal(ok.value.sni, '');
  const auto = validateConfigInput({ remark: 'ali', protocol: 'wireguard', port: 51820 });
  assert.equal(auto.ok, true);
  assert.equal(auto.value.wgAddress, undefined);
  for (const bad of ['10.66.0.9/24', '999.1.1.1/32', 'hello', 42]) {
    assert.equal(
      validateConfigInput({ remark: 'ali', protocol: 'wireguard', port: 51820, wgAddress: bad }).ok,
      false,
      String(bad),
    );
  }
});

test('server config: one interface, one [Peer] per user with own /32', () => {
  const settings = { ...defaultWireGuardSettings(), serverPrivateKey: serverKeys.privateKey, serverPublicKey: serverKeys.publicKey };
  const text = buildWireGuardServerConfig(settings, [
    { publicKey: clientKeys.publicKey, presharedKey: preshared, address: '10.66.0.2/32', remark: 'ali' },
    { publicKey: generateWireGuardKeyPair().publicKey, address: '10.66.0.3/32', remark: 'sara\n[Peer] evil' },
  ]);
  assert.match(text, /\[Interface\]/);
  assert.ok(text.includes(`PrivateKey = ${serverKeys.privateKey}`));
  assert.ok(text.includes('ListenPort = 51820'));
  assert.equal(text.split('\n').filter((l) => l === '[Peer]').length, 2);
  assert.ok(text.includes('AllowedIPs = 10.66.0.2/32'));
  assert.ok(text.includes('AllowedIPs = 10.66.0.3/32'));
  assert.ok(text.includes(`PresharedKey = ${preshared}`));
  // Remark newlines cannot inject extra sections.
  assert.equal(text.includes('\n[Peer] evil'), false);
});

test('per-peer counting: exact rx+tx delta, reset-safe, first-use + cap', () => {
  const transfer = parseWireGuardTransfer(
    `${clientKeys.publicKey}\t1000\t2000\n${serverKeys.publicKey}\t5\t7\ngarbage line\n`,
  );
  assert.deepEqual(transfer[clientKeys.publicKey], { rxBytes: 1000, txBytes: 2000 });
  assert.deepEqual(parseWireGuardHandshakes(`${clientKeys.publicKey}\t1766000000\nx\t0\n`), {
    [clientKeys.publicKey]: 1766000000,
  });

  const user = cfg({ expireOnFirstUse: true, expireDays: 30, firstUsedAt: null });
  const now = new Date('2026-12-18T10:00:00.000Z');
  assert.equal(applyWireGuardTraffic(user, 1000, 2000, now), 3000);
  assert.equal(user.trafficUsedBytes, 3000);
  assert.equal(user.firstUsedAt, now.toISOString());
  assert.equal(user.expireAt, new Date(now.getTime() + 30 * 86400000).toISOString());
  // No movement -> no double count.
  assert.equal(applyWireGuardTraffic(user, 1000, 2000, now), 0);
  assert.equal(user.trafficUsedBytes, 3000);
  // Interface recreated: counters restart below baseline, count anew.
  assert.equal(applyWireGuardTraffic(user, 100, 50, now), 150);
  assert.equal(user.trafficUsedBytes, 3150);
  // Personal cap is evaluated on the exact per-peer total.
  const capped = cfg({ trafficLimitGB: 1, trafficUsedBytes: 1024 ** 3 - 10 });
  applyWireGuardTraffic(capped, 100, 100, now);
  assert.equal(isExpired(capped, now), true);
});

test('client outputs: link, .conf (QR payload), TipPro endpoint, Clash', () => {
  const params = wgParams();
  const link = generateWireGuardLink(params);
  assert.ok(link.startsWith('wireguard://'));
  assert.equal(generateDirectLink(params), link);
  const url = new URL(link);
  assert.equal(decodeURIComponent(url.username), clientKeys.privateKey);
  assert.equal(url.hostname, '203.0.113.10');
  assert.equal(url.port, '51820');
  assert.equal(url.searchParams.get('publickey'), serverKeys.publicKey);
  assert.equal(url.searchParams.get('presharedkey'), preshared);
  assert.equal(url.searchParams.get('address'), '10.66.0.2/32');
  assert.equal(url.searchParams.get('allowedips'), '0.0.0.0/0');
  // The link round-trips through the external-subscription parser.
  const parsed = outboundFromLink(link);
  assert.equal(parsed?.[0].type, 'wireguard');

  const conf = generateWireGuardClientConfig(params);
  assert.match(conf, /\[Interface\]/);
  assert.ok(conf.includes(`PrivateKey = ${clientKeys.privateKey}`));
  assert.ok(conf.includes('Address = 10.66.0.2/32'));
  assert.ok(conf.includes('DNS = 1.1.1.1, 1.0.0.1'));
  assert.ok(conf.includes(`PublicKey = ${serverKeys.publicKey}`));
  assert.ok(conf.includes(`PresharedKey = ${preshared}`));
  assert.ok(conf.includes('Endpoint = 203.0.113.10:51820'));
  assert.ok(conf.includes('AllowedIPs = 0.0.0.0/0'));
  assert.ok(conf.includes('PersistentKeepalive = 25'));

  // Unified TipPro profile: AnyTLS stays selector default, WireGuard
  // joins as an endpoint (never in outbounds[]).
  const anytls: LinkParams = {
    host: '203.0.113.10', protocol: 'anytls', port: 8443,
    password: 'anytls-secret-1', remark: 'ali', sni: 'cloudflare.com',
  };
  const hiddify: any = generateHiddifySingBoxMulti([params, anytls]);
  const selector = hiddify.outbounds.find((o: any) => o.type === 'selector');
  assert.ok(selector.default.includes('AnyTLS'));
  assert.ok(selector.outbounds.some((t: string) => t.includes('WireGuard')));
  assert.equal(hiddify.outbounds.some((o: any) => o.type === 'wireguard'), false);
  assert.equal(hiddify.endpoints.length, 1);
  const ep = hiddify.endpoints[0];
  assert.equal(ep.type, 'wireguard');
  assert.deepEqual(ep.address, ['10.66.0.2/32']);
  assert.equal(ep.private_key, clientKeys.privateKey);
  assert.equal(ep.peers[0].public_key, serverKeys.publicKey);
  assert.equal(ep.peers[0].pre_shared_key, preshared);
  assert.deepEqual(ep.peers[0].allowed_ips, ['0.0.0.0/0']);
  assert.equal(ep.peers[0].address, '203.0.113.10');
  assert.equal(ep.peers[0].port, 51820);

  // WireGuard-only profile: endpoint tag is the route final target.
  const solo: any = generateHiddifySingBoxMulti([params]);
  assert.equal(solo.endpoints[0].tag, 'proxy');
  assert.equal(solo.route.final, 'proxy');

  const clash = generateClashMulti([anytls, params]);
  assert.ok(clash.includes('type: wireguard'));
  assert.ok(clash.includes(`private-key: "${clientKeys.privateKey}"`));
  assert.ok(clash.includes('ip: "10.66.0.2"'));
});

const TS_AUTH = 'tskey-auth-testsecretvalue123456';

function tailscaleSettings(extra: Record<string, unknown> = {}) {
  const checked = validateOutboundSettingsInput({
    outbounds: [
      { id: 'direct', name: 'Direct', type: 'direct', enabled: true },
      {
        id: 'ob-ts', name: 'Tailnet', type: 'tailscale', enabled: true,
        authKey: TS_AUTH, hostname: 'TipUI-NL', acceptRoutes: true,
        ...extra,
      },
    ],
    defaultOutboundId: 'direct',
    rules: [],
  });
  assert.equal(checked.ok, true, checked.error);
  return checked.value;
}

test('tailscale validation: auth key, hostname, Headscale URL, exit node', () => {
  const s = tailscaleSettings({ controlUrl: 'https://headscale.example.com/', exitNode: 'exit-1' });
  const ts = s.outbounds.find((o) => o.id === 'ob-ts');
  assert.equal(ts?.hostname, 'tipui-nl');
  assert.equal(ts?.controlUrl, 'https://headscale.example.com');
  assert.equal(ts?.exitNode, 'exit-1');
  assert.equal(ts?.acceptRoutes, true);

  const badInputs: Array<Record<string, unknown>> = [
    { authKey: '' },
    { authKey: 'has space in it ok?' },
    { hostname: 'bad host!' },
    { hostname: '-leading' },
    { controlUrl: 'http://headscale.example.com' },
    { controlUrl: 'https://user:pass@headscale.example.com' },
    { controlUrl: 'https://headscale.example.com/?x=1' },
    { exitNode: 'not a host' },
    { exitNode: 'exit-1', advertiseExitNode: true },
    { advertiseRoutes: ['not-a-cidr'] },
    { advertiseRoutes: Array.from({ length: 17 }, (_, i) => `10.${i}.0.0/24`) },
  ];
  for (const extra of badInputs) {
    const checked = validateOutboundSettingsInput({
      outbounds: [
        { id: 'direct', type: 'direct' },
        { id: 'ob-ts', name: 'Tailnet', type: 'tailscale', enabled: true, authKey: TS_AUTH, ...extra },
      ],
      defaultOutboundId: 'direct',
      rules: [],
    });
    assert.equal(checked.ok, false, JSON.stringify(extra));
  }
  // Advertise routes normalize + dedupe.
  const adv = tailscaleSettings({ advertiseRoutes: ['192.168.1.9/24', '192.168.1.0/24'] });
  assert.deepEqual(adv.outbounds.find((o) => o.id === 'ob-ts')?.advertiseRoutes, ['192.168.1.0/24']);
});

test('tailscale auth key is write-only: masked view, keep-on-empty, redaction', () => {
  const s = tailscaleSettings();
  const view = buildOutboundView(s);
  const text = JSON.stringify(view);
  assert.equal(text.includes(TS_AUTH), false);
  assert.equal(view.outbounds.find((o) => o.id === 'ob-ts')?.hasAuthKey, true);
  assert.deepEqual(outboundSecrets(s), [TS_AUTH]);

  // Empty auth key on save keeps the stored one (UI never sees it).
  const again = validateOutboundSettingsInput(
    {
      outbounds: [
        { id: 'direct', type: 'direct' },
        { id: 'ob-ts', name: 'Tailnet', type: 'tailscale', enabled: true, authKey: '', hostname: 'tipui-nl' },
      ],
      defaultOutboundId: 'direct',
      rules: [],
    },
    s,
  );
  assert.equal(again.ok, true, again.error);
  assert.equal(again.value.outbounds.find((o) => o.id === 'ob-ts')?.authKey, TS_AUTH);

  const log = redactLogText(
    `"auth_key": "${TS_AUTH}" authKey=${TS_AUTH} PrivateKey = ${clientKeys.privateKey} PresharedKey = ${preshared} wireguard://${encodeURIComponent(clientKeys.privateKey)}@203.0.113.10:51820`,
    outboundSecrets(s),
  );
  assert.equal(log.includes(TS_AUTH), false);
  assert.equal(log.includes(clientKeys.privateKey), false);
  assert.equal(log.includes(preshared), false);
  assert.equal(log.includes(encodeURIComponent(clientKeys.privateKey)), false);
});

test('tailscale endpoint lands in sing-box only, with tailnet route', () => {
  const s = tailscaleSettings({ exitNode: '100.64.0.9' });
  const sing: any = buildSingBoxServerConfig({
    protocol: 'trojan', port: 26001, password: 'x',
    certFile: '/c.pem', keyFile: '/k.pem', serverName: 'api.example.com',
    outboundSettings: s, tailscaleStateRoot: '/data/tailscale/cfg-1',
  });
  assert.equal(sing.endpoints.length, 1);
  const ep = sing.endpoints[0];
  assert.equal(ep.type, 'tailscale');
  assert.equal(ep.tag, 'ob-ts');
  assert.equal(ep.state_directory, '/data/tailscale/cfg-1/ob-ts');
  assert.equal(ep.auth_key, TS_AUTH);
  assert.equal(ep.hostname, 'tipui-nl');
  assert.equal(ep.exit_node, '100.64.0.9');
  assert.equal(ep.accept_routes, true);
  // Tailnet range reaches the endpoint before the private reject.
  const rules = sing.route.rules;
  const tailnetIdx = rules.findIndex((r: any) => r.ip_cidr?.includes('100.64.0.0/10'));
  const rejectIdx = rules.findIndex((r: any) => r.ip_is_private);
  assert.ok(tailnetIdx >= 0 && rejectIdx > tailnetIdx);
  assert.equal(rules[tailnetIdx].outbound, 'ob-ts');
  assert.equal(sing.route.final, 'direct');

  // As default outbound the final route is the endpoint tag.
  const asDefault = validateOutboundSettingsInput({
    outbounds: [
      { id: 'direct', type: 'direct' },
      { id: 'ob-ts', name: 'Tailnet', type: 'tailscale', enabled: true, authKey: TS_AUTH },
    ],
    defaultOutboundId: 'ob-ts',
    rules: [],
  }).value;
  const sing2: any = buildSingBoxServerConfig({
    protocol: 'ss2022', port: 26002, password: 'AAAAAAAAAAAAAAAAAAAAAA==',
    outboundSettings: asDefault,
  });
  assert.equal(sing2.route.final, 'ob-ts');
  assert.equal(sing2.endpoints[0].type, 'tailscale');

  // Xray has no Tailscale endpoint: it falls back honestly to direct.
  const xray: any = buildXrayServerConfig({
    protocol: 'vless-ws', port: 25001,
    uuid: '11111111-2222-4333-8444-555555555555', wsPath: '/tip-abc',
    outboundSettings: asDefault,
  });
  assert.equal(JSON.stringify(xray).includes(TS_AUTH), false);
  assert.equal(xray.outbounds[0].tag, 'direct');

  // Engine matrix honesty.
  assert.equal(outboundEngineSupport('trojan').tailscale, true);
  assert.equal(outboundEngineSupport('anytls', true).tailscale, true);
  assert.equal(outboundEngineSupport('vless').tailscale, false);
  assert.equal(outboundEngineSupport('hysteria2').tailscale, false);
  const wg = outboundEngineSupport('wireguard');
  assert.equal(wg.engine, 'wireguard-kernel');
  assert.equal(wg.directOnly, true);
  assert.equal(wg.tailscale, false);
  assert.equal(outboundEngineMatrix().length, 14); // + AmneziaWG kernel row (1.2.12)
});

test('migration: old outbound data gains nothing; broken tailscale rows drop', () => {
  const legacy = normalizeOutboundSettings(undefined);
  assert.deepEqual(legacy.outbounds.map((o) => o.id), ['direct']);
  const broken = normalizeOutboundSettings({
    outbounds: [
      { id: 'ob-ts', name: 'Tailnet', type: 'tailscale', enabled: true, authKey: 'bad key' },
      { id: 'ob-ts2', name: 'Tailnet2', type: 'tailscale', enabled: true, authKey: TS_AUTH, controlUrl: 'http://evil.example' },
    ],
    defaultOutboundId: 'ob-ts',
    rules: [],
  });
  assert.deepEqual(broken.outbounds.map((o) => o.id), ['direct']);
  assert.equal(broken.defaultOutboundId, 'direct');
});

test('backup round-trip: wireguard peers + tailscale survive, junk heals', () => {
  const data = {
    admin: { username: 'admin', passwordHash: 'x'.repeat(64), salt: 'y', mustChangePassword: false },
    serverIp: '127.0.0.1',
    panelPort: 3000,
    publicHost: '',
    settings: { firewallAuto: false, trafficAccounting: true },
    configs: [
      {
        ...cfg(),
        password: clientKeys.publicKey,
        wgPrivateKey: clientKeys.privateKey,
        wgPublicKey: clientKeys.publicKey,
        wgPresharedKey: preshared,
      },
      // Hand-edited row: wrong port, no inboundId, address outside subnet.
      {
        ...cfg({ id: 'cfg-wg2', remark: 'sara' }),
        port: 9999,
        inboundId: undefined,
        wgAddress: '192.168.9.9/32',
        wgPrivateKey: generateWireGuardKeyPair().privateKey,
      },
    ],
    auditLog: [],
    outboundSettings: tailscaleSettings(),
    wireguard: {
      ...defaultWireGuardSettings(),
      serverPrivateKey: serverKeys.privateKey,
      serverPublicKey: serverKeys.publicKey,
    },
  };
  const checked = validateBackup({ version: '1.2.7', data });
  assert.equal(checked.ok, true, checked.error);
  assert.equal(checked.value.wireguard?.serverPrivateKey, serverKeys.privateKey);
  const [a, b] = checked.value.configs;
  assert.equal(a.wgPrivateKey, clientKeys.privateKey);
  assert.equal(a.wgAddress, '10.66.0.2/32');
  assert.equal(b.inboundId, WG_INBOUND_ID);
  assert.equal(b.port, WG_DEFAULT_PORT);
  assert.equal(b.wgAddress, undefined); // reallocated on first start
  assert.equal(
    checked.value.outboundSettings?.outbounds.find((o) => o.id === 'ob-ts')?.authKey,
    TS_AUTH,
  );
  // Pre-1.2.7 backup: no wireguard field -> inert defaults.
  const legacy = validateBackup({
    data: { ...data, configs: [], wireguard: undefined, outboundSettings: undefined },
  });
  assert.equal(legacy.ok, true, legacy.error);
  assert.equal(legacy.value.wireguard?.serverPrivateKey, undefined);
  assert.equal(legacy.value.wireguard?.port, WG_DEFAULT_PORT);
  // Duplicate peer address/key in a backup is a hard error.
  const dup = validateBackup({
    data: {
      ...data,
      configs: [data.configs[0], { ...data.configs[0], id: 'cfg-dup' }],
    },
  });
  assert.equal(dup.ok, false);
});

test('diagnostic report: wireguard/tailscale summary carries no secrets', () => {
  const report = buildDiagnosticReport(
    {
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
      wireguard: {
        installed: true, interfaceUp: false, syncOk: false,
        syncError: 'fopen: Permission denied', port: 51820,
        subnet: '10.66.0.0/24', peerCount: 2, activePeerCount: 1,
      },
      tailscaleOutbounds: ['Tailnet'],
      processes: [],
      recentErrors: [],
    },
    'en',
  );
  assert.ok(report.includes('WireGuard (tipwg0)'));
  // 1.2.25: interface existence must not hide a failed peer sync.
  assert.ok(report.includes('sync=FAILED'));
  assert.ok(report.includes('syncError=fopen: Permission denied'));
  assert.ok(report.includes('counting=per-peer'));
  assert.ok(report.includes('Tailscale outbounds: Tailnet (auth key masked)'));
  assert.equal(report.includes(TS_AUTH), false);
  assert.equal(report.includes(serverKeys.privateKey), false);
});
