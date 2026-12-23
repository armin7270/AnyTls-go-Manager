// Tailscale endpoint (outbound) + plain-WireGuard removal (1.2.29):
// Armin ordered plain WireGuard out of the panel completely (blocked
// on Iranian paths); only AmneziaWG remains as the kernel protocol.
// Tailscale/WARP chained egress is a separate feature and stays.
import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  PANEL_VERSION,
  ALL_CONFIG_PROTOCOLS,
  validateConfigInput,
  validateBackup,
  validateOutboundSettingsInput,
  normalizeOutboundSettings,
  buildOutboundView,
  outboundSecrets,
  outboundEngineSupport,
  outboundEngineMatrix,
  buildSingBoxServerConfig,
  buildXrayServerConfig,
  redactLogText,
  generateWireGuardKeyPair,
  generateWireGuardPresharedKey,
  defaultAmneziaWgSettings,
  generateAmneziaObfuscation,
} from '../server/core.ts';

test('1.2.29: plain wireguard is not a creatable protocol anywhere', () => {
  assert.equal(PANEL_VERSION, '1.2.58');
  assert.equal((ALL_CONFIG_PROTOCOLS as string[]).includes('wireguard'), false);
  assert.equal((ALL_CONFIG_PROTOCOLS as string[]).includes('amneziawg'), true);
  const checked = validateConfigInput({
    remark: 'ali', protocol: 'wireguard', port: 51820, password: '', sni: '',
  } as never, { passwordRequired: false });
  assert.equal(checked.ok, false);
});

test('1.2.29 backup: old plain-WireGuard rows/settings never resurrect; AWG survives', () => {
  const serverKeys = generateWireGuardKeyPair();
  const clientKeys = generateWireGuardKeyPair();
  const base = {
    remark: 'ali', port: 51821, password: 'password123', sni: '', trafficLimitGB: 0,
    trafficUsedBytes: 0, expireDays: 30, expireAt: null,
    createdAt: '2026-12-18T00:00:00.000Z', status: 'active', insecure: true,
    notes: '', tags: [], subToken: 'sub-secret-token-123456',
  };
  const data = {
    admin: { username: 'admin', passwordHash: 'x'.repeat(64), salt: 'y', mustChangePassword: false },
    serverIp: '127.0.0.1', panelPort: 3000, publicHost: '',
    settings: { firewallAuto: false, trafficAccounting: true },
    auditLog: [],
    configs: [
      { ...base, id: 'cfg-wg-old', protocol: 'wireguard', port: 51820, wgAddress: '10.66.0.2/32', wgPrivateKey: clientKeys.privateKey },
      {
        ...base, id: 'cfg-awg', protocol: 'amneziawg', awgAddress: '10.67.0.2/32',
        awgPrivateKey: clientKeys.privateKey, awgPresharedKey: generateWireGuardPresharedKey(),
      },
    ],
    wireguard: { port: 51820, subnet: '10.66.0.0/24', serverPrivateKey: serverKeys.privateKey },
    amneziawg: {
      ...defaultAmneziaWgSettings(),
      serverPrivateKey: serverKeys.privateKey,
      obfuscation: generateAmneziaObfuscation(),
    },
  };
  const checked = validateBackup({ data });
  assert.equal(checked.ok, true, checked.error);
  assert.deepEqual(checked.value.configs.map((c) => c.id), ['cfg-awg']);
  assert.equal((checked.value as unknown as Record<string, unknown>).wireguard, undefined);
  assert.equal(checked.value.amneziawg?.serverPrivateKey, serverKeys.privateKey);
});

const clientKeys = generateWireGuardKeyPair();
const preshared = generateWireGuardPresharedKey();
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
  const awg = outboundEngineSupport('amneziawg');
  assert.equal(awg.engine, 'amneziawg-kernel');
  assert.equal(awg.directOnly, true);
  assert.equal(awg.tailscale, false);
  assert.equal(outboundEngineMatrix().length, 17); // one row per protocol (1.2.29: plain WireGuard removed)
  assert.equal(outboundEngineMatrix().some((e) => (e.protocol as string) === 'wireguard'), false);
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

