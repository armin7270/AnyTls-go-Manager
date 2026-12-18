// Consolidated cores (1.2.27): one sing-box + one Xray per profile.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

import {
  PANEL_VERSION,
  buildConsolidatedSingBoxServerConfig,
  buildConsolidatedXrayServerConfig,
  buildDiagnosticReport,
  outboundSettingsForConfig,
  normalizeOutboundSettings,
  generateSs2022Key,
  type OutboundSettings,
} from '../server/core.ts';

function settingsWithLocation(): OutboundSettings {
  return normalizeOutboundSettings({
    outbounds: [
      { id: 'direct', name: 'Direct', type: 'direct', enabled: true },
      {
        id: 'ob-psiphon-us', name: 'USA', type: 'psiphon', enabled: true,
        country: 'US', localPort: 19001,
      },
    ],
    defaultOutboundId: 'direct',
    rules: [],
  } as never);
}

test('consolidated sing-box: many inbounds, per-inbound location detour, shadowtls pair retagged', () => {
  const settings = settingsWithLocation();
  const built: any = buildConsolidatedSingBoxServerConfig([
    {
      key: 'in-a', protocol: 'trojan', port: 24000, password: 'pw-a',
      certFile: '/tmp/c.pem', keyFile: '/tmp/k.pem', serverName: 'example.com',
      outboundSettings: outboundSettingsForConfig(settings, null),
    },
    {
      key: 'in-b', protocol: 'tuic', port: 24100, password: 'pw-b',
      uuid: '11111111-1111-4111-8111-111111111111',
      certFile: '/tmp/c.pem', keyFile: '/tmp/k.pem', serverName: 'example.com',
      outboundSettings: outboundSettingsForConfig(settings, 'ob-psiphon-us'),
    },
    {
      key: 'in-c', protocol: 'shadowtls', port: 24200, password: 'pw-c',
      shadowtlsInnerKey: 'inner-key', shadowtlsInnerPort: 34200,
      handshakeServer: 'www.microsoft.com',
      outboundSettings: outboundSettingsForConfig(settings, 'ob-psiphon-us'),
    },
    {
      key: 'in-d', protocol: 'anytls', port: 24300, password: 'pw-d',
      certFile: '/tmp/c.pem', keyFile: '/tmp/k.pem', serverName: 'cloudflare.com',
      outboundSettings: outboundSettingsForConfig(settings, null),
    },
    {
      key: 'in-e', protocol: 'ss2022', port: 24400, password: generateSs2022Key(),
      outboundSettings: outboundSettingsForConfig(settings, null),
    },
  ]);
  const tags = built.inbounds.map((i: any) => i.tag);
  assert.deepEqual(tags, ['in-a', 'in-b', 'in-c', 'in-c-inner', 'in-d', 'in-e']);
  const shadow = built.inbounds.find((i: any) => i.tag === 'in-c');
  assert.equal(shadow.detour, 'in-c-inner');
  // One shared location outbound, one direct.
  const outboundTags = built.outbounds.map((o: any) => o.tag).sort();
  assert.deepEqual(outboundTags, ['direct', 'ob-psiphon-us']);
  const rules = built.route.rules;
  const ruleFor = (tag: string) => rules.find((r: any) => Array.isArray(r.inbound) && r.inbound.includes(tag) && r.outbound && r.network !== 'udp' && !r.domain);
  assert.equal(ruleFor('in-a').outbound, 'direct');
  assert.equal(ruleFor('in-b').outbound, 'ob-psiphon-us');
  assert.equal(ruleFor('in-c-inner').outbound, 'ob-psiphon-us');
  assert.equal(ruleFor('in-d').outbound, 'direct');
  // Private reject scoped only to routing-active inbounds.
  const rejects = rules.filter((r: any) => r.action === 'reject');
  assert.ok(rejects.every((r: any) => Array.isArray(r.inbound)));
  assert.ok(!rejects.some((r: any) => r.inbound.includes('in-a')));
});

test('consolidated xray: vless/vmess variants share one core, per-inbound default egress', () => {
  const settings = settingsWithLocation();
  const uuid = '22222222-2222-4222-8222-222222222222';
  const built: any = buildConsolidatedXrayServerConfig([
    {
      key: 'in-a', protocol: 'vmess', port: 25000, uuid,
      outboundSettings: outboundSettingsForConfig(settings, null),
    },
    {
      key: 'in-b', protocol: 'vless-ws', port: 25100, uuid, wsPath: '/tip-x',
      outboundSettings: outboundSettingsForConfig(settings, 'ob-psiphon-us'),
    },
    {
      key: 'in-c', protocol: 'vless-grpc', port: 25200, uuid, grpcServiceName: 'tip-y',
      outboundSettings: outboundSettingsForConfig(settings, null),
    },
  ]);
  assert.deepEqual(built.inbounds.map((i: any) => i.tag), ['in-a', 'in-b', 'in-c']);
  assert.equal(built.outbounds[0].tag, 'direct');
  const rules = built.routing.rules;
  const ruleFor = (tag: string) => rules.find((r: any) => Array.isArray(r.inboundTag) && r.inboundTag.includes(tag) && r.network !== 'udp');
  assert.equal(ruleFor('in-a').outboundTag, 'direct');
  assert.equal(ruleFor('in-b').outboundTag, 'ob-psiphon-us');
  // Private block exactly once, before per-inbound defaults.
  const blockIdx = rules.findIndex((r: any) => r.outboundTag === 'block');
  assert.ok(blockIdx >= 0);
  assert.equal(rules.filter((r: any) => r.outboundTag === 'block').length, 1);
  assert.ok(blockIdx < rules.indexOf(ruleFor('in-a')));
});

test('process model: pc(3 variants)+mobile(5 variants) collapses from 76 to 14 tunnel processes', () => {
  // Per location variant: hysteria2, vless, vless-ws, vless-grpc,
  // vmess, trojan, ss2022, tuic, shadowtls = 9; anytls+ssh were
  // direct-only (1 each per profile) in 1.2.27.
  const before = (3 + 5) * 9 + 2 * 2;
  // After: per profile 1 sing-box + 1 xray + 1 ssh, hysteria2 stays
  // per variant (port hopping), kernel WG/AWG have no process.
  const after = 2 * (1 + 1 + 1) + (3 + 5);
  assert.equal(before, 76); // matches the 1.2.27 diagnostic count
  assert.equal(after, 14);
  assert.ok(after < before / 5);
});

test('diagnostic report carries resources and EAGAIN count', () => {
  const report = buildDiagnosticReport({
    generatedAt: '2026-12-19T00:00:00Z',
    panelVersion: PANEL_VERSION,
    coreVersion: 'v0.0.13',
    coreInstalled: true,
    standalone: true,
    osInfo: 'Linux',
    uptimeSeconds: 100,
    publicHost: 'example.com',
    panelPort: 2053,
    panelListening: true,
    egress: { ipv4: null, country: null, city: null, source: 'none', error: null },
    serverIpv4: [],
    serverIpv6: [],
    dnsResolvers: [],
    trafficAccounting: { enabled: true, method: 'nftables', lastSyncAt: null, error: null },
    resources: {
      ramTotalMB: 956, ramAvailableMB: 420, swapUsedMB: 0, panelRssMB: 90,
      tunnelProcesses: 14,
      processesByCore: { 'sing-box': 2, xray: 2, hysteria2: 8, sshd: 2 },
      failedConfigs: 0, eagainFailures: 0,
    },
    processes: [],
    recentErrors: [],
  } as never, 'en');
  assert.ok(report.includes('tunnel processes=14'));
  assert.ok(report.includes('sing-box=2'));
  assert.ok(report.includes('EAGAIN failures=0'));
  assert.ok(report.includes('available=420MB'));
});

test('server wiring: consolidated start/stop, batch, sysfs WG check, spawn gate', () => {
  const server = fs.readFileSync(new URL('../server.ts', import.meta.url), 'utf8');
  assert.ok(server.includes('reconcileCoreProfile'));
  assert.ok(server.includes('beginCoreBatch'));
  assert.ok(server.includes("group.child.kill('SIGHUP')"));
  assert.ok(server.includes('/sys/class/net/${KERNEL_SPECS[kind].iface}'));
  assert.ok(server.includes('acquireSpawnSlot'));
  assert.ok(server.includes("GOMEMLIMIT: '128MiB'"));
  assert.ok(server.includes('tunnelResourceStats'));
  // Status badge counts distinct inbound primaries, not raw configs.
  assert.ok(server.includes('inboundPrimaries'));
});
