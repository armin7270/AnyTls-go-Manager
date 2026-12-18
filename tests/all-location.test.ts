// All protocols + location rotation (1.2.22): every protocol in one
// create, and a Tor/Psiphon twin beside the direct entry per protocol.
import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  ALL_CONFIG_PROTOCOLS,
  supportsLocationEgress,
  locationOutboundLabel,
  generateHiddifySingBoxMulti,
  generateClashMulti,
  validateBackup,
  type LinkParams,
} from '../server/core.ts';

test('All covers every panel protocol exactly once', () => {
  assert.equal(ALL_CONFIG_PROTOCOLS.length, 13);
  assert.equal(new Set(ALL_CONFIG_PROTOCOLS).size, 13);
  for (const p of ['anytls', 'hysteria2', 'ssh', 'vless', 'vless-ws', 'vless-grpc', 'vmess', 'trojan', 'ss2022', 'tuic', 'shadowtls', 'wireguard', 'amneziawg']) {
    assert.ok(ALL_CONFIG_PROTOCOLS.includes(p as never), p);
  }
});

test('location egress only on engines that can really do it', () => {
  for (const p of ['anytls', 'vless', 'vless-ws', 'vless-grpc', 'vmess', 'trojan', 'ss2022', 'shadowtls']) {
    assert.equal(supportsLocationEgress(p), true, p);
  }
  // 1.2.28: UDP-native TUIC/Hysteria2 get no location twin (TCP-only exits).
  for (const p of ['ssh', 'wireguard', 'amneziawg', 'tuic', 'hysteria2']) {
    assert.equal(supportsLocationEgress(p), false, p);
  }
});

test('location label names kind + country', () => {
  assert.equal(locationOutboundLabel({ type: 'tor', country: 'DE', name: 'Germany' }), 'Tor DE');
  assert.equal(locationOutboundLabel({ type: 'psiphon', country: 'US', name: 'USA' }), 'Psiphon US');
});

function trojan(port: number, locationLabel: string): LinkParams {
  return {
    host: 'panel.example.com', protocol: 'trojan', port,
    password: 'secret-password', remark: `user1 · ${locationLabel}`,
    locationLabel, tlsSource: 'panel', certDomain: 'panel.example.com',
  };
}

test('subscription carries Direct + location entries side by side', () => {
  const full: any = generateHiddifySingBoxMulti([trojan(20600, 'Direct'), trojan(20700, 'Tor DE')]);
  const selector = full.outbounds.find((o: any) => o.type === 'selector');
  assert.ok(selector.outbounds.some((t: string) => t.includes('Trojan') && t.includes('Direct')), JSON.stringify(selector));
  assert.ok(selector.outbounds.some((t: string) => t.includes('Trojan') && t.includes('Tor DE')), JSON.stringify(selector));
  // No doubled label from remark + locationLabel.
  assert.ok(!selector.outbounds.some((t: string) => t.includes('Tor DE · Tor DE')));
  const clash = generateClashMulti([trojan(20600, 'Direct'), trojan(20700, 'Tor DE')]);
  assert.ok(clash.includes('Direct'));
  assert.ok(clash.includes('Tor DE'));
  assert.ok(!clash.includes('Tor DE · Tor DE'));
});

test('locationTwin marker survives backup normalization', () => {
  const checked = validateBackup({
    data: {
      admin: { username: 'admin', passwordHash: 'x'.repeat(64), salt: 'y', mustChangePassword: false },
      serverIp: '127.0.0.1', panelPort: 3000, publicHost: '',
      settings: { firewallAuto: false, trafficAccounting: true },
      auditLog: [],
      configs: [{
        id: 'cfg-test1', remark: 'user1', protocol: 'trojan', port: 20700,
        password: 'secret-password', trafficLimitGB: 50, expireDays: 30,
        createdAt: new Date().toISOString(), status: 'active',
        subToken: 'test-token-1234567890',
        outboundId: 'ob-tor-de', locationTwin: true,
      }],
    },
  });
  assert.equal(checked.ok, true, checked.error);
  assert.equal(checked.value.configs[0].locationTwin, true);
  assert.equal(checked.value.configs[0].outboundId, 'ob-tor-de');
});

test('many locations at once: subscription carries every Tor/Psiphon entry (1.2.24)', () => {
  const labels = ['Direct','Tor DE','Tor US','Tor NL','Tor FR','Psiphon US','Psiphon DE','Psiphon NL','Psiphon GB'];
  const full: any = generateHiddifySingBoxMulti(labels.map((l, i) => trojan(21000 + i * 100, l)));
  const selector = full.outbounds.find((o: any) => o.type === 'selector');
  for (const l of labels) assert.ok(selector.outbounds.some((t: string) => t.includes(l)), l);
});

test('no location count cap: 40 Tor/Psiphon locations all get ports (1.2.24)', async () => {
  const { allocateLocationPorts } = await import('../server/core.ts');
  const outs: any[] = Array.from({ length: 40 }, (_, i) => ({
    id: `ob-${i}`, name: `L${i}`, type: i % 2 ? 'psiphon' : 'tor', enabled: true, country: 'DE',
  }));
  allocateLocationPorts(outs);
  assert.equal(outs.filter((o) => o.localPort).length, 40);
  assert.equal(new Set(outs.map((o) => o.localPort)).size, 40);
});
