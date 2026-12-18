// 1.1.7 profile grouping: one card per user, protocols as rows inside it.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { filterProfiles, groupProfiles, sortProfiles } from '../src/lib/profiles';
import type { AnyTlsConfig } from '../src/types';

let seq = 0;
function cfg(partial: Partial<AnyTlsConfig>): AnyTlsConfig {
  seq += 1;
  return {
    id: `id-${seq}`,
    remark: 'khodam.mobile',
    protocol: 'anytls',
    port: 20000 + seq,
    password: 'x',
    sni: 'cloudflare.com',
    trafficLimitGB: 100,
    trafficUsedBytes: 0,
    expireDays: 30,
    expireAt: '2027-01-01T00:00:00.000Z',
    createdAt: '2026-12-17T00:00:00.000Z',
    status: 'active',
    insecure: true,
    notes: '',
    tags: [],
    subToken: 'tok',
    subUrlPath: '/sub/tok',
    processRunning: true,
    processPid: 1,
    processStatus: 'running',
    processError: null,
    trafficHistory: [],
    groupId: 'grp-1',
    ...partial,
  };
}

test('1.1.7 four protocols of one user become ONE profile card', () => {
  const profiles = groupProfiles([
    cfg({ protocol: 'hysteria2', port: 46437 }),
    cfg({ protocol: 'ssh', port: 20200 }),
    cfg({ protocol: 'anytls', port: 20000 }),
    cfg({ protocol: 'vless', port: 20100 }),
    cfg({ remark: 'other.user', groupId: 'grp-2', protocol: 'anytls', port: 21000 }),
  ]);
  assert.equal(profiles.length, 2);
  const mine = profiles.find((p) => p.remark === 'khodam.mobile')!;
  assert.equal(mine.members.length, 4);
  // AnyTLS first (default), then VLESS, SSH, Hysteria2.
  assert.deepEqual(mine.protocols, ['anytls', 'vless', 'ssh', 'hysteria2']);
  assert.equal(mine.primary.protocol, 'anytls');
  assert.deepEqual(mine.missingProtocols, ['vless-ws', 'vless-grpc', 'vmess', 'trojan', 'ss2022', 'tuic', 'shadowtls', 'wireguard', 'amneziawg']);
  assert.equal(mine.runningCount, 4);
});

test('1.1.7 legacy rows without groupId group by remark, missing protocols listed', () => {
  const profiles = groupProfiles([
    cfg({ groupId: undefined, protocol: 'anytls' }),
    cfg({ groupId: undefined, protocol: 'ssh', remark: 'KHODAM.mobile' }),
  ]);
  assert.equal(profiles.length, 1);
  assert.deepEqual(profiles[0].missingProtocols, ['vless', 'vless-ws', 'vless-grpc', 'vmess', 'trojan', 'ss2022', 'hysteria2', 'tuic', 'shadowtls', 'wireguard', 'amneziawg']);
});

test('1.1.7 profile totals: traffic sum, limit sum, nearest expiry, aggregate status', () => {
  const [profile] = groupProfiles([
    cfg({ trafficUsedBytes: 100, trafficLimitGB: 50, expireAt: '2027-03-01T00:00:00.000Z', status: 'disabled', processStatus: 'disabled' }),
    cfg({ protocol: 'ssh', trafficUsedBytes: 250, trafficLimitGB: 50, expireAt: '2027-01-15T00:00:00.000Z' }),
  ]);
  assert.equal(profile.totalUsedBytes, 350);
  assert.equal(profile.totalLimitGB, 100);
  assert.equal(profile.nearestExpireAt, '2027-01-15T00:00:00.000Z');
  assert.equal(profile.status, 'active');
  const [unlimited] = groupProfiles([cfg({ trafficLimitGB: 0 }), cfg({ protocol: 'ssh' })]);
  assert.equal(unlimited.totalLimitGB, 0);
});

test('1.1.7 search/filter/sort work at profile level', () => {
  const profiles = groupProfiles([
    cfg({ protocol: 'ssh', port: 20200, trafficUsedBytes: 10 }),
    cfg({ protocol: 'anytls', port: 20000, trafficUsedBytes: 10 }),
    cfg({ remark: 'alice', groupId: 'grp-9', protocol: 'anytls', port: 22000, trafficUsedBytes: 999, status: 'disabled' }),
  ]);
  assert.equal(filterProfiles(profiles, 'ssh', 'all').length, 1);
  assert.equal(filterProfiles(profiles, '20200', 'all')[0].remark, 'khodam.mobile');
  assert.equal(filterProfiles(profiles, '', 'disabled').length, 1);
  assert.equal(sortProfiles(profiles, 'usage')[0].remark, 'alice');
  assert.equal(sortProfiles(profiles, 'name')[0].remark, 'alice');
});
