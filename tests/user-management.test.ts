// User management (1.2.3): first-use expiry, auto reset, groups, online.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  PANEL_VERSION, validateConfigInput, validateBackup, markTrafficUse,
  applyTrafficResetIfDue, isRecentlyOnline, protocolTrafficStats,
  subscriptionSummary, type StoredConfig,
} from '../server/core.ts';

function cfg(p: Partial<StoredConfig>): StoredConfig {
  return {
    id: 'cfg-1', remark: 'u', protocol: 'anytls', port: 20000, password: 'password123',
    sni: 'cloudflare.com', trafficLimitGB: 10, trafficUsedBytes: 0, expireDays: 30,
    expireAt: null, createdAt: '2026-12-01T00:00:00.000Z', status: 'active',
    insecure: true, notes: '', tags: [], subToken: 'x'.repeat(24), ...p,
  } as StoredConfig;
}

test('version is 1.2.3 and input validates new fields', () => {
  assert.equal(PANEL_VERSION, '1.2.57');
  const ok = validateConfigInput({ remark: 'u', port: 20000, sni: 'cloudflare.com', userGroup: ' family ', expireOnFirstUse: true, trafficResetDays: 30 });
  assert.equal(ok.ok, true);
  if (ok.ok) { assert.equal(ok.value.userGroup, 'family'); assert.equal(ok.value.expireOnFirstUse, true); assert.equal(ok.value.trafficResetDays, 30); }
  assert.equal(validateConfigInput({ remark: 'u', port: 20000, sni: 'cloudflare.com', trafficResetDays: 366 }).ok, false);
});

test('expiry starts on first real traffic only', () => {
  const c = cfg({ expireOnFirstUse: true, firstUsedAt: null });
  assert.equal(subscriptionSummary(c).waitingFirstUse, true);
  assert.equal(markTrafficUse(c, 0, new Date('2026-12-18T00:00:00Z')), false);
  assert.equal(c.expireAt, null);
  assert.equal(markTrafficUse(c, 123, new Date('2026-12-18T00:00:00Z')), true);
  assert.equal(c.firstUsedAt, '2026-12-18T00:00:00.000Z');
  assert.equal(c.expireAt, '2027-01-17T00:00:00.000Z');
  assert.equal(subscriptionSummary(c).waitingFirstUse, false);
});

test('auto traffic reset revives cap-expired config', () => {
  const c = cfg({ trafficResetDays: 30, trafficUsedBytes: 20 * 1024 ** 3, status: 'expired', lastTrafficResetAt: '2026-11-01T00:00:00.000Z' });
  assert.equal(applyTrafficResetIfDue(c, new Date('2026-11-15T00:00:00Z')), false);
  assert.equal(applyTrafficResetIfDue(c, new Date('2026-12-18T00:00:00Z')), true);
  assert.equal(c.trafficUsedBytes, 0);
  assert.equal(c.status, 'active');
});

test('online window and per-protocol stats', () => {
  const now = new Date('2026-12-18T12:00:00Z');
  const a = cfg({ lastTrafficAt: '2026-12-18T11:58:00.000Z', trafficUsedBytes: 100 });
  const b = cfg({ id: 'cfg-2', protocol: 'tuic', lastTrafficAt: '2026-12-18T10:00:00.000Z', trafficUsedBytes: 50 });
  assert.equal(isRecentlyOnline(a, now), true);
  assert.equal(isRecentlyOnline(b, now), false);
  const stats = protocolTrafficStats([a, b], now);
  assert.deepEqual(stats.map((s) => [s.protocol, s.online, s.usedBytes]), [['anytls', 1, 100], ['tuic', 0, 50]]);
});

test('backup round-trip preserves user-management fields', () => {
  const data = {
    admin: { username: 'admin', passwordHash: 'x'.repeat(64), salt: 'y' },
    panelPort: 2053, publicHost: '', settings: {}, auditLog: [], migrations: [],
    configs: [cfg({ userGroup: 'family', expireOnFirstUse: true, firstUsedAt: null, trafficResetDays: 30, lastTrafficAt: '2026-12-18T11:58:00.000Z' })],
  };
  const v = validateBackup({ version: '1.2.3', data });
  assert.equal(v.ok, true);
  if (v.ok) {
    assert.equal(v.value.configs[0].userGroup, 'family');
    assert.equal(v.value.configs[0].expireOnFirstUse, true);
    assert.equal(v.value.configs[0].trafficResetDays, 30);
  }
});
