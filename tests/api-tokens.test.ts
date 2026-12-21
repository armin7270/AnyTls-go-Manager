// Token API (1.2.6): hashed tokens, scopes, expiry, secret-free public
// views, profiles/stats, migration normalization and backup round-trip.
import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  PANEL_VERSION,
  API_TOKENS_MAX,
  validateApiTokenInput,
  createApiToken,
  hashApiToken,
  verifyApiToken,
  apiTokenHasScope,
  buildApiTokenView,
  normalizeApiTokens,
  buildPublicConfigView,
  buildPublicProfilesView,
  buildApiStats,
  validateBackup,
  redactLogText,
  type StoredConfig,
} from '../server/core.ts';

function cfg(overrides: Partial<StoredConfig> = {}): StoredConfig {
  return {
    id: 'cfg-aaa111',
    remark: 'ali',
    protocol: 'anytls',
    port: 8443,
    password: 'config-secret-1',
    sni: 'cloudflare.com',
    trafficLimitGB: 50,
    trafficUsedBytes: 1024 ** 3,
    expireDays: 30,
    expireAt: new Date(Date.now() + 10 * 86400000).toISOString(),
    createdAt: new Date().toISOString(),
    status: 'active',
    insecure: true,
    notes: 'private note',
    tags: ['vip'],
    subToken: 'sub-secret-token-123456',
    obfsPassword: 'obfs-secret-1',
    realityPrivateKey: 'reality-private-secret',
    sharedServerKey: 'shared-server-secret',
    shadowtlsInnerKey: 'inner-secret-key',
    externalSubs: [
      { id: 'ext-1', name: 'x', url: 'https://example.com/sub?token=ext-secret', enabled: true },
    ],
    ...overrides,
  };
}

test('panel version is 1.2.12 (token API from 1.2.6)', () => {
  assert.equal(PANEL_VERSION, '1.2.39');
});

test('token creation stores only the hash; raw token verifies once', () => {
  const checked = validateApiTokenInput({ name: 'bot', scopes: ['read', 'write'], expiresInDays: 30 });
  assert.equal(checked.ok, true);
  const { token, record } = createApiToken(checked.value);
  assert.match(token, /^tipui_[A-Za-z0-9_-]{40,}$/);
  assert.equal(record.tokenHash, hashApiToken(token));
  assert.equal(JSON.stringify(record).includes(token), false);
  assert.ok(record.tokenHint.startsWith('tipui_'));
  assert.equal(record.tokenHint.includes(token.slice(10, 20)), false);
  assert.equal(verifyApiToken([record], token)?.id, record.id);
  assert.equal(verifyApiToken([record], token + 'x'), null);
  assert.equal(verifyApiToken([record], 'tipui_' + 'A'.repeat(43)), null);
  assert.equal(verifyApiToken([record], ''), null);
  assert.equal(verifyApiToken([record], undefined), null);
  assert.equal(verifyApiToken([], token), null);
  // View never carries the hash.
  const view = buildApiTokenView(record);
  assert.equal('tokenHash' in view, false);
  assert.equal(JSON.stringify(view).includes(record.tokenHash), false);
  assert.equal(view.expired, false);
});

test('scopes: write implies read, read never writes', () => {
  const readOnly = createApiToken(validateApiTokenInput({ name: 'r' }).value).record;
  assert.deepEqual(readOnly.scopes, ['read']);
  assert.equal(apiTokenHasScope(readOnly, 'read'), true);
  assert.equal(apiTokenHasScope(readOnly, 'write'), false);
  const writer = createApiToken(validateApiTokenInput({ name: 'w', scopes: ['write'] }).value).record;
  assert.deepEqual(writer.scopes, ['read', 'write']);
  assert.equal(apiTokenHasScope(writer, 'read'), true);
  assert.equal(apiTokenHasScope(writer, 'write'), true);
});

test('expired tokens do not verify; input validation is strict', () => {
  const { token, record } = createApiToken(
    validateApiTokenInput({ name: 'short', expiresInDays: 1 }).value,
    new Date(Date.now() - 2 * 86400000),
  );
  assert.equal(verifyApiToken([record], token), null);
  assert.equal(buildApiTokenView(record).expired, true);

  for (const bad of [
    {},
    { name: '' },
    { name: 'x'.repeat(49) },
    { name: 'ok', scopes: [] },
    { name: 'ok', scopes: ['admin'] },
    { name: 'ok', expiresInDays: -1 },
    { name: 'ok', expiresInDays: 1.5 },
    { name: 'ok', expiresInDays: 3651 },
    'nope',
  ]) {
    assert.equal(validateApiTokenInput(bad).ok, false, JSON.stringify(bad));
  }
});

test('normalizeApiTokens drops malformed/duplicate rows, caps the list', () => {
  const good = createApiToken(validateApiTokenInput({ name: 'good', scopes: ['write'] }).value).record;
  const normalized = normalizeApiTokens([
    good,
    { ...good, id: 'tok-dup-hash' }, // same hash
    { ...good, tokenHash: 'f'.repeat(64) }, // same id
    { id: 'tok-bad', name: 'bad', tokenHash: 'not-a-hash', scopes: ['read'] },
    { id: 'tok-noscope', name: 'x', tokenHash: 'a'.repeat(64), scopes: ['admin'] },
    'garbage',
    null,
  ]);
  assert.equal(normalized.length, 1);
  assert.equal(normalized[0].id, good.id);
  assert.deepEqual(normalized[0].scopes, ['read', 'write']);
  assert.deepEqual(normalizeApiTokens(undefined), []);
  assert.deepEqual(normalizeApiTokens('x'), []);
  const many = Array.from({ length: API_TOKENS_MAX + 5 }, (_, i) =>
    createApiToken(validateApiTokenInput({ name: `t${i}` }).value).record,
  );
  assert.equal(normalizeApiTokens(many).length, API_TOKENS_MAX);
});

test('public config view carries no secrets', () => {
  const view = buildPublicConfigView(cfg(), { online: true, processStatus: 'running', sharedMemberCount: 3 });
  const text = JSON.stringify(view);
  for (const secret of [
    'config-secret-1',
    'sub-secret-token-123456',
    'obfs-secret-1',
    'reality-private-secret',
    'shared-server-secret',
    'inner-secret-key',
    'ext-secret',
    'private note',
  ]) {
    assert.equal(text.includes(secret), false, secret);
  }
  assert.equal(view.remark, 'ali');
  assert.equal(view.online, true);
  assert.equal(view.sharedInbound, true);
  assert.equal(view.sharedMemberCount, 3);
  assert.equal(view.trafficRemainingBytes, 49 * 1024 ** 3);
  assert.ok((view.daysRemaining ?? 0) >= 9);
});

test('profiles view groups protocols, sums traffic, leaks no sub token', () => {
  const a = cfg({ id: 'cfg-1', groupId: 'grp-1', trafficUsedBytes: 100 });
  const b = cfg({
    id: 'cfg-2',
    groupId: 'grp-1',
    protocol: 'hysteria2',
    port: 8444,
    trafficUsedBytes: 200,
    lastTrafficAt: new Date().toISOString(),
  });
  const solo = cfg({ id: 'cfg-3', remark: 'sara', groupId: undefined, trafficUsedBytes: 50 });
  const profiles = buildPublicProfilesView([a, b, solo]);
  assert.equal(profiles.length, 2);
  const ali = profiles.find((p) => p.remark === 'ali');
  assert.ok(ali);
  assert.equal(ali.profileId, 'grp-1');
  assert.deepEqual(ali.configIds.sort(), ['cfg-1', 'cfg-2']);
  assert.equal(ali.trafficUsedBytes, 300);
  assert.equal(ali.onlineCount, 1);
  assert.equal(JSON.stringify(profiles).includes('sub-secret'), false);
});

test('api stats count honestly', () => {
  const now = new Date();
  const stats = buildApiStats(
    [
      cfg({ id: 'cfg-1', trafficUsedBytes: 10, expireAt: new Date(now.getTime() + 3 * 86400000).toISOString() }),
      cfg({ id: 'cfg-2', remark: 'b', status: 'disabled', trafficUsedBytes: 20 }),
      cfg({ id: 'cfg-3', remark: 'c', expireAt: new Date(now.getTime() - 86400000).toISOString(), trafficUsedBytes: 30 }),
    ],
    now,
  );
  assert.equal(stats.totalConfigs, 3);
  assert.equal(stats.activeConfigs, 1);
  assert.equal(stats.disabledConfigs, 1);
  assert.equal(stats.expiredConfigs, 1);
  assert.equal(stats.totalProfiles, 3);
  assert.equal(stats.trafficUsedBytes, 60);
  assert.equal(stats.expiringWithin7Days, 1);
});

test('backup round-trip keeps token hashes, drops junk rows', () => {
  const { token, record } = createApiToken(
    validateApiTokenInput({ name: 'bot', scopes: ['write'] }).value,
  );
  const data = {
    admin: { username: 'admin', passwordHash: 'x'.repeat(64), salt: 'y', mustChangePassword: false },
    serverIp: '127.0.0.1',
    panelPort: 3000,
    publicHost: '',
    settings: { firewallAuto: false, trafficAccounting: true },
    configs: [],
    auditLog: [],
    apiTokens: [record, { id: 'junk', name: 'j', tokenHash: 'zz', scopes: ['read'] }],
  };
  const checked = validateBackup({ version: '1.2.6', data });
  assert.equal(checked.ok, true);
  assert.equal(checked.value.apiTokens?.length, 1);
  assert.equal(verifyApiToken(checked.value.apiTokens, token)?.name, 'bot');
  // Pre-1.2.6 backup without the field restores with no tokens (API closed).
  const legacy = validateBackup({ data: { ...data, apiTokens: undefined } });
  assert.equal(legacy.ok, true);
  assert.deepEqual(legacy.value.apiTokens, []);
});

test('raw API tokens are redacted from log text', () => {
  const { token } = createApiToken(validateApiTokenInput({ name: 'bot' }).value);
  const line = redactLogText(`request with ${token} failed`, []);
  assert.equal(line.includes(token), false);
  assert.ok(line.includes('tipui_******'));
});
