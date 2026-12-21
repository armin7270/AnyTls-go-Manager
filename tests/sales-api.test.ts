import assert from 'node:assert/strict';
import test from 'node:test';
import {
  PANEL_VERSION,
  apiTokenHasScope,
  buildSalesUserView,
  createApiToken,
  normalizeSalesSettings,
  seedSalesPlans,
  stripBackupSecrets,
  validateApiTokenInput,
  validateSalesCreateInput,
  validateSalesRenewInput,
  verifyApiToken,
} from '../server/core';

test('version is 1.2.38', () => {
  assert.equal(PANEL_VERSION, '1.2.38');
});

test('sales scope is separate from read/write', () => {
  const sales = createApiToken({ name: 'bot', scopes: ['sales'], expiresInDays: 0 });
  const write = createApiToken({ name: 'admin-api', scopes: ['read', 'write'], expiresInDays: 0 });
  assert.equal(apiTokenHasScope(sales.record, 'sales'), true);
  assert.equal(apiTokenHasScope(sales.record, 'read'), false);
  assert.equal(apiTokenHasScope(sales.record, 'write'), false);
  assert.equal(apiTokenHasScope(write.record, 'sales'), false);
  assert.equal(verifyApiToken([sales.record], sales.token)?.id, sales.record.id);
  assert.equal(verifyApiToken([sales.record], write.token), null);
  const validated = validateApiTokenInput({ name: 'site', scopes: ['sales'] });
  assert.equal(validated.ok, true);
  if (validated.ok) assert.deepEqual(validated.value.scopes, ['sales']);
});

test('ready plans seed only when none exist', () => {
  const seeded = seedSalesPlans([]);
  assert.deepEqual(seeded.map((p) => p.expireDays), [30, 90, 180, 365]);
  assert.equal(seedSalesPlans(seeded), seeded);
});

test('sales create/renew validation + idempotency header', () => {
  const ok = validateSalesCreateInput(
    { externalRef: 'order-42', planId: 'plan-1m' },
    'idem-1',
  );
  assert.equal(ok.ok, true);
  if (ok.ok) assert.equal(ok.value.idempotencyKey, 'idem-1');
  assert.equal(validateSalesCreateInput({ planId: 'plan-1m' }).ok, false);
  assert.equal(validateSalesCreateInput({ externalRef: 'x' }).ok, false);
  const renew = validateSalesRenewInput({ addDays: 30 }, 'idem-2');
  assert.equal(renew.ok, true);
  if (renew.ok) assert.equal(renew.value.idempotencyKey, 'idem-2');
  assert.equal(validateSalesRenewInput({}).ok, false);
});

test('sales settings cap locations and prune idempotency', () => {
  const now = new Date('2026-12-19T00:00:00Z');
  const normalized = normalizeSalesSettings(
    {
      locationOutboundIds: ['a', 'b', 'c', 'd', 'e', 'a'],
      idempotency: [
        { key: 'k1', action: 'create', externalRef: 'o1', userId: 'u1', createdAt: now.toISOString() },
        { key: 'k1', action: 'create', externalRef: 'o1', userId: 'u1', createdAt: now.toISOString() },
        { key: 'old', action: 'renew', externalRef: 'o1', userId: 'u1', createdAt: '2026-01-01T00:00:00Z' },
        { key: 'bad', action: 'delete', externalRef: '', userId: 'u1', createdAt: now.toISOString() },
      ],
    },
    now,
  );
  assert.deepEqual(normalized.locationOutboundIds, ['a', 'b', 'c', 'd']);
  assert.equal(normalized.idempotency.length, 1);
});

test('sales user view aggregates without secrets', () => {
  const view = buildSalesUserView(
    [
      {
        id: 'c1', groupId: 'g1', remark: 'sale-1', protocol: 'anytls', port: 20000,
        password: 'secret', sni: '', trafficLimitGB: 100, trafficUsedBytes: 1024,
        expireDays: 30, expireAt: '2027-01-01T00:00:00Z', createdAt: '', status: 'active',
        insecure: true, notes: '', tags: [], subToken: 'tok', externalRef: 'order-1',
      } as any,
      {
        id: 'c2', groupId: 'g1', remark: 'sale-1', protocol: 'amneziawg', port: 51821,
        password: 'secret2', sni: '', trafficLimitGB: 100, trafficUsedBytes: 2048,
        expireDays: 30, expireAt: '2027-01-01T00:00:00Z', createdAt: '', status: 'active',
        insecure: true, notes: '', tags: [], subToken: 'tok', externalRef: 'order-1',
      } as any,
    ],
    { page: 'https://example/sub/x' },
    new Date('2026-12-19T00:00:00Z'),
  );
  assert.equal(view.userId, 'g1');
  assert.equal(view.enabled, true);
  assert.equal(view.trafficUsedBytes, 3072);
  assert.equal(JSON.stringify(view).includes('secret'), false);
  assert.equal(JSON.stringify(view).includes('wireguard'), false);
});

test('backup export strips api keys and idempotency ledger', () => {
  const stripped = stripBackupSecrets({
    apiTokens: [{ tokenHash: 'abc' }],
    sales: { locationOutboundIds: ['loc1'], idempotency: [{ key: 'k' }] },
    configs: [],
  });
  assert.equal('apiTokens' in stripped, false);
  assert.deepEqual(stripped.sales, { locationOutboundIds: ['loc1'] });
});
