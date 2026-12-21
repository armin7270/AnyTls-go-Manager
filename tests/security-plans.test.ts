// Security + plans + CSV (1.2.15): TOTP, login guard, device limit,
// saved plans, secret-free CSV. Clean-room implementation.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  PANEL_VERSION,
  base32Encode,
  base32Decode,
  generateTotpSecret,
  isValidTotpSecret,
  hotpCode,
  totpCodeAt,
  verifyTotpCode,
  buildTotpUrl,
  buildTotpView,
  normalizeAdminTotp,
  normalizeClientIp,
  maskIp,
  loginBlockDurationMs,
  loginGuardStatus,
  registerLoginFailure,
  clearLoginFailures,
  unblockLoginIp,
  buildLoginGuardView,
  normalizeLoginGuard,
  type LoginGuardRecord,
  normalizeDeviceLimit,
  recordSeenIp,
  deviceUsageForProfile,
  parseWireGuardEndpoints,
  validateConfigInput,
  validatePlanInput,
  normalizePlans,
  planApplyChanges,
  type SavedPlan,
  buildUsersCsv,
  parseCsv,
  validateUsersCsv,
  validateBackup,
  redactLogText,
  buildPublicConfigView,
  type StoredConfig,
} from '../server/core.ts';

function cfg(p: Partial<StoredConfig>): StoredConfig {
  return {
    id: 'cfg-1', remark: 'u', protocol: 'anytls', port: 20000, password: 'password123',
    sni: 'cloudflare.com', trafficLimitGB: 10, trafficUsedBytes: 0, expireDays: 30,
    expireAt: null, createdAt: '2026-12-01T00:00:00.000Z', status: 'active',
    insecure: true, notes: '', tags: [], subToken: 'x'.repeat(24), ...p,
  } as StoredConfig;
}

// RFC 6238 Appendix B test secret: ASCII "12345678901234567890".
const RFC_SECRET = base32Encode(Buffer.from('12345678901234567890', 'ascii'));

test('1.2.15 version', () => {
  assert.equal(PANEL_VERSION, '1.2.42');
});

test('TOTP matches RFC 6238 known vectors (SHA-1, 8 and 6 digits)', () => {
  assert.equal(RFC_SECRET, 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
  // RFC 6238 Appendix B: T=59 -> 94287082, T=1111111109 -> 07081804,
  // T=1111111111 -> 14050471, T=1234567890 -> 89005924,
  // T=2000000000 -> 69279037, T=20000000000 -> 65353130.
  const vectors: Array<[number, string]> = [
    [59, '94287082'],
    [1111111109, '07081804'],
    [1111111111, '14050471'],
    [1234567890, '89005924'],
    [2000000000, '69279037'],
    [20000000000, '65353130'],
  ];
  for (const [t, expected] of vectors) {
    assert.equal(totpCodeAt(RFC_SECRET, new Date(t * 1000), 8), expected, `T=${t}`);
  }
  assert.equal(totpCodeAt(RFC_SECRET, new Date(59 * 1000)), '287082');
  // RFC 4226 HOTP counters 0..2 for the same secret.
  assert.equal(hotpCode(RFC_SECRET, 0), '755224');
  assert.equal(hotpCode(RFC_SECRET, 1), '287082');
  assert.equal(hotpCode(RFC_SECRET, 2), '359152');
});

test('base32 round-trip, secret generation and validation', () => {
  assert.equal(base32Decode(RFC_SECRET)?.toString('ascii'), '12345678901234567890');
  assert.equal(base32Decode('not!base32'), null);
  assert.equal(base32Decode(''), null);
  const secret = generateTotpSecret();
  assert.equal(secret.length, 32);
  assert.equal(isValidTotpSecret(secret), true);
  assert.equal(isValidTotpSecret('SHORT'), false);
  assert.equal(isValidTotpSecret(42), false);
  // Spaces/dashes/lowercase tolerated for manual entry.
  assert.equal(isValidTotpSecret(secret.toLowerCase().replace(/(.{4})/g, '$1 ')), true);
});

test('TOTP verify: window, replay protection, malformed codes', () => {
  const now = new Date(59 * 1000); // step 1
  assert.equal(verifyTotpCode(RFC_SECRET, '287082', now), 1);
  assert.equal(verifyTotpCode(RFC_SECRET, '755224', now), 0); // previous step
  assert.equal(verifyTotpCode(RFC_SECRET, '359152', now), 2); // next step
  assert.equal(verifyTotpCode(RFC_SECRET, '969429', now), null); // step 3: outside window
  assert.equal(verifyTotpCode(RFC_SECRET, '000000', now), null);
  assert.equal(verifyTotpCode(RFC_SECRET, '28708', now), null);
  assert.equal(verifyTotpCode(RFC_SECRET, 'abcdef', now), null);
  assert.equal(verifyTotpCode(RFC_SECRET, 287082, now), null);
  // Replay: a code at or before lastUsedStep never verifies again.
  assert.equal(verifyTotpCode(RFC_SECRET, '287082', now, { lastUsedStep: 1 }), null);
  assert.equal(verifyTotpCode(RFC_SECRET, '755224', now, { lastUsedStep: 1 }), null);
  assert.equal(verifyTotpCode(RFC_SECRET, '359152', now, { lastUsedStep: 1 }), 2);
});

test('TOTP url/view/normalize never leak the secret', () => {
  const url = buildTotpUrl(RFC_SECRET, 'admin');
  assert.ok(url.startsWith('otpauth://totp/TipUI%3Aadmin?'));
  assert.ok(url.includes('issuer=TipUI'));
  assert.ok(url.includes('digits=6'));
  assert.ok(url.includes('period=30'));
  const view = buildTotpView({ secret: RFC_SECRET, enabledAt: '2026-12-18T00:00:00.000Z' });
  assert.deepEqual(view, { enabled: true, enabledAt: '2026-12-18T00:00:00.000Z' });
  assert.ok(!JSON.stringify(view).includes(RFC_SECRET));
  assert.deepEqual(buildTotpView(undefined), { enabled: false, enabledAt: null });
  assert.equal(normalizeAdminTotp({ secret: 'junk!', enabledAt: 'x' }), undefined);
  assert.equal(normalizeAdminTotp(null), undefined);
  const kept = normalizeAdminTotp({ secret: RFC_SECRET.toLowerCase(), enabledAt: '2026-12-18T00:00:00.000Z', lastUsedStep: 5 });
  assert.equal(kept?.secret, RFC_SECRET);
  assert.equal(kept?.lastUsedStep, 5);
  // Logs mask otpauth URLs and totp secret params.
  const redacted = redactLogText(`setup ${url} totpSecret=${RFC_SECRET}`, [RFC_SECRET]);
  assert.ok(!redacted.includes(RFC_SECRET));
  assert.ok(redacted.includes('otpauth://******'));
});

test('login guard: 5 failures block, backoff doubles, success/unblock clears', () => {
  const t0 = new Date('2026-12-18T00:00:00Z');
  let records: LoginGuardRecord[] = [];
  for (let i = 0; i < 4; i++) {
    const r = registerLoginFailure(records, '203.0.113.9', t0);
    records = r.records;
    assert.equal(r.justBlocked, false);
    assert.equal(r.status.blocked, false);
  }
  const fifth = registerLoginFailure(records, '203.0.113.9', t0);
  records = fifth.records;
  assert.equal(fifth.justBlocked, true);
  assert.equal(fifth.status.blocked, true);
  assert.equal(fifth.status.retryAfterSec, 900); // 15 minutes
  assert.equal(fifth.status.blockCount, 1);
  // Still blocked 14 minutes later, free after 15.
  assert.equal(loginGuardStatus(records, '203.0.113.9', new Date(t0.getTime() + 14 * 60000)).blocked, true);
  assert.equal(loginGuardStatus(records, '203.0.113.9', new Date(t0.getTime() + 16 * 60000)).blocked, false);
  // Second block lasts 30 minutes (backoff).
  const t1 = new Date(t0.getTime() + 16 * 60000);
  let second = fifth;
  for (let i = 0; i < 5; i++) second = registerLoginFailure(records, '203.0.113.9', t1), records = second.records;
  assert.equal(second.justBlocked, true);
  assert.equal(second.status.retryAfterSec, 1800);
  assert.equal(second.status.blockCount, 2);
  // Backoff schedule and cap.
  assert.equal(loginBlockDurationMs(1), 15 * 60000);
  assert.equal(loginBlockDurationMs(2), 30 * 60000);
  assert.equal(loginBlockDurationMs(3), 60 * 60000);
  assert.equal(loginBlockDurationMs(20), 24 * 60 * 60000);
  // Success clears; unblock removes exactly one IP.
  assert.deepEqual(clearLoginFailures(records, '203.0.113.9'), []);
  const unblocked = unblockLoginIp(records, '203.0.113.9');
  assert.equal(unblocked.removed, true);
  assert.equal(unblockLoginIp(records, '198.51.100.1').removed, false);
});

test('login guard: window resets, IP normalization, view + normalize', () => {
  const t0 = new Date('2026-12-18T00:00:00Z');
  let records: LoginGuardRecord[] = [];
  for (let i = 0; i < 4; i++) records = registerLoginFailure(records, '::ffff:203.0.113.9', t0).records;
  assert.equal(records[0].ip, '203.0.113.9');
  // A failure after the 15-minute window starts a fresh count.
  const later = registerLoginFailure(records, '203.0.113.9', new Date(t0.getTime() + 16 * 60000));
  assert.equal(later.status.blocked, false);
  assert.equal(later.status.failures, 1);
  assert.equal(normalizeClientIp('[2001:DB8::1]'), '2001:db8::1');
  assert.equal(maskIp('203.0.113.9'), '203.0.*.*');
  assert.equal(maskIp('2001:db8::1'), '2001:****');
  const view = buildLoginGuardView(records, t0);
  assert.equal(view.length, 1);
  assert.equal(view[0].blocked, false);
  // Malformed stored rows are dropped, never repaired into a block.
  assert.deepEqual(normalizeLoginGuard([{ ip: 'unknown' }, 'junk', null]), []);
  assert.deepEqual(normalizeLoginGuard('nope'), []);
});

test('device limit: input validation and seen-IP counting (warning-only data)', () => {
  const ok = validateConfigInput({ remark: 'u', port: 20000, sni: 'cloudflare.com', deviceLimit: 2 });
  assert.equal(ok.ok, true);
  if (ok.ok) assert.equal(ok.value.deviceLimit, 2);
  assert.equal(validateConfigInput({ remark: 'u', port: 20000, sni: 'cloudflare.com', deviceLimit: -1 }).ok, false);
  assert.equal(validateConfigInput({ remark: 'u', port: 20000, sni: 'cloudflare.com', deviceLimit: 101 }).ok, false);
  assert.equal(validateConfigInput({ remark: 'u', port: 20000, sni: 'cloudflare.com', deviceLimit: 1.5 }).ok, false);
  assert.equal(normalizeDeviceLimit(undefined), 0);
  assert.equal(normalizeDeviceLimit(3), 3);

  const now = new Date('2026-12-18T12:00:00Z');
  const a = cfg({ deviceLimit: 2 });
  const b = cfg({ id: 'cfg-2', protocol: 'hysteria2' });
  assert.equal(recordSeenIp(a, '203.0.113.1', 'subscription', now), true);
  assert.equal(recordSeenIp(a, '203.0.113.1', 'subscription', now), false); // same minute: no write
  assert.equal(recordSeenIp(b, '203.0.113.2', 'subscription', now), true);
  assert.equal(recordSeenIp(b, '198.51.100.7', 'amneziawg', now), true);
  // Old sighting outside the 24h window does not count.
  recordSeenIp(a, '192.0.2.55', 'subscription', new Date(now.getTime() - 25 * 3600000));
  const usage = deviceUsageForProfile([a, b], now);
  assert.equal(usage.deviceLimit, 2);
  assert.equal(usage.recentIpCount, 3);
  assert.equal(usage.overLimit, true);
  assert.deepEqual(usage.recentIpsMasked.sort(), ['198.51.*.*', '203.0.*.*', '203.0.*.*']);
  // Unlimited never warns.
  const unlimited = deviceUsageForProfile([cfg({ seenIps: a.seenIps })], now);
  assert.equal(unlimited.deviceLimit, 0);
  assert.equal(unlimited.overLimit, false);
  // Public view carries counts only, no IPs.
  const pub = buildPublicConfigView(a, { now });
  assert.equal(pub.deviceLimit, 2);
  assert.ok(!JSON.stringify(pub).includes('203.0.113'));
});

test('AmneziaWG (wg-format) endpoints parser extracts peer IPs only', () => {
  const key = 'A'.repeat(43) + '=';
  const out = parseWireGuardEndpoints(
    `${key}\t203.0.113.9:51820\n${'B'.repeat(43)}=\t[2001:db8::5]:1234\n${'C'.repeat(43)}=\t(none)\njunk line\n`,
  );
  assert.equal(out[key], '203.0.113.9');
  assert.equal(out['B'.repeat(43) + '='], '2001:db8::5');
  assert.equal(Object.keys(out).length, 2);
});

test('plans: validation, normalize dedupe, preview vs apply', () => {
  assert.equal(validatePlanInput({ name: '' }).ok, false);
  assert.equal(validatePlanInput({ name: 'x', deviceLimit: 101 }).ok, false);
  assert.equal(validatePlanInput({ name: 'x', expireDays: -1 }).ok, false);
  const ok = validatePlanInput({ name: ' Gold ', trafficLimitGB: 100, expireDays: 30, deviceLimit: 2, userGroup: ' vip ' });
  assert.equal(ok.ok, true);
  if (ok.ok) assert.deepEqual(ok.value, { name: 'Gold', trafficLimitGB: 100, expireDays: 30, deviceLimit: 2, userGroup: 'vip' });

  const plans = normalizePlans([
    { id: 'plan-1', name: 'Gold', trafficLimitGB: 100, expireDays: 30, deviceLimit: 2, userGroup: 'vip', createdAt: '2026-12-01T00:00:00Z', updatedAt: '2026-12-01T00:00:00Z' },
    { id: 'plan-2', name: 'gold', trafficLimitGB: 1, expireDays: 1, deviceLimit: 0, userGroup: '' },
    { id: 'bad id!', name: 'X' },
    'junk',
  ]);
  assert.equal(plans.length, 1);
  assert.equal(plans[0].name, 'Gold');
  assert.deepEqual(normalizePlans(undefined), []);

  const plan: SavedPlan = plans[0];
  const now = new Date('2026-12-18T00:00:00Z');
  const target = cfg({ trafficLimitGB: 10, expireDays: 7, userGroup: 'family', status: 'expired', trafficUsedBytes: 20 * 1024 ** 3 });
  const preview = planApplyChanges(plan, [target], now, false);
  assert.equal(preview[0].before.trafficLimitGB, 10);
  assert.equal(preview[0].after.trafficLimitGB, 100);
  assert.equal(preview[0].after.expireAt, '2027-01-17T00:00:00.000Z');
  assert.equal(target.trafficLimitGB, 10); // preview mutates nothing
  const applied = planApplyChanges(plan, [target], now, true);
  assert.equal(applied.length, 1);
  assert.equal(target.trafficLimitGB, 100);
  assert.equal(target.deviceLimit, 2);
  assert.equal(target.userGroup, 'vip');
  assert.equal(target.status, 'active'); // revived under the bigger cap
  // First-use clock that never started stays waiting.
  const waiting = cfg({ expireOnFirstUse: true, firstUsedAt: null });
  planApplyChanges(plan, [waiting], now, true);
  assert.equal(waiting.expireAt, null);
  assert.equal(waiting.expireDays, 30);
});

test('CSV export is secret-free and round-trips through the parser', () => {
  const csv = buildUsersCsv([
    cfg({ remark: 'علی, تست', userGroup: 'family', deviceLimit: 2, tags: ['a', 'b'], notes: 'say "hi"' }),
    cfg({ id: 'cfg-2', remark: 'bob', protocol: 'tuic', port: 20001 }),
  ]);
  assert.ok(csv.startsWith('\uFEFFremark,protocol,port,'));
  assert.ok(!csv.includes('password123'));
  assert.ok(!csv.includes('x'.repeat(24)));
  assert.ok(!/password|subToken|privateKey/i.test(csv.split('\r\n')[0]));
  const parsed = parseCsv(csv);
  assert.equal(parsed.error, undefined);
  assert.equal(parsed.rows.length, 3);
  assert.equal(parsed.rows[1][0], 'علی, تست');
  assert.equal(parsed.rows[1][11], 'say "hi"');
  const validated = validateUsersCsv(csv);
  assert.deepEqual(validated.errors, []);
  assert.equal(validated.rows.length, 2);
  assert.equal(validated.rows[0].deviceLimit, 2);
  assert.deepEqual(validated.rows[0].tags, ['a', 'b']);
});

test('CSV import validation: row errors, secret column rejected, limits', () => {
  const good = validateUsersCsv('remark,protocol,trafficLimitGB,expireDays,deviceLimit\nann,anytls,50,30,2\n');
  assert.deepEqual(good.errors, []);
  assert.equal(good.rows[0].remark, 'ann');

  const mixed = validateUsersCsv(
    [
      'remark,protocol,port,expireDays',
      'ann,anytls,20000,30',
      ',anytls,20001,30',
      'bob,wrongproto,20002,30',
      'cid,anytls,99999,30',
      'ann,tuic,20003,30',
      'dan,anytls,20004,-5',
    ].join('\n'),
  );
  assert.equal(mixed.rows.length, 1);
  assert.deepEqual(mixed.errors.map((e) => e.row), [2, 3, 4, 5, 6]);

  const secret = validateUsersCsv('remark,password\nann,hunter2\n');
  assert.equal(secret.rows.length, 0);
  assert.ok(secret.errors[0].error.includes('secrets never travel through CSV'));

  assert.equal(validateUsersCsv('').errors.length, 1);
  assert.equal(validateUsersCsv('protocol\nanytls\n').errors[0].row, 0);
  assert.equal(validateUsersCsv('remark\n"unclosed\n').errors.length, 1);
  const many = 'remark\n' + Array.from({ length: 201 }, (_, i) => `u${i}`).join('\n');
  assert.equal(validateUsersCsv(many).rows.length, 0);
});

test('backup round-trip preserves totp/plans/loginGuard/device fields', () => {
  const data = {
    admin: {
      username: 'admin', passwordHash: 'x'.repeat(64), salt: 'y',
      totp: { secret: RFC_SECRET, enabledAt: '2026-12-18T00:00:00.000Z', lastUsedStep: 7 },
    },
    panelPort: 2053, publicHost: '', settings: {}, auditLog: [], migrations: [],
    plans: [{ id: 'plan-1', name: 'Gold', trafficLimitGB: 100, expireDays: 30, deviceLimit: 2, userGroup: 'vip', createdAt: '2026-12-01T00:00:00Z', updatedAt: '2026-12-01T00:00:00Z' }],
    loginGuard: [{ ip: '203.0.113.9', failures: 0, windowStartedAt: '2026-12-18T00:00:00Z', lastFailureAt: '2026-12-18T00:00:00Z', blockCount: 1, blockedUntil: '2999-01-01T00:00:00Z' }],
    configs: [cfg({
      deviceLimit: 2,
      seenIps: [{ ip: '203.0.113.1', lastSeenAt: new Date().toISOString(), source: 'subscription' }],
    })],
  };
  const v = validateBackup({ version: '1.2.15', data });
  assert.equal(v.ok, true);
  if (v.ok) {
    assert.equal(v.value.admin.totp?.secret, RFC_SECRET);
    assert.equal(v.value.admin.totp?.lastUsedStep, 7);
    assert.equal(v.value.plans?.[0].name, 'Gold');
    assert.equal(v.value.loginGuard?.[0].blockCount, 1);
    assert.equal(v.value.configs[0].deviceLimit, 2);
    assert.equal(v.value.configs[0].seenIps?.[0].ip, '203.0.113.1');
  }
  // Pre-1.2.15 backup: everything defaults off/empty/unlimited.
  const old = validateBackup({
    version: '1.2.13',
    data: { ...data, admin: { username: 'admin', passwordHash: 'x'.repeat(64), salt: 'y' }, plans: undefined, loginGuard: undefined, configs: [cfg({})] },
  });
  assert.equal(old.ok, true);
  if (old.ok) {
    assert.equal(old.value.admin.totp, undefined);
    assert.deepEqual(old.value.plans, []);
    assert.deepEqual(old.value.loginGuard, []);
    assert.equal(old.value.configs[0].deviceLimit, undefined);
  }
});
