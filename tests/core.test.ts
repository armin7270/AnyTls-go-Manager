import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'crypto';

import {
  validateConfigInput,
  hashPasswordScrypt,
  verifyPassword,
  isExpired,
  daysRemaining,
  generateAnyTlsLink,
  generateSingBox,
  generateClash,
  parseNftCounters,
  counterDelta,
  validateBackup,
  sanitizeTags,
  isValidHostname,
  isValidHost,
} from '../server/core';

const validInput = {
  remark: 'User-01',
  port: 8443,
  password: 'secret-pass-1',
  sni: 'cloudflare.com',
  trafficLimitGB: 50,
  expireDays: 30,
  notes: 'hello',
  tags: ['vip'],
  insecure: true,
};

test('validateConfigInput accepts a valid config and applies defaults', () => {
  const r = validateConfigInput({ remark: '  A  ', port: 9000 });
  assert.equal(r.ok, true);
  if (r.ok) {
    assert.equal(r.value.remark, 'A');
    assert.equal(r.value.sni, '');
    assert.equal(r.value.trafficLimitGB, 0);
    assert.equal(r.value.expireDays, 30);
    assert.deepEqual(r.value.tags, []);
    assert.equal(r.value.insecure, true);
    assert.equal(r.value.password, undefined);
  }
});

test('validateConfigInput rejects bad remark/port/password/sni', () => {
  for (const bad of [
    { ...validInput, remark: '' },
    { ...validInput, remark: 'x'.repeat(65) },
    { ...validInput, remark: 42 },
    { ...validInput, port: 0 },
    { ...validInput, port: 65536 },
    { ...validInput, port: 8443.5 },
    { ...validInput, port: '8443' },
    { ...validInput, password: 'short' },
    { ...validInput, password: 'has space in it' },
    { ...validInput, password: 'x'.repeat(129) },
    { ...validInput, sni: 'not a host!' },
    { ...validInput, sni: '-bad-.com' },
    { ...validInput, sni: 123 },
  ]) {
    assert.equal(validateConfigInput(bad).ok, false, JSON.stringify(bad));
  }
});

test('validateConfigInput rejects bad limits/notes/tags/insecure types', () => {
  for (const bad of [
    { ...validInput, trafficLimitGB: -1 },
    { ...validInput, trafficLimitGB: 100001 },
    { ...validInput, trafficLimitGB: '50' },
    { ...validInput, expireDays: -1 },
    { ...validInput, expireDays: 3651 },
    { ...validInput, expireDays: 1.5 },
    { ...validInput, notes: 'x'.repeat(501) },
    { ...validInput, notes: 5 },
    { ...validInput, tags: 'vip' },
    { ...validInput, tags: Array.from({ length: 11 }, (_, i) => `t${i}`) },
    { ...validInput, tags: ['x'.repeat(25)] },
    { ...validInput, insecure: 'yes' },
    null,
    'nope',
    [],
  ]) {
    assert.equal(validateConfigInput(bad).ok, false, JSON.stringify(bad));
  }
});

test('validateConfigInput passwordRequired', () => {
  assert.equal(validateConfigInput({ remark: 'A', port: 1 }, { passwordRequired: true }).ok, false);
  assert.equal(validateConfigInput(validInput, { passwordRequired: true }).ok, true);
});

test('sanitizeTags trims, dedupes case-insensitively, validates', () => {
  assert.deepEqual(sanitizeTags([' VIP ', 'vip', 'Work']), ['VIP', 'Work']);
  assert.deepEqual(sanitizeTags(undefined), []);
  assert.throws(() => sanitizeTags(['']));
  assert.throws(() => sanitizeTags('vip'));
  assert.throws(() => sanitizeTags([42]));
});

test('hostname/host validation', () => {
  assert.equal(isValidHostname('example.com'), true);
  assert.equal(isValidHostname('sub.example.co.ir'), true);
  assert.equal(isValidHostname('-example.com'), false);
  assert.equal(isValidHostname('exa mple.com'), false);
  assert.equal(isValidHost('1.2.3.4'), true);
  assert.equal(isValidHost('999.1.1.1'), false);
  assert.equal(isValidHost('2001:db8::1'), true);
  assert.equal(isValidHost('example.com:8443'), false);
  assert.equal(isValidHost('https://example.com'), false);
});

test('scrypt hash + verify roundtrip, wrong password fails', () => {
  const { passwordHash, salt, passwordAlgo } = hashPasswordScrypt('correct horse battery');
  assert.equal(passwordAlgo, 'scrypt');
  assert.equal(salt.length, 32); // 16 bytes hex
  assert.equal(passwordHash.length, 128); // 64 bytes hex
  const admin = { passwordHash, salt, passwordAlgo };
  assert.deepEqual(verifyPassword('correct horse battery', admin), {
    ok: true,
    needsUpgrade: false,
    algo: 'scrypt',
  });
  assert.equal(verifyPassword('wrong password', admin).ok, false);
});

test('verifyPassword detects pbkdf2 legacy and flags upgrade', () => {
  const salt = crypto.randomBytes(16).toString('hex');
  const passwordHash = crypto.pbkdf2Sync('admin12345', salt, 10000, 64, 'sha512').toString('hex');
  const r = verifyPassword('admin12345', { passwordHash, salt });
  assert.equal(r.ok, true);
  assert.equal(r.needsUpgrade, true);
  assert.equal(r.algo, 'pbkdf2-legacy');
  assert.equal(verifyPassword('nope', { passwordHash, salt }).ok, false);
});

test('verifyPassword detects sha256 legacy and flags upgrade', () => {
  const salt = 'somesalt';
  const passwordHash = crypto.createHash('sha256').update('admin12345' + salt).digest('hex');
  const r = verifyPassword('admin12345', { passwordHash, salt });
  assert.equal(r.ok, true);
  assert.equal(r.needsUpgrade, true);
  assert.equal(r.algo, 'sha256-legacy');
});

test('verifyPassword detects plaintext legacy (field and hash field)', () => {
  const a = verifyPassword('admin123', { passwordHash: '', salt: '', password: 'admin123' });
  assert.equal(a.ok, true);
  assert.equal(a.needsUpgrade, true);
  assert.equal(a.algo, 'plaintext-legacy');
  const b = verifyPassword('admin123', { passwordHash: 'admin123', salt: '' });
  assert.equal(b.ok, true);
  assert.equal(b.algo, 'plaintext-legacy');
  assert.equal(verifyPassword('other', { passwordHash: 'admin123', salt: '' }).ok, false);
});

test('isExpired by date and by traffic', () => {
  const now = new Date('2026-12-17T00:00:00Z');
  const base = { expireAt: null, trafficLimitGB: 0, trafficUsedBytes: 0 };
  assert.equal(isExpired(base, now), false);
  assert.equal(isExpired({ ...base, expireAt: '2026-12-16T00:00:00Z' }, now), true);
  assert.equal(isExpired({ ...base, expireAt: '2026-12-18T00:00:00Z' }, now), false);
  assert.equal(
    isExpired({ ...base, trafficLimitGB: 1, trafficUsedBytes: 1024 * 1024 * 1024 }, now),
    true,
  );
  assert.equal(
    isExpired({ ...base, trafficLimitGB: 1, trafficUsedBytes: 1024 * 1024 * 512 }, now),
    false,
  );
  // Unlimited traffic never expires by volume.
  assert.equal(isExpired({ ...base, trafficUsedBytes: 10 ** 15 }, now), false);
});

test('daysRemaining', () => {
  const now = new Date('2026-12-17T12:00:00Z');
  assert.equal(daysRemaining(null, now), null);
  assert.equal(daysRemaining('2026-12-27T12:00:00Z', now), 10);
  assert.equal(daysRemaining('2026-12-18T00:00:00Z', now), 1);
  assert.equal(daysRemaining('2026-12-16T12:00:00Z', now), -1);
  assert.equal(daysRemaining('not-a-date', now), null);
});

const linkParams = {
  host: 'example.com',
  port: 8443,
  password: 'p@ss word',
  sni: 'cloudflare.com',
  insecure: true,
  remark: 'User 01',
};

test('generateAnyTlsLink encodes password/remark and includes sni+insecure', () => {
  const link = generateAnyTlsLink(linkParams);
  assert.equal(
    link,
    'anytls://p%40ss%20word@example.com:8443?sni=cloudflare.com&insecure=1#User%2001',
  );
});

test('generateAnyTlsLink omits empty sni and insecure=0, brackets IPv6', () => {
  const link = generateAnyTlsLink({ host: '2001:db8::1', port: 443, password: 'abcdefgh', remark: 'A' });
  assert.equal(link, 'anytls://abcdefgh@[2001:db8::1]:443#A');
});

test('generateSingBox outbound shape', () => {
  const out = generateSingBox(linkParams) as any;
  assert.equal(out.type, 'anytls');
  assert.equal(out.tag, 'User 01');
  assert.equal(out.server, 'example.com');
  assert.equal(out.server_port, 8443);
  assert.equal(out.password, 'p@ss word');
  assert.deepEqual(out.tls, { enabled: true, server_name: 'cloudflare.com', insecure: true });
});

test('generateClash YAML shape', () => {
  const yaml = generateClash(linkParams);
  assert.match(yaml, /^proxies:/m);
  assert.match(yaml, /type: anytls/);
  assert.match(yaml, /server: "example\.com"/);
  assert.match(yaml, /port: 8443/);
  assert.match(yaml, /sni: "cloudflare\.com"/);
  assert.match(yaml, /skip-cert-verify: true/);
});

test('parseNftCounters parses nft -j JSON and sums in+out per port', () => {
  const json = {
    nftables: [
      { metainfo: { version: '1.0.9' } },
      { counter: { family: 'inet', table: 'anytls_panel', name: 'anytls_in_8443', packets: 10, bytes: 1000 } },
      { counter: { family: 'inet', table: 'anytls_panel', name: 'anytls_out_8443', packets: 8, bytes: 2000 } },
      { counter: { family: 'inet', table: 'anytls_panel', name: 'anytls_in_9443', packets: 1, bytes: 50 } },
      { counter: { family: 'inet', table: 'anytls_panel', name: 'unrelated', packets: 1, bytes: 999 } },
    ],
  };
  assert.deepEqual(parseNftCounters(json), { 8443: 3000, 9443: 50 });
  assert.deepEqual(parseNftCounters(JSON.stringify(json)), { 8443: 3000, 9443: 50 });
});

test('parseNftCounters parses text output', () => {
  const text = `
table inet anytls_panel {
\tcounter anytls_in_8443 {
\t\tpackets 10 bytes 1000
\t}
\tcounter anytls_out_8443 {
\t\tpackets 8 bytes 2000
\t}
}`;
  assert.deepEqual(parseNftCounters(text), { 8443: 3000 });
  assert.deepEqual(parseNftCounters(''), {});
  assert.deepEqual(parseNftCounters(null), {});
  assert.deepEqual(parseNftCounters('{broken json'), {});
});

test('counterDelta: normal, reset, and missing baseline', () => {
  assert.equal(counterDelta(3000, 1000), 2000);
  assert.equal(counterDelta(1000, 1000), 0);
  assert.equal(counterDelta(500, 1000), 500); // counter reset / reboot
  assert.equal(counterDelta(5000, null), 0); // first sync only sets baseline
  assert.equal(counterDelta(5000, undefined), 0);
  assert.equal(counterDelta(-1, 0), 0);
});

function makeBackup() {
  const { passwordHash, salt, passwordAlgo } = hashPasswordScrypt('a-strong-password');
  return {
    version: '1.0.0',
    exportedAt: new Date().toISOString(),
    data: {
      admin: { username: 'admin', passwordHash, salt, passwordAlgo, mustChangePassword: false },
      serverIp: '1.2.3.4',
      panelPort: 3000,
      isStandalone: true,
      publicHost: 'panel.example.com',
      settings: { firewallAuto: false, trafficAccounting: true },
      configs: [
        {
          id: 'cfg-1',
          remark: 'User-01',
          port: 8443,
          password: 'secret-pass-1',
          sni: 'cloudflare.com',
          trafficLimitGB: 50,
          trafficUsedBytes: 12345,
          expireDays: 30,
          expireAt: '2027-01-16T00:00:00.000Z',
          createdAt: '2026-12-17T00:00:00.000Z',
          status: 'active',
          insecure: true,
          notes: '',
          tags: ['vip'],
          subToken: 'a'.repeat(32),
          lastCounterBytes: 999,
          trafficHistory: [{ t: '2026-12-17T00:00:00.000Z', usedBytes: 12345 }],
        },
      ],
      auditLog: [{ t: '2026-12-17T00:00:00.000Z', action: 'config.create', detail: 'User-01' }],
    },
  };
}

test('validateBackup accepts wrapped and raw data, normalizes defaults', () => {
  const wrapped = validateBackup(makeBackup());
  assert.equal(wrapped.ok, true);
  if (wrapped.ok) {
    assert.equal(wrapped.value.configs.length, 1);
    assert.equal(wrapped.value.publicHost, 'panel.example.com');
    assert.equal(wrapped.value.admin.passwordAlgo, 'scrypt');
  }
  const raw = validateBackup(makeBackup().data);
  assert.equal(raw.ok, true);
  const nested = validateBackup({ backup: makeBackup() });
  assert.equal(nested.ok, true);
});

test('validateBackup fills defaults for legacy data without new fields', () => {
  const legacy: any = makeBackup().data;
  delete legacy.publicHost;
  delete legacy.settings;
  delete legacy.auditLog;
  delete legacy.configs[0].tags;
  delete legacy.configs[0].subToken;
  delete legacy.admin.mustChangePassword;
  delete legacy.admin.passwordAlgo;
  const r = validateBackup(legacy);
  assert.equal(r.ok, true);
  if (r.ok) {
    assert.equal(r.value.publicHost, '');
    assert.deepEqual(r.value.settings, { firewallAuto: false, trafficAccounting: true });
    assert.deepEqual(r.value.configs[0].tags, []);
    assert.ok(r.value.configs[0].subToken.length >= 16);
    // Legacy data without a password algo must force a password change.
    assert.equal(r.value.admin.mustChangePassword, true);
  }
});

test('validateBackup rejects structural problems', () => {
  assert.equal(validateBackup(null).ok, false);
  assert.equal(validateBackup({}).ok, false);
  assert.equal(validateBackup({ admin: { username: 'admin' }, configs: [] }).ok, false);

  const dupPort: any = makeBackup();
  dupPort.data.configs.push({ ...dupPort.data.configs[0], id: 'cfg-2' });
  assert.equal(validateBackup(dupPort).ok, false);

  const panelConflict: any = makeBackup();
  panelConflict.data.configs[0].port = 3000;
  assert.equal(validateBackup(panelConflict).ok, false);

  const badConfig: any = makeBackup();
  badConfig.data.configs[0].port = '8443';
  assert.equal(validateBackup(badConfig).ok, false);

  const badHost: any = makeBackup();
  badHost.data.publicHost = 'https://example.com/path';
  assert.equal(validateBackup(badHost).ok, false);
});
