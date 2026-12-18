import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { sanitizeRestoredServerIdentity, validateBackup } from '../server/core.ts';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function backupData(overrides: Record<string, unknown> = {}) {
  return {
    admin: { username: 'admin', passwordHash: 'x', salt: 'y', passwordAlgo: 'scrypt' },
    serverIp: '203.0.113.10',
    panelPort: 2053,
    isStandalone: true,
    publicHost: 'panel.example.com',
    panelBasePath: '/secret',
    ssl: {
      domain: 'panel.example.com',
      provider: 'caddy',
      status: 'active',
      httpsPort: 2053,
      expiresAt: '2027-03-17T15:31:31.000Z',
      lastError: null,
      updatedAt: '2026-12-17T15:31:32.000Z',
    },
    configs: [],
    ...overrides,
  };
}

test('restore on a new server: SSL active -> pending, domain kept, serverIp replaced', () => {
  const validated = validateBackup({ data: backupData() });
  assert.equal(validated.ok, true);
  if (!validated.ok) return;
  const result = sanitizeRestoredServerIdentity(validated.value, '198.51.100.7');
  assert.equal(result.sslDowngraded, true);
  assert.equal(validated.value.ssl.status, 'pending');
  assert.equal(validated.value.ssl.domain, 'panel.example.com');
  assert.match(String(validated.value.ssl.lastError), /Point the domain DNS/);
  // Same domain moved to the new datacenter: publicHost stays.
  assert.equal(validated.value.publicHost, 'panel.example.com');
  assert.equal(validated.value.serverIp, '198.51.100.7');
});

test('restore with old IP publicHost: cleared so links use the new server IP', () => {
  const validated = validateBackup({
    data: backupData({ publicHost: '203.0.113.10', ssl: { domain: '', provider: 'caddy', status: 'none' } }),
  });
  assert.equal(validated.ok, true);
  if (!validated.ok) return;
  const result = sanitizeRestoredServerIdentity(validated.value, '198.51.100.7');
  assert.equal(result.publicHostCleared, true);
  assert.equal(validated.value.publicHost, '');
  assert.equal(validated.value.serverIp, '198.51.100.7');
});

test('no hardcoded Netherlands/domain/IP identity in panel UI or core text', () => {
  for (const rel of ['src/lib/i18n.ts', 'server/core.ts', 'server.ts', 'install.sh']) {
    const text = fs.readFileSync(path.join(root, rel), 'utf8');
    assert.doesNotMatch(text, /هلند|Netherlands|tipstopnetwork\.ir|45\.91\.168\.219/, rel);
  }
});

test('one-line install command is documented in README and installer', () => {
  const readme = fs.readFileSync(path.join(root, 'README.md'), 'utf8');
  assert.match(
    readme,
    /curl -fsSL https:\/\/raw\.githubusercontent\.com\/armin7270\/AnyTls-go-Manager\/main\/install\.sh \| bash/,
  );
  const installer = fs.readFileSync(path.join(root, 'install.sh'), 'utf8');
  // Fresh install identity is detected on the target server, never baked in.
  assert.match(installer, /api\.ipify\.org/);
  assert.match(installer, /publicHost: ""/);
});
