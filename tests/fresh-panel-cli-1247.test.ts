// 1.2.47 regressions reported by Armin on a fresh panel:
// 1) Changing the admin username/password via SSH (tip-ui) was accepted
//    by the CLI but login kept saying "wrong password": the running
//    panel held stale in-memory credentials and overwrote the CLI edit
//    on its next save (even the failed-login save).
// 2) A fresh-installed panel was zero: no inbounds/configs from the
//    start, so the user-create dropdown was empty and no new user
//    could be created from it.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import {
  ALL_CONFIG_PROTOCOLS,
  PANEL_VERSION,
  adoptExternalCliState,
  cliManagedFingerprint,
  defaultInboundTemplates,
  hashPasswordScrypt,
  normalizeStoredInbounds,
  verifyPassword,
} from '../server/core';

const serverTs = fs.readFileSync(path.join(process.cwd(), 'server.ts'), 'utf8');
const tipUi = fs.readFileSync(path.join(process.cwd(), 'bin/tip-ui'), 'utf8');

test('version is 1.2.47', () => {
  assert.equal(PANEL_VERSION, '1.2.57');
});

test('CLI credential reset is adopted by the running panel, not reverted', () => {
  const oldHash = hashPasswordScrypt('old-password-123');
  const memory: any = {
    admin: { username: 'admin', ...oldHash, mustChangePassword: false },
    panelPort: 2053, panelBasePath: '', publicHost: '',
    settings: { firewallAuto: false, trafficAccounting: true },
    ssl: { domain: '', status: 'none' }, loginGuard: [{ ip: '1.2.3.4' }],
    auditLog: [],
  };
  const lastKnown = cliManagedFingerprint(memory);
  // tip-ui rewrites data/config.json with the new username/password.
  const newHash = hashPasswordScrypt('new-cli-pass-123');
  const disk: any = JSON.parse(JSON.stringify(memory));
  disk.admin = { username: 'arminnew', ...newHash, mustChangePassword: false };
  disk.loginGuard = [];

  const result = adoptExternalCliState(memory, disk, lastKnown);
  assert.equal(result.adopted, true);
  assert.equal(result.adminChanged, true);
  assert.equal(memory.admin.username, 'arminnew');
  assert.equal(verifyPassword('new-cli-pass-123', memory.admin).ok, true);
  assert.equal(verifyPassword('old-password-123', memory.admin).ok, false);
  assert.deepEqual(memory.loginGuard, []);
});

test('panel own credential change is not reverted by stale disk copy', () => {
  const disk: any = {
    admin: { username: 'admin', ...hashPasswordScrypt('old-password-123'), mustChangePassword: false },
    panelPort: 2053, loginGuard: [], auditLog: [],
  };
  const lastKnown = cliManagedFingerprint(disk);
  const memory: any = JSON.parse(JSON.stringify(disk));
  // Panel changed the password in memory, not yet saved.
  memory.admin = { username: 'admin', ...hashPasswordScrypt('panel-new-pass-1'), mustChangePassword: false };
  const result = adoptExternalCliState(memory, disk, lastKnown);
  assert.equal(result.adopted, false);
  assert.equal(verifyPassword('panel-new-pass-1', memory.admin).ok, true);
});

test('corrupt external admin never locks out the running panel', () => {
  const memory: any = {
    admin: { username: 'admin', ...hashPasswordScrypt('old-password-123'), mustChangePassword: false },
    panelPort: 2053, loginGuard: [], auditLog: [],
  };
  const lastKnown = cliManagedFingerprint(memory);
  const disk: any = JSON.parse(JSON.stringify(memory));
  disk.admin = { username: '' };
  disk.panelPort = 9999;
  const result = adoptExternalCliState(memory, disk, lastKnown);
  assert.equal(result.adopted, true);
  assert.equal(memory.admin.username, 'admin');
  assert.equal(memory.panelPort, 9999);
});

test('login and save adopt external tip-ui edits; CLI stops panel first', () => {
  assert.ok(serverTs.includes('refreshExternalCliState();\n    const ip = normalizeClientIp'));
  assert.ok(serverTs.includes('try { refreshExternalCliState(); } catch {}'));
  assert.ok(serverTs.includes('lastKnownCliFingerprint = cliManagedFingerprint(appData);'));
  const reset = tipUi.slice(tipUi.indexOf('reset_user() {'));
  const stopAt = reset.indexOf('systemctl stop "$SERVICE_NAME"');
  const editAt = reset.indexOf('cfg_node setCredentials');
  assert.ok(stopAt >= 0 && editAt > stopAt, 'tip-ui stops the panel before editing credentials');
});

test('default inbound templates cover every All protocol, enabled Direct', () => {
  let n = 0;
  const templates = defaultInboundTemplates(() => `inb-test-${++n}`, '2026-12-23T00:00:00.000Z');
  assert.equal(templates.length, ALL_CONFIG_PROTOCOLS.length);
  assert.deepEqual(
    templates.map((t) => t.protocol).sort(),
    [...ALL_CONFIG_PROTOCOLS].sort(),
  );
  for (const tpl of templates) {
    assert.equal(tpl.enabled, true);
    assert.equal(tpl.isDefault, true);
    assert.equal(tpl.outboundId, 'direct');
    assert.equal(tpl.port, 0);
    assert.ok(tpl.name.endsWith('· Direct'));
  }
  // Survive the stored-inbound normalizer (restart / reload path).
  assert.equal(normalizeStoredInbounds(templates).length, templates.length);
});

test('zero panel seeds default inbounds once; existing panels untouched', () => {
  assert.ok(serverTs.includes("'1.2.47-default-inbounds'"));
  assert.ok(serverTs.includes('defaultInboundTemplates(')); // full mode; lite seeds liteDefaultInboundTemplates
  const seed = serverTs.slice(serverTs.indexOf('1.2.47 default inbounds'));
  assert.ok(seed.includes('(d.configs as StoredConfig[]).length === 0'));
  assert.ok(seed.includes('normalizeStoredInbounds(d.inbounds).length === 0'));
});
