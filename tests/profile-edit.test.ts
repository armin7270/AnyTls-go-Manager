// 1.2.34: edit users/profiles and configs after creation. The panel
// could only edit one member config at a time; the profile card had
// no edit, so renaming a user or changing expiry/volume/device cap
// meant editing every protocol twin by hand. PATCH
// /configs/:id/profile applies shared fields to every member and
// reconciles protocol/location sets, preserving token/credentials/
// ports/counters. PATCH /configs/:id aliases the existing PUT edit.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { PANEL_VERSION } from '../server/core';

const serverTs = fs.readFileSync(path.join(process.cwd(), 'server.ts'), 'utf8');
const appTsx = fs.readFileSync(path.join(process.cwd(), 'src/App.tsx'), 'utf8');
const apiTs = fs.readFileSync(path.join(process.cwd(), 'src/lib/api.ts'), 'utf8');
const i18nTs = fs.readFileSync(path.join(process.cwd(), 'src/lib/i18n.ts'), 'utf8');

const handler = serverTs.slice(
  serverTs.indexOf('const editProfileHandler'),
  serverTs.indexOf("api.patch('/configs/:id/profile'"),
);

test('version is 1.2.40', () => {
  assert.equal(PANEL_VERSION, '1.2.56');
});

test('profile edit endpoint registered for PATCH and PUT with auth', () => {
  assert.match(serverTs, /api\.patch\('\/configs\/:id\/profile', requireAuth, editProfileHandler\)/);
  assert.match(serverTs, /api\.put\('\/configs\/:id\/profile', requireAuth, editProfileHandler\)/);
  assert.match(serverTs, /api\.patch\('\/configs\/:id', requireAuth, updateConfigHandler\)/);
  assert.match(serverTs, /api\.put\('\/configs\/:id', requireAuth, updateConfigHandler\)/);
});

test('shared fields apply to every member, token/creds/ports untouched', () => {
  assert.match(handler, /for \(const m of groupMembers\(appData\.configs, base\)\)/);
  for (const field of ['remark', 'trafficLimitGB', 'deviceLimit', 'userGroup', 'notes', 'tags', 'externalRef', 'expireAt', 'expireDays']) {
    assert.match(handler, new RegExp(`body\\.${field}`), field);
  }
  // No credential/token/port mutation inside the profile edit.
  assert.doesNotMatch(handler, /randomBytes.*subToken|subToken = crypto/);
  assert.match(handler, /result\.config\.subToken = anchor\.subToken/);
  assert.doesNotMatch(handler, /\.password\s*=/);
  assert.doesNotMatch(handler, /\.port\s*=/);
  assert.doesNotMatch(handler, /trafficUsedBytes\s*=/);
});

test('protocol and location sets reconcile twins in one core batch', () => {
  assert.match(handler, /beginCoreBatch\(\)/);
  assert.match(handler, /await endCoreBatch\(\)/);
  assert.match(handler, /runCleanupBatch\(cleanup\)/);
  assert.match(handler, /createLocationTwins\(member, wantedLocations\)/);
  assert.match(handler, /m\.locationTwin && !wantedLocations!/);
  assert.match(handler, /deleteConfig\(m, \{ skipTrafficSync: true, cleanup \}\)/);
  assert.match(handler, /freePortForProtocol\(protocol\)/);
  assert.match(handler, /addAudit\(appData, 'config\.edit-profile'/);
});

test('validation and externalRef clash guard', () => {
  assert.match(handler, /externalRef already belongs to another user/);
  assert.match(handler, /protocols must be a non-empty array/);
  assert.match(handler, /resolveLocationRotationIds/);
});

test('UI: edit user button, modal, api client, fa/en strings', () => {
  assert.match(appTsx, /onEditProfile/);
  assert.match(appTsx, /function ProfileEditModal/);
  assert.match(appTsx, /kind: 'editProfile'/);
  assert.match(apiTs, /editProfile\(id: string/);
  assert.match(apiTs, /method: 'PATCH'/);
  assert.match(i18nTs, /editProfileTitle: 'ویرایش کاربر \/ پروفایل'/);
  assert.match(i18nTs, /editProfileTitle: 'Edit user \/ profile'/);
});
