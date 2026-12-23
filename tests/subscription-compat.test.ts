import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { PANEL_VERSION } from '../server/core';

const serverTs = fs.readFileSync(path.join(process.cwd(), 'server.ts'), 'utf8');

test('version is 1.2.40', () => {
  assert.equal(PANEL_VERSION, '1.2.54');
});

test('subscription handler is registered on root app and admin router', () => {
  // Root routes (panel-issued links).
  assert.match(serverTs, /app\.get\('\/api\/sub\/:token\/:format', handleSubscription\)/);
  assert.match(serverTs, /app\.get\('\/api\/sub\/:token', handleSubscription\)/);
  // 1.2.31: hidden-path links land on the admin router after the
  // secret-path dispatcher strips the prefix; same handler there.
  assert.match(serverTs, /api\.get\('\/sub\/:token\/:format', handleSubscription\)/);
  assert.match(serverTs, /api\.get\('\/sub\/:token', handleSubscription\)/);
});

test('subscription handler keeps token auth, rate limit and uniform 404', () => {
  assert.match(serverTs, /crypto\.timingSafeEqual/);
  assert.match(serverTs, /SUB_RATE_LIMIT/);
  assert.match(serverTs, /Uniform 404/);
});
