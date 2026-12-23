// 1.2.43: active users = distinct profiles (not configs) + lighter panel.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { PANEL_VERSION, buildApiStats } from '../server/core.ts';

function cfg(id: string, groupId: string, extra: Record<string, unknown> = {}) {
  return {
    id, groupId, remark: groupId, protocol: 'vless', port: 20000,
    status: 'active', expireAt: null, trafficUsedBytes: 0,
    lastTrafficAt: null, ...extra,
  } as never;
}

test('version 1.2.43', () => assert.equal(PANEL_VERSION, '1.2.56'));

test('180 configs of 5 profiles count as 5 users, not 180', () => {
  const configs: never[] = [];
  for (let p = 0; p < 5; p++) {
    for (let i = 0; i < 36; i++) {
      configs.push(cfg(`c-${p}-${i}`, `user${p}`, {
        lastTrafficAt: p < 2 ? new Date().toISOString() : null,
      }));
    }
  }
  const stats = buildApiStats(configs);
  assert.equal(stats.totalConfigs, 180);
  assert.equal(stats.activeConfigs, 180);
  assert.equal(stats.totalUsers, 5);
  assert.equal(stats.activeUsers, 5);
  assert.equal(stats.onlineUsers, 2);
  assert.equal(stats.onlineCount, 2);
});

test('disabled/expired profile is not an active user', () => {
  const stats = buildApiStats([
    cfg('a1', 'ali'), cfg('a2', 'ali'),
    cfg('b1', 'reza', { status: 'disabled' }),
    cfg('c1', 'sara', { expireAt: '2020-01-01T00:00:00.000Z' }),
  ]);
  assert.equal(stats.totalUsers, 3);
  assert.equal(stats.activeUsers, 1);
});

test('light panel: global cores, slow polls, deferred counter save', () => {
  const server = fs.readFileSync(new URL('../server.ts', import.meta.url), 'utf8');
  assert.match(server, /CORE_SHARD_SIZE = 128/);
  assert.match(server, /const profileKey = 'all'/);
  assert.match(server, /saveDataSoon\(\)/);
  assert.match(server, /\}, 60000\);/); // traffic sync 60s
  assert.match(server, /\}, 45000\);/); // watchdog 45s
  const app = fs.readFileSync(new URL('../src/App.tsx', import.meta.url), 'utf8');
  assert.match(app, /activeUsersCount/);
  assert.doesNotMatch(app, /status\?\.activeConfigsCount \?\? configs\.filter/);
  const install = fs.readFileSync(new URL('../install.sh', import.meta.url), 'utf8');
  assert.match(install, /--max-old-space-size=128/);
  assert.doesNotMatch(install, /^\s*(npm ci|npm install|npm run build)\b/m);
});
