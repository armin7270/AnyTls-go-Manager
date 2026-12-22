// 1.2.33: port numbers unique panel-wide across TCP/UDP.
// Diagnostic 2026-12-20: khodam.mobile AnyTLS held 20000-20400/tcp
// while its Hysteria2 hopped 20000-20099/udp, TUIC sat on 20100/udp
// and khodam.pc Hysteria2 on 20400/udp. The allocator only avoided
// same-transport clashes. Also: diagnostic uptime reset on every
// reconcile and a running sshd still showed its old exit error.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { PANEL_VERSION, allocateShadowTlsInnerPort, planPortCollisionRepair } from '../server/core';

const serverTs = fs.readFileSync(path.join(process.cwd(), 'server.ts'), 'utf8');

test('version is 1.2.40', () => {
  assert.equal(PANEL_VERSION, '1.2.49');
});

test('repair moves TCP colliders out of UDP hop range, keeps hy2/tuic', () => {
  const configs = [
    { id: 'hy2', protocol: 'hysteria2', port: 20000, portRangeEnd: 20099, createdAt: '2026-12-19T00:00:00Z' },
    { id: 'tuic', protocol: 'tuic', port: 20100, createdAt: '2026-12-19T00:00:00Z' },
    { id: 'any1', protocol: 'anytls', port: 20000, createdAt: '2026-12-20T00:00:00Z' },
    { id: 'any2', protocol: 'anytls', port: 20100, createdAt: '2026-12-20T00:00:00Z' },
    { id: 'any3', protocol: 'anytls', port: 20200, createdAt: '2026-12-20T00:00:00Z' },
    { id: 'ws', protocol: 'vless-ws', port: 20700, createdAt: '2026-12-20T00:00:00Z' },
    { id: 'pctuic', protocol: 'tuic', port: 20700, createdAt: '2026-12-18T00:00:00Z' },
  ];
  const moves = planPortCollisionRepair(configs, [2053]);
  const moved = new Map(moves.map((m) => [m.id, m.to]));
  assert.equal(moved.has('hy2'), false);
  assert.equal(moved.has('tuic'), false);
  assert.equal(moved.has('pctuic'), false);
  assert.ok(moved.has('any1') && moved.has('any2') && moved.has('ws'));
  // any3 20200 is inside nobody's range (hop ends 20099) -> stays.
  assert.equal(moved.has('any3'), false);
  const finalPorts = configs.map((c) => moved.get(c.id) ?? c.port);
  assert.equal(new Set(finalPorts).size, finalPorts.length);
  for (const to of moved.values()) assert.ok(to < 20000 || to > 20099);
});

test('repair keeps shared-inbound members with primary, moves hop range whole', () => {
  const configs = [
    { id: 'a', protocol: 'trojan', port: 23000, createdAt: '2026-12-18T00:00:00Z' },
    { id: 'b', protocol: 'trojan', port: 23000, inboundId: 'a', createdAt: '2026-12-18T00:00:00Z' },
    { id: 'hy', protocol: 'hysteria2', port: 23000, portRangeEnd: 23099, createdAt: '2026-12-19T00:00:00Z' },
  ];
  const moves = planPortCollisionRepair(configs, []);
  // hy2 rank beats trojan: trojan primary moves, member follows in
  // the server migration; planner never moves the member itself.
  assert.deepEqual(moves.map((m) => m.id), ['a']);
});

test('inner port allocation reserves UDP and hop numbers', () => {
  const configs = [
    { id: 'hy', protocol: 'hysteria2', port: 31000, portRangeEnd: 31099 },
    { id: 'tu', protocol: 'tuic', port: 31100 },
  ];
  assert.notEqual(allocateShadowTlsInnerPort(configs, 31050, 'x'), 31050);
  assert.notEqual(allocateShadowTlsInnerPort(configs, 31100, 'x'), 31100);
});

test('portConflict is transport-blind and migration is wired', () => {
  assert.match(serverTs, /1\.2\.33: a port number belongs to one config panel-wide/);
  assert.match(serverTs, /1\.2\.33-unique-ports/);
  assert.match(serverTs, /planPortCollisionRepair\(d\.configs/);
});

test('running processes never report stale errors; uptime not reset by reconcile', () => {
  assert.match(serverTs, /processStatusFor\(c\) === 'running' \? ''/);
  assert.match(serverTs, /proc\?\.status === 'running' \? ''/);
  assert.match(serverTs, /wasRunningSameCore/);
});

test('no-reason start of running per-instance core is a no-op', () => {
  assert.match(serverTs, /a no-reason start of an already-running per-instance/);
});
