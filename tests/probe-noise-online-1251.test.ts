// 1.2.55: Armin's 1.2.50 Germany diagnostic (2026-12-23T01:29:54Z)
// still showed internal SSH probe noise as "آخرین خطا"
// (kex_exchange_identification reset for every SSH config, no peer
// address in the line) and online users inflated to 5 because probe
// bytes (328–1150B) were counted on all 180 configs.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {
  PANEL_VERSION, isProbeNoiseLog, diagnosticErrorEntries, type LogEntry,
  isRealTrafficDelta, PROBE_TRAFFIC_MAX_DELTA_BYTES,
  markTrafficUse, isRecentlyOnline, buildApiStats,
  parseNftCounterRuleLine, nftCounterRuleArgs,
} from '../server/core.ts';

const read = (f: string) => fs.readFileSync(new URL(`../${f}`, import.meta.url), 'utf8');

test('version 1.2.55 everywhere', () => {
  assert.equal(PANEL_VERSION, '1.2.55');
  assert.equal(JSON.parse(read('package.json')).version, '1.2.55');
  assert.ok(read('public/sw.js').includes('tipui-shell-1.2.55'));
  assert.ok(read('index.html').includes('sw.js?v=1.2.55'));
});

test('exact kex probe form from Armin log is noise, real external errors stay', () => {
  // Exact lines from the 1.2.50 diagnostic (source label was the SSH
  // config, message itself has no 127.0.0.1).
  assert.equal(isProbeNoiseLog('kex_exchange_identification: read: Connection reset by peer'), true);
  assert.equal(isProbeNoiseLog('banner exchange: Connection to 127.0.0.1 port 20500: Connection reset by peer'), true);
  assert.equal(isProbeNoiseLog('Connection closed by 127.0.0.1 port 20500 [preauth]'), true);
  assert.equal(isProbeNoiseLog('TLS handshake: EOF from 127.0.0.1:51000'), true);
  // Real external errors must still show.
  assert.equal(isProbeNoiseLog(
    'inbound/trojan[in-cfg-x]: process connection from 195.96.*.*:53249: TLS handshake: tls: first record does not look like a TLS handshake'), false);
  assert.equal(isProbeNoiseLog(
    'inbound/shadowtls[in-cfg-y]: process connection from 5.122.*.*:1234: chacha20poly1305: message authentication failed'), false);
  assert.equal(isProbeNoiseLog('Failed password for tip-abc from 185.10.1.2 port 40000 ssh2'), false);
  assert.equal(isProbeNoiseLog('Invalid user admin from 185.10.1.2 port 40000'), false);
  assert.equal(isProbeNoiseLog('failed to listen on 127.0.0.1:443: bind: address already in use'), false);

  const mk = (id: number, level: LogEntry['level'], sourceLabel: string, message: string): LogEntry =>
    ({ id, t: '2026-12-23T01:29:54.367Z', level, source: 'cfg', sourceLabel, message });
  const entries = [
    mk(1, 'error', 'core sing-box', 'inbound/trojan[in-cfg-x]: process connection from 195.96.*.*:53249: TLS handshake: tls: first record does not look like a TLS handshake'),
    mk(2, 'error', 'mamy.router :37000', 'kex_exchange_identification: read: Connection reset by peer'),
    mk(3, 'error', 'pc2 :27000', 'kex_exchange_identification: read: Connection reset by peer'),
    mk(4, 'error', 'khodam.mobile :20500', 'kex_exchange_identification: read: Connection reset by peer'),
    mk(5, 'error', 'khodam.pc :21700', 'kex_exchange_identification: read: Connection reset by peer'),
  ];
  const kept = diagnosticErrorEntries(entries, 20);
  assert.deepEqual(kept.map((e) => e.id), [1]);
  // Last error is therefore the real external one, never probe noise.
  assert.ok(kept[kept.length - 1].message.includes('195.96'));
});

function cfg(id: string, groupId: string, extra: Record<string, unknown> = {}) {
  return {
    id, groupId, remark: groupId, protocol: 'vless', port: 20000,
    status: 'active', expireAt: null, trafficUsedBytes: 0,
    trafficLimitGB: 0, expireDays: 0, expireOnFirstUse: false,
    firstUsedAt: null, lastTrafficAt: null, ...extra,
  } as never;
}

// Mirror of the syncTrafficCounters decision: only real deltas mark use.
function applyDelta(c: never, delta: number, now: Date) {
  if (isRealTrafficDelta(delta)) markTrafficUse(c, delta, now);
}

test('probe-only traffic => online 0; real traffic => online counts', () => {
  const now = new Date('2026-12-23T01:30:00.000Z');
  // Probe-sized deltas seen on Armin's server.
  for (const d of [276, 328, 343, 380, 1110, 1150]) {
    assert.equal(isRealTrafficDelta(d), false, `${d}B is probe noise`);
  }
  assert.equal(isRealTrafficDelta(PROBE_TRAFFIC_MAX_DELTA_BYTES), false);
  assert.equal(isRealTrafficDelta(PROBE_TRAFFIC_MAX_DELTA_BYTES + 1), true);
  assert.equal(isRealTrafficDelta(5_000_000), true);

  const configs: never[] = [];
  for (let p = 0; p < 5; p++) {
    for (let i = 0; i < 36; i++) configs.push(cfg(`c-${p}-${i}`, `user${p}`));
  }
  // One diagnostic probe round touches every config.
  for (const c of configs) applyDelta(c, 380, now);
  let stats = buildApiStats(configs, now);
  assert.equal(stats.onlineUsers, 0);
  assert.equal(stats.onlineCount, 0);
  assert.equal(isRecentlyOnline(configs[0] as never, now), false);

  // Real traffic on one profile marks exactly that user online.
  applyDelta(configs[0], 2_000_000, now);
  stats = buildApiStats(configs, now);
  assert.equal(stats.onlineUsers, 1);
  assert.equal(isRecentlyOnline(configs[0] as never, now), true);
});

test('sync path gates usage/history/online on real delta', () => {
  const server = read('server.ts');
  assert.match(server, /if \(isRealTrafficDelta\(delta\)\) \{/);
  assert.doesNotMatch(server, /const delta = counterDelta\(current, primary\.lastCounterBytes\);\s*\n\s*if \(delta > 0\)/);
});

test('nft counter rules exclude loopback; old rules parse for repair', () => {
  const oldIn = 'tcp dport 20500 counter name "ssh_in_20500" # handle 123';
  const rule = parseNftCounterRuleLine(oldIn, 'input');
  assert.deepEqual(rule, {
    handle: 123, chain: 'input', l4: 'tcp', port: 20500,
    counter: 'ssh_in_20500', excludesLoopback: false,
  });
  const newIn = 'iifname != "lo" tcp dport 20500 counter name "ssh_in_20500" # handle 124';
  assert.equal(parseNftCounterRuleLine(newIn, 'input')?.excludesLoopback, true);
  const oldOut = 'udp sport 37100 counter name "hy2_out_37100" # handle 9';
  assert.equal(parseNftCounterRuleLine(oldOut, 'output')?.counter, 'hy2_out_37100');
  // Foreign / hop rules are never touched.
  assert.equal(parseNftCounterRuleLine(
    'udp dport 37100-37199 redirect to :37100 comment "hy2hop_37100" # handle 3', 'input'), null);
  assert.equal(parseNftCounterRuleLine(oldIn, 'output'), null);

  assert.deepEqual(nftCounterRuleArgs('input', 'tcp', 20500, 'ssh_in_20500'), [
    'add', 'rule', 'inet', 'anytls_panel', 'input',
    'iifname', '!=', 'lo', 'tcp', 'dport', '20500', 'counter', 'name', 'ssh_in_20500',
  ]);
  assert.deepEqual(nftCounterRuleArgs('output', 'udp', 37100, 'hy2_out_37100').slice(5, 8),
    ['oifname', '!=', 'lo']);

  const server = read('server.ts');
  assert.match(server, /repairNftCounterRulesExcludeLoopback/);
  assert.match(server, /nftCounterRuleArgs\('input'/);
});
