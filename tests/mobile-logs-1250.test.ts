// 1.2.50: live logs + diagnostic-for-Ana reachable on phone.
// Phone had no path to logs: bottom nav had 5 items (no logs) and the
// drawer toggle is hidden <=640px, so the sidebar logs entry was
// unreachable. Copy/save must also work on plain HTTP.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { PANEL_VERSION, isProbeNoiseLog, diagnosticErrorEntries, type LogEntry } from '../server/core.ts';
import { copyTextToClipboard } from '../src/lib/clipboard.ts';

const read = (f: string) => fs.readFileSync(new URL(`../${f}`, import.meta.url), 'utf8');

test('version 1.2.50 everywhere', () => {
  assert.equal(PANEL_VERSION, '1.2.59');
  assert.equal(JSON.parse(read('package.json')).version, '1.2.59');
  assert.ok(read('public/sw.js').includes('tipui-shell-1.2.59'));
  assert.ok(read('index.html').includes('sw.js?v=1.2.59'));
});

test('phone bottom nav includes logs; settings hub links logs + diagnostic', () => {
  const app = read('src/App.tsx');
  const bottom = app.slice(app.indexOf('className="bottom-nav"'));
  assert.ok(bottom.includes("['logs', t('navLogsShort')"), 'bottom nav has logs item');
  assert.ok(app.includes("goSection('logs')}><ScrollText"), 'settings hub logs entry');
  assert.ok(app.includes("goSection('logs')}><ShieldCheck"), 'settings hub diagnostic entry');
  const i18n = read('src/lib/i18n.ts');
  assert.ok(i18n.includes("navLogsShort: 'لاگ‌ها'"));
  assert.ok(i18n.includes("navLogsShort: 'Logs'"));
});

test('diagnostic save uses blob download helper (append + delayed revoke)', () => {
  const app = read('src/App.tsx');
  assert.ok(app.includes("downloadTextFile(res.report, `tipui-diagnostic-for-ana-${stamp}.txt`)"));
  assert.ok(app.includes("downloadTextFile(logText, `anytls-logs-${stamp}.log`)"));
});

function fakeDoc(execResult: boolean) {
  const state: any = { value: '', selected: false, removed: false, appended: false };
  const ta: any = {
    style: {}, setAttribute() {}, focus() {},
    select() { state.selected = true; },
    setSelectionRange() {}, remove() { state.removed = true; },
  };
  Object.defineProperty(ta, 'value', { get: () => state.value, set: (v) => { state.value = v; } });
  const doc: any = {
    createElement: () => ta,
    body: { appendChild: () => { state.appended = true; } },
    execCommand: (cmd: string) => cmd === 'copy' && execResult,
  };
  return { doc, state };
}

test('copy falls back to textarea when navigator.clipboard is absent (HTTP)', async () => {
  const { doc, state } = fakeDoc(true);
  await copyTextToClipboard('گزارش لاگ', { clipboardWriteText: null, doc });
  assert.equal(state.value, 'گزارش لاگ');
  assert.equal(state.appended && state.selected && state.removed, true);
});

test('copy falls back when clipboard API rejects, and honours execCommand=false', async () => {
  const { doc, state } = fakeDoc(true);
  await copyTextToClipboard('x', { clipboardWriteText: async () => { throw new Error('denied'); }, doc });
  assert.equal(state.value, 'x');
  const bad = fakeDoc(false);
  await assert.rejects(copyTextToClipboard('x', { clipboardWriteText: null, doc: bad.doc }));
});

test('probe noise (127.0.0.1 TLS EOF / SSH reset) is not a diagnostic error', () => {
  assert.equal(isProbeNoiseLog('TLS handshake error from 127.0.0.1:54321: EOF'), true);
  assert.equal(isProbeNoiseLog('Connection reset by 127.0.0.1 port 22 [preauth]'), true);
  assert.equal(isProbeNoiseLog('read tcp 127.0.0.1:443->127.0.0.1:51000: read: connection reset by peer'), true);
  // Real failures mentioning loopback stay visible.
  assert.equal(isProbeNoiseLog('failed to listen on 127.0.0.1:443: bind: address already in use'), false);
  assert.equal(isProbeNoiseLog('TLS handshake error from 185.10.*.*: EOF'), false);
  const mk = (id: number, level: LogEntry['level'], message: string): LogEntry =>
    ({ id, t: '2026-12-23T00:00:00.000Z', level, source: 'panel', sourceLabel: 'Panel', message });
  const entries = [mk(1, 'error', 'real failure: core exited'), mk(2, 'warn', 'TLS EOF from 127.0.0.1')];
  assert.deepEqual(diagnosticErrorEntries(entries, 20).map((e) => e.id), [1]);
  assert.equal(diagnosticErrorEntries(entries, 1)[0].message, 'real failure: core exited');
});
