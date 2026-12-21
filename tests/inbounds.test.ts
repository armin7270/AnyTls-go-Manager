// 1.2.35: Sanaei-style Inbounds section. Template inbounds are
// created/edited in their own section; a user's membership is their
// existing config stamped inboundTemplateId. Migration groups the
// historical per-user twins by protocol+egress+SNI without touching
// ports, credentials, subscription tokens or counters. User create
// and edit carry a dropdown multi-select (select all / deselect all);
// sales users get the default inbound set.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import {
  PANEL_VERSION,
  buildInboundTemplatesFromConfigs,
  inboundTemplateMembers,
  inboundTransportOf,
  normalizeStoredInbounds,
  type StoredConfig,
} from '../server/core';

const serverTs = fs.readFileSync(path.join(process.cwd(), 'server.ts'), 'utf8');
const appTsx = fs.readFileSync(path.join(process.cwd(), 'src/App.tsx'), 'utf8');
const apiTs = fs.readFileSync(path.join(process.cwd(), 'src/lib/api.ts'), 'utf8');
const i18nTs = fs.readFileSync(path.join(process.cwd(), 'src/lib/i18n.ts'), 'utf8');

function cfg(partial: Partial<StoredConfig>): StoredConfig {
  return {
    id: 'cfg-x', remark: 'user', protocol: 'trojan', port: 21000,
    password: 'secret', sni: '', trafficLimitGB: 50, trafficUsedBytes: 123,
    expireDays: 30, expireAt: null, createdAt: '2026-12-01T00:00:00.000Z',
    status: 'active', insecure: true, notes: '', tags: [],
    subToken: 'token-1234567890abcdef', outboundId: 'direct',
    ...partial,
  } as StoredConfig;
}

test('version is 1.2.37', () => {
  assert.equal(PANEL_VERSION, '1.2.37');
});

test('migration groups twins into templates, preserving port/cred/token/counters', () => {
  const configs = [
    cfg({ id: 'cfg-1', remark: 'mobile', protocol: 'trojan', port: 21000, password: 'p1', subToken: 'tok-mobile-123456', trafficUsedBytes: 100 }),
    cfg({ id: 'cfg-2', remark: 'pc', protocol: 'trojan', port: 21100, password: 'p2', subToken: 'tok-pc-1234567890', trafficUsedBytes: 200 }),
    cfg({ id: 'cfg-3', remark: 'mobile', protocol: 'trojan', port: 21200, password: 'p3', outboundId: 'loc-jp', locationTwin: true }),
    cfg({ id: 'cfg-4', remark: 'mobile', protocol: 'vless', port: 21300, sni: 'www.microsoft.com' }),
    cfg({ id: 'cfg-5', remark: 'pc', protocol: 'vless', port: 21400, sni: 'www.microsoft.com' }),
    cfg({ id: 'cfg-6', remark: 'pc', protocol: 'vless', port: 21500, sni: 'www.apple.com' }),
  ];
  let n = 0;
  const templates = buildInboundTemplatesFromConfigs(
    configs, (id) => (id === 'loc-jp' ? 'Psiphon JP' : id), () => `inb-${++n}`,
  );
  // Trojan direct, Trojan JP, VLESS microsoft, VLESS apple = 4.
  assert.equal(templates.length, 4);
  assert.ok(templates.every((t) => t.legacy && t.port === 0 && t.enabled));
  const trojanDirect = templates.find((t) => t.protocol === 'trojan' && t.outboundId === 'direct')!;
  assert.equal(inboundTemplateMembers(configs, trojanDirect.id).length, 2);
  assert.equal(trojanDirect.isDefault, true);
  const trojanJp = templates.find((t) => t.outboundId === 'loc-jp')!;
  assert.match(trojanJp.name, /Psiphon JP/);
  assert.equal(trojanJp.isDefault, false);
  // Nothing about the live configs changed except the stamp.
  assert.deepEqual(configs.map((c) => c.port), [21000, 21100, 21200, 21300, 21400, 21500]);
  assert.deepEqual(configs.map((c) => c.password), ['p1', 'p2', 'p3', 'secret', 'secret', 'secret']);
  assert.equal(configs[0].subToken, 'tok-mobile-123456');
  assert.equal(configs[0].trafficUsedBytes, 100);
  assert.ok(configs.every((c) => c.inboundTemplateId));
  // Idempotent: a second pass creates no new templates.
  const again = buildInboundTemplatesFromConfigs(configs, (id) => id, () => `inb-x${++n}`, templates);
  assert.equal(again.length, 4);
});

test('normalizeStoredInbounds drops junk and dedupes', () => {
  const out = normalizeStoredInbounds([
    { id: 'inb-1', name: 'A', protocol: 'vless', port: 443 },
    { id: 'inb-1', name: 'dup', protocol: 'trojan' },
    { id: 'bad id!', name: 'x' },
    { name: 'no id' },
    'junk',
  ]);
  assert.equal(out.length, 1);
  assert.equal(out[0].protocol, 'vless');
  assert.equal(inboundTransportOf('vless'), 'TCP + REALITY');
  assert.equal(inboundTransportOf('hysteria2'), 'QUIC / UDP');
});

test('inbound CRUD routes with auth, delete guard, clone, toggle, reset', () => {
  assert.match(serverTs, /api\.get\('\/inbounds', requireAuth/);
  assert.match(serverTs, /api\.post\('\/inbounds', requireAuth/);
  assert.match(serverTs, /api\.patch\('\/inbounds\/:id', requireAuth, editInboundHandler\)/);
  assert.match(serverTs, /api\.delete\('\/inbounds\/:id', requireAuth/);
  assert.match(serverTs, /inbound-has-clients/);
  assert.match(serverTs, /api\.post\('\/inbounds\/:id\/clone', requireAuth/);
  assert.match(serverTs, /api\.post\('\/inbounds\/:id\/toggle', requireAuth/);
  assert.match(serverTs, /api\.post\('\/inbounds\/:id\/reset-traffic', requireAuth/);
  assert.match(serverTs, /api\.post\('\/configs\/:id\/reset-traffic', requireAuth/);
  assert.match(serverTs, /1\.2\.35-inbounds/);
  // Disabled inbound stops cores and leaves subscriptions.
  assert.match(serverTs, /inboundTemplateEnabled\(m\)/);
});

test('user create/edit inbound selection + sales default set', () => {
  assert.match(serverTs, /createUserFromInbounds/);
  assert.match(serverTs, /inboundIds must select at least one inbound/);
  assert.match(serverTs, /wantedInbounds/);
  assert.match(serverTs, /salesInboundIds/);
  assert.match(serverTs, /body\.ipLimit/);
});

test('UI: inbounds section, dropdown multi-select, select all/deselect all, fa/en', () => {
  assert.match(appTsx, /function InboundsSection/);
  assert.match(appTsx, /function InboundMultiSelect/);
  assert.match(appTsx, /function InboundFormModal/);
  assert.match(appTsx, /navSection === 'inbounds'/);
  assert.match(appTsx, /t\('selectAll'\)/);
  assert.match(appTsx, /t\('deselectAll'\)/);
  assert.match(apiTs, /getInbounds\(\)/);
  assert.match(apiTs, /deleteInbound\(id: string, detach/);
  assert.match(i18nTs, /navInbounds: 'اینباندها'/);
  assert.match(i18nTs, /navInbounds: 'Inbounds'/);
  assert.match(i18nTs, /deselectAll: 'لغو همه'/);
});
