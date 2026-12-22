// TipUI 1.2.36 Sanaei superset backend: new protocols, transports,
// fallback, balancers, presets, geo browser, sub template, panel bot,
// IP/HWID enforcement, auto-renew, search, nodes, PostgreSQL honesty.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import {
  PANEL_VERSION,
  normalizeProtocol,
  isXrayProtocol,
  isSingBoxProtocol,
  isXrayConfig,
  validateConfigInput,
  buildXrayServerConfig,
  buildSingBoxServerConfig,
  buildXrayOutboundParts,
  buildSingBoxOutboundParts,
  generateDirectLink,
  generateSingBoxFullMulti,
  normalizeOutboundSettings,
  validateOutboundSettingsInput,
  normalizeSanaeiSettings,
  sanaeiSettingsView,
  stripBackupSecrets,
  validateBackup,
  NEW_PROTOCOL_CAPABILITIES,
  OUTBOUND_PRESETS,
  searchGeoCategories,
  renderSubTemplate,
  applyAutoRenewIfDue,
  ipEnforcementDecision,
  matchesSearch,
  normalizeFallbacks,
  type LinkParams,
} from '../server/core';

const serverTs = fs.readFileSync(path.join(process.cwd(), 'server.ts'), 'utf8');
const secret32 = '0123456789abcdef0123456789abcdef';

function params(partial: Partial<LinkParams>): LinkParams {
  return {
    host: 'example.com', port: 21000, password: 'password123',
    remark: 'user', protocol: 'anytls', sni: 'cloudflare.com', ...partial,
  } as LinkParams;
}

test('version is 1.2.40', () => {
  assert.equal(PANEL_VERSION, '1.2.47');
});

test('new protocols normalize and map to honest cores', () => {
  for (const p of ['mtproto', 'http', 'socks', 'dokodemo', 'tun']) {
    assert.equal(normalizeProtocol(p), p);
  }
  assert.equal(isXrayProtocol('mtproto'), true);
  assert.equal(isXrayProtocol('dokodemo'), true);
  assert.equal(isSingBoxProtocol('http'), true);
  assert.equal(isSingBoxProtocol('socks'), true);
  assert.equal(isXrayConfig({ protocol: 'trojan', transport: 'xhttp' }), true);
  assert.equal(isXrayConfig({ protocol: 'trojan' }), false);
  // TUN is honestly not runnable server-side.
  assert.equal(NEW_PROTOCOL_CAPABILITIES.tun.runnable, false);
  assert.equal(NEW_PROTOCOL_CAPABILITIES.dokodemo.perUserAuth, false);
});

test('validateConfigInput accepts new protocols + transport + fallbacks', () => {
  const mt = validateConfigInput({ remark: 'u', protocol: 'mtproto', port: 22001, password: secret32 });
  assert.equal(mt.ok, true);
  const badMt = validateConfigInput({ remark: 'u', protocol: 'mtproto', port: 22001, password: 'short-password' });
  assert.equal(badMt.ok, false);
  const doko = validateConfigInput({ remark: 'u', protocol: 'dokodemo', port: 22002, dokodemoAddress: '127.0.0.1', dokodemoPort: 8443 });
  assert.equal(doko.ok, true);
  if (doko.ok) assert.equal(doko.value.dokodemoPort, 8443);
  const xhttp = validateConfigInput({
    remark: 'u', protocol: 'vless', port: 22003, transport: 'xhttp',
    transportPath: '/tip-x', xhttpMode: 'stream-one',
    fallbacks: [{ destPort: 8443, alpn: 'h2', path: '/fb' }],
    autoRenewDays: 30, hwidLimit: 2,
  });
  assert.equal(xhttp.ok, true);
  if (xhttp.ok) {
    assert.equal(xhttp.value.transport, 'xhttp');
    assert.equal(xhttp.value.fallbacks[0].destPort, 8443);
    assert.equal(xhttp.value.autoRenewDays, 30);
  }
  const badTransport = validateConfigInput({ remark: 'u', protocol: 'anytls', port: 22004, sni: 'a.com', transport: 'mkcp' });
  assert.equal(badTransport.ok, false);
});

test('xray builders: mtproto, dokodemo, transports, fallbacks', () => {
  const mt = buildXrayServerConfig({
    protocol: 'mtproto', port: 22001, uuid: secret32,
    users: [{ name: 'u-1', password: secret32 }],
  }) as any;
  assert.equal(mt.inbounds[0].protocol, 'mtproto');
  assert.equal(mt.inbounds[0].settings.users[0].secret, secret32);

  const doko = buildXrayServerConfig({
    protocol: 'dokodemo', port: 22002, uuid: 'x',
    dokodemoAddress: '127.0.0.1', dokodemoPort: 8443, dokodemoNetwork: 'tcp',
  }) as any;
  assert.equal(doko.inbounds[0].protocol, 'dokodemo-door');
  assert.equal(doko.inbounds[0].settings.port, 8443);

  for (const [transport, network, key] of [
    ['mkcp', 'mkcp', 'kcpSettings'],
    ['httpupgrade', 'httpupgrade', 'httpupgradeSettings'],
    ['xhttp', 'xhttp', 'xhttpSettings'],
  ] as const) {
    const cfg = buildXrayServerConfig({
      protocol: 'vless', port: 22003, uuid: '11111111-1111-4111-8111-111111111111',
      transport, transportPath: '/tip-x', mkcpSeed: 'seed123', xhttpMode: 'auto',
      fallbacks: [{ destPort: 8443, alpn: 'h2' }],
    }) as any;
    assert.equal(cfg.inbounds[0].streamSettings.network, network);
    assert.ok(cfg.inbounds[0].streamSettings[key], key);
    assert.equal(cfg.inbounds[0].settings.fallbacks[0].dest, 8443);
  }
  const trojan = buildXrayServerConfig({
    protocol: 'trojan', port: 22004, uuid: 'password123', transport: 'xhttp',
    transportPath: '/tip-t', users: [{ name: 'u-1', password: 'password123' }],
  }) as any;
  assert.equal(trojan.inbounds[0].protocol, 'trojan');
  assert.equal(trojan.inbounds[0].settings.clients[0].password, 'password123');
});

test('sing-box builders: http/socks mixed users, tun JSON', () => {
  for (const protocol of ['http', 'socks'] as const) {
    const cfg = buildSingBoxServerConfig({
      protocol, port: 22010, password: 'password123',
      users: [{ name: 'u-1', password: 'password123' }],
    }) as any;
    assert.equal(cfg.inbounds[0].type, 'mixed');
    assert.equal(cfg.inbounds[0].users[0].username, 'u-1');
  }
  const tun = buildSingBoxServerConfig({ protocol: 'tun', port: 22011, password: 'x' }) as any;
  assert.equal(tun.inbounds[0].type, 'tun');
  assert.equal(tun.inbounds[0].auto_route, false);
});

test('links for new protocols and transports', () => {
  assert.match(generateDirectLink(params({ protocol: 'mtproto', password: secret32 })), /^tg:\/\/proxy\?/);
  assert.match(generateDirectLink(params({ protocol: 'http', proxyUsername: 'u-1' })), /^http:\/\/u-1:/);
  assert.match(generateDirectLink(params({ protocol: 'socks', proxyUsername: 'u-1' })), /^socks5:\/\/u-1:/);
  assert.match(generateDirectLink(params({ protocol: 'dokodemo', dokodemoPort: 8443 })), /^dokodemo:\/\//);
  const vless = generateDirectLink(params({
    protocol: 'vless', password: '11111111-1111-4111-8111-111111111111',
    transport: 'xhttp', transportPath: '/tip-x', xhttpMode: 'stream-one',
  }));
  assert.match(vless, /type=xhttp/);
  assert.match(vless, /mode=stream-one/);
  const trojan = generateDirectLink(params({ protocol: 'trojan', transport: 'mkcp', mkcpSeed: 'seed123' }));
  assert.match(trojan, /type=mkcp/);
  assert.match(trojan, /seed=seed123/);
});

test('sing-box subscription: http/socks in, mtproto/mkcp filtered when mixed', () => {
  const full = generateSingBoxFullMulti([
    params({ protocol: 'anytls' }),
    params({ protocol: 'socks', port: 22010, proxyUsername: 'u-1' }),
    params({ protocol: 'mtproto', port: 22001, password: secret32 }),
  ]) as any;
  const types = full.outbounds.map((o: any) => o.type);
  assert.ok(types.includes('socks'));
  assert.ok(!JSON.stringify(full).includes(secret32));
});

test('balancers: xray balancers+observatory, sing-box urltest, rule target', () => {
  const settings = normalizeOutboundSettings({
    outbounds: [
      { id: 'direct', name: 'Direct', type: 'direct', enabled: true },
      { id: 'ob-a', name: 'A', type: 'socks', enabled: true, host: 'a.example.com', port: 1080 },
      { id: 'ob-b', name: 'B', type: 'socks', enabled: true, host: 'b.example.com', port: 1080 },
    ],
    defaultOutboundId: 'direct',
    balancers: [{
      id: 'bal-1', name: 'Pool', enabled: true, strategy: 'leastPing',
      outboundIds: ['ob-a', 'ob-b'], fallbackOutboundId: 'direct',
    }],
    rules: [{
      id: 'rule-1', name: 'Pool rule', enabled: true, outboundId: 'direct',
      balancerId: 'bal-1', domains: ['example.org'], ips: [], protocols: [], network: 'any',
    }],
  });
  assert.equal(settings.balancers?.length, 1);
  assert.equal(settings.rules[0].balancerId, 'bal-1');

  const xray = buildXrayOutboundParts(settings) as any;
  assert.equal(xray.routing.balancers[0].tag, 'balancer-bal-1');
  assert.equal(xray.routing.balancers[0].fallbackTag, 'direct');
  assert.ok(xray.observatory.subjectSelector.includes('ob-a'));
  assert.ok(xray.routing.rules.some((r: any) => r.balancerTag === 'balancer-bal-1'));

  const sing = buildSingBoxOutboundParts(settings) as any;
  assert.ok(sing.outbounds.some((o: any) => o.type === 'urltest' && o.tag === 'balancer-bal-1'));
  assert.ok(sing.route.rules.some((r: any) => r.outbound === 'balancer-bal-1'));

  const validated = validateOutboundSettingsInput(
    { ...settings, balancers: settings.balancers }, settings);
  assert.equal(validated.ok, true);
  if (validated.ok) assert.equal(validated.value.balancers?.length, 1);
});

test('presets and geo browser are honest placeholders/curated list', () => {
  assert.deepEqual(OUTBOUND_PRESETS.map((p) => p.provider), ['nordvpn', 'pia']);
  assert.ok(OUTBOUND_PRESETS.every((p) => /Placeholder|verify/i.test(p.note)));
  assert.ok(searchGeoCategories('telegram').some((c) => c.label === 'geosite:telegram'));
  assert.ok(searchGeoCategories('ir', 'geoip').every((c) => c.kind === 'geoip'));
});

test('sub template: whitelist vars, escaped values, scripts stripped', () => {
  const html = renderSubTemplate(
    '<h1>{{remark}}</h1><script>alert(1)</script><p>{{unknown}}</p><a href="javascript:x" onclick="y()">x</a>',
    { remark: '<b>evil</b>' },
  );
  assert.ok(html.includes('&lt;b&gt;evil&lt;/b&gt;'));
  assert.ok(!html.includes('<script'));
  assert.ok(!html.includes('onclick'));
  assert.ok(html.includes('{{unknown}}'));
});

test('bot/node secrets: masked in view, stripped from backup', () => {
  const sanaei = normalizeSanaeiSettings({
    bot: { telegramEnabled: true, telegramToken: '123:secret-token', telegramChatId: '42', discordWebhookUrl: 'https://discord.com/api/webhooks/1/secret' },
    nodes: [{ id: 'node-1', name: 'N1', address: 'https://node.example.com:8443', token: 'node-secret', enabled: true, createdAt: '2026-12-21T00:00:00.000Z' }],
  });
  const view = JSON.stringify(sanaeiSettingsView(sanaei));
  assert.ok(!view.includes('secret-token'));
  assert.ok(!view.includes('node-secret'));
  assert.ok(view.includes('hasTelegramToken'));
  const backup = stripBackupSecrets({ sanaei } as any);
  assert.ok(!JSON.stringify(backup).includes('secret-token'));
  assert.ok(!JSON.stringify(backup).includes('node-secret'));
  // Write-only keep: empty token on update keeps the stored one.
  const kept = normalizeSanaeiSettings({ bot: { telegramEnabled: true } }, sanaei);
  assert.equal(kept.bot.telegramToken, '123:secret-token');
  assert.equal(kept.postgres.enabled, false);
});

test('auto-renew is due-only and idempotent', () => {
  const cfg: any = {
    status: 'expired', expireAt: '2026-12-20T00:00:00.000Z', expireDays: 30,
    trafficUsedBytes: 123, trafficLimitGB: 100, autoRenewDays: 30,
    lastAutoRenewAt: null, trafficHistory: [],
  };
  const now = new Date('2026-12-21T00:00:00.000Z');
  assert.equal(applyAutoRenewIfDue(cfg, now), true);
  assert.equal(cfg.status, 'active');
  assert.equal(cfg.trafficUsedBytes, 0);
  const expireAt = cfg.expireAt;
  assert.equal(applyAutoRenewIfDue(cfg, now), false);
  assert.equal(cfg.expireAt, expireAt);
  const disabled: any = { ...cfg, status: 'disabled', expireAt: '2026-12-20T00:00:00.000Z', lastAutoRenewAt: null };
  assert.equal(applyAutoRenewIfDue(disabled, now), false);
});

test('ip enforcement decision respects opt-in, limits and trusted IPs', () => {
  assert.equal(ipEnforcementDecision({
    enforcementOn: false, recentIpCount: 9, ipLimit: 2, deviceLimit: 0,
  }).shouldBlock, false);
  assert.equal(ipEnforcementDecision({
    enforcementOn: true, recentIpCount: 9, ipLimit: 2, deviceLimit: 0,
  }).shouldBlock, true);
  assert.equal(ipEnforcementDecision({
    enforcementOn: true, recentIpCount: 3, ipLimit: 2, deviceLimit: 0, trustedIpCount: 1,
  }).shouldBlock, false);
  assert.equal(ipEnforcementDecision({
    enforcementOn: true, recentIpCount: 1, ipLimit: 0, deviceLimit: 0, hwidCount: 3, hwidLimit: 2,
  }).shouldBlock, true);
});

test('search matcher and fallback normalization', () => {
  assert.equal(matchesSearch('ali', ['Ali user', 'vless', 21000]), true);
  assert.equal(matchesSearch('210', ['Ali', 21000]), true);
  assert.equal(matchesSearch('', ['x']), true);
  assert.equal(matchesSearch('zzz', ['Ali']), false);
  assert.deepEqual(normalizeFallbacks([{ destPort: 8443 }, { destPort: 0 }, 'x']).length, 1);
});

test('backup round-trip preserves new protocol fields + sanaei, wireguard stays removed', () => {
  const validated = validateBackup({
    admin: { username: 'admin', passwordHash: 'x'.repeat(64), salt: 's', passwordAlgo: 'scrypt' },
    panelPort: 3000, publicHost: '', settings: { firewallAuto: false, trafficAccounting: true },
    sanaei: { ipEnforcement: true },
    configs: [
      {
        id: 'cfg-1', remark: 'mt', protocol: 'mtproto', port: 22001, password: secret32,
        sni: '', trafficLimitGB: 0, expireDays: 30, subToken: 'token-1234567890abcdef',
        autoRenewDays: 30, hwidLimit: 2,
      },
      {
        id: 'cfg-2', remark: 'wg', protocol: 'wireguard', port: 22002, password: 'password123',
        sni: '', trafficLimitGB: 0, expireDays: 30, subToken: 'token-1234567890abcdeg',
      },
    ],
  });
  assert.equal(validated.ok, true);
  if (validated.ok) {
    assert.equal(validated.value.configs.length, 1);
    assert.equal(validated.value.configs[0].protocol, 'mtproto');
    assert.equal(validated.value.configs[0].autoRenewDays, 30);
    assert.equal(validated.value.sanaei?.ipEnforcement, true);
  }
});

test('server wires sanaei routes, search, enforcement and auto-renew', () => {
  for (const needle of [
    "'/sanaei/settings'", "'/sanaei/geo'", "'/outbounds/presets/:id'",
    "'/balancers'", "'/sanaei/bot/test'", "'/nodes/:id/ping'",
    "'/nodes/:id/inbounds'", "'/nodes/:id/copy-inbound'",
    'applyAutoRenewIfDue', 'ipEnforcementDecision', 'matchesSearch',
    '1.2.36-sanaei',
  ]) {
    assert.ok(serverTs.includes(needle), needle);
  }
});
