import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {
  isRailwayLite, railwayLitePort, railwayProxyAddress, isLiteAllowedProtocol,
  liteDefaultInboundTemplates, applyLiteLinkAddress, generateVlessRealityLink, liteAutoUsersToCreate,
} from '../server/core';

test('lite env detection and port', () => {
  assert.equal(isRailwayLite({ TIPUI_LITE: 'railway' }), true);
  assert.equal(isRailwayLite({}), false);
  assert.equal(railwayLitePort({}), 8443);
  assert.equal(railwayLitePort({ TIPUI_LITE_PORT: '9443' }), 9443);
  assert.equal(railwayLitePort({ TIPUI_LITE_PORT: '99999' }), 8443);
});
test('railway proxy address validation', () => {
  assert.deepEqual(
    railwayProxyAddress({ RAILWAY_TCP_PROXY_DOMAIN: 'shuttle.proxy.rlwy.net', RAILWAY_TCP_PROXY_PORT: '15140' }),
    { host: 'shuttle.proxy.rlwy.net', port: 15140 });
  assert.equal(railwayProxyAddress({ RAILWAY_TCP_PROXY_DOMAIN: 'x;rm', RAILWAY_TCP_PROXY_PORT: '1' }), null);
  assert.equal(railwayProxyAddress({}), null);
});
test('lite allows only vless; UDP/sing-box disabled', () => {
  assert.equal(isLiteAllowedProtocol('vless'), true);
  for (const p of ['anytls','shadowtls','ss2022','tuic','hysteria2','amneziawg','ssh','trojan','vmess','vless-ws'])
    assert.equal(isLiteAllowedProtocol(p), false, p);
});
test('lite seeds one shared fixed-port Reality inbound', () => {
  const [tpl] = liteDefaultInboundTemplates(() => 'inb-test', 8443);
  assert.equal(tpl.protocol, 'vless'); assert.equal(tpl.port, 8443);
  assert.equal(tpl.enabled, true); assert.ok(tpl.sni);
});
test('lite subscription link uses proxy domain/port, full mode untouched', () => {
  const env = { TIPUI_LITE: 'railway', RAILWAY_TCP_PROXY_DOMAIN: 'shuttle.proxy.rlwy.net', RAILWAY_TCP_PROXY_PORT: '15140' };
  const params = applyLiteLinkAddress({ host: '127.0.0.1', port: 8443, protocol: 'vless' as const }, env);
  assert.equal(params.host, 'shuttle.proxy.rlwy.net'); assert.equal(params.port, 15140);
  const full = applyLiteLinkAddress({ host: 'a.example', port: 8443, protocol: 'vless' as const }, {});
  assert.equal(full.host, 'a.example');
  const link = generateVlessRealityLink({
    host: params.host, port: params.port, protocol: 'vless',
    password: '11111111-2222-3333-4444-555555555555', remark: 'armin',
    sni: 'www.microsoft.com', realityPublicKey: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
    realityShortId: 'abcd',
  } as any);
  assert.match(link, /^vless:\/\/[^@]+@shuttle\.proxy\.rlwy\.net:15140\?/);
  assert.match(link, /security=reality/);
});
test('Dockerfile/railway.json: Xray-only, SHA pinned, /data, healthcheck', () => {
  const docker = fs.readFileSync(new URL('../Dockerfile', import.meta.url), 'utf8');
  assert.match(docker, /TIPUI_LITE=railway/);
  assert.match(docker, /DATA_DIR=\/data/);
  assert.match(docker, /b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82/);
  assert.doesNotMatch(docker, /sing-box|hysteria|anytls_/i);
  assert.match(docker, /HEALTHCHECK/);
  const railway = JSON.parse(fs.readFileSync(new URL('../railway.json', import.meta.url), 'utf8'));
  assert.equal(railway.build.builder, 'DOCKERFILE');
  assert.equal(railway.deploy.healthcheckPath, '/api/system-info');
});

test('zero-input auto users armin+maman once, marker prevents recreation', () => {
  assert.deepEqual(liteAutoUsersToCreate([], false), ['armin', 'maman']);
  assert.deepEqual(liteAutoUsersToCreate(['armin'], false), ['maman']);
  assert.deepEqual(liteAutoUsersToCreate([], true), []);
});
test('deploy link uses Default not Desc; install page zero-input', () => {
  const html = fs.readFileSync(new URL('../docs/railway-install.html', import.meta.url), 'utf8');
  assert.match(html, /TIPUI_LITEDefault=railway&DATA_DIRDefault=\/data&PANEL_BINDDefault=0\.0\.0\.0/);
  assert.doesNotMatch(html, /Desc=/);
  assert.match(html, /armin/); assert.match(html, /maman/);
});

test('1.2.56 lite UI hides non-VLESS protocols', () => {
  const app = fs.readFileSync(new URL('../src/App.tsx', import.meta.url), 'utf8');
  assert.ok(app.includes("i.lite === 'railway'"));
  assert.ok(app.includes("lite ? (['vless'] as ConfigProtocol[]) : ALL_PROTOCOLS"));
  assert.ok(app.includes("!lite && profile.missingProtocols.length > 0"));
  assert.ok(app.includes("lite ? [] : [['singbox-router'"));
});

test('1.2.56 lite copy has no AnyTLS/sing-box mentions', () => {
  const i18n = fs.readFileSync(new URL('../src/lib/i18n.ts', import.meta.url), 'utf8');
  const liteLines = i18n.split('\n').filter((l) => /Lite:/.test(l));
  assert.ok(liteLines.length >= 20);
  for (const l of liteLines) assert.doesNotMatch(l, /AnyTLS|sing-box|AmneziaWG|WireGuard/i);
  const app = fs.readFileSync(new URL('../src/App.tsx', import.meta.url), 'utf8');
  for (const k of ['copyDirectLinkLite','directAddHintLite','subTimeoutHintLite','subFormatsHintLite','appTipProStepsLite','appNekoBoxStepsLite','antiLeakNoteLite','tipClientStep1Lite','statCoreLite'])
    assert.ok(app.includes(k), k);
});

test('1.2.56 lite settings/create copy clean + cgroup RAM', () => {
  const app = fs.readFileSync(new URL('../src/App.tsx', import.meta.url), 'utf8');
  assert.ok(app.includes("deviceLimitHintLite"));
  assert.ok(app.includes("{!lite && (<>{sectionTitle(<RefreshCw"));
  assert.ok(app.includes("goSection('amneziawg')"));
  assert.ok(app.includes("!lite && !editing && joinOptions.length"));
  assert.ok(app.includes("lite ? <section"));
  const i18n = fs.readFileSync(new URL('../src/lib/i18n.ts', import.meta.url), 'utf8');
  assert.ok(app.includes("{!lite && (<button"));
  for (const l of i18n.split('\n').filter((x) => /Lite:/.test(x))) assert.doesNotMatch(l, /AnyTLS|sing-box|AmneziaWG|WireGuard|Hysteria|TUIC|ShadowTLS/i);
  const server = fs.readFileSync(new URL('../server.ts', import.meta.url), 'utf8');
  assert.ok(server.includes('/sys/fs/cgroup/memory.max'));
});

test('1.2.59 lite AI+Meta domains route via Psiphon US, rest direct', async () => {
  const core = await import('../server/core');
  const s = core.litePsiphonOutboundSettings();
  assert.equal(s.defaultOutboundId, 'direct');
  const psi = s.outbounds.find((o: any) => o.type === 'psiphon');
  assert.ok(psi); assert.equal(psi.country, 'US'); assert.equal(psi.localPort, 19001);
  const domains = s.rules.flatMap((r: any) => r.domains);
  for (const d of ['chatgpt.com','openai.com','claude.ai','anthropic.com','gemini.google.com','meta.ai','meta.com','facebook.com','fbcdn.net','fb.com','messenger.com','instagram.com','cdninstagram.com','whatsapp.net','whatsapp.com','oculus.com','threads.net','googleapis.com','perplexity.ai'])
    assert.ok(domains.includes(d), d);
  const tcp = s.rules.filter((r: any) => r.network === 'tcp');
  const udpBlock = s.rules.filter((r: any) => r.network === 'udp');
  assert.ok(tcp.every((r: any) => r.outboundId === psi.id && !r.block));
  assert.ok(udpBlock.length > 0 && udpBlock.every((r: any) => r.block === true));
  assert.deepEqual(udpBlock.flatMap((r: any) => r.domains), tcp.flatMap((r: any) => r.domains));
  assert.ok(s.rules.indexOf(udpBlock[0]) < s.rules.indexOf(tcp[0]));
  const parts = core.buildXrayOutboundParts(s);
  const socks = parts.outbounds.find((o: any) => o.protocol === 'socks');
  assert.ok(socks); assert.equal((socks.settings as any).servers[0].port, 19001);
  const routing = JSON.stringify(parts.routing);
  assert.match(routing, /domain:chatgpt\.com/);
  const xrules = (parts.routing as any).rules;
  const blockRule = xrules.find((r: any) => r.outboundTag === 'block' && r.network === 'udp');
  assert.ok(blockRule); assert.ok(blockRule.domain.includes('domain:facebook.com'));
  assert.ok(!xrules.some((r: any) => r.network === 'udp' && !r.domain));
  const docker = fs.readFileSync(new URL('../Dockerfile', import.meta.url), 'utf8');
  assert.match(docker, /psiphon-tunnel-core/);
  assert.match(docker, /1bc1bffba94284562e3387e45be184ccfc9edbd753da6f9d058d4c9c167e3cfb/);
});

test('1.2.60 psiphon opt-in only; anti-abuse rules always on', async () => {
  const core = await import('../server/core');
  assert.equal(core.litePsiphonEnabled({}), false);
  assert.equal(core.litePsiphonEnabled({ TIPUI_LITE_PSIPHON: '0' }), false);
  assert.equal(core.litePsiphonEnabled({ TIPUI_LITE_PSIPHON: '1' }), true);
  const off = core.liteOutboundSettings({});
  assert.ok(!off.outbounds.some((o: any) => o.type === 'psiphon'));
  assert.ok(off.rules.every((r: any) => r.block));
  const on = core.liteOutboundSettings({ TIPUI_LITE_PSIPHON: '1' });
  assert.ok(on.outbounds.some((o: any) => o.type === 'psiphon'));
  assert.ok(on.rules[0].id.startsWith('lite-abuse-'));
  // Anti-abuse survives normalization and reaches the Xray config.
  const norm = core.normalizeOutboundSettings(off);
  assert.equal(norm.rules.length, 3);
  const parts = core.buildXrayOutboundParts(off);
  const rules = (parts.routing as any).rules;
  assert.ok(rules.some((r: any) => r.outboundTag === 'block' && r.protocol?.includes('bittorrent')));
  assert.ok(rules.some((r: any) => r.outboundTag === 'block' && String(r.port).includes('25')));
  assert.ok(rules.some((r: any) => r.outboundTag === 'block' && r.ip?.includes('10.0.0.0/8')));
  assert.equal(core.normalizePortSpec('25, 465,6881-6889'), '25,465,6881-6889');
  assert.equal(core.normalizePortSpec('0,99999'), null);
  assert.equal(core.normalizePortSpec('abc'), null);
});

test('1.2.60 WS inbound helpers + TLS link + region', async () => {
  const core = await import('../server/core');
  assert.equal(core.railwayLiteWsPort({}), 10000);
  assert.equal(core.railwayLiteWsPort({ TIPUI_LITE_WS_PORT: '10001' }), 10001);
  assert.equal(core.railwayLiteWsPort({ TIPUI_LITE_WS_PORT: '8443' }), 10000);
  assert.equal(core.isValidLiteWsPath('/tip-0123456789abcdef'), true);
  assert.equal(core.isValidLiteWsPath('/ws'), false);
  assert.equal(core.railwayRegion({ RAILWAY_REPLICA_REGION: 'us-east4-eqdc4a' }), 'us-east4-eqdc4a');
  assert.equal(core.railwayRegion({ RAILWAY_REPLICA_REGION: 'x;rm' }), null);
  assert.equal(core.railwayRegion({}), null);
  const link = core.generateVlessWsLink({
    host: 'tipui.up.railway.app', port: 443, protocol: 'vless-ws',
    password: '11111111-1111-4111-8111-111111111111', remark: 'armin · WS',
    wsPath: '/tip-0123456789abcdef', liteWsTls: true,
  } as any);
  assert.match(link, /security=tls/);
  assert.match(link, /sni=tipui\.up\.railway\.app/);
  assert.match(link, /type=ws/);
  assert.match(link, /path=%2Ftip-0123456789abcdef/);
  const cfg = core.buildXrayServerConfig({
    protocol: 'vless-ws', port: 10000, listen: '127.0.0.1',
    uuid: '11111111-1111-4111-8111-111111111111',
    wsPath: '/tip-0123456789abcdef',
    outboundSettings: core.liteOutboundSettings({}),
  });
  const inbound = (cfg.inbounds as any[])[0];
  assert.equal(inbound.listen, '127.0.0.1');
  assert.equal(inbound.streamSettings.wsSettings.path, '/tip-0123456789abcdef');
});

test('1.2.60 cascading fallback levels drop WS then Psiphon then non-Reality', async () => {
  const core = await import('../server/core');
  const reality = core.buildXrayRealityServerConfig({
    port: 8443, uuid: '11111111-1111-4111-8111-111111111111',
    sni: 'www.microsoft.com', privateKey: 'k', shortId: 'abcd',
    outboundSettings: core.liteOutboundSettings({ TIPUI_LITE_PSIPHON: '1' }),
  }) as any;
  const ws = core.buildXrayServerConfig({
    protocol: 'vless-ws', port: 10000, listen: '127.0.0.1',
    uuid: '11111111-1111-4111-8111-111111111111', wsPath: '/tip-0123456789abcdef',
    outboundSettings: core.liteOutboundSettings({ TIPUI_LITE_PSIPHON: '1' }),
  }) as any;
  const full = {
    ...reality,
    inbounds: [
      { ...reality.inbounds[0], tag: 'in-a' },
      { ...ws.inbounds[0], tag: 'lite-ws-in' },
    ],
  };
  const levels = core.xrayConfigFallbackLevels(full) as any[];
  assert.equal(levels.length, 4);
  assert.equal(levels[0].inbounds.length, 2);
  assert.ok(!levels[1].inbounds.some((i: any) => i.tag === 'lite-ws-in'));
  assert.ok(levels[1].outbounds.some((o: any) => o.tag === 'lite-psiphon-us'));
  assert.ok(!levels[2].outbounds.some((o: any) => o.tag === 'lite-psiphon-us'));
  assert.ok(!levels[2].routing.rules.some((r: any) => r.outboundTag === 'lite-psiphon-us'));
  assert.ok(levels[2].routing.rules.some((r: any) => r.outboundTag === 'block'));
  assert.equal(levels[3].inbounds.length, 1);
  assert.deepEqual(levels[3].outbounds.map((o: any) => o.tag), ['direct', 'block']);
});

test('1.2.60 consolidated config keeps anti-abuse block rules', async () => {
  const core = await import('../server/core');
  const built = core.buildConsolidatedXrayServerConfig([{
    key: 'in-a', protocol: 'vless', port: 8443,
    uuid: '11111111-1111-4111-8111-111111111111', sni: 'www.microsoft.com',
    privateKey: 'k', shortId: 'abcd',
    outboundSettings: core.liteOutboundSettings({}),
  } as never]) as any;
  const rules = built.routing.rules;
  assert.ok(rules.some((r: any) => r.outboundTag === 'block' && r.protocol?.includes('bittorrent')));
  assert.ok(rules.some((r: any) => r.outboundTag === 'block' && String(r.port || '').includes('587')));
  assert.equal(
    rules.filter((r: any) => Array.isArray(r.ip) && r.ip.length === 1 && r.ip[0] === 'geoip:private').length,
    1,
  );
});
