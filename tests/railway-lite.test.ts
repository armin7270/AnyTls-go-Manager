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
