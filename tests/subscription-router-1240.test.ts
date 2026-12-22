import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import {
  PANEL_VERSION, subscriptionRawLinks, encodeSubscriptionBase64,
  generateSingBoxRouterMulti, generateClashRouterMulti, generateClashMulti,
  generateHiddifySingBoxMulti, parseExternalSubscription, generateHysteria2Link,
  type LinkParams,
} from '../server/core';

const UUID = '11111111-2222-4333-8444-555555555555';
const SS_KEY = Buffer.alloc(16, 7).toString('base64');
const base = { host: 'api.example.com', remark: 'mamy.router', password: 'secret-pass' };
const params = [
  { ...base, protocol: 'anytls', port: 20000, sni: 'www.microsoft.com', sniList: ['www.microsoft.com'] },
  { ...base, protocol: 'hysteria2', port: 20100, portRangeEnd: 20199, hopIntervalSec: 30, sni: 'api.example.com', obfsPassword: 'obfs-pass' },
  { ...base, protocol: 'vless', port: 20200, password: UUID, sni: 'www.microsoft.com', realityPublicKey: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', realityShortId: 'abcd1234' },
  { ...base, protocol: 'vless-ws', port: 20300, password: UUID, wsPath: '/tip-ws' },
  { ...base, protocol: 'vless-grpc', port: 20400, password: UUID, grpcServiceName: 'tip-grpc' },
  { ...base, protocol: 'vmess', port: 20500, password: UUID },
  { ...base, protocol: 'trojan', port: 20600, sni: 'api.example.com' },
  { ...base, protocol: 'ss2022', port: 20700, password: SS_KEY },
  { ...base, protocol: 'tuic', port: 20800, uuid: UUID, sni: 'api.example.com' },
  { ...base, protocol: 'shadowtls', port: 20900, sni: 'www.microsoft.com', shadowtlsInnerKey: SS_KEY },
  { ...base, protocol: 'ssh', port: 21000, sshUsername: 'tip-router' },
  { ...base, protocol: 'http', port: 21100, proxyUsername: 'router-user' },
  { ...base, protocol: 'socks', port: 21200, proxyUsername: 'router-user' },
  // Non-router entries must not poison the import.
  { ...base, protocol: 'amneziawg', port: 51821 },
  { ...base, protocol: 'mtproto', port: 21300 },
  { ...base, protocol: 'dokodemo', port: 21400 },
  { ...base, protocol: 'tun', port: 21500 },
] as LinkParams[];

test('version is 1.2.40', () => assert.equal(PANEL_VERSION, '1.2.49'));

test('raw links: one standard link per router config, all parse back', () => {
  const links = subscriptionRawLinks(params);
  assert.equal(links.length, 13);
  assert.deepEqual(links.map((x) => x.split('://')[0]), [
    'anytls', 'hysteria2', 'vless', 'vless', 'vless', 'vmess', 'trojan',
    'ss', 'tuic', 'shadowtls', 'ssh', 'http', 'socks5',
  ]);
  for (const link of links) {
    if (!link.startsWith('vmess://')) assert.doesNotThrow(() => new URL(link), link);
  }
  // Router-parser logic (same detection family: links/base64/sing-box/Clash).
  const parsed = parseExternalSubscription(links.join('\n'), 'router');
  assert.equal(parsed.skipped, 0, JSON.stringify(parsed));
  assert.ok(parsed.outbounds.length >= 13);
});

test('base64 is standard padded single-line and decodes to the raw links', () => {
  const links = subscriptionRawLinks(params);
  const b64 = encodeSubscriptionBase64(links);
  assert.match(b64, /^[A-Za-z0-9+/]+={0,2}$/);
  assert.equal(Buffer.from(b64, 'base64').toString('utf8'), links.join('\n') + '\n');
  const parsed = parseExternalSubscription(b64, 'router');
  assert.equal(parsed.skipped, 0);
  assert.ok(parsed.outbounds.length >= 13);
});

test('hysteria2 hop link keeps a valid authority port plus mport', () => {
  const link = generateHysteria2Link(params[1]);
  const url = new URL(link);
  assert.equal(url.port, '20100');
  assert.equal(url.searchParams.get('mport'), '20100-20199');
});

test('router sing-box JSON is portable outbounds only, TipPro stays full', () => {
  const router: any = generateSingBoxRouterMulti(params);
  assert.deepEqual(Object.keys(router), ['outbounds']);
  const types = router.outbounds.map((o: any) => o.type);
  for (const t of ['anytls', 'hysteria2', 'vless', 'vmess', 'trojan', 'shadowsocks', 'tuic', 'shadowtls', 'ssh', 'http', 'socks']) {
    assert.ok(types.includes(t), t);
  }
  assert.ok(!types.some((t: string) => ['selector', 'urltest', 'direct', 'block', 'dns', 'awg'].includes(t)));
  const tags = router.outbounds.map((o: any) => o.tag);
  assert.equal(new Set(tags).size, tags.length, 'tags unique');
  for (const o of router.outbounds) {
    if (o.detour) assert.ok(tags.includes(o.detour), `detour ${o.detour} exists`);
  }
  assert.ok(!JSON.stringify(router).includes('dns-bootstrap'));
  assert.ok(!JSON.stringify(router).includes('__'));
  const parsed = parseExternalSubscription(JSON.stringify(router), 'router');
  assert.ok(parsed.outbounds.length >= 13);
  // TipPro output unchanged in shape: selector + dns + route + tun inbound.
  const tippro: any = generateHiddifySingBoxMulti(params);
  assert.ok(tippro.outbounds.some((o: any) => o.type === 'selector'));
  assert.ok(tippro.dns && tippro.route && tippro.inbounds?.some((i: any) => i.type === 'tun'));
});

test('router Clash YAML is portable proxies/groups/rules, names unique', () => {
  const yaml = generateClashRouterMulti(params);
  assert.match(yaml, /^proxies:/m);
  assert.match(yaml, /^proxy-groups:/m);
  assert.match(yaml, /^rules:/m);
  assert.doesNotMatch(yaml, /^tun:/m);
  assert.doesNotMatch(yaml, /^dns:/m);
  assert.doesNotMatch(yaml, /^sniffer:/m);
  for (const t of ['anytls', 'hysteria2', 'vless', 'vmess', 'trojan', 'ss', 'tuic', 'ssh', 'http', 'socks5']) {
    assert.match(yaml, new RegExp(`type: ${t}\\b`), t);
  }
  const names = [...yaml.matchAll(/^  - name: "([^"]+)"/gm)].map((m) => m[1]);
  assert.ok(names.length >= 13);
  // First names block is proxies; group names follow. All must be unique.
  assert.equal(new Set(names).size, names.length, names.join(','));
  const parsed = parseExternalSubscription(yaml, 'router');
  assert.ok(parsed.outbounds.length >= 10, JSON.stringify(parsed.skipped));
  // Full Mihomo form still carries anti-leak TUN/DNS.
  const full = generateClashMulti(params);
  assert.match(full, /^tun:/m);
  assert.match(full, /^dns:/m);
});

test('server exposes raw/base64/router formats and UI offers selection', () => {
  const serverTs = fs.readFileSync(path.join(process.cwd(), 'server.ts'), 'utf8');
  for (const f of ["'raw'", "'base64'", "'router'", "'singbox-router'", "'clash-router'"]) {
    assert.ok(serverTs.includes(f), f);
  }
  const app = fs.readFileSync(path.join(process.cwd(), 'src/App.tsx'), 'utf8');
  for (const label of ['Router sing-box', 'Router Clash', 'Base64', 'subCopyRouterLink', 'subFormatsTitle']) {
    assert.ok(app.includes(label), label);
  }
});
