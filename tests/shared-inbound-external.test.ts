// 1.2.4: shared multi-user inbound, external subscriptions, extra
// hosts, stale update-check fix, ShadowTLS/TUIC regression guards.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  PANEL_VERSION, SHADOWTLS_INNER_METHOD,
  inboundMembersOf, inboundPrimaryOf, isSharedInbound, inboundUsernameOf,
  effectiveClientPassword, isSharedInboundProtocol,
  buildSingBoxServerConfig, buildXrayServerConfig, buildHysteria2ServerYaml,
  buildSshdConfig, generateSs2022Key,
  validateExtraHosts, validateExternalSubUrl, validateExternalSubs,
  isPrivateOrReservedIp, parseExternalSubscription,
  generateHiddifySingBoxMulti, generateClashMulti, directLinksFor,
  expandLinkParamsHosts, validateBackup,
  pickLatestPanelVersion, panelVersionCheckUrls,
  type StoredConfig, type LinkParams,
} from '../server/core.ts';

function cfg(p: Partial<StoredConfig>): StoredConfig {
  return {
    id: 'cfg-1', remark: 'u', protocol: 'anytls', port: 20000, password: 'password123',
    sni: 'cloudflare.com', trafficLimitGB: 10, trafficUsedBytes: 0, expireDays: 30,
    expireAt: null, createdAt: '2026-12-01T00:00:00.000Z', status: 'active',
    insecure: true, notes: '', tags: [], subToken: 'x'.repeat(24), ...p,
  } as StoredConfig;
}

test('1.2.4 version and shared protocol set', () => {
  assert.equal(PANEL_VERSION, '1.2.40');
  for (const p of ['anytls', 'hysteria2', 'ssh', 'vless', 'vless-ws', 'vless-grpc', 'vmess', 'trojan', 'ss2022', 'tuic', 'shadowtls']) {
    assert.equal(isSharedInboundProtocol(p), true, p);
  }
  // unknown protocols normalize to anytls in this codebase
});

test('shared inbound members, primary, usernames, effective passwords', () => {
  const a = cfg({ id: 'cfg-aaa', protocol: 'hysteria2', port: 8443, inboundId: 'cfg-aaa', createdAt: '2026-12-01T00:00:00.000Z' });
  const b = cfg({ id: 'cfg-bbb', protocol: 'hysteria2', port: 8443, inboundId: 'cfg-aaa', createdAt: '2026-12-02T00:00:00.000Z', password: 'pw-b' });
  const solo = cfg({ id: 'cfg-solo', protocol: 'hysteria2', port: 8444 });
  const all = [b, solo, a];
  assert.deepEqual(inboundMembersOf(all, b).map((c) => c.id), ['cfg-aaa', 'cfg-bbb']);
  assert.equal(inboundPrimaryOf(all, b).id, 'cfg-aaa');
  assert.equal(isSharedInbound(all, b), true);
  assert.equal(isSharedInbound(all, solo), false);
  assert.equal(inboundUsernameOf(b), 'u-bbb');
  assert.equal(effectiveClientPassword(b, a, true), 'u-bbb:pw-b');
  assert.equal(effectiveClientPassword(b, a, false), 'pw-b');
  const ss = cfg({ id: 'cfg-ss', protocol: 'ss2022', inboundId: 'in1', password: 'USERKEY' });
  assert.equal(
    effectiveClientPassword(ss, { sharedServerKey: 'SERVERKEY' } as StoredConfig, true),
    'SERVERKEY:USERKEY',
  );
});

test('multi-user server builders carry every credential', () => {
  const xray: any = buildXrayServerConfig({
    protocol: 'vless', port: 443, uuid: 'u1', uuids: ['u1', 'u2'], sni: 'www.microsoft.com',
    privateKey: 'k', shortId: 'ab',
  } as any);
  const clients = xray.inbounds[0].settings.clients;
  assert.deepEqual(clients.map((c: any) => c.id), ['u1', 'u2']);

  const trojan: any = buildSingBoxServerConfig({
    protocol: 'trojan', port: 8443, password: 'p1',
    users: [{ name: 'a', password: 'p1' }, { name: 'b', password: 'p2' }],
    certFile: '/c.pem', keyFile: '/k.pem', serverName: 'x.example.com',
  });
  assert.deepEqual(trojan.inbounds[0].users.map((u: any) => u.password), ['p1', 'p2']);

  const serverKey = generateSs2022Key();
  const ss: any = buildSingBoxServerConfig({
    protocol: 'ss2022', port: 8388, password: generateSs2022Key(), serverKey,
    users: [{ name: 'a', password: generateSs2022Key() }, { name: 'b', password: generateSs2022Key() }],
  });
  assert.equal(ss.inbounds[0].password, serverKey);
  assert.equal(ss.inbounds[0].users.length, 2);

  const anytls: any = buildSingBoxServerConfig({
    protocol: 'anytls', port: 8443, password: 'p1',
    users: [{ name: 'a', password: 'p1' }, { name: 'b', password: 'p2' }],
    certFile: '/c.pem', keyFile: '/k.pem', serverName: 'cloudflare.com',
  });
  assert.equal(anytls.inbounds[0].type, 'anytls');
  assert.equal(anytls.inbounds[0].users.length, 2);

  const hy2 = buildHysteria2ServerYaml({
    port: 8443, password: 'p1', certFile: '/c.pem', keyFile: '/k.pem',
    users: [{ username: 'u-a', password: 'p1' }, { username: 'u-b', password: 'p2' }],
  } as any);
  assert.match(hy2, /type: userpass/);
  assert.match(hy2, /"u-a":/);
  assert.match(hy2, /"u-b":/);

  const sshd = buildSshdConfig({
    port: 2222, username: 'tip-a', usernames: ['tip-a', 'tip-b'],
    hostKeyFile: '/h', pidFile: '/p',
  });
  assert.match(sshd, /AllowUsers tip-a tip-b/);
});

test('shadowtls inner cipher is chacha20 legacy AEAD everywhere (1.2.8 regression)', () => {
  assert.equal(SHADOWTLS_INNER_METHOD, 'chacha20-ietf-poly1305');
  const inner = generateSs2022Key();
  const server: any = buildSingBoxServerConfig({
    protocol: 'shadowtls', port: 20800, password: 'outer-pass',
    users: [{ name: 'a', password: 'outer-pass' }, { name: 'b', password: 'outer-2' }],
    shadowtlsInnerKey: inner, shadowtlsInnerPort: 30800, handshakeServer: 'www.microsoft.com',
  });
  assert.equal(server.inbounds[0].users.length, 2);
  assert.equal(server.inbounds[1].method, 'chacha20-ietf-poly1305');
  assert.equal(server.inbounds[1].password, inner);

  const params: LinkParams = {
    host: '203.0.113.10', protocol: 'shadowtls', port: 20800, password: 'outer-pass',
    sni: 'www.microsoft.com', remark: 'u', shadowtlsInnerKey: inner,
  } as LinkParams;
  const client: any = generateHiddifySingBoxMulti([params]);
  const ssOut = client.outbounds.find((o: any) => o.type === 'shadowsocks');
  assert.equal(ssOut.method, 'chacha20-ietf-poly1305');
  assert.equal(ssOut.password, inner);
  const clash = generateClashMulti([params]);
  assert.match(clash, /cipher: chacha20-ietf-poly1305/);
  assert.match(clash, /plugin: shadow-tls/);
  const link = directLinksFor(params)[0];
  assert.match(link, /inner_method=chacha20-ietf-poly1305/);
});

test('tuic server/client agree: uuid, password, alpn h3, sni; inbound has no network field (1.2.8)', () => {
  const uuid = '123e4567-e89b-12d3-a456-426614174000';
  const server: any = buildSingBoxServerConfig({
    protocol: 'tuic', port: 27000, password: 'tuic-pass', uuid,
    users: [{ name: 'a', uuid, password: 'tuic-pass' }],
    congestionControl: 'bbr', certFile: '/c.pem', keyFile: '/k.pem', serverName: 'tuic.local',
  });
  assert.equal(server.inbounds[0].users[0].uuid, uuid);
  assert.deepEqual(server.inbounds[0].tls.alpn, ['h3']);
  assert.equal('network' in server.inbounds[0], false); // sing-box TUIC inbound: unknown field network (real-server FATAL)

  const params: LinkParams = {
    host: '203.0.113.10', protocol: 'tuic', port: 27000, password: 'tuic-pass', uuid,
    sni: 'tuic.local', remark: 'u', certPinSha256: 'ab'.repeat(32),
    tlsSource: 'self-signed', congestionControl: 'bbr',
  } as LinkParams;
  const client: any = generateHiddifySingBoxMulti([params]);
  const out = client.outbounds.find((o: any) => o.type === 'tuic');
  assert.equal(out.uuid, uuid);
  assert.equal(out.password, 'tuic-pass');
  assert.deepEqual(out.tls.alpn, ['h3']);
  assert.equal(out.tls.server_name, 'tuic.local');
  assert.equal(out.tls.insecure, true);
  assert.equal('network' in out, false); // 1.2.27: array breaks TipPro builder round-trip
});

test('extra hosts validation and expansion', () => {
  assert.equal(validateExtraHosts(['CDN.Example.com', 'cdn.example.com', '203.0.113.5']).ok, true);
  assert.equal(validateExtraHosts(['not a host!']).ok, false);
  assert.equal(validateExtraHosts(Array(9).fill('a.example.com')).ok, false);
  const params: LinkParams = {
    host: 'main.example.com', extraHosts: ['cdn.example.com'], protocol: 'trojan',
    port: 8443, password: 'p', sni: 'x.example.com', remark: 'u',
  } as LinkParams;
  const expanded = expandLinkParamsHosts([params]);
  assert.equal(expanded.length, 2);
  assert.match(expanded[1].remark, /cdn\.example\.com/);
  const client: any = generateHiddifySingBoxMulti([params]);
  const tags = client.outbounds.filter((o: any) => o.type === 'trojan').map((o: any) => o.server);
  assert.deepEqual(tags.sort(), ['cdn.example.com', 'main.example.com']);
});

test('external sub URL SSRF gate', () => {
  assert.equal(validateExternalSubUrl('https://example.com/sub?token=abc').ok, true);
  for (const bad of [
    'http://localhost/sub', 'https://x.local/sub', 'https://x.internal/sub',
    'http://127.0.0.1/sub', 'http://10.0.0.5/sub', 'http://192.168.1.1/sub',
    'http://[::1]/sub', 'http://[::ffff:127.0.0.1]/sub',
    'ftp://example.com/sub', 'https://user:pass@example.com/sub',
  ]) {
    assert.equal(validateExternalSubUrl(bad).ok, false, bad);
  }
  assert.equal(isPrivateOrReservedIp('::ffff:10.0.0.1'), true);
  assert.equal(isPrivateOrReservedIp('8.8.8.8'), false);
  assert.equal(validateExternalSubs([{ name: 'a', url: 'https://example.com/s', enabled: true }]).ok, true);
  assert.equal(validateExternalSubs(Array(9).fill({ url: 'https://example.com/s' })).ok, false);
});

test('external subscription parsing: links, base64, sing-box, clash, shadowtls', () => {
  const links = [
    'trojan://pass1@203.0.113.10:8443?sni=x.example.com#ext-trojan',
    'vless://123e4567-e89b-12d3-a456-426614174000@203.0.113.11:443?security=reality&sni=www.microsoft.com&pbk=KEY&sid=ab#ext-reality',
    'not-a-link',
  ].join('\n');
  const parsed = parseExternalSubscription(links, 'ext');
  assert.equal(parsed.outbounds.length, 2);
  assert.equal(parsed.skipped, 1);

  const b64 = Buffer.from(links).toString('base64');
  assert.equal(parseExternalSubscription(b64, 'ext').outbounds.length, 2);

  const singbox = JSON.stringify({ outbounds: [
    { type: 'trojan', tag: 'sb-trojan', server: '203.0.113.12', server_port: 8443, password: 'p', tls: { enabled: true, server_name: 'x.example.com' } },
    { type: 'direct', tag: 'direct' },
    { type: 'selector', tag: 'proxy', outbounds: ['sb-trojan'] },
  ] });
  const sb = parseExternalSubscription(singbox, 'ext');
  assert.equal(sb.outbounds.length, 1);
  assert.equal(sb.outbounds[0].type, 'trojan');

  const clash = [
    'proxies:',
    '  - name: clash-trojan',
    '    type: trojan',
    '    server: 203.0.113.13',
    '    port: 8443',
    '    password: secret1',
    '    sni: x.example.com',
  ].join('\n');
  const cl = parseExternalSubscription(clash, 'ext');
  assert.equal(cl.outbounds.length, 1);
  assert.equal(cl.outbounds[0].type, 'trojan');

  const inner = generateSs2022Key();
  const stls = `shadowtls://outer@203.0.113.14:20800?version=3&sni=www.microsoft.com&inner_key=${encodeURIComponent(inner)}&inner_method=xchacha20-ietf-poly1305#ext-stls`;
  const st = parseExternalSubscription(stls, 'ext');
  assert.equal(st.outbounds.length, 2);
  const helper = st.outbounds.find((o: any) => o.__detourOnly);
  assert.ok(helper);
  assert.equal(helper.type, 'shadowtls');
});

test('external outbounds merge after own entries in TipPro and Clash', () => {
  const own: LinkParams = {
    host: 'main.example.com', protocol: 'anytls', port: 8443, password: 'p'.repeat(16),
    sni: 'cloudflare.com', remark: 'u',
  } as LinkParams;
  const ext = parseExternalSubscription(
    'trojan://pass1@203.0.113.10:8443?sni=x.example.com#ext-trojan', 'ext',
  ).outbounds;
  const client: any = generateHiddifySingBoxMulti([own], { extraOutbounds: ext });
  const selector = client.outbounds.find((o: any) => o.type === 'selector');
  assert.match(selector.outbounds[0], /AnyTLS/);
  assert.equal(selector.default, selector.outbounds[0]);
  assert.ok(selector.outbounds.length >= 2);
  assert.equal(JSON.stringify(client).includes('__detourOnly'), false);
  const clash = generateClashMulti([own], { extraOutbounds: ext });
  assert.match(clash, /ext-trojan/);
});

test('backup round-trip: shared inbound, extra hosts, external subs', () => {
  const a = cfg({
    id: 'cfg-aaa', protocol: 'trojan', port: 8443, inboundId: 'cfg-aaa',
    extraHosts: ['cdn.example.com'],
    externalSubs: [{
      id: 'ext-1', name: 'ext', url: 'https://example.com/sub', enabled: true,
      lastFetchedAt: '2026-12-18T00:00:00.000Z', lastError: null,
      cachedLinks: ['trojan://p@203.0.113.10:8443#x'],
      cachedOutbounds: [{ type: 'trojan', tag: 'x', server: '203.0.113.10', server_port: 8443, password: 'p' }],
    }],
  });
  const b = cfg({ id: 'cfg-bbb', protocol: 'trojan', port: 8443, inboundId: 'cfg-aaa', password: 'password456' });
  const data = { admin: { username: 'admin', passwordHash: 'x'.repeat(64), salt: 'y' }, configs: [a, b], panelPort: 8080, publicHost: 'main.example.com', settings: {}, auditLog: [], migrations: [] };
  const ok = validateBackup({ version: '1.2.4', data });
  assert.equal(ok.ok, true, ok.ok ? '' : ok.error);
  if (ok.ok) {
    const ra = ok.value.configs.find((c) => c.id === 'cfg-aaa')!;
    assert.equal(ra.inboundId, 'cfg-aaa');
    assert.deepEqual(ra.extraHosts, ['cdn.example.com']);
    assert.equal(ra.externalSubs?.[0].cachedOutbounds?.length, 1);
  }
  // Same port, different inbound = still a hard conflict.
  const clashData = {
    admin: { username: 'admin', passwordHash: 'x'.repeat(64), salt: 'y' },
    configs: [a, cfg({ id: 'cfg-ccc', protocol: 'trojan', port: 8443, inboundId: 'other' })],
    panelPort: 8080, publicHost: 'main.example.com', settings: {}, auditLog: [], migrations: [],
  };
  assert.equal(validateBackup({ version: '1.2.4', data: clashData }).ok, false);
  // Legacy data without new fields still loads.
  const legacy = { admin: { username: 'admin', passwordHash: 'x'.repeat(64), salt: 'y' }, configs: [cfg({ id: 'cfg-old' })], panelPort: 8080, publicHost: 'main.example.com', settings: {}, auditLog: [], migrations: [] };
  assert.equal(validateBackup({ version: '1.2.3', data: legacy }).ok, true);
});

test('update check: stale raw never hides a fresh release', () => {
  // The reported bug: raw main said 1.2.2 (CDN cache), commit said 1.2.3.
  assert.equal(pickLatestPanelVersion(['1.2.3', '1.2.2']), '1.2.3');
  assert.equal(pickLatestPanelVersion([null, '1.2.3']), '1.2.3'); // API failed, raw fallback
  assert.equal(pickLatestPanelVersion(['1.2.4', null]), '1.2.4'); // raw failed
  assert.equal(pickLatestPanelVersion([null, null]), null);
  assert.equal(pickLatestPanelVersion(['garbage', '1.2.3']), '1.2.3');
  const urls = panelVersionCheckUrls('armin7270/AnyTls-go-Manager', 'a'.repeat(40), 12345);
  assert.match(urls.commitApi, /api\.github\.com\/repos\/armin7270\/AnyTls-go-Manager\/commits\/main\?_=12345/);
  assert.equal(urls.packageAtCommit, `https://raw.githubusercontent.com/armin7270/AnyTls-go-Manager/${'a'.repeat(40)}/package.json`);
  assert.match(urls.packageAtMain, /\/main\/package\.json\?_=12345/);
});
