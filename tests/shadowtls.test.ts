// ShadowTLS v3 (1.2.2) on sing-box, under the same single user profile.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  PANEL_VERSION, normalizeProtocol, isSingBoxProtocol, isUdpProtocol,
  protocolLabel, validateConfigInput, generateShadowTlsLink, generateDirectLink,
  buildSingBoxServerConfig, singBoxOutbounds, generateHiddifySingBoxMulti,
  generateClashMulti, parseNftCountersByKey, redactLogText, allocateShadowTlsInnerPort, type LinkParams,
} from '../server/core.ts';

const INNER = Buffer.alloc(16, 7).toString('base64');
const params: LinkParams = {
  host: '203.0.113.10', protocol: 'shadowtls', port: 20800,
  password: 'outer-pass-123', shadowtlsInnerKey: INNER,
  sni: 'www.microsoft.com', remark: 'khodam.mobile',
};

test('1.2.2 shadowtls identity and input', () => {
  assert.equal(PANEL_VERSION, '1.2.48');
  assert.equal(normalizeProtocol('shadowtls'), 'shadowtls');
  assert.equal(isSingBoxProtocol('shadowtls'), true);
  assert.equal(isUdpProtocol('shadowtls'), false);
  assert.equal(protocolLabel('shadowtls'), 'ShadowTLS');
  const ok = validateConfigInput({ remark: 'u', protocol: 'shadowtls', port: 20800, password: 'outer-pass-123', sni: 'www.apple.com' });
  assert.equal(ok.ok, true);
  if (ok.ok) assert.equal(ok.value.sni, 'www.apple.com');
  const def = validateConfigInput({ remark: 'u', protocol: 'shadowtls', port: 20800, password: 'outer-pass-123' });
  assert.equal(def.ok, true);
  if (def.ok) assert.equal(def.value.sni, 'www.microsoft.com');
});

test('1.2.2 shadowtls server config: v3 strict, detour to loopback SS2022', () => {
  const cfg: any = buildSingBoxServerConfig({
    protocol: 'shadowtls', port: 20800, password: params.password,
    shadowtlsInnerKey: INNER, shadowtlsInnerPort: 30800, handshakeServer: 'www.microsoft.com',
  });
  assert.equal(cfg.inbounds[0].type, 'shadowtls');
  assert.equal(cfg.inbounds[0].version, 3);
  assert.equal(cfg.inbounds[0].strict_mode, true);
  assert.equal(cfg.inbounds[0].handshake.server, 'www.microsoft.com');
  assert.equal(cfg.inbounds[0].detour, 'shadowtls-ss-in');
  assert.equal(cfg.inbounds[1].listen, '127.0.0.1');
  assert.equal(cfg.inbounds[1].method, 'chacha20-ietf-poly1305'); // 1.2.8: chacha (not xchacha/SS2022), TipPro-faithful
});

test('1.2.2 shadowtls outputs: link, sing-box pair, TipPro selector, Mihomo plugin', () => {
  const link = generateShadowTlsLink(params);
  assert.match(link, /^shadowtls:\/\//);
  assert.match(link, /version=3/);
  assert.equal(generateDirectLink(params), link);
  const outs: any[] = singBoxOutbounds(params, { tagBase: 'u · ShadowTLS', includeDirect: false });
  assert.equal(outs[0].type, 'shadowsocks');
  assert.equal(outs[0].method, 'chacha20-ietf-poly1305');
  assert.equal(outs[0].detour, 'u · ShadowTLS-shadowtls');
  assert.equal(outs[1].type, 'shadowtls');
  assert.equal(outs[1].version, 3);
  assert.equal(outs[1].tls.server_name, 'www.microsoft.com');
  const hiddify: any = generateHiddifySingBoxMulti([
    { ...params, protocol: 'anytls', port: 20000, sni: 'cloudflare.com' }, params,
  ]);
  const selector = hiddify.outbounds.find((o: any) => o.type === 'selector');
  assert.match(selector.default, /AnyTLS/);
  assert.ok(selector.outbounds.some((t: string) => t.includes('ShadowTLS')));
  const clash = generateClashMulti([params]);
  assert.match(clash, /plugin: shadow-tls/);
  assert.match(clash, /version: 3/);
});

test('1.2.2 shadowtls nft counters and redaction', () => {
  const totals = parseNftCountersByKey('counter stls_in_20800 { packets 1 bytes 100 } counter stls_out_20800 { packets 1 bytes 250 }');
  assert.equal(totals['shadowtls:20800'], 350);
  assert.ok(!redactLogText(generateShadowTlsLink(params), [params.password, INNER]).includes('outer-pass-123'));
});

test('shadowtls inner accepts mux on server, client pair is plain (1.2.28)', () => {
  const cfg: any = buildSingBoxServerConfig({
    protocol: 'shadowtls', port: 20800, password: params.password,
    shadowtlsInnerKey: INNER, shadowtlsInnerPort: 30800, handshakeServer: 'www.microsoft.com',
  });
  // TipPro/Hiddify can inject mux into Shadowsocks outbounds; the
  // inner inbound must accept mux and plain alike (real sing-box
  // traffic verified direct + location detour).
  assert.equal(cfg.inbounds[1].multiplex.enabled, true);
  const outs: any[] = singBoxOutbounds(params, { tagBase: 'u · ShadowTLS', includeDirect: false, hiddify: true });
  // 1.2.28: client pair is plain (mux over location exits timed out
  // live); no network:'tcp' so UDP relay/DNS can pass.
  assert.equal(outs[0].multiplex, undefined);
  assert.equal(outs[0].network, undefined);
  assert.deepEqual(cfg.inbounds[1].network, ['tcp', 'udp']);
});

test('1.2.25 shadowtls inner port never collides with public or inner ports', () => {
  const configs = [
    { id: 'a', protocol: 'anytls', port: 31400 },
    { id: 'b', protocol: 'shadowtls', port: 21400, shadowtlsInnerPort: 31401 },
    { id: 'c', protocol: 'hysteria2', port: 31402 },
  ];
  // Preferred free port is kept (healthy configs do not move).
  assert.equal(allocateShadowTlsInnerPort(configs, 32000, 'x'), 32000);
  // Preferred taken by a public TCP config or another inner inbound.
  assert.notEqual(allocateShadowTlsInnerPort(configs, 31400, 'x'), 31400);
  assert.notEqual(allocateShadowTlsInnerPort(configs, 31401, 'x'), 31401);
  // Own row is excluded, so a healthy config keeps its inner port.
  assert.equal(allocateShadowTlsInnerPort(configs, 31401, 'b'), 31401);
  // Reserved Tor/Psiphon sidecar range is never handed out.
  const p = allocateShadowTlsInnerPort(configs, 19500, 'x');
  assert.ok(p < 19000 || p > 19999);
});
