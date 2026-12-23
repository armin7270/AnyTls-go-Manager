// 1.2.21: Tor/Psiphon/AnyTLS root-cause fixes + every-engine tuning,
// from Armin's live 1.2.19 diagnostic (Tor degraded on a live US exit,
// Psiphon exiting code 0 every ~5 min, AnyTLS failed on busy 20000).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  PANEL_VERSION,
  buildPsiphonConfig,
  buildTorrc,
  parsePsiphonNotice,
  classifyPortOccupant,
  buildSshdConfig,
  buildXrayRealityServerConfig,
  buildXrayServerConfig,
  buildSingBoxServerConfig,
  buildHysteria2ServerYaml,
  singBoxOutbounds,
  generateSingBoxFullMulti,
} from '../server/core';

test('version is 1.2.40', () => {
  assert.equal(PANEL_VERSION, '1.2.59');
});

test('psiphon never self-halts on establish timeout', () => {
  const cfg = buildPsiphonConfig(null, 'FI', 19001, '/data/psiphon/x') as any;
  assert.equal(cfg.EstablishTunnelTimeoutSeconds, 0);
  assert.equal(cfg.TunnelPoolSize, 1);
  assert.equal(cfg.DisableLocalHTTPProxy, true);
  assert.equal(cfg.ListenInterface, 'lo');
});

test('psiphon notice carries diagnostic message and candidate count', () => {
  const warn = parsePsiphonNotice('{"noticeType":"Warning","data":{"message":"tactics request aborted: no capable servers"}}');
  assert.equal(warn?.message, 'tactics request aborted: no capable servers');
  const conn = parsePsiphonNotice('{"noticeType":"ConnectedServerRegion","data":{"serverRegion":"NL"}}');
  assert.equal(conn?.region, 'NL');
  const cand = parsePsiphonNotice('{"noticeType":"CandidateServers","data":{"count":0,"region":"FI"}}');
  assert.equal(cand?.candidateCount, 0);
  assert.equal(cand?.region, 'FI');
});

test('torrc tuning keeps strict exit pin', () => {
  const torrc = buildTorrc({ country: 'US', localPort: 19000, controlPort: 20000, dataDir: '/d', cookieAuthFile: '/d/c' });
  assert.match(torrc, /ExitNodes \{US\}/);
  assert.match(torrc, /StrictNodes 1/);
  assert.match(torrc, /CircuitBuildTimeout 30/);
  assert.match(torrc, /ClientUseIPv6 0/);
});

test('port occupant: own core variants reclaimable, foreign named not ours', () => {
  const dataDir = '/opt/anytls-panel/data';
  assert.deepEqual(
    classifyPortOccupant({ cmdline: '/usr/local/bin/anytls-server -l :20000 -p x', port: 20000, dataDir }),
    { ours: true, name: 'anytls-server' },
  );
  assert.equal(classifyPortOccupant({ cmdline: 'anytls -l 0.0.0.0:20000', port: 20000, dataDir }).ours, true);
  assert.equal(
    classifyPortOccupant({ cmdline: `/usr/local/bin/sing-box run -c ${dataDir}/sing-box/abc.json`, port: 20000, dataDir }).ours,
    true,
  );
  // Same binary, different port and no panel path: not ours to kill.
  assert.equal(classifyPortOccupant({ cmdline: '/usr/local/bin/anytls-server -l 0.0.0.0:9999', port: 20000, dataDir }).ours, false);
  assert.deepEqual(
    classifyPortOccupant({ cmdline: '/usr/sbin/nginx -g daemon off;', exePath: '/usr/sbin/nginx', port: 20000, dataDir }),
    { ours: false, name: 'nginx' },
  );
});

test('ssh tuning: fast ciphers, no DNS, MaxStartups headroom, locks intact', () => {
  const cfg = buildSshdConfig({ port: 20200, username: 'tip-abc', hostKeyFile: '/k', pidFile: '/p' });
  assert.match(cfg, /Ciphers chacha20-poly1305@openssh\.com/);
  assert.match(cfg, /UseDNS no/);
  assert.match(cfg, /MaxStartups 30:50:100/);
  assert.match(cfg, /ForceCommand \/bin\/false/);
  assert.match(cfg, /PermitTTY no/);
});

test('xray tuning: sockopt + policy on reality and ws/grpc/vmess', () => {
  const reality = buildXrayRealityServerConfig({ port: 20100, uuid: 'u', sni: 'www.microsoft.com', privateKey: 'k', shortId: 'ab' }) as any;
  assert.equal(reality.inbounds[0].streamSettings.sockopt.tcpFastOpen, true);
  assert.equal(reality.policy.levels['0'].bufferSize, 1024);
  const ws = buildXrayServerConfig({ protocol: 'vless-ws', port: 20300, uuid: 'u' }) as any;
  assert.equal(ws.inbounds[0].streamSettings.sockopt.tcpKeepAliveInterval, 30);
  assert.ok(ws.policy);
});

test('sing-box server tuning: fast open, mux, tuic 0-rtt', () => {
  const trojan = buildSingBoxServerConfig({ protocol: 'trojan', port: 20600, password: 'p', certFile: '/c', keyFile: '/k' }) as any;
  assert.equal(trojan.inbounds[0].tcp_fast_open, true);
  assert.equal(trojan.inbounds[0].multiplex.enabled, true);
  const ss = buildSingBoxServerConfig({ protocol: 'ss2022', port: 20700, password: 'AAAAAAAAAAAAAAAAAAAAAA==' }) as any;
  assert.equal(ss.inbounds[0].multiplex.enabled, true);
  const tuic = buildSingBoxServerConfig({ protocol: 'tuic', port: 20000, password: 'p', uuid: 'u', certFile: '/c', keyFile: '/k' }) as any;
  assert.equal(tuic.inbounds[0].zero_rtt_handshake, true);
});

test('hysteria2 tuning: QUIC windows + ignore client bandwidth', () => {
  const yaml = buildHysteria2ServerYaml({ port: 46437, password: 'p', certFile: '/c', keyFile: '/k', obfsPassword: 'o' });
  assert.match(yaml, /ignoreClientBandwidth: true/);
  assert.match(yaml, /initialStreamReceiveWindow: 8388608/);
  assert.match(yaml, /maxConnectionReceiveWindow: 20971520/);
});

test('client profile tuning: xudp, no mux (1.2.28), tuic 0-rtt, cache, warn log', () => {
  const base = { remark: 'r', host: 'example.com', password: 'p' } as any;
  const reality = singBoxOutbounds({ ...base, protocol: 'vless', port: 20100, sni: 'www.microsoft.com', realityPublicKey: 'k', realityShortId: 'ab' })[0] as any;
  assert.equal(reality.packet_encoding, 'xudp');
  const trojan = singBoxOutbounds({ ...base, protocol: 'trojan', port: 20600 })[0] as any;
  assert.equal(trojan.multiplex, undefined);
  const tuic = singBoxOutbounds({ ...base, protocol: 'tuic', port: 20000, uuid: 'u' })[0] as any;
  assert.equal(tuic.zero_rtt_handshake, true);
  const full = generateSingBoxFullMulti([{ ...base, protocol: 'trojan', port: 20600 }]) as any;
  assert.equal(full.log.level, 'warn');
  assert.equal(full.experimental.cache_file.enabled, true);
  assert.equal(full.dns.independent_cache, true);
});

import { allocateLocationPorts, normalizePsiphonRegion, torControlPort, normalizeOutboundSettings } from '../server/core';
test('1.2.21 tor control port stays in sidecar range, never 20000', () => {
  const obs:any[]=[{id:'t1',name:'US',type:'tor',enabled:true,country:'US',localPort:19000},{id:'p1',name:'P',type:'psiphon',enabled:true,country:'FI'}];
  allocateLocationPorts(obs);
  assert.equal(torControlPort(obs[0].localPort),19500);
  assert.ok(obs.every((o:any)=>o.localPort>=19000&&o.localPort<19500));
});
test('1.2.21 psiphon FI migrates to SE, unknown to NL', () => {
  assert.equal(normalizePsiphonRegion('FI'),'SE');
  assert.equal(normalizePsiphonRegion('NL'),'NL');
  const s=normalizeOutboundSettings({outbounds:[{id:'direct',name:'Direct',type:'direct',enabled:true},{id:'p1',name:'Psiphon NL',type:'psiphon',enabled:true,country:'FI'}],defaultOutboundId:'direct',rules:[]});
  assert.equal(s.outbounds.find((o:any)=>o.id==='p1')?.country,'SE');
});
test('1.2.21 panel tor sidecar recognised as ours', () => {
  assert.equal(classifyPortOccupant({cmdline:'tor -f /var/lib/anytls-panel/tor/x/torrc',exePath:'/usr/bin/tor',port:20000,dataDir:'/opt/anytls-panel/data'}).ours,true);
});
