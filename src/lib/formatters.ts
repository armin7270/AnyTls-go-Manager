import type { AnyTlsConfig } from '../types';

/** TLS center (1.2.0): an explicit panel-certificate choice never emits
 *  a stale self-signed pin in client outputs. */
export function effectiveCertPin(config: Pick<AnyTlsConfig, 'certPinSha256' | 'tlsSource'>): string | undefined {
  return config.tlsSource === 'panel' ? undefined : config.certPinSha256 || undefined;
}
import type { Lang } from './i18n';

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  const i = Math.min(sizes.length - 1, Math.floor(Math.log(bytes) / Math.log(k)));
  const value = bytes / Math.pow(k, i);
  return `${parseFloat(value.toFixed(value >= 100 ? 0 : 2))} ${sizes[i]}`;
}

/** Network throughput: bytes/sec in, human rate out. */
export function formatBps(bytesPerSecond: number): string {
  if (!Number.isFinite(bytesPerSecond) || bytesPerSecond <= 0) return '0 B/s';
  return `${formatBytes(bytesPerSecond)}/s`;
}

export function trafficPercent(usedBytes: number, limitGB: number): number | null {
  if (!limitGB || limitGB <= 0) return null; // unlimited
  const limitBytes = limitGB * 1024 * 1024 * 1024;
  return Math.min(100, (usedBytes / limitBytes) * 100);
}

/** Clean SNI presets from the original upstream panel; SNI is required. */
export const SNI_PRESETS = ['cloudflare.com', 'speedtest.net', 'yahoo.com', 'zoom.us'] as const;
export const DEFAULT_SNI: string = SNI_PRESETS[0];
export const REALITY_SNI_PRESETS = ['www.microsoft.com', 'www.apple.com', 'www.amazon.com', 'dl.google.com'] as const;
export const DEFAULT_REALITY_SNI: string = REALITY_SNI_PRESETS[0];

/** SNI scan candidates (mirrors server/core.ts SNI_SCAN_CANDIDATES). */
export const SNI_SCAN_CANDIDATES: string[] = [
  ...SNI_PRESETS,
  'www.google.com',
  'www.microsoft.com',
  'www.apple.com',
  'www.amazon.com',
];

export interface SniProbe {
  domain: string;
  ok: boolean;
  ms: number | null;
  error: string | null;
  tlsVersion?: string | null;
  alpn?: string | null;
}

/** Reality dest scan candidates (mirrors server/core.ts). */
export const REALITY_SCAN_CANDIDATES: string[] = [
  ...REALITY_SNI_PRESETS,
  'www.google.com',
  'www.cloudflare.com',
  'www.yahoo.com',
  'www.bing.com',
];

export interface SniRank {
  domain: string;
  server: SniProbe | null;
  browser: SniProbe | null;
  score: number | null;
  rejected: boolean;
  reason: string | null;
}

/** Browser reachability (the user's Iran path) dominates; server TLS is
 *  secondary. Unreachable-from-browser candidates are rejected. */
export function rankSniCandidates(serverResults: SniProbe[], browserResults: SniProbe[], reality = false): SniRank[] {
  const byDomain = new Map<string, SniRank>();
  const ensure = (domain: string): SniRank => {
    let e = byDomain.get(domain);
    if (!e) {
      e = { domain, server: null, browser: null, score: null, rejected: false, reason: null };
      byDomain.set(domain, e);
    }
    return e;
  };
  for (const r of serverResults) ensure(r.domain).server = r;
  for (const r of browserResults) ensure(r.domain).browser = r;
  for (const e of byDomain.values()) {
    if (!e.browser || !e.browser.ok || e.browser.ms === null) {
      e.rejected = true;
      e.reason = e.browser?.error || 'unreachable from browser';
    } else if (reality && (!e.server?.ok || e.server.tlsVersion !== 'TLSv1.3' || e.server.alpn !== 'h2')) {
      // Reality dest must offer TLS 1.3 + HTTP/2 and be reachable from server.
      e.rejected = true;
      e.reason = !e.server?.ok
        ? e.server?.error || 'unreachable from server'
        : `needs TLS 1.3 + HTTP/2 (got ${e.server.tlsVersion || '?'} / ${e.server.alpn || 'no ALPN'})`;
    } else {
      const serverMs = e.server?.ok && e.server.ms !== null ? e.server.ms : 4000;
      e.score = e.browser.ms * 2 + serverMs;
    }
  }
  return [...byDomain.values()].sort((a, b) => {
    if (a.rejected !== b.rejected) return a.rejected ? 1 : -1;
    const am = a.browser?.ms ?? Infinity;
    const bm = b.browser?.ms ?? Infinity;
    if (am !== bm) return am - bm;
    return (a.score ?? Infinity) - (b.score ?? Infinity);
  });
}

export const SNI_BAND_GREEN_MAX_MS = 300;
export const SNI_BAND_YELLOW_MAX_MS = 800;
export type SniLatencyBand = 'green' | 'yellow' | 'red';
export function sniLatencyBand(ms: number | null, ok: boolean): SniLatencyBand {
  if (!ok || ms === null) return 'red';
  if (ms <= SNI_BAND_GREEN_MAX_MS) return 'green';
  if (ms <= SNI_BAND_YELLOW_MAX_MS) return 'yellow';
  return 'red';
}

export function effectiveSniList(config: { sni: string; sniList?: string[] }): string[] {
  const out: string[] = [effectiveSni(config.sni)];
  for (const item of config.sniList || []) {
    const d = typeof item === 'string' ? item.trim().toLowerCase() : '';
    if (d && /^[a-z0-9.-]+\.[a-z]{2,}$/.test(d) && !out.includes(d)) out.push(d);
    if (out.length >= 4) break;
  }
  return out;
}

export function effectiveSni(sni?: string | null): string {
  const v = typeof sni === 'string' ? sni.trim().toLowerCase() : '';
  return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(v)
    ? v
    : DEFAULT_SNI;
}

/** TipPro deep link for a single direct AnyTLS link: no server fetch,
 *  so it works even when the phone cannot reach the panel port. The link
 *  already ends with #remark, which TipPro uses as the profile name. */
export function hiddifyDirectImportLink(directLink: string): string {
  return `hiddify://import/${directLink}`;
}

/** TipPro deep link for the updatable subscription. TipPro must fetch
 *  this URL from the phone, so it only works when the panel address is
 *  reachable from the phone network (domain + HTTPS recommended). */
export function hiddifySubscriptionImportLink(origin: string, subToken: string, remark: string): string {
  return `hiddify://import/${origin}/api/sub/${subToken}/hiddify#${encodeURIComponent(remark)}`;
}

/** True when a subscription fetch is likely to fail/time out: plain HTTP
 *  or a bare IP origin (no domain + HTTPS in front of the panel). */
export function subscriptionFetchWarning(origin: string): boolean {
  try {
    const url = new URL(origin);
    if (url.protocol !== 'https:') return true;
    const host = url.hostname.replace(/^\[|\]$/g, '');
    return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':');
  } catch {
    return true;
  }
}

export function generateAnyTlsLink(config: AnyTlsConfig, host: string): string {
  // Kernel protocols have no share-link form the panel can mint from
  // the admin view (the peer private key never leaves the server):
  // AmneziaWG links and .conf come from the subscription.
  if (config.protocol === 'amneziawg') return '';
  const cleanHost = (host || '127.0.0.1').trim();
  if (config.protocol === 'ssh') {
    return `ssh://${encodeURIComponent(config.sshUsername || 'tip-tunnel')}:${encodeURIComponent((config.clientPassword || config.password))}@${cleanHost}:${config.port}#${encodeURIComponent(config.remark)}`;
  }
  if (config.protocol === 'vless') {
    const q = new URLSearchParams({ encryption: 'none', flow: 'xtls-rprx-vision', security: 'reality', sni: config.sni || DEFAULT_REALITY_SNI, fp: 'chrome', type: 'tcp' });
    if (config.realityPublicKey) q.set('pbk', config.realityPublicKey);
    if (config.realityShortId) q.set('sid', config.realityShortId);
    return `vless://${encodeURIComponent((config.clientPassword || config.password))}@${cleanHost}:${config.port}?${q.toString()}#${encodeURIComponent(config.remark)}`;
  }
  if (config.protocol === 'vless-ws') {
    const q = new URLSearchParams({ encryption: 'none', security: 'none', type: 'ws', path: config.wsPath || '/tip-ws', host: cleanHost });
    return `vless://${encodeURIComponent((config.clientPassword || config.password))}@${cleanHost}:${config.port}?${q.toString()}#${encodeURIComponent(config.remark)}`;
  }
  if (config.protocol === 'vless-grpc') {
    const q = new URLSearchParams({ encryption: 'none', security: 'none', type: 'grpc', serviceName: config.grpcServiceName || 'tip-grpc', mode: 'gun' });
    return `vless://${encodeURIComponent((config.clientPassword || config.password))}@${cleanHost}:${config.port}?${q.toString()}#${encodeURIComponent(config.remark)}`;
  }
  if (config.protocol === 'vmess') {
    const payload = { v: '2', ps: config.remark, add: cleanHost, port: String(config.port), id: (config.clientPassword || config.password), aid: '0', scy: 'auto', net: 'tcp', type: 'none', host: '', path: '', tls: '', sni: '', alpn: '', fp: '' };
    return `vmess://${btoa(JSON.stringify(payload))}`;
  }
  if (config.protocol === 'trojan') {
    const q = new URLSearchParams({ type: 'tcp', allowInsecure: effectiveCertPin(config) ? '1' : '0' });
    if (config.sni) q.set('sni', config.sni);
    return `trojan://${encodeURIComponent((config.clientPassword || config.password))}@${cleanHost}:${config.port}?${q.toString()}#${encodeURIComponent(config.remark)}`;
  }
  if (config.protocol === 'ss2022') {
    const userinfo = btoa(`2022-blake3-aes-128-gcm:${(config.clientPassword || config.password)}`).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    return `ss://${userinfo}@${cleanHost}:${config.port}#${encodeURIComponent(config.remark)}`;
  }
  if (config.protocol === 'tuic') {
    const q = new URLSearchParams({ alpn: 'h3', congestion_control: config.tuicCongestion || 'bbr', udp_relay_mode: 'native' });
    if (config.sni) q.set('sni', config.sni);
    if (effectiveCertPin(config)) {
      q.set('pinSHA256', effectiveCertPin(config) as string);
      q.set('insecure', '1');
      q.set('allow_insecure', '1');
    }
    return `tuic://${encodeURIComponent(config.tuicUuid || '')}:${encodeURIComponent((config.clientPassword || config.password))}@${cleanHost}:${config.port}?${q.toString()}#${encodeURIComponent(config.remark)}`;
  }
  if (config.protocol === 'hysteria2') {
    const query = new URLSearchParams();
    if (config.sni) query.set('sni', config.sni);
    if (effectiveCertPin(config)) {
      query.set('pinSHA256', effectiveCertPin(config) as string);
      query.set('insecure', '1');
    }
    query.set('alpn', 'h3');
    if (config.obfsPassword) {
      query.set('obfs', 'salamander');
      query.set('obfs-password', config.obfsPassword);
    }
    const hopping = config.portRangeEnd && config.portRangeEnd > config.port;
    if (hopping) query.set('mport', `${config.port}-${config.portRangeEnd}`);
    const qs = query.toString();
    const authorityPort = hopping ? `${config.port}-${config.portRangeEnd}` : String(config.port);
    return `hysteria2://${encodeURIComponent((config.clientPassword || config.password))}@${cleanHost}:${authorityPort}/${qs ? `?${qs}` : ''}#${encodeURIComponent(config.remark)}`;
  }
  if (config.protocol === 'mtproto') {
    const secret = config.mtprotoSecret || (config.clientPassword || config.password);
    return `https://t.me/proxy?server=${encodeURIComponent(cleanHost)}&port=${config.port}&secret=${encodeURIComponent(secret)}`;
  }
  if (config.protocol === 'http' || config.protocol === 'socks') {
    const scheme = config.protocol === 'http' ? 'http' : 'socks5';
    return `${scheme}://${encodeURIComponent(config.remark)}:${encodeURIComponent((config.clientPassword || config.password))}@${cleanHost}:${config.port}#${encodeURIComponent(config.remark)}`;
  }
  if (config.protocol === 'dokodemo' || config.protocol === 'tun') return '';
  if (config.protocol === 'shadowtls') {
    const q = new URLSearchParams({ version: '3', sni: effectiveSni(config.sni), inner_method: 'chacha20-ietf-poly1305' });
    if (config.shadowtlsInnerKey) q.set('inner_key', config.shadowtlsInnerKey);
    return `shadowtls://${encodeURIComponent((config.clientPassword || config.password))}@${cleanHost}:${config.port}?${q.toString()}#${encodeURIComponent(config.remark)}`;
  }
  // Always sni + insecure=1: self-signed cert, no connect without them.
  const query = `?sni=${encodeURIComponent(effectiveSni(config.sni))}&insecure=1`;
  // Standard AnyTLS URI: anytls://password@host:port?params#remark
  return `anytls://${encodeURIComponent((config.clientPassword || config.password))}@${cleanHost}:${config.port}${query}#${encodeURIComponent(config.remark)}`;
}

/**
 * Full anti-leak sing-box config (>= 1.12). Mirrors server/core.ts
 * generateSingBoxFull: remote DNS inside the tunnel, FakeIP for A/AAAA,
 * final route = proxy, no direct-Iran rule, IPv6 honestly off.
 * TipPro only takes outbounds from this JSON; its DNS/routing come from
 * TipPro's own settings (see the in-panel guide).
 */
export function generateSingBoxJson(config: AnyTlsConfig, host: string): string {
  if (config.protocol === 'amneziawg') {
    // The real endpoint (with the peer private key) is only in the
    // user's TipPro subscription; never fabricate one here.
    return JSON.stringify({ _note: 'Use the TipPro subscription link for this profile: it contains the kernel endpoint.' }, null, 2);
  }
  const cleanHost = (host || '127.0.0.1').trim();
  const cleanSni = effectiveSni(config.sni);
  const full = {
    log: { level: 'info', timestamp: true },
    dns: {
      servers: [
        {
          type: 'https',
          tag: 'dns-remote',
          server: '8.8.8.8',
          path: '/dns-query',
          tls: { enabled: true, server_name: 'dns.google' },
          detour: 'proxy',
        },
        {
          type: 'https',
          tag: 'dns-bootstrap',
          server: '1.1.1.1',
          path: '/dns-query',
          tls: { enabled: true, server_name: 'cloudflare-dns.com' },
          detour: 'direct',
        },
        { type: 'fakeip', tag: 'fakeip', inet4_range: '198.18.0.0/15' },
      ],
      rules: [{ query_type: ['A', 'AAAA'], action: 'route', server: 'fakeip' }],
      final: 'dns-remote',
      strategy: 'ipv4_only',
    },
    inbounds: [
      {
        type: 'tun',
        tag: 'tun-in',
        address: ['172.19.0.1/30'],
        auto_route: true,
        strict_route: true,
        stack: 'mixed',
      },
      { type: 'mixed', tag: 'mixed-in', listen: '127.0.0.1', listen_port: 2080 },
    ],
    outbounds: (() => {
      if (config.protocol === 'ssh') {
        return [
          { type: 'ssh', tag: 'proxy', server: cleanHost, server_port: config.port,
            user: config.sshUsername || 'tip-tunnel', password: (config.clientPassword || config.password),
            ...(config.sshHostKey ? { host_key: [config.sshHostKey] } : {}),
            domain_resolver: { server: 'dns-bootstrap', strategy: 'ipv4_only' } },
          { type: 'direct', tag: 'direct' },
        ];
      }
      if (config.protocol === 'vless') {
        return [
          { type: 'vless', tag: 'proxy', server: cleanHost, server_port: config.port,
            uuid: (config.clientPassword || config.password), flow: 'xtls-rprx-vision',
            tls: { enabled: true, server_name: config.sni || DEFAULT_REALITY_SNI,
              utls: { enabled: true, fingerprint: 'chrome' },
              reality: { enabled: true, public_key: config.realityPublicKey || '', short_id: config.realityShortId || '' } },
            domain_resolver: { server: 'dns-bootstrap', strategy: 'ipv4_only' } },
          { type: 'direct', tag: 'direct' },
        ];
      }
      if (config.protocol === 'tuic') {
        return [
          {
            type: 'tuic', tag: 'proxy', server: cleanHost, server_port: config.port,
            uuid: config.tuicUuid || '', password: (config.clientPassword || config.password),
            congestion_control: config.tuicCongestion || 'bbr',
            udp_relay_mode: 'native', zero_rtt_handshake: false, heartbeat: '10s',
            tls: {
              enabled: true,
              ...(config.sni ? { server_name: config.sni } : {}),
              alpn: ['h3'],
              insecure: config.tlsSource === 'panel' ? false : Boolean(effectiveCertPin(config)),
            },
            domain_resolver: { server: 'dns-bootstrap', strategy: 'ipv4_only' },
          },
          { type: 'direct', tag: 'direct' },
        ];
      }
      if (config.protocol === 'hysteria2') {
        return [
          {
            type: 'hysteria2',
            tag: 'proxy',
            server: cleanHost,
            ...(config.portRangeEnd && config.portRangeEnd > config.port
              ? { server_ports: [`${config.port}:${config.portRangeEnd}`], hop_interval: `${config.hopIntervalSec || 30}s` }
              : { server_port: config.port }),
            ...(config.obfsPassword ? { obfs: { type: 'salamander', password: config.obfsPassword } } : {}),
            password: (config.clientPassword || config.password),
            tls: {
              enabled: true,
              ...(config.sni ? { server_name: config.sni } : {}),
              insecure: config.tlsSource === 'panel' ? false : Boolean(effectiveCertPin(config) || config.insecure),
            },
            domain_resolver: { server: 'dns-bootstrap', strategy: 'ipv4_only' },
          },
          { type: 'direct', tag: 'direct' },
        ];
      }
      // 1.2.4: these protocols previously fell through to an AnyTLS
      // outbound in the panel copy outputs — an AnyTLS client hitting
      // a ShadowTLS server surfaces as inner-SS cipher auth failure.
      if (config.protocol === 'shadowtls') {
        return [
          { type: 'shadowsocks', tag: 'proxy', method: 'chacha20-ietf-poly1305',
            password: config.shadowtlsInnerKey || '', network: 'tcp',
            multiplex: { enabled: true, protocol: 'h2mux', max_connections: 4, padding: true },
            detour: 'proxy-shadowtls',
            domain_resolver: { server: 'dns-bootstrap', strategy: 'ipv4_only' } },
          { type: 'shadowtls', tag: 'proxy-shadowtls', server: cleanHost, server_port: config.port,
            version: 3, password: (config.clientPassword || config.password),
            tls: { enabled: true, server_name: effectiveSni(config.sni), utls: { enabled: true, fingerprint: 'chrome' } },
            domain_resolver: { server: 'dns-bootstrap', strategy: 'ipv4_only' } },
          { type: 'direct', tag: 'direct' },
        ];
      }
      if (config.protocol === 'trojan') {
        return [
          { type: 'trojan', tag: 'proxy', server: cleanHost, server_port: config.port,
            password: (config.clientPassword || config.password),
            tls: { enabled: true, ...(config.sni ? { server_name: config.sni } : {}),
              insecure: config.tlsSource === 'panel' ? false : Boolean(effectiveCertPin(config)) },
            domain_resolver: { server: 'dns-bootstrap', strategy: 'ipv4_only' } },
          { type: 'direct', tag: 'direct' },
        ];
      }
      if (config.protocol === 'ss2022') {
        return [
          { type: 'shadowsocks', tag: 'proxy', server: cleanHost, server_port: config.port,
            method: '2022-blake3-aes-128-gcm', password: (config.clientPassword || config.password), network: 'tcp',
            domain_resolver: { server: 'dns-bootstrap', strategy: 'ipv4_only' } },
          { type: 'direct', tag: 'direct' },
        ];
      }
      if (config.protocol === 'vless-ws' || config.protocol === 'vless-grpc' || config.protocol === 'vmess') {
        const transport = config.protocol === 'vless-ws'
          ? { type: 'ws', path: config.wsPath || '/' }
          : config.protocol === 'vless-grpc'
            ? { type: 'grpc', service_name: config.grpcServiceName || '' }
            : undefined;
        return [
          { type: config.protocol === 'vmess' ? 'vmess' : 'vless', tag: 'proxy', server: cleanHost,
            server_port: config.port, uuid: (config.clientPassword || config.password),
            ...(config.protocol === 'vmess' ? { security: 'auto', alter_id: 0 } : {}),
            ...(transport ? { transport } : {}),
            domain_resolver: { server: 'dns-bootstrap', strategy: 'ipv4_only' } },
          { type: 'direct', tag: 'direct' },
        ];
      }
      const list = effectiveSniList(config);
      const make = (tag: string, sni: string) => ({
        type: 'anytls',
        tag,
        server: cleanHost,
        server_port: config.port,
        password: (config.clientPassword || config.password),
        idle_session_check_interval: '30s',
        idle_session_timeout: '30s',
        min_idle_session: 1,
        tls: { enabled: true, server_name: sni, insecure: true },
        domain_resolver: { server: 'dns-bootstrap', strategy: 'ipv4_only' },
      });
      if (list.length === 1) return [make('proxy', list[0]), { type: 'direct', tag: 'direct' }];
      const tags = list.map((_, i) => `proxy-${i + 1}`);
      return [
        {
          type: 'urltest',
          tag: 'proxy',
          outbounds: tags,
          url: 'https://www.gstatic.com/generate_204',
          interval: '3m',
          tolerance: 50,
        },
        ...list.map((sni, i) => make(tags[i], sni)),
        { type: 'direct', tag: 'direct' },
      ];
    })(),
    route: {
      rules: [
        { action: 'sniff' },
        { protocol: 'dns', action: 'hijack-dns' },
        { ip_is_private: true, outbound: 'direct' },
      ],
      final: 'proxy',
      auto_detect_interface: true,
      default_domain_resolver: { server: 'dns-bootstrap', strategy: 'ipv4_only' },
    },
  };
  return JSON.stringify(full, null, 2);
}

/** Quote a YAML scalar safely (JSON string syntax is valid YAML double-quoted style). */
function yamlQuote(value: string): string {
  return JSON.stringify(value);
}

/**
 * Full anti-leak Mihomo/Clash.Meta config. Mirrors server/core.ts
 * generateClash: fake-ip DNS pinned to PROXY, only private DIRECT rules,
 * MATCH,PROXY, ipv6 off, udp: true (UDP-over-TCP relay).
 */
export function generateClashYaml(config: AnyTlsConfig, host: string): string {
  if (config.protocol === 'amneziawg') {
    return '# AmneziaWG is not supported by Clash/Mihomo; use the TipPro subscription or the AmneziaWG .conf instead.\nproxies: []\n';
  }
  const cleanHost = (host || '127.0.0.1').trim();
  const cleanSni = effectiveSni(config.sni);
  const name = yamlQuote(config.remark);
  const lines = [
    '# TipsTopNetwork AnyTLS — full-tunnel anti-leak config for Mihomo/Clash.Meta',
    'mixed-port: 7890',
    'allow-lan: false',
    'mode: rule',
    'log-level: info',
    'ipv6: false',
    '',
    'tun:',
    '  enable: true',
    '  stack: mixed',
    '  auto-route: true',
    '  auto-detect-interface: true',
    '  strict-route: true',
    '  dns-hijack:',
    '    - any:53',
    '    - tcp://any:53',
    '',
    'dns:',
    '  enable: true',
    '  listen: 127.0.0.1:1053',
    '  ipv6: false',
    '  enhanced-mode: fake-ip',
    '  fake-ip-range: 198.18.0.1/16',
    '  fake-ip-filter-mode: blacklist',
    '  fake-ip-filter:',
    "    - '*.lan'",
    "    - '*.local'",
    "    - '*.home.arpa'",
    "    - '+.pool.ntp.org'",
    '  respect-rules: true',
    '  default-nameserver:',
    '    - 1.1.1.1',
    '    - 8.8.8.8',
    '  proxy-server-nameserver:',
    '    - https://1.1.1.1/dns-query',
    '  nameserver:',
    "    - 'https://8.8.8.8/dns-query#PROXY'",
    "    - 'https://1.1.1.1/dns-query#PROXY'",
    '',
    'sniffer:',
    '  enable: true',
    '  parse-pure-ip: false',
    '  sniff:',
    '    HTTP:',
    '      ports: [80, 8080-8880]',
    '      override-destination: true',
    '    TLS:',
    '      ports: [443, 8443]',
    '      override-destination: false',
    '    QUIC:',
    '      ports: [443, 8443]',
    '      override-destination: false',
    '',
    'proxies:',
  ];
  const isHy2 = config.protocol === 'hysteria2';
  const isTuic = config.protocol === 'tuic';
  const isVless = config.protocol === 'vless';
  const isSsh = config.protocol === 'ssh';
  const isOther = ['shadowtls', 'trojan', 'ss2022', 'vless-ws', 'vless-grpc', 'vmess'].includes(config.protocol ?? '');
  const sniList = isHy2 || isTuic || isVless || isSsh || isOther ? [config.sni || ''] : effectiveSniList(config);
  const proxyNames = sniList.map((sni) => (sniList.length === 1 ? config.remark : `${config.remark} · ${sni}`));
  if (isHy2) {
    lines.push(
      `  - name: ${yamlQuote(config.remark)}`,
      '    type: hysteria2',
      `    server: ${yamlQuote(cleanHost)}`,
      `    port: ${config.port}`,
      `    password: ${yamlQuote((config.clientPassword || config.password))}`,
      ...(config.sni ? [`    sni: ${yamlQuote(config.sni)}`] : []),
      `    skip-cert-verify: ${config.tlsSource !== 'panel' && (effectiveCertPin(config) || config.insecure) ? 'true' : 'false'}`,
      ...(effectiveCertPin(config) ? [`    fingerprint: ${yamlQuote(effectiveCertPin(config) as string)}`] : []),
      ...(config.portRangeEnd && config.portRangeEnd > config.port
        ? [`    ports: ${yamlQuote(`${config.port}-${config.portRangeEnd}`)}`, `    hop-interval: ${config.hopIntervalSec || 30}`]
        : []),
      ...(config.obfsPassword
        ? ['    obfs: salamander', `    obfs-password: ${yamlQuote(config.obfsPassword)}`]
        : []),
      '    alpn: [h3]',
      '    udp: true',
    );
  }
  if (isTuic) {
    lines.push(
      `  - name: ${yamlQuote(config.remark)}`, '    type: tuic',
      `    server: ${yamlQuote(cleanHost)}`, `    port: ${config.port}`,
      `    uuid: ${yamlQuote(config.tuicUuid || '')}`,
      `    password: ${yamlQuote((config.clientPassword || config.password))}`,
      ...(config.sni ? [`    sni: ${yamlQuote(config.sni)}`] : []),
      '    alpn: [h3]',
      `    skip-cert-verify: ${config.tlsSource !== 'panel' && effectiveCertPin(config) ? 'true' : 'false'}`,
      ...(effectiveCertPin(config) ? [`    fingerprint: ${yamlQuote(effectiveCertPin(config) as string)}`] : []),
      `    congestion-controller: ${config.tuicCongestion || 'bbr'}`,
      '    udp-relay-mode: native', '    reduce-rtt: false', '    udp: true',
    );
  }
  if (isVless) {
    lines.push(
      `  - name: ${yamlQuote(config.remark)}`, '    type: vless',
      `    server: ${yamlQuote(cleanHost)}`, `    port: ${config.port}`,
      `    uuid: ${yamlQuote((config.clientPassword || config.password))}`, '    network: tcp', '    tls: true', '    udp: true',
      '    flow: xtls-rprx-vision',
      `    servername: ${yamlQuote(config.sni || DEFAULT_REALITY_SNI)}`,
      '    client-fingerprint: chrome', '    reality-opts:',
      `      public-key: ${yamlQuote(config.realityPublicKey || '')}`,
      `      short-id: ${yamlQuote(config.realityShortId || '')}`,
    );
  }
  if (isSsh) {
    lines.push(
      `  - name: ${yamlQuote(config.remark)}`, '    type: ssh',
      `    server: ${yamlQuote(cleanHost)}`, `    port: ${config.port}`,
      `    username: ${yamlQuote(config.sshUsername || 'tip-tunnel')}`,
      `    password: ${yamlQuote((config.clientPassword || config.password))}`, '    udp: false',
    );
  }
  if (config.protocol === 'shadowtls') {
    lines.push(
      `  - name: ${yamlQuote(config.remark)}`, '    type: ss',
      `    server: ${yamlQuote(cleanHost)}`, `    port: ${config.port}`,
      '    cipher: chacha20-ietf-poly1305',
      `    password: ${yamlQuote(config.shadowtlsInnerKey || '')}`, '    udp: false',
      '    plugin: shadow-tls', '    plugin-opts:',
      `      host: ${yamlQuote(effectiveSni(config.sni))}`,
      `      password: ${yamlQuote((config.clientPassword || config.password))}`, '      version: 3',
    );
  }
  if (config.protocol === 'trojan') {
    lines.push(
      `  - name: ${yamlQuote(config.remark)}`, '    type: trojan',
      `    server: ${yamlQuote(cleanHost)}`, `    port: ${config.port}`,
      `    password: ${yamlQuote((config.clientPassword || config.password))}`,
      ...(config.sni ? [`    sni: ${yamlQuote(config.sni)}`] : []),
      `    skip-cert-verify: ${config.tlsSource !== 'panel' && effectiveCertPin(config) ? 'true' : 'false'}`,
      '    udp: true',
    );
  }
  if (config.protocol === 'ss2022') {
    lines.push(
      `  - name: ${yamlQuote(config.remark)}`, '    type: ss',
      `    server: ${yamlQuote(cleanHost)}`, `    port: ${config.port}`,
      '    cipher: 2022-blake3-aes-128-gcm',
      `    password: ${yamlQuote((config.clientPassword || config.password))}`, '    udp: true',
    );
  }
  if (config.protocol === 'vless-ws' || config.protocol === 'vless-grpc' || config.protocol === 'vmess') {
    lines.push(
      `  - name: ${yamlQuote(config.remark)}`,
      `    type: ${config.protocol === 'vmess' ? 'vmess' : 'vless'}`,
      `    server: ${yamlQuote(cleanHost)}`, `    port: ${config.port}`,
      `    uuid: ${yamlQuote((config.clientPassword || config.password))}`,
      ...(config.protocol === 'vmess' ? ['    alterId: 0', '    cipher: auto'] : []),
      `    network: ${config.protocol === 'vless-ws' ? 'ws' : config.protocol === 'vless-grpc' ? 'grpc' : 'tcp'}`,
      ...(config.protocol === 'vless-ws' ? ['    ws-opts:', `      path: ${yamlQuote(config.wsPath || '/')}`] : []),
      ...(config.protocol === 'vless-grpc' ? ['    grpc-opts:', `      grpc-service-name: ${yamlQuote(config.grpcServiceName || '')}`] : []),
      '    udp: true',
    );
  }
  (isHy2 || isTuic || isVless || isSsh || isOther ? [] : sniList).forEach((sni, i) => {
    lines.push(
      `  - name: ${yamlQuote(proxyNames[i])}`,
      '    type: anytls',
      `    server: ${yamlQuote(cleanHost)}`,
      `    port: ${config.port}`,
      `    password: ${yamlQuote((config.clientPassword || config.password))}`,
      `    sni: ${yamlQuote(sni)}`,
      '    skip-cert-verify: true',
      '    udp: true',
      '    idle-session-check-interval: 30',
      '    idle-session-timeout: 30',
      '    min-idle-session: 1',
    );
  });
  lines.push(
    '',
    'proxy-groups:',
    '  - name: PROXY',
    sniList.length === 1 ? '    type: select' : '    type: url-test',
    ...(sniList.length === 1
      ? []
      : ["    url: 'https://www.gstatic.com/generate_204'", '    interval: 180', '    tolerance: 50', '    lazy: true']),
    '    proxies:',
    ...proxyNames.map((n) => `      - ${yamlQuote(n)}`),
    '',
    'rules:',
    '  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve',
    '  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve',
    '  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve',
    '  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve',
    '  - IP-CIDR,169.254.0.0/16,DIRECT,no-resolve',
    '  - IP-CIDR6,::1/128,DIRECT,no-resolve',
    '  - IP-CIDR6,fc00::/7,DIRECT,no-resolve',
    '  - IP-CIDR6,fe80::/10,DIRECT,no-resolve',
    '  - MATCH,PROXY',
  );
  return lines.join('\n');
}

/**
 * UUID v4 that also works in insecure contexts (panel opened over plain
 * HTTP by IP before SSL is set up), where crypto.randomUUID is undefined
 * and calling it crashed the whole app to a white screen (1.2.49).
 * crypto.getRandomValues is available in insecure contexts too.
 */
export function generateUuid(): string {
  const bytes = new Uint8Array(16);
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < 16; i++) bytes[i] = Math.floor(Math.random() * 256);
  }
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

export function generateRandomPassword(length = 16): string {
  const charset = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-';
  const values = new Uint8Array(length);
  crypto.getRandomValues(values);
  let out = '';
  for (let i = 0; i < length; i++) out += charset[values[i] % charset.length];
  return out;
}

/** Whole days until expiry; null = unlimited, <= 0 = expired. */
export function daysRemaining(expireAt: string | null): number | null {
  if (!expireAt) return null;
  const diffMs = new Date(expireAt).getTime() - Date.now();
  if (Number.isNaN(diffMs)) return null;
  return Math.ceil(diffMs / (1000 * 60 * 60 * 24));
}

export function formatDate(isoDate: string | null, lang: Lang): string {
  if (!isoDate) return '—';
  const date = new Date(isoDate);
  if (Number.isNaN(date.getTime())) return isoDate;
  return new Intl.DateTimeFormat(lang === 'fa' ? 'fa-IR' : lang === 'ar' ? 'ar-EG' : lang, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  }).format(date);
}

export function formatNumber(value: number, lang: Lang): string {
  return new Intl.NumberFormat(lang === 'fa' ? 'fa-IR' : lang === 'ar' ? 'ar-EG' : lang).format(value);
}

export function formatUptime(totalSeconds: number): string {
  const s = Math.max(0, Math.floor(totalSeconds || 0));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}
