import type { AnyTlsConfig } from '../types';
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

export function effectiveSni(sni?: string | null): string {
  const v = typeof sni === 'string' ? sni.trim().toLowerCase() : '';
  return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(v)
    ? v
    : DEFAULT_SNI;
}

export function generateAnyTlsLink(config: AnyTlsConfig, host: string): string {
  const cleanHost = (host || '127.0.0.1').trim();
  // Always sni + insecure=1: self-signed cert, no connect without them.
  const query = `?sni=${encodeURIComponent(effectiveSni(config.sni))}&insecure=1`;
  // Standard AnyTLS URI: anytls://password@host:port?params#remark
  return `anytls://${encodeURIComponent(config.password)}@${cleanHost}:${config.port}${query}#${encodeURIComponent(config.remark)}`;
}

/**
 * Full anti-leak sing-box config (>= 1.12). Mirrors server/core.ts
 * generateSingBoxFull: remote DNS inside the tunnel, FakeIP for A/AAAA,
 * final route = proxy, no direct-Iran rule, IPv6 honestly off.
 * Hiddify only takes outbounds from this JSON; its DNS/routing come from
 * Hiddify's own settings (see the in-panel guide).
 */
export function generateSingBoxJson(config: AnyTlsConfig, host: string): string {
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
    outbounds: [
      {
        type: 'anytls',
        tag: 'proxy',
        server: cleanHost,
        server_port: config.port,
        password: config.password,
        idle_session_check_interval: '30s',
        idle_session_timeout: '30s',
        min_idle_session: 0,
        tls: {
          enabled: true,
          server_name: cleanSni,
          insecure: true,
        },
        domain_resolver: { server: 'dns-bootstrap', strategy: 'ipv4_only' },
      },
      { type: 'direct', tag: 'direct' },
    ],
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
    `  - name: ${name}`,
    '    type: anytls',
    `    server: ${yamlQuote(cleanHost)}`,
    `    port: ${config.port}`,
    `    password: ${yamlQuote(config.password)}`,
  ];
  lines.push(`    sni: ${yamlQuote(cleanSni)}`);
  lines.push(
    '    skip-cert-verify: true',
    '    udp: true',
    '    idle-session-check-interval: 30',
    '    idle-session-timeout: 30',
    '    min-idle-session: 0',
    '',
    'proxy-groups:',
    '  - name: PROXY',
    '    type: select',
    '    proxies:',
    `      - ${name}`,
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
  return new Intl.DateTimeFormat(lang === 'fa' ? 'fa-IR' : 'en-US', {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  }).format(date);
}

export function formatNumber(value: number, lang: Lang): string {
  return new Intl.NumberFormat(lang === 'fa' ? 'fa-IR' : 'en-US').format(value);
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
