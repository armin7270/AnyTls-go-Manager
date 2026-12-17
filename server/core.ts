// Pure, testable core logic for the TipsTopNetwork AnyTLS Panel.
// No filesystem, network or process access lives in this file.

import crypto from 'crypto';

export const PANEL_VERSION = '1.0.2';

/**
 * Clean SNI presets from the original upstream panel (CreateEditModal):
 * SNI was on by default there with cloudflare.com preselected. AnyTLS
 * presents a self-signed certificate, so a clean camouflage SNI plus
 * insecure=1 is what lets Hiddify/sing-box connect at all; a config
 * without SNI (or with insecure off) simply never connects.
 */
export const SNI_PRESETS = ['cloudflare.com', 'speedtest.net', 'yahoo.com', 'zoom.us'] as const;
export const DEFAULT_SNI: string = SNI_PRESETS[0];

export type ConfigStatus = 'active' | 'disabled' | 'expired';

export interface TrafficHistoryPoint {
  t: string;
  usedBytes: number;
}

export interface StoredConfig {
  id: string;
  remark: string;
  port: number;
  password: string;
  sni: string;
  trafficLimitGB: number;
  trafficUsedBytes: number;
  expireDays: number;
  expireAt: string | null;
  createdAt: string;
  status: ConfigStatus;
  insecure: boolean;
  notes: string;
  tags: string[];
  subToken: string;
  lastCounterBytes?: number | null;
  trafficHistory?: TrafficHistoryPoint[];
  processError?: string;
}

export interface AuditEntry {
  t: string;
  action: string;
  detail: string;
}

export interface AppData {
  admin: {
    username: string;
    passwordHash: string;
    salt: string;
    passwordAlgo?: 'scrypt' | 'pbkdf2-legacy';
    mustChangePassword: boolean;
    // Legacy plaintext field from very old installs. Never written by this
    // version; only read once so it can be upgraded to scrypt and deleted.
    password?: string;
  };
  serverIp: string;
  panelPort: number;
  isStandalone?: boolean;
  publicHost: string;
  settings: {
    firewallAuto: boolean;
    trafficAccounting: boolean;
  };
  configs: StoredConfig[];
  auditLog: AuditEntry[];
  /** One-time data migrations already applied, e.g. '1.0.2-sni-insecure'. */
  migrations?: string[];
}

// Single-shape result type (instead of a discriminated union) so it works
// with this project's non-strict tsconfig as well.
export interface ValidationResult<T> {
  ok: boolean;
  value: T;
  error?: string;
  field?: string;
}

function fail<T>(error: string, field?: string): ValidationResult<T> {
  return { ok: false, value: undefined as unknown as T, error, field };
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

const HOSTNAME_RE =
  /^(?=.{1,253}$)[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;

export function isValidHostname(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  const v = value.trim();
  if (!HOSTNAME_RE.test(v)) return false;
  // An all-numeric final label is an IP literal, not a hostname
  // (so "999.1.1.1" is rejected instead of passing as a hostname).
  const lastLabel = v.split('.').pop() || '';
  return !/^\d+$/.test(lastLabel);
}

export function isValidIpv4(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  const parts = value.trim().split('.');
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255 && String(Number(p)) === p.replace(/^0+(?=\d)/, ''));
}

export function isValidIpv6(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  const v = value.trim();
  if (!/^[0-9a-fA-F:]+$/.test(v) || !v.includes(':')) return false;
  // Reject triple colons and more than one "::" compression.
  if (v.includes(':::')) return false;
  const compressions = v.split('::').length - 1;
  if (compressions > 1) return false;
  const groups = v.split(':').filter((g) => g.length > 0);
  if (groups.some((g) => g.length > 4)) return false;
  if (compressions === 0 && groups.length !== 8) return false;
  if (compressions === 1 && groups.length > 7) return false;
  return true;
}

/** Hostname or IP literal (used for publicHost / SNI-style fields). */
export function isValidHost(value: unknown): value is string {
  return isValidHostname(value) || isValidIpv4(value) || isValidIpv6(value);
}

// ---------------------------------------------------------------------------
// Tags
// ---------------------------------------------------------------------------

/** Normalizes tags; throws an Error with a clear message on invalid input. */
export function sanitizeTags(tags: unknown): string[] {
  if (tags === undefined || tags === null) return [];
  if (!Array.isArray(tags)) throw new Error('tags must be an array of strings');
  if (tags.length > 10) throw new Error('At most 10 tags are allowed');
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of tags) {
    if (typeof raw !== 'string') throw new Error('Each tag must be a string');
    const tag = raw.trim();
    if (tag.length < 1 || tag.length > 24) {
      throw new Error('Each tag must be between 1 and 24 characters');
    }
    if (/[\u0000-\u001f\u007f]/.test(tag)) throw new Error('Tags must not contain control characters');
    const key = tag.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      out.push(tag);
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Config input validation
// ---------------------------------------------------------------------------

export interface NormalizedConfigInput {
  remark: string;
  port: number;
  /** undefined means "generate one" (create) or "keep current" (update). */
  password?: string;
  sni: string;
  trafficLimitGB: number;
  expireDays: number;
  notes: string;
  tags: string[];
  insecure: boolean;
}

export function validateConfigInput(
  input: unknown,
  opts: { passwordRequired?: boolean; allowEmptySni?: boolean } = {},
): ValidationResult<NormalizedConfigInput> {
  if (!isPlainObject(input)) return fail('Request body must be a JSON object');

  // remark
  if (typeof input.remark !== 'string') return fail('remark is required and must be a string', 'remark');
  const remark = input.remark.trim();
  if (remark.length < 1 || remark.length > 64) {
    return fail('remark must be between 1 and 64 characters', 'remark');
  }
  if (/[\u0000-\u001f\u007f]/.test(remark)) return fail('remark must not contain control characters', 'remark');

  // port
  if (typeof input.port !== 'number' || !Number.isInteger(input.port) || input.port < 1 || input.port > 65535) {
    return fail('port must be an integer between 1 and 65535', 'port');
  }
  const port = input.port;

  // password (optional; empty string means "not provided")
  let password: string | undefined;
  if (input.password !== undefined && input.password !== null && input.password !== '') {
    if (typeof input.password !== 'string') return fail('password must be a string', 'password');
    if (input.password.length < 8 || input.password.length > 128) {
      return fail('password must be between 8 and 128 characters', 'password');
    }
    if (/[\s\u0000-\u001f\u007f]/.test(input.password)) {
      return fail('password must not contain spaces or control characters', 'password');
    }
    password = input.password;
  } else if (opts.passwordRequired) {
    return fail('password is required', 'password');
  }

  // sni — required since 1.0.2. AnyTLS serves a self-signed certificate;
  // without a clean camouflage SNI the client TLS handshake is rejected
  // (Hiddify never connects). Stored legacy configs are migrated to
  // DEFAULT_SNI on load instead of being rejected (allowEmptySni).
  let sni = '';
  if (input.sni !== undefined && input.sni !== null) {
    if (typeof input.sni !== 'string') return fail('sni must be a string', 'sni');
    sni = input.sni.trim().toLowerCase();
  }
  if (sni === '') {
    if (!opts.allowEmptySni) {
      return fail('sni is required (clean camouflage domain, e.g. cloudflare.com)', 'sni');
    }
  } else if (!isValidHostname(sni)) {
    return fail('sni must be a valid hostname', 'sni');
  }

  // trafficLimitGB
  let trafficLimitGB = 0;
  if (input.trafficLimitGB !== undefined && input.trafficLimitGB !== null) {
    if (
      typeof input.trafficLimitGB !== 'number' ||
      !Number.isFinite(input.trafficLimitGB) ||
      input.trafficLimitGB < 0 ||
      input.trafficLimitGB > 100000
    ) {
      return fail('trafficLimitGB must be a number between 0 and 100000', 'trafficLimitGB');
    }
    trafficLimitGB = input.trafficLimitGB;
  }

  // expireDays
  let expireDays = 30;
  if (input.expireDays !== undefined && input.expireDays !== null) {
    if (
      typeof input.expireDays !== 'number' ||
      !Number.isInteger(input.expireDays) ||
      input.expireDays < 0 ||
      input.expireDays > 3650
    ) {
      return fail('expireDays must be an integer between 0 and 3650', 'expireDays');
    }
    expireDays = input.expireDays;
  }

  // notes
  let notes = '';
  if (input.notes !== undefined && input.notes !== null) {
    if (typeof input.notes !== 'string') return fail('notes must be a string', 'notes');
    if (input.notes.length > 500) return fail('notes must be at most 500 characters', 'notes');
    notes = input.notes;
  }

  // tags
  let tags: string[];
  try {
    tags = sanitizeTags(input.tags);
  } catch (err: any) {
    return fail(err.message, 'tags');
  }

  // insecure
  let insecure = true;
  if (input.insecure !== undefined && input.insecure !== null) {
    if (typeof input.insecure !== 'boolean') return fail('insecure must be a boolean', 'insecure');
    insecure = input.insecure;
  }

  return { ok: true, value: { remark, port, password, sni, trafficLimitGB, expireDays, notes, tags, insecure } };
}

// ---------------------------------------------------------------------------
// Password hashing (scrypt) + legacy verification / migration detection
// ---------------------------------------------------------------------------

export const SCRYPT_PARAMS = { N: 16384, r: 8, p: 1, keylen: 64 } as const;

export function hashPasswordScrypt(
  password: string,
  saltHex?: string,
): { passwordHash: string; salt: string; passwordAlgo: 'scrypt' } {
  const salt = saltHex ? Buffer.from(saltHex, 'hex') : crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, SCRYPT_PARAMS.keylen, {
    N: SCRYPT_PARAMS.N,
    r: SCRYPT_PARAMS.r,
    p: SCRYPT_PARAMS.p,
    maxmem: 64 * 1024 * 1024,
  });
  return { passwordHash: hash.toString('hex'), salt: salt.toString('hex'), passwordAlgo: 'scrypt' };
}

function timingSafeHexEqual(aHex: string, bHex: string): boolean {
  try {
    const a = Buffer.from(aHex, 'hex');
    const b = Buffer.from(bHex, 'hex');
    if (a.length === 0 || a.length !== b.length) return false;
    return crypto.timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

export interface VerifyResult {
  ok: boolean;
  /** True when the stored credential uses a legacy scheme and should be
   *  re-hashed with scrypt after a successful login. */
  needsUpgrade: boolean;
  algo: 'scrypt' | 'pbkdf2-legacy' | 'sha256-legacy' | 'plaintext-legacy' | 'unknown';
}

export function verifyPassword(
  password: string,
  admin: { passwordHash?: string; salt?: string; passwordAlgo?: string; password?: string },
): VerifyResult {
  if (typeof password !== 'string' || !admin) return { ok: false, needsUpgrade: false, algo: 'unknown' };
  const storedHash = typeof admin.passwordHash === 'string' ? admin.passwordHash : '';
  const salt = typeof admin.salt === 'string' ? admin.salt : '';

  // Legacy plaintext field written by very old installers.
  if (typeof admin.password === 'string' && admin.password.length > 0) {
    const a = Buffer.from(password);
    const b = Buffer.from(admin.password);
    const ok = a.length === b.length && crypto.timingSafeEqual(a, b);
    return { ok, needsUpgrade: ok, algo: 'plaintext-legacy' };
  }

  if (!storedHash) return { ok: false, needsUpgrade: false, algo: 'unknown' };

  if (admin.passwordAlgo === 'scrypt') {
    const { passwordHash } = hashPasswordScrypt(password, salt || undefined);
    // If salt was missing/invalid the hash above used a random salt and will
    // simply not match; that is the safe outcome.
    const ok = Boolean(salt) && timingSafeHexEqual(passwordHash, storedHash);
    return { ok, needsUpgrade: false, algo: 'scrypt' };
  }

  // PBKDF2 legacy: pbkdf2Sync(password, salt, 10000, 64, 'sha512') -> 128 hex chars.
  // The old code passed the hex salt *string* as the salt input; keep that.
  if (admin.passwordAlgo === 'pbkdf2-legacy' || (admin.passwordAlgo === undefined && /^[0-9a-f]{128}$/i.test(storedHash))) {
    const candidate = crypto.pbkdf2Sync(password, salt, 10000, 64, 'sha512').toString('hex');
    const ok = timingSafeHexEqual(candidate, storedHash);
    return { ok, needsUpgrade: ok, algo: 'pbkdf2-legacy' };
  }

  // SHA-256 legacy: sha256(password + salt) -> 64 hex chars.
  if (admin.passwordAlgo === undefined && /^[0-9a-f]{64}$/i.test(storedHash)) {
    const candidate = crypto.createHash('sha256').update(password + salt).digest('hex');
    const ok = timingSafeHexEqual(candidate, storedHash);
    return { ok, needsUpgrade: ok, algo: 'sha256-legacy' };
  }

  // Plaintext stored in the hash field (ancient data).
  if (admin.passwordAlgo === undefined) {
    const a = Buffer.from(password);
    const b = Buffer.from(storedHash);
    const ok = a.length === b.length && crypto.timingSafeEqual(a, b);
    return { ok, needsUpgrade: ok, algo: 'plaintext-legacy' };
  }

  return { ok: false, needsUpgrade: false, algo: 'unknown' };
}

// ---------------------------------------------------------------------------
// Expiry helpers
// ---------------------------------------------------------------------------

export function isExpired(
  cfg: Pick<StoredConfig, 'expireAt' | 'trafficLimitGB' | 'trafficUsedBytes'>,
  now: Date = new Date(),
): boolean {
  if (cfg.expireAt) {
    const exp = new Date(cfg.expireAt).getTime();
    if (Number.isFinite(exp) && exp <= now.getTime()) return true;
  }
  if (cfg.trafficLimitGB > 0 && cfg.trafficUsedBytes >= cfg.trafficLimitGB * 1024 * 1024 * 1024) {
    return true;
  }
  return false;
}

/** Whole days remaining (ceil); null when there is no expiry date. */
export function daysRemaining(expireAt: string | null | undefined, now: Date = new Date()): number | null {
  if (!expireAt) return null;
  const exp = new Date(expireAt).getTime();
  if (!Number.isFinite(exp)) return null;
  const days = Math.ceil((exp - now.getTime()) / (24 * 60 * 60 * 1000));
  return days === 0 ? 0 : days;
}

// ---------------------------------------------------------------------------
// Client link / outbound generators
// ---------------------------------------------------------------------------

export interface LinkParams {
  host: string;
  port: number;
  password: string;
  sni?: string;
  insecure?: boolean;
  remark: string;
}

function hostForUrl(host: string): string {
  return isValidIpv6(host) ? `[${host}]` : host;
}

/** SNI actually emitted: the stored one, or the clean default for legacy rows. */
export function effectiveSni(sni?: string | null): string {
  const v = typeof sni === 'string' ? sni.trim().toLowerCase() : '';
  return v && isValidHostname(v) ? v : DEFAULT_SNI;
}

export function generateAnyTlsLink(params: LinkParams): string {
  const query = new URLSearchParams();
  // Always emit sni + insecure=1: the server certificate is self-signed,
  // so a link without them cannot connect in Hiddify/sing-box.
  query.set('sni', effectiveSni(params.sni));
  query.set('insecure', '1');
  const qs = query.toString();
  return (
    `anytls://${encodeURIComponent(params.password)}@${hostForUrl(params.host)}:${params.port}` +
    (qs ? `?${qs}` : '') +
    `#${encodeURIComponent(params.remark)}`
  );
}

export function generateSingBox(params: LinkParams): Record<string, unknown> {
  return {
    type: 'anytls',
    tag: params.remark,
    server: params.host,
    server_port: params.port,
    password: params.password,
    tls: {
      enabled: true,
      server_name: effectiveSni(params.sni),
      insecure: true,
    },
  };
}

function yamlString(value: string): string {
  // JSON double-quoted strings are valid YAML double-quoted scalars.
  return JSON.stringify(value);
}

/**
 * Full anti-leak sing-box config (>= 1.12, the first release with AnyTLS).
 * Remote DNS runs inside the tunnel (detour: proxy), A/AAAA go to FakeIP so
 * the domain is resolved at the server, the final route is the proxy and
 * there is no direct-Iran rule. IPv6 is honestly off (ipv4_only + IPv4 TUN):
 * with no IPv6 egress on the server, IPv6 cannot bypass the tunnel.
 * Note: the Hiddify app only takes outbounds/endpoints from a full JSON and
 * builds DNS/routing from its own settings, so Hiddify users also need the
 * in-app guide; this file is exact for sing-box clients.
 */
export function generateSingBoxFull(params: LinkParams): Record<string, unknown> {
  return {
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
        server: params.host,
        server_port: params.port,
        password: params.password,
        idle_session_check_interval: '30s',
        idle_session_timeout: '30s',
        min_idle_session: 0,
        tls: {
          enabled: true,
          server_name: effectiveSni(params.sni),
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
}

/**
 * Full anti-leak Mihomo/Clash.Meta config. DNS is fake-ip with
 * respect-rules and nameservers pinned to the PROXY group, the only DIRECT
 * rules are private/LAN ranges, and MATCH goes to PROXY (which has no
 * DIRECT member to pick by mistake). ipv6 is off so traffic cannot bypass
 * the tunnel; udp: true enables UDP-over-TCP relay for QUIC/DNS.
 * No ad-filtering DNS and no ECS: ads must resolve cleanly.
 */
export function generateClash(params: LinkParams): string {
  const name = yamlString(params.remark);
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
    `    server: ${yamlString(params.host)}`,
    `    port: ${params.port}`,
    `    password: ${yamlString(params.password)}`,
  ];
  lines.push(`    sni: ${yamlString(effectiveSni(params.sni))}`);
  lines.push(
    `    skip-cert-verify: true`,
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
  return lines.join('\n') + '\n';
}

// ---------------------------------------------------------------------------
// nftables counter parsing + delta accounting
// ---------------------------------------------------------------------------

/**
 * Parses nftables counters named anytls_in_<port> / anytls_out_<port> from
 * either `nft -j list counters` JSON (object or JSON string) or the plain
 * text output of `nft list counters`.
 * Returns a map of port -> total bytes (in + out).
 */
export function parseNftCounters(input: unknown): Record<number, number> {
  const totals: Record<number, number> = {};
  const add = (name: unknown, bytes: unknown) => {
    if (typeof name !== 'string') return;
    const m = /^anytls_(?:in|out)_(\d{1,5})$/.exec(name.trim());
    if (!m) return;
    const port = Number(m[1]);
    const value = typeof bytes === 'number' ? bytes : Number(bytes);
    if (!Number.isFinite(value) || value < 0) return;
    totals[port] = (totals[port] || 0) + value;
  };

  let parsed: unknown = input;
  if (typeof input === 'string') {
    const trimmed = input.trim();
    if (trimmed.startsWith('{')) {
      try {
        parsed = JSON.parse(trimmed);
      } catch {
        parsed = input;
      }
    }
  }

  if (isPlainObject(parsed) && Array.isArray((parsed as any).nftables)) {
    for (const entry of (parsed as any).nftables) {
      if (isPlainObject(entry) && isPlainObject(entry.counter)) {
        add(entry.counter.name, entry.counter.bytes);
      }
    }
    return totals;
  }

  if (typeof input === 'string') {
    // Text form:
    //   counter anytls_in_8443 {
    //       packets 12 bytes 3456
    //   }
    const re = /counter\s+(anytls_(?:in|out)_\d{1,5})\s*\{[^}]*?bytes\s+(\d+)/g;
    let m: RegExpExecArray | null;
    while ((m = re.exec(input)) !== null) {
      add(m[1], Number(m[2]));
    }
  }

  return totals;
}

/**
 * Bytes to add to a config's usage given the current counter total and the
 * last seen total. A missing baseline only establishes the baseline (delta 0)
 * so pre-existing counter history is never double-counted. A counter lower
 * than the baseline means it was reset (reboot / rule recreation), so the
 * whole current value is new traffic.
 */
export function counterDelta(current: number, last: number | null | undefined): number {
  if (!Number.isFinite(current) || current < 0) return 0;
  if (last === null || last === undefined || !Number.isFinite(last)) return 0;
  if (current >= last) return current - last;
  return current;
}

// ---------------------------------------------------------------------------
// Backup validation / normalization
// ---------------------------------------------------------------------------

function normalizeStoredConfig(raw: unknown): ValidationResult<StoredConfig> {
  if (!isPlainObject(raw)) return fail('Each config in the backup must be an object');
  if (typeof raw.id !== 'string' || raw.id.length < 1 || raw.id.length > 128) {
    return fail('Each config in the backup must have a valid id');
  }
  const validated = validateConfigInput(
    {
      remark: raw.remark,
      port: raw.port,
      password: raw.password,
      sni: raw.sni ?? '',
      trafficLimitGB: raw.trafficLimitGB ?? 0,
      expireDays: raw.expireDays ?? 0,
      notes: raw.notes ?? '',
      tags: raw.tags ?? [],
      insecure: raw.insecure ?? true,
    },
    { passwordRequired: true, allowEmptySni: true },
  );
  if (!validated.ok) return fail(validated.error || 'Invalid config in backup', validated.field);
  const v = validated.value;

  const status = raw.status === 'disabled' || raw.status === 'expired' ? raw.status : 'active';
  const trafficUsedBytes =
    typeof raw.trafficUsedBytes === 'number' && Number.isFinite(raw.trafficUsedBytes) && raw.trafficUsedBytes >= 0
      ? raw.trafficUsedBytes
      : 0;
  const expireAt =
    typeof raw.expireAt === 'string' && Number.isFinite(new Date(raw.expireAt).getTime()) ? raw.expireAt : null;
  const createdAt =
    typeof raw.createdAt === 'string' && Number.isFinite(new Date(raw.createdAt).getTime())
      ? raw.createdAt
      : new Date().toISOString();
  const subToken =
    typeof raw.subToken === 'string' && raw.subToken.length >= 16
      ? raw.subToken
      : crypto.randomBytes(24).toString('base64url');
  const history: TrafficHistoryPoint[] = Array.isArray(raw.trafficHistory)
    ? raw.trafficHistory
        .filter(
          (p: any) =>
            isPlainObject(p) && typeof p.t === 'string' && typeof p.usedBytes === 'number' && Number.isFinite(p.usedBytes),
        )
        .slice(-72)
        .map((p: any) => ({ t: p.t, usedBytes: p.usedBytes }))
    : [];

  return {
    ok: true,
    value: {
      id: raw.id,
      remark: v.remark,
      port: v.port,
      password: v.password as string,
      // Legacy rows without SNI get the clean default so their links work.
      sni: effectiveSni(v.sni),
      trafficLimitGB: v.trafficLimitGB,
      trafficUsedBytes,
      expireDays: v.expireDays,
      expireAt,
      createdAt,
      status,
      insecure: v.insecure,
      notes: v.notes,
      tags: v.tags,
      subToken,
      lastCounterBytes:
        typeof raw.lastCounterBytes === 'number' && Number.isFinite(raw.lastCounterBytes)
          ? raw.lastCounterBytes
          : null,
      trafficHistory: history,
      processError: typeof raw.processError === 'string' ? raw.processError.slice(0, 500) : undefined,
    },
  };
}

/**
 * Validates a backup payload: either { version, exportedAt, data },
 * { backup: {...} } (handled by the caller unwrapping one level is also
 * accepted here), or the raw AppData object. Returns normalized AppData.
 */
export function validateBackup(input: unknown): ValidationResult<AppData> {
  if (!isPlainObject(input)) return fail('Backup must be a JSON object');

  let data: unknown = input;
  if (isPlainObject((input as any).backup)) data = (input as any).backup;
  if (isPlainObject(data) && isPlainObject((data as any).data)) data = (data as any).data;
  if (!isPlainObject(data)) return fail('Backup data must be a JSON object');

  const admin = (data as any).admin;
  if (!isPlainObject(admin)) return fail('Backup is missing admin credentials');
  if (typeof admin.username !== 'string' || admin.username.trim().length < 1 || admin.username.length > 64) {
    return fail('Backup admin username is invalid');
  }
  const hasHash = typeof admin.passwordHash === 'string' && admin.passwordHash.length > 0;
  const hasPlaintext = typeof admin.password === 'string' && admin.password.length > 0;
  if (!hasHash && !hasPlaintext) return fail('Backup admin password hash is missing');

  const panelPort =
    typeof (data as any).panelPort === 'number' &&
    Number.isInteger((data as any).panelPort) &&
    (data as any).panelPort >= 1 &&
    (data as any).panelPort <= 65535
      ? (data as any).panelPort
      : 3000;

  const publicHostRaw = (data as any).publicHost;
  let publicHost = '';
  if (publicHostRaw !== undefined && publicHostRaw !== null && publicHostRaw !== '') {
    if (typeof publicHostRaw !== 'string' || !isValidHost(publicHostRaw.trim())) {
      return fail('Backup publicHost is not a valid hostname or IP');
    }
    publicHost = publicHostRaw.trim();
  }

  const settingsRaw = isPlainObject((data as any).settings) ? (data as any).settings : {};
  const settings = {
    firewallAuto: settingsRaw.firewallAuto === true,
    trafficAccounting: settingsRaw.trafficAccounting !== false,
  };

  if (!Array.isArray((data as any).configs)) return fail('Backup configs must be an array');
  const configs: StoredConfig[] = [];
  const seenIds = new Set<string>();
  const seenPorts = new Set<number>();
  for (const rawCfg of (data as any).configs) {
    const normalized = normalizeStoredConfig(rawCfg);
    if (!normalized.ok) return fail(normalized.error || 'Invalid config in backup', normalized.field);
    const cfg = normalized.value;
    if (seenIds.has(cfg.id)) return fail(`Duplicate config id in backup: ${cfg.id}`);
    if (seenPorts.has(cfg.port)) return fail(`Duplicate config port in backup: ${cfg.port}`);
    if (cfg.port === panelPort) return fail(`Config port ${cfg.port} conflicts with the panel port`);
    seenIds.add(cfg.id);
    seenPorts.add(cfg.port);
    configs.push(cfg);
  }

  const auditLog: AuditEntry[] = Array.isArray((data as any).auditLog)
    ? (data as any).auditLog
        .filter((e: any) => isPlainObject(e) && typeof e.t === 'string' && typeof e.action === 'string')
        .slice(-200)
        .map((e: any) => ({
          t: e.t,
          action: String(e.action).slice(0, 64),
          detail: typeof e.detail === 'string' ? e.detail.slice(0, 500) : '',
        }))
    : [];

  const passwordAlgo =
    admin.passwordAlgo === 'scrypt' || admin.passwordAlgo === 'pbkdf2-legacy' ? admin.passwordAlgo : undefined;

  return {
    ok: true,
    value: {
      admin: {
        username: admin.username.trim(),
        passwordHash: hasHash ? (admin.passwordHash as string) : '',
        salt: typeof admin.salt === 'string' ? admin.salt : '',
        passwordAlgo,
        mustChangePassword:
          typeof admin.mustChangePassword === 'boolean' ? admin.mustChangePassword : !passwordAlgo,
        ...(hasPlaintext ? { password: admin.password as string } : {}),
      },
      serverIp: typeof (data as any).serverIp === 'string' ? (data as any).serverIp : '127.0.0.1',
      panelPort,
      isStandalone: (data as any).isStandalone === true,
      publicHost,
      settings,
      configs,
      auditLog,
      migrations: Array.isArray((data as any).migrations)
        ? (data as any).migrations.filter((m: unknown) => typeof m === 'string').slice(0, 50)
        : undefined,
    },
  };
}

// ---------------------------------------------------------------------------
// Log redaction (live logs + diagnostic report must never leak secrets)
// ---------------------------------------------------------------------------

/**
 * Masks secrets in a log line before it is stored, shown, copied or shared.
 * - every known secret value (config passwords, subscription tokens,
 *   session tokens) is replaced, including its URL-encoded form
 * - anytls://PASSWORD@host links, Authorization/Bearer headers,
 *   password=/token=/secret= pairs and /sub/<token> paths are masked
 * - client IPv4 addresses are partially masked (a.b.*.*); 0.0.0.0 and
 *   127.0.0.1 stay readable because they identify no user
 * - IPv6 addresses keep only the first group
 */
export function redactLogText(text: string, secrets: string[] = []): string {
  let out = String(text ?? '');

  const known = [...new Set(secrets.filter((s) => typeof s === 'string' && s.length >= 4))].sort(
    (a, b) => b.length - a.length,
  );
  for (const secret of known) {
    out = out.split(secret).join('******');
    const encoded = encodeURIComponent(secret);
    if (encoded !== secret) out = out.split(encoded).join('******');
  }

  out = out.replace(/anytls:\/\/[^@\s/]+@/gi, 'anytls://******@');
  out = out.replace(/(authorization\s*[:=]\s*)(?:bearer\s+)?[^\s,;]+/gi, '$1******');
  out = out.replace(/\bbearer\s+[A-Za-z0-9._~+/=-]{8,}/gi, 'Bearer ******');
  out = out.replace(
    /("(?:password|passwd|pwd|token|subToken|secret|api[-_]?key|session)"\s*:\s*")[^"]*(")/gi,
    '$1******$2',
  );
  out = out.replace(
    /\b(password|passwd|pwd|token|subToken|secret|api[-_]?key|session)(\s*[:=]\s*)[^\s,;&"']+/gi,
    '$1$2******',
  );
  out = out.replace(/\/sub\/[A-Za-z0-9._~-]{8,}/g, '/sub/******');

  out = out.replace(/\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g, (m, a, b) => {
    if (m === '0.0.0.0' || m === '127.0.0.1') return m;
    return `${a}.${b}.*.*`;
  });
  out = out.replace(/\b[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,}\b/g, (m) => {
    // Only mask real IPv6 shapes: a "::" compression or a hex letter.
    // Plain times like 12:53:46 must survive untouched.
    if (!m.includes('::') && !/[a-fA-F]/.test(m)) return m;
    const first = m.split(':').find((g) => g.length > 0) || '';
    return first ? `${first}:****` : '****';
  });

  return out;
}

// ---------------------------------------------------------------------------
// Live log entries
// ---------------------------------------------------------------------------

export type LogLevel = 'info' | 'warn' | 'error';

export interface LogEntry {
  id: number;
  /** ISO timestamp */
  t: string;
  level: LogLevel;
  /** 'panel' or a config id */
  source: string;
  /** Human label, e.g. 'Panel' or the config remark + port */
  sourceLabel: string;
  /** Already redacted message */
  message: string;
}

export interface LogFilter {
  sinceId?: number;
  level?: LogLevel | 'all';
  source?: string;
  limit?: number;
}

export const MAX_LOG_ENTRIES = 1000;
export const MAX_LOG_MESSAGE_CHARS = 2000;

export function filterLogEntries(entries: LogEntry[], filter: LogFilter = {}): LogEntry[] {
  const limit = Math.min(Math.max(filter.limit ?? 300, 1), MAX_LOG_ENTRIES);
  const sinceId = filter.sinceId ?? 0;
  const out = entries.filter((e) => {
    if (e.id <= sinceId) return false;
    if (filter.level && filter.level !== 'all' && e.level !== filter.level) return false;
    if (filter.source && filter.source !== 'all' && e.source !== filter.source) return false;
    return true;
  });
  return out.slice(-limit);
}

// ---------------------------------------------------------------------------
// Core version + process log level parsing
// ---------------------------------------------------------------------------

/**
 * Extracts the anytls-go version from binary output or a process log line.
 * The old parser took the first x.y.z it saw, which for `anytls-server -h`
 * is the default listen address 0.0.0.0 — hence the bogus "v0.0.0" in
 * diagnostics while the process log clearly said anytls/0.0.13.
 */
export function parseCoreVersion(text: string): string | null {
  const t = String(text ?? '');
  const named = /anytls[/\s_-]*v?(\d+)\.(\d+)\.(\d+)/i.exec(t);
  if (named) return `v${named[1]}.${named[2]}.${named[3]}`;
  const labelled = /\bversion[:\s]+v?(\d+)\.(\d+)\.(\d+)/i.exec(t);
  if (labelled) return `v${labelled[1]}.${labelled[2]}.${labelled[3]}`;
  // Bare x.y.z, but never an IP fragment (0.0.0.0, 127.0.0.1, ...).
  const bare = /(?<![\d.])v?(\d+)\.(\d+)\.(\d+)(?![\d.])/.exec(t);
  if (bare && !(bare[1] === '0' && bare[2] === '0' && bare[3] === '0')) {
    return `v${bare[1]}.${bare[2]}.${bare[3]}`;
  }
  return null;
}

/**
 * Real level of an anytls-go log line. The core writes logrus-style
 * `level=info|warning|error` to stderr too, so "came from stderr" must
 * not turn Listening/info lines into errors in diagnostics.
 */
export function classifyLogLevel(message: string, fallback: LogLevel = 'info'): LogLevel {
  const m = /\blevel=(trace|debug|info|warn|warning|error|fatal|panic)\b/i.exec(String(message ?? ''));
  if (!m) return fallback;
  const level = m[1].toLowerCase();
  if (level === 'error' || level === 'fatal' || level === 'panic') return 'error';
  if (level === 'warn' || level === 'warning') return 'warn';
  return 'info';
}

// ---------------------------------------------------------------------------
// Diagnostic report (one-click, secret-free, shareable)
// ---------------------------------------------------------------------------

export interface DiagnosticProcess {
  remark: string;
  port: number;
  status: string;
  pid: number | null;
  listening: boolean;
  error: string;
  /** Camouflage SNI emitted in links (never a secret). */
  sni: string;
  /** insecure=1 emitted in links; must be true for the self-signed cert. */
  insecure: boolean;
}

export interface DiagnosticInput {
  generatedAt: string;
  panelVersion: string;
  coreVersion: string;
  coreInstalled: boolean;
  standalone: boolean;
  osInfo: string;
  uptimeSeconds: number;
  publicHost: string;
  panelPort: number;
  panelListening: boolean;
  /** Server egress as seen from outside; null fields when lookup failed. */
  egress: {
    ipv4: string | null;
    country: string | null;
    city: string | null;
    /** Where the value came from, e.g. 'ipapi.co' — never fabricated. */
    source: string;
    error: string | null;
  };
  serverIpv4: string[];
  serverIpv6: string[];
  dnsResolvers: string[];
  trafficAccounting: {
    enabled: boolean;
    method: string;
    lastSyncAt: string | null;
    error: string | null;
  };
  processes: DiagnosticProcess[];
  /** Recent warn/error lines, already redacted by the caller. */
  recentErrors: string[];
}

export const ANTI_LEAK_CHECKLIST_FA: string[] = [
  'اشتراک تازه را در Hiddify اضافه/به‌روز کن و سرور هلند را انتخاب کن.',
  'Settings ← Inbound ← Service mode = VPN (نه Proxy و نه System proxy)؛ Strict route را دست نزن.',
  'Settings ← Routing ← Region = Other (سایر)؛ اگر Iran ماند، قانون Sites in Iran / سایت‌های ایران را خاموش کن تا مقصدهای ایرانی Direct نروند و IP ایران دیده نشود.',
  'همان‌جا App-based routing خاموش، Auto selection based on region خاموش، Android services خاموش، Ads and malware خاموش (روشنش تبلیغات را می‌بندد) و Bypass LAN روشن بماند.',
  'Resolve destination خاموش و IPv6 = Off (IPv4 only).',
  'Settings ← DNS: ‏Remote DNS روی tcp://8.8.8.8 (یا https://1.1.1.1/dns-query)، ‏Remote DNS domain strategy = IPv4 only، ‏Turn on fake DNS خاموش، Outbound server resolver روی 1.1.1.1 بماند. Private DNS اندروید هم خاموش/خودکار باشد.',
  'اگر تبلیغ یا ویدیو هنوز گیر کرد: Settings ← Routing ← افزودن قانون با Protocol = QUIC و Outbound if match = Block تا اپ سریع به HTTPS روی TCP برگردد.',
  'قطع و وصل کن، کش اپ تبلیغاتی را پاک کن و با تست نشت IP/DNS بررسی کن: فقط IP و DNS سرور هلند باید دیده شود.',
];

export const ANTI_LEAK_CHECKLIST_EN: string[] = [
  'Add/update the new subscription in Hiddify and select the Netherlands server.',
  'Settings > Inbound > Service mode = VPN (not Proxy, not System proxy); leave Strict route untouched.',
  'Settings > Routing > Region = Other; if it stays Iran, turn off the Sites in Iran rule so Iranian destinations do not go Direct and expose your Iran IP.',
  'Same screen: App-based routing off, Auto selection based on region off, Android services off, Ads and malware off (it blocks ads), Bypass LAN on.',
  'Resolve destination off and IPv6 = Off (IPv4 only).',
  'Settings > DNS: Remote DNS tcp://8.8.8.8 (or https://1.1.1.1/dns-query), Remote DNS domain strategy = IPv4 only, Turn on fake DNS off, Outbound server resolver stays 1.1.1.1. Android Private DNS off/automatic too.',
  'If ads or video still stall: Settings > Routing > add a rule with Protocol = QUIC and Outbound if match = Block so apps fall back to HTTPS over TCP quickly.',
  'Reconnect, clear the ad app cache, and verify with an IP/DNS leak test: only the Netherlands server IP/DNS should appear.',
];

export function buildDiagnosticReport(input: DiagnosticInput, lang: 'fa' | 'en' = 'fa'): string {
  const fa = lang === 'fa';
  const L = {
    title: fa ? 'گزارش تشخیصی پنل AnyTLS (بدون رمز و توکن)' : 'AnyTLS Panel diagnostic report (no passwords/tokens)',
    generated: fa ? 'زمان ساخت' : 'Generated',
    panel: fa ? 'نسخه پنل' : 'Panel version',
    core: fa ? 'نسخه هسته anytls-go' : 'anytls-go core version',
    coreMissing: fa ? 'نصب نشده' : 'not installed',
    standalone: fa ? 'نصب مستقل (standalone)' : 'Standalone install',
    os: fa ? 'سیستم‌عامل' : 'OS',
    uptime: fa ? 'آپتایم سرور (ثانیه)' : 'Server uptime (seconds)',
    publicHost: fa ? 'هاست عمومی لینک‌ها' : 'Public host for links',
    auto: fa ? '(خودکار)' : '(auto)',
    panelPort: fa ? 'پورت پنل' : 'Panel port',
    listening: fa ? 'در حال گوش‌دادن' : 'listening',
    notListening: fa ? 'گوش نمی‌دهد' : 'NOT listening',
    egress: fa ? 'خروجی عمومی سرور (egress)' : 'Server public egress',
    egressUnknown: fa ? 'نامشخص' : 'unknown',
    egressSource: fa ? 'منبع' : 'source',
    egressError: fa ? 'خطای خواندن خروجی' : 'egress lookup error',
    serverIpv4: fa ? 'IPv4های سرور' : 'Server IPv4 addresses',
    serverIpv6: fa ? 'IPv6های سرور' : 'Server IPv6 addresses',
    none: fa ? 'ندارد' : 'none',
    dns: fa ? 'DNS resolverهای سرور' : 'Server DNS resolvers',
    traffic: fa ? 'شمارش ترافیک' : 'Traffic accounting',
    trafficOn: fa ? 'روشن' : 'enabled',
    trafficOff: fa ? 'خاموش' : 'disabled',
    lastSync: fa ? 'آخرین همگام‌سازی' : 'last sync',
    processes: fa ? 'پروسس‌های AnyTLS' : 'AnyTLS processes',
    noConfigs: fa ? 'کانفیگی وجود ندارد' : 'no configs',
    pid: 'PID',
    errors: fa ? 'خطاهای اخیر (پاک‌سازی‌شده)' : 'Recent errors (redacted)',
    noErrors: fa ? 'خطای اخیری ثبت نشده' : 'no recent errors',
    checklist: fa ? 'چک‌لیست ضدنشست سمت کلاینت (Hiddify)' : 'Client anti-leak checklist (Hiddify)',
    yes: fa ? 'بله' : 'yes',
    no: fa ? 'نه' : 'no',
  };

  const lines: string[] = [];
  lines.push(`=== ${L.title} ===`);
  lines.push(`${L.generated}: ${input.generatedAt}`);
  lines.push(`${L.panel}: ${input.panelVersion}`);
  lines.push(`${L.core}: ${input.coreInstalled ? input.coreVersion : L.coreMissing}`);
  lines.push(`${L.standalone}: ${input.standalone ? L.yes : L.no}`);
  lines.push(`${L.os}: ${input.osInfo}`);
  lines.push(`${L.uptime}: ${input.uptimeSeconds}`);
  lines.push(`${L.publicHost}: ${input.publicHost || L.auto}`);
  lines.push(
    `${L.panelPort}: ${input.panelPort} (${input.panelListening ? L.listening : L.notListening})`,
  );
  lines.push('');
  const egressPlace = [input.egress.country, input.egress.city].filter(Boolean).join(' / ');
  lines.push(
    `${L.egress}: ${input.egress.ipv4 || L.egressUnknown}${egressPlace ? ` (${egressPlace})` : ''} [${L.egressSource}: ${input.egress.source}]`,
  );
  if (input.egress.error) lines.push(`${L.egressError}: ${input.egress.error}`);
  lines.push(`${L.serverIpv4}: ${input.serverIpv4.length ? input.serverIpv4.join(', ') : L.none}`);
  lines.push(`${L.serverIpv6}: ${input.serverIpv6.length ? input.serverIpv6.join(', ') : L.none}`);
  lines.push(`${L.dns}: ${input.dnsResolvers.length ? input.dnsResolvers.join(', ') : L.none}`);
  lines.push('');
  const ta = input.trafficAccounting;
  lines.push(
    `${L.traffic}: ${ta.enabled ? L.trafficOn : L.trafficOff}, method=${ta.method}` +
      `${ta.lastSyncAt ? `, ${L.lastSync}: ${ta.lastSyncAt}` : ''}${ta.error ? `, error: ${ta.error}` : ''}`,
  );
  lines.push('');
  lines.push(`-- ${L.processes} --`);
  if (input.processes.length === 0) {
    lines.push(L.noConfigs);
  } else {
    for (const p of input.processes) {
      lines.push(
        `- ${p.remark} :${p.port} status=${p.status} ${L.pid}=${p.pid ?? '-'} ` +
          `${p.listening ? L.listening : L.notListening} sni=${p.sni || L.none} insecure=${p.insecure ? '1' : '0'}` +
          `${p.error ? ` error: ${p.error}` : ''}`,
      );
    }
  }
  lines.push('');
  lines.push(`-- ${L.errors} --`);
  if (input.recentErrors.length === 0) lines.push(L.noErrors);
  else for (const e of input.recentErrors.slice(-20)) lines.push(e);
  lines.push('');
  lines.push(`-- ${L.checklist} --`);
  const checklist = fa ? ANTI_LEAK_CHECKLIST_FA : ANTI_LEAK_CHECKLIST_EN;
  checklist.forEach((item, i) => lines.push(`${i + 1}. ${item}`));
  return lines.join('\n') + '\n';
}
