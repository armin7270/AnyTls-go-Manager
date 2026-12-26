// Pure, testable core logic for TipsTopNetwork TipUI.
// No filesystem, network or process access lives in this file.

import crypto from 'crypto';
import {
  normalizeTransport, normalizeTransportSettings, transportAppliesTo,
  xrayStreamSettingsForTransport, transportLinkParams, normalizeFallbacks,
  xrayFallbacks, normalizeBalancers, activeBalancers, balancerTag,
  normalizeSanaeiSettings, stripSanaeiSecrets, isValidMtprotoSecret,
  type TransportType, type TransportSettings, type InboundFallback,
  type BalancerDef, type SanaeiSettings,
} from './sanaei';
export * from './sanaei';

export const PANEL_VERSION = '1.2.60';

/** Official Hysteria2 core pinned by install.sh (HyNetworks/hysteria). */
export const HYSTERIA_VERSION = 'v2.14.1';
export const HYSTERIA_SHA256: Record<string, string> = {
  amd64: '365d2ad2c8c3c5318930ed85f9ed2c204154af4159da327d44253f66fc200115',
  arm64: '01dc94b66fbe0b59e8ccfcc9884bf86436f705aa85d5ad91b41e4392edc2ac18',
};

/** Official Xray core pinned by install.sh (XTLS/Xray-core, zip digests). */
export const XRAY_VERSION = 'v26.11.9';
export const XRAY_SHA256: Record<string, string> = {
  amd64: 'b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82',
  arm64: '64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be',
};
/** Official sing-box core pinned by install.sh (SagerNet/sing-box). */
export const SINGBOX_VERSION = 'v1.14.9';
export const SINGBOX_SHA256: Record<string, string> = {
  amd64: '24cadd90f6907ea0c5786a7dd61a3bfc1aa6b6fd0c4455fcf8737b57f6018f33',
  arm64: '4b5430e10694163a03abe0781213a4e1d9120394c21b65edcd6337d1b3a0d505',
};
export const SS2022_METHOD = '2022-blake3-aes-128-gcm';
/**
 * ShadowTLS inner cipher (1.2.4 fix): legacy AEAD, NOT SS2022.
 * SS2022 inside ShadowTLS failed on the real server with
 * "cipher: message authentication failed" on both operators while
 * every other engine carried traffic: SIP022 adds a +-30s timestamp
 * window, EIH key rules and exact-length base64 PSKs, and several
 * clients mangle that key when converting the detour pair. Legacy
 * AEAD takes the same stored inner key as a plain password and has
 * no clock/EIH fragility. 1.2.8: chacha20-ietf-poly1305, not
 * xchacha20: Hiddify still produced "chacha20poly1305: message
 * authentication failed" on the real server (both operators) while
 * the identical xchacha pair passed locally on sing-box, so the
 * client does not carry xchacha through faithfully; chacha20 is the
 * inner cipher every ShadowTLS client implements identically.
 * Existing configs keep their inner key value; clients must refresh
 * the subscription once after updating.
 * 1.2.25: the inner Shadowsocks inbound now enables multiplex (like
 * Trojan/SS2022) and the client pair requests h2mux. TipPro/Hiddify
 * can inject mux into Shadowsocks outbounds; without server-side
 * multiplex that stream broke inside ShadowTLS while the plain pair
 * passed locally. Plain (non-mux) clients still work: sing-box
 * accepts both on a multiplex-enabled inbound (verified with real
 * sing-box traffic, direct + location detour).
 */
export const SHADOWTLS_INNER_METHOD = 'chacha20-ietf-poly1305';

/**
 * Loopback inner-SS port for one ShadowTLS inbound (1.2.25). The old
 * formula (30000 + publicPort % 20000) was never checked against other
 * configs: a public TCP config or another ShadowTLS inner inbound on
 * the same port made the detour land on the wrong listener (inner
 * cipher auth failure) or the core fail to bind. Preferred port is
 * kept when free so existing healthy configs do not move.
 */
export function allocateShadowTlsInnerPort(
  configs: Array<{ id?: string; protocol?: string; port?: number; portRangeEnd?: number; shadowtlsInnerPort?: number }>,
  preferred?: number,
  excludeId?: string,
): number {
  const used = new Set<number>();
  for (const c of configs) {
    if (excludeId && c.id === excludeId) continue;
    const proto = normalizeProtocol(c.protocol);
    // 1.2.33: port numbers are unique panel-wide regardless of
    // transport, so UDP/hop ranges reserve their numbers too.
    if (typeof c.port === 'number') {
      const end = proto === 'hysteria2' && typeof c.portRangeEnd === 'number' && c.portRangeEnd > c.port ? c.portRangeEnd : c.port;
      for (let n = c.port; n <= end; n++) used.add(n);
    }
    if (proto === 'shadowtls' && typeof c.shadowtlsInnerPort === 'number') used.add(c.shadowtlsInnerPort);
  }
  const free = (port: unknown): port is number =>
    typeof port === 'number' && Number.isInteger(port) && port >= 1024 && port <= 65535 &&
    !(port >= 19000 && port <= 19999) && !used.has(port);
  if (free(preferred)) return preferred;
  for (let port = 30000; port <= 49999; port++) if (free(port)) return port;
  for (let port = 50000; port <= 65435; port++) if (free(port)) return port;
  return 30000;
}

/**
 * 1.2.33 port-collision repair plan. Before 1.2.33 the allocator only
 * avoided same-transport clashes, so one profile could hold e.g.
 * AnyTLS 20000/tcp while Hysteria2 hopped 20000-20099/udp and TUIC
 * sat on 20100/udp: nft counters are protocol-prefixed, but SS2022's
 * counter also counts UDP on its number, ufw rules and the diagnostic
 * become ambiguous, and any future same-number bind breaks. Port
 * numbers are now unique panel-wide. This pure planner keeps, in
 * priority order (kernel, Hysteria2 hop ranges, TUIC, then oldest
 * first), every config whose number/range is still free and moves
 * later colliders to the next free 100-step port (hop range moves
 * with its base). Shared-inbound members share their primary's port
 * by design and are never moved separately. Credentials untouched.
 */
export interface PortRepairMove { id: string; from: number; to: number; portRangeEnd?: number }
export function planPortCollisionRepair(
  configs: Array<{ id: string; protocol?: string; port?: number; portRangeEnd?: number; inboundId?: string; createdAt?: string; locationTwin?: boolean; shadowtlsInnerPort?: number }>,
  reserved: number[] = [],
): PortRepairMove[] {
  const rank = (proto: string) => proto === 'amneziawg' ? 0 : proto === 'hysteria2' ? 1 : proto === 'tuic' ? 2 : 3;
  const primaries = configs.filter((c) => !c.inboundId || c.inboundId === c.id);
  const ordered = [...primaries].sort((a, b) =>
    rank(normalizeProtocol(a.protocol)) - rank(normalizeProtocol(b.protocol)) ||
    String(a.createdAt || '').localeCompare(String(b.createdAt || '')) ||
    a.id.localeCompare(b.id));
  const used = new Set<number>(reserved);
  for (let n = 19000; n <= 19999; n++) used.add(n);
  // ShadowTLS inner ports are NOT reserved here: if an inner port
  // collides with a public number the inner port moves (normalize
  // reallocates it), never the public config.
  const rangeOf = (c: { protocol?: string; port?: number; portRangeEnd?: number }, port: number) =>
    normalizeProtocol(c.protocol) === 'hysteria2' && typeof c.portRangeEnd === 'number' && c.portRangeEnd > (c.port || 0)
      ? port + (c.portRangeEnd - (c.port || 0)) : port;
  const free = (lo: number, hi: number) => { for (let n = lo; n <= hi; n++) if (used.has(n)) return false; return true; };
  const claim = (lo: number, hi: number) => { for (let n = lo; n <= hi; n++) used.add(n); };
  // Reserve every existing number first so a moved config never
  // lands on a later config that was perfectly fine where it was.
  for (const c of primaries) {
    if (typeof c.port === 'number' && c.port > 0) claim(c.port, rangeOf(c, c.port));
  }
  const kept = new Set<number>(reserved);
  for (let n = 19000; n <= 19999; n++) kept.add(n);
  const moves: PortRepairMove[] = [];
  for (const c of ordered) {
    if (typeof c.port !== 'number' || c.port <= 0) continue;
    const end = rangeOf(c, c.port);
    let clash = false;
    for (let n = c.port; n <= end; n++) if (kept.has(n)) clash = true;
    if (!clash) { for (let n = c.port; n <= end; n++) kept.add(n); continue; }
    let port = 20000;
    while (port < 65436 && !free(port, rangeOf(c, port))) port += 100;
    if (port >= 65436) continue;
    const newEnd = rangeOf(c, port);
    claim(port, newEnd);
    for (let n = port; n <= newEnd; n++) kept.add(n);
    moves.push({ id: c.id, from: c.port, to: port, portRangeEnd: newEnd > port ? newEnd : undefined });
  }
  return moves;
}
/** SS2022 key check: base64 of 16 bytes (aes-128) or 32 bytes (aes-256). */
export function isValidSs2022Key(v: unknown): v is string {
  if (typeof v !== 'string' || !/^[A-Za-z0-9+/]+={0,2}$/.test(v)) return false;
  try { const n = Buffer.from(v, 'base64').length; return n === 16 || n === 32; } catch { return false; }
}
export function generateSs2022Key(): string {
  return crypto.randomBytes(16).toString('base64');
}

/** Reality destination presets: real TLS sites that support HTTP/2. */
export const REALITY_SNI_PRESETS = ['www.microsoft.com', 'www.apple.com', 'www.amazon.com', 'dl.google.com'] as const;
/** Reality dest scan candidates (1.1.8): real sites expected to offer
 *  TLS 1.3 + HTTP/2; the scan verifies both from the server and ranks by
 *  two-sided latency. A dest that fails either check is rejected honestly. */
export const REALITY_SCAN_CANDIDATES: string[] = [
  ...REALITY_SNI_PRESETS,
  'www.google.com',
  'www.cloudflare.com',
  'www.yahoo.com',
  'www.bing.com',
];
export const DEFAULT_REALITY_SNI: string = REALITY_SNI_PRESETS[0];
export const REALITY_FLOW = 'xtls-rprx-vision';
export function isValidUuid(v: unknown): v is string {
  return typeof v === 'string' && /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/.test(v);
}
/** X25519 Reality keypair as base64url (same encoding as `xray x25519`). */
export function generateRealityKeyPair(): { privateKey: string; publicKey: string } {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('x25519');
  const priv = privateKey.export({ format: 'jwk' }) as { d?: string };
  const pub = publicKey.export({ format: 'jwk' }) as { x?: string };
  if (!priv.d || !pub.x) throw new Error('X25519 key generation failed');
  return { privateKey: priv.d, publicKey: pub.x };
}
export function generateRealityShortId(): string {
  return crypto.randomBytes(4).toString('hex');
}

/**
 * Clean SNI presets from the original upstream panel (CreateEditModal):
 * SNI was on by default there with cloudflare.com preselected. AnyTLS
 * presents a self-signed certificate, so a clean camouflage SNI plus
 * insecure=1 is what lets TipPro/sing-box connect at all; a config
 * without SNI (or with insecure off) simply never connects.
 */
export const SNI_PRESETS = ['cloudflare.com', 'speedtest.net', 'yahoo.com', 'zoom.us'] as const;
export const DEFAULT_SNI: string = SNI_PRESETS[0];

/** SNI scan candidates: upstream presets + well-known clean domains.
 *  A suggestion list only — the scan ranks them, TipPro proves them. */
export const SNI_SCAN_CANDIDATES: string[] = [
  ...SNI_PRESETS,
  'www.google.com',
  'www.microsoft.com',
  'www.apple.com',
  'www.amazon.com',
];
export const SNI_SCAN_MAX_CANDIDATES = 12;

// ---------------------------------------------------------------------------
// TLS center (1.2.0): one place for the panel certificate, Reality
// destinations and AnyTLS SNIs, plus the per-config TLS source choice for
// Hysteria2/Trojan. Defaults reproduce the pre-1.2.0 behaviour exactly:
// 'auto' = panel domain certificate when SSL is active, otherwise a
// per-config self-signed certificate pinned by the client.
// ---------------------------------------------------------------------------

/** Where a Hysteria2/Trojan config gets its TLS certificate. */
export type TlsSource = 'auto' | 'panel' | 'self-signed';
export function normalizeTlsSource(value: unknown): TlsSource {
  return value === 'panel' || value === 'self-signed' ? value : 'auto';
}
/** Protocols whose certificate source can be chosen in the TLS center. */
export function isTlsSourceProtocol(p: unknown): boolean {
  const v = normalizeProtocol(p);
  return v === 'hysteria2' || v === 'trojan' || v === 'tuic';
}

/** Central, user-editable catalogs shown in the TLS center. */
export interface TlsCenter {
  /** Reality destination/SNI candidates (real TLS 1.3 + HTTP/2 sites). */
  realityDests: string[];
  /** AnyTLS camouflage SNI candidates. */
  anytlsSnis: string[];
}
export const TLS_CENTER_MAX = 24;
export function defaultTlsCenter(): TlsCenter {
  return { realityDests: [...REALITY_SNI_PRESETS], anytlsSnis: [...SNI_PRESETS] };
}

function cleanHostnameList(raw: unknown, max: number): string[] {
  if (!Array.isArray(raw)) return [];
  const out: string[] = [];
  for (const item of raw) {
    if (typeof item !== 'string') continue;
    const d = item.trim().toLowerCase();
    if (d && isValidHostname(d) && !out.includes(d)) out.push(d);
    if (out.length >= max) break;
  }
  return out;
}

/**
 * Normalizes stored TLS-center data (safe migration): a missing center is
 * seeded from the presets, a stored catalog is kept as the user left it,
 * and destinations/SNIs already used by existing configs are merged in so
 * nothing Armin already runs disappears from the center. Configs
 * themselves are never rewritten here.
 */
export function normalizeTlsCenter(
  raw: unknown,
  configs: Array<Pick<StoredConfig, 'protocol' | 'sni' | 'sniList'>> = [],
): TlsCenter {
  const stored = isPlainObject(raw) ? raw : null;
  const realityDests = stored && Array.isArray((stored as any).realityDests)
    ? cleanHostnameList((stored as any).realityDests, TLS_CENTER_MAX)
    : [...REALITY_SNI_PRESETS];
  const anytlsSnis = stored && Array.isArray((stored as any).anytlsSnis)
    ? cleanHostnameList((stored as any).anytlsSnis, TLS_CENTER_MAX)
    : [...SNI_PRESETS];
  for (const cfg of configs || []) {
    const proto = normalizeProtocol(cfg.protocol);
    const used = [cfg.sni, ...(Array.isArray(cfg.sniList) ? cfg.sniList : [])];
    for (const item of used) {
      const d = typeof item === 'string' ? item.trim().toLowerCase() : '';
      if (!d || !isValidHostname(d)) continue;
      if (proto === 'vless' && !realityDests.includes(d) && realityDests.length < TLS_CENTER_MAX) {
        realityDests.push(d);
      }
      if (proto === 'anytls' && !anytlsSnis.includes(d) && anytlsSnis.length < TLS_CENTER_MAX) {
        anytlsSnis.push(d);
      }
    }
  }
  return { realityDests, anytlsSnis };
}

/** Validates a TLS-center catalog update from the panel UI. */
export function validateTlsCenterInput(input: unknown): ValidationResult<TlsCenter> {
  if (!isPlainObject(input)) return fail('Request body must be a JSON object');
  const check = (value: unknown, field: string): ValidationResult<string[]> => {
    if (!Array.isArray(value)) return fail(`${field} must be an array of hostnames`, field);
    if (value.length < 1 || value.length > TLS_CENTER_MAX) {
      return fail(`${field} must contain 1 to ${TLS_CENTER_MAX} hostnames`, field);
    }
    const out: string[] = [];
    for (const item of value) {
      if (typeof item !== 'string' || !isValidHostname(item.trim().toLowerCase())) {
        return fail(`${field} entries must be valid hostnames`, field);
      }
      const d = item.trim().toLowerCase();
      if (!out.includes(d)) out.push(d);
    }
    return { ok: true, value: out };
  };
  const reality = check((input as any).realityDests, 'realityDests');
  if (!reality.ok) return fail(reality.error || 'Invalid realityDests', reality.field);
  const anytls = check((input as any).anytlsSnis, 'anytlsSnis');
  if (!anytls.ok) return fail(anytls.error || 'Invalid anytlsSnis', anytls.field);
  return { ok: true, value: { realityDests: reality.value, anytlsSnis: anytls.value } };
}

export interface TlsCenterUsage {
  remark: string;
  protocol: ConfigProtocol;
  port: number;
}
export interface TlsCenterEntry {
  domain: string;
  usedBy: TlsCenterUsage[];
}
export interface TlsSelection {
  id: string;
  remark: string;
  protocol: ConfigProtocol;
  port: number;
  status: ConfigStatus;
  /** Hysteria2/Trojan only: chosen certificate source. */
  tlsSource?: TlsSource;
  /** Effective TLS server_name / Reality dest / AnyTLS SNI. */
  serverName: string;
  /** AnyTLS/Reality rotating list, when present. */
  sniList?: string[];
  /** Hysteria2/Trojan: how the client verifies the certificate now. */
  certMode?: 'domain' | 'pinSHA256' | 'none';
}
export interface TlsCenterView {
  panelCert: {
    domain: string;
    status: SslStatus;
    active: boolean;
    provider: SslProvider;
    /** Human ACME method for the stored provider. */
    acmeMethod: string;
    issuer: string | null;
    issuedAt: string | null;
    expiresAt: string | null;
    daysLeft: number | null;
    certDomains: string[];
    httpsPort: number | null;
  };
  realityDests: TlsCenterEntry[];
  anytlsSnis: TlsCenterEntry[];
  selections: TlsSelection[];
}

/**
 * Resolves what a Hysteria2/Trojan config actually presents to clients
 * under its chosen TLS source. 'auto' keeps the historical rule (pin
 * wins while present, else the active panel domain). 'panel' never emits
 * a pin; 'self-signed' never emits the panel domain. No secrets: the pin
 * is the public certificate fingerprint already sent in subscriptions.
 */
export function resolveTlsLinkParams(
  cfg: Pick<StoredConfig, 'protocol' | 'sni' | 'certPinSha256' | 'tlsSource'>,
  ssl?: SslState | null,
  host = '',
): {
  tlsSource: TlsSource;
  certDomain?: string;
  certPinSha256?: string;
  serverName: string;
  certMode: 'domain' | 'pinSHA256' | 'none';
} {
  const tlsSource = normalizeTlsSource(cfg.tlsSource);
  const proto = normalizeProtocol(cfg.protocol);
  const sslDomain = typeof ssl?.domain === 'string' ? ssl.domain.trim().toLowerCase() : '';
  const sslActive = ssl?.status === 'active' && isValidHostname(sslDomain);
  const storedSni = typeof cfg.sni === 'string' ? cfg.sni.trim().toLowerCase() : '';
  const localName = proto === 'trojan' ? 'trojan.local' : proto === 'tuic' ? 'tuic.local' : 'hysteria2.local';
  if (tlsSource === 'self-signed') {
    const serverName =
      storedSni && isValidHostname(storedSni) && storedSni !== sslDomain ? storedSni : localName;
    return {
      tlsSource,
      certPinSha256: cfg.certPinSha256 || undefined,
      serverName,
      certMode: cfg.certPinSha256 ? 'pinSHA256' : 'none',
    };
  }
  if (tlsSource === 'panel') {
    return {
      tlsSource,
      certDomain: sslActive ? sslDomain : undefined,
      serverName: sslActive ? sslDomain : storedSni && isValidHostname(storedSni) ? storedSni : '',
      certMode: sslActive ? 'domain' : 'none',
    };
  }
  if (cfg.certPinSha256) {
    return {
      tlsSource,
      certPinSha256: cfg.certPinSha256,
      serverName:
        storedSni && isValidHostname(storedSni)
          ? storedSni
          : isValidHostname(host)
            ? host.toLowerCase()
            : localName,
      certMode: 'pinSHA256',
    };
  }
  if (sslActive) {
    return { tlsSource, certDomain: sslDomain, serverName: sslDomain, certMode: 'domain' };
  }
  return {
    tlsSource,
    serverName: storedSni && isValidHostname(storedSni) ? storedSni : '',
    certMode: 'none',
  };
}

/** One-screen TLS center view: panel cert + catalogs + live selections. */
export function buildTlsCenterView(input: {
  ssl?: SslState | null;
  tlsCenter?: unknown;
  configs: StoredConfig[];
  now?: Date;
}): TlsCenterView {
  const ssl = normalizeSslState(input.ssl);
  const configs = Array.isArray(input.configs) ? input.configs : [];
  const center = normalizeTlsCenter(input.tlsCenter, configs);
  const method = ACME_METHODS.find((m) => m.id === ssl.provider);
  const usageFor = (domain: string, proto: ConfigProtocol): TlsCenterUsage[] =>
    configs
      .filter((c) => {
        if (normalizeProtocol(c.protocol) !== proto) return false;
        const used = [c.sni, ...(Array.isArray(c.sniList) ? c.sniList : [])]
          .map((d) => (typeof d === 'string' ? d.trim().toLowerCase() : ''));
        return used.includes(domain);
      })
      .map((c) => ({ remark: c.remark, protocol: proto, port: c.port }));
  const selections: TlsSelection[] = configs
    .filter((c) => ['anytls', 'vless', 'hysteria2', 'trojan', 'tuic'].includes(normalizeProtocol(c.protocol)))
    .map((c) => {
      const proto = normalizeProtocol(c.protocol);
      if (isTlsSourceProtocol(proto)) {
        const resolved = resolveTlsLinkParams(c, ssl);
        return {
          id: c.id, remark: c.remark, protocol: proto, port: c.port, status: c.status,
          tlsSource: resolved.tlsSource, serverName: resolved.serverName,
          certMode: resolved.certMode,
        };
      }
      const list = effectiveSniList({ sni: c.sni, sniList: c.sniList });
      return {
        id: c.id, remark: c.remark, protocol: proto, port: c.port, status: c.status,
        serverName: proto === 'vless' ? (c.sni || DEFAULT_REALITY_SNI) : list[0],
        sniList: list,
      };
    })
    .sort((a, b) => protocolRank(a.protocol) - protocolRank(b.protocol) || a.port - b.port);
  return {
    panelCert: {
      domain: ssl.domain,
      status: ssl.status,
      active: ssl.status === 'active' && Boolean(ssl.domain),
      provider: ssl.provider,
      acmeMethod: method ? method.challenge : ssl.provider,
      issuer: ssl.issuer ?? null,
      issuedAt: ssl.issuedAt ?? null,
      expiresAt: ssl.expiresAt,
      daysLeft: sslDaysLeft(ssl.expiresAt, input.now || new Date()),
      certDomains: ssl.certDomains || [],
      httpsPort: ssl.httpsPort ?? null,
    },
    realityDests: center.realityDests.map((domain) => ({ domain, usedBy: usageFor(domain, 'vless') })),
    anytlsSnis: center.anytlsSnis.map((domain) => ({ domain, usedBy: usageFor(domain, 'anytls') })),
    selections,
  };
}

/** Private/reserved IP check so the server-side scan can never be aimed
 *  at internal addresses (SSRF guard). */
export function isPrivateOrReservedIp(ip: string): boolean {
  const v = String(ip || '').trim().toLowerCase().replace(/^\[|\]$/g, '').split('%')[0];
  if (v.includes(':')) {
    // IPv4-mapped/compatible forms are judged by the embedded IPv4.
    const mapped = /^::(?:ffff:)?(\d{1,3}(?:\.\d{1,3}){3})$/.exec(v);
    if (mapped) return isPrivateOrReservedIp(mapped[1]);
    // URL normalization rewrites ::ffff:127.0.0.1 as ::ffff:7f00:1.
    const mappedHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(v);
    if (mappedHex) {
      const hi = parseInt(mappedHex[1], 16);
      const lo = parseInt(mappedHex[2], 16);
      return isPrivateOrReservedIp(`${hi >> 8}.${hi & 0xff}.${lo >> 8}.${lo & 0xff}`);
    }
    if (/^::ffff:/.test(v)) return true;
    const groups = v.split('::');
    if (groups.length > 2) return true;
    const head = groups[0] ? groups[0].split(':').filter(Boolean) : [];
    const tail = groups.length === 2 && groups[1] ? groups[1].split(':').filter(Boolean) : [];
    const nums = [...head, ...tail].map((g) => parseInt(g, 16));
    if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 0xffff)) return true;
    const first = head.length ? parseInt(head[0], 16) : 0;
    const second = head.length > 1 ? parseInt(head[1], 16) : tail.length && groups.length === 2 ? 0 : 0;
    if (v === '::1' || v === '::') return true;
    if ((first & 0xffc0) === 0xfe80) return true; // link-local fe80::/10
    if ((first & 0xfe00) === 0xfc00) return true; // unique-local fc00::/7
    if ((first & 0xff00) === 0xff00) return true; // multicast ff00::/8
    if (first === 0x2001 && second === 0x0db8) return true; // documentation
    if (first === 0x0100 && (second & 0xffc0) === 0) return true; // discard 100::/64-ish
    if (first === 0x2001 && second === 0x0002) return true; // benchmarking
    return false;
  }
  const parts = v.split('.').map((x) => Number(x));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b, c] = parts;
  return (
    a === 0 || a === 10 || a === 127 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 169 && b === 254) ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 192 && b === 0 && c === 0) ||
    (a === 192 && b === 0 && c === 2) ||
    (a === 198 && (b === 18 || b === 19)) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113) ||
    a >= 224
  );
}

export interface SniProbeResult {
  domain: string;
  ok: boolean;
  ms: number | null;
  error: string | null;
  /** Reality dest check (1.1.8): negotiated TLS version + ALPN from server. */
  tlsVersion?: string | null;
  alpn?: string | null;
}

export interface SniRankEntry {
  domain: string;
  server: SniProbeResult | null;
  browser: SniProbeResult | null;
  /** Lower is better; null when rejected (browser path unreachable). */
  score: number | null;
  rejected: boolean;
  reason: string | null;
}

/**
 * Ranks SNI candidates for the Iran path: the browser probe (from the
 * user's own network in Iran) decides reachability and dominates the
 * score; the server TLS probe is a secondary signal. A candidate the
 * browser cannot reach is rejected no matter how fast the server sees it.
 * This is a suggestion from a scan, never a guarantee — the real proof
 * is connecting in TipPro.
 */
export function rankSniCandidates(
  serverResults: SniProbeResult[],
  browserResults: SniProbeResult[],
): SniRankEntry[] {
  const byDomain = new Map<string, SniRankEntry>();
  const ensure = (domain: string): SniRankEntry => {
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
      e.score = null;
    } else {
      const serverMs = e.server?.ok && e.server.ms !== null ? e.server.ms : 4000;
      e.score = e.browser.ms * 2 + serverMs;
      e.rejected = false;
      e.reason = null;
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

export type ConfigStatus = 'active' | 'disabled' | 'expired';
/** Tunnel protocol of a config (1.1.0 multi-protocol branch, step 1). */
export type ConfigProtocol = 'anytls' | 'hysteria2' | 'ssh' | 'vless' | 'vless-ws' | 'vless-grpc' | 'vmess' | 'trojan' | 'ss2022' | 'tuic' | 'shadowtls' | 'amneziawg' | 'mtproto' | 'http' | 'socks' | 'dokodemo' | 'tun';
/** TUIC congestion control (1.2.1); bbr is the sensible default. */
export type TuicCongestion = 'bbr' | 'cubic' | 'new_reno';
export const TUIC_CONGESTIONS: TuicCongestion[] = ['bbr', 'cubic', 'new_reno'];
export function normalizeTuicCongestion(v: unknown): TuicCongestion {
  return v === 'cubic' || v === 'new_reno' ? v : 'bbr';
}
/** TUIC ALPN is fixed to h3 (QUIC); other values break the handshake. */
export const TUIC_ALPN = ['h3'] as const;
export function normalizeProtocol(value: unknown): ConfigProtocol {
  return value === 'hysteria2' || value === 'ssh' || value === 'vless' ||
    value === 'vless-ws' || value === 'vless-grpc' || value === 'vmess' ||
    value === 'trojan' || value === 'ss2022' || value === 'tuic' || value === 'shadowtls' ||
    value === 'amneziawg' || value === 'mtproto' || value === 'http' || value === 'socks' ||
    value === 'dokodemo' || value === 'tun'
    ? value
    : 'anytls';
}
/** Xray-family protocols (1.1.6 Reality, 1.1.8 WS/gRPC/VMess). */
export function isXrayProtocol(p: unknown): boolean {
  const v = normalizeProtocol(p);
  return v === 'vless' || v === 'vless-ws' || v === 'vless-grpc' || v === 'vmess' ||
    v === 'mtproto' || v === 'dokodemo';
}
/** Trojan with a non-TCP transport runs on Xray (sing-box trojan has no
 *  mKCP/HTTPUpgrade/XHTTP server transport); plain Trojan stays sing-box. */
export function isXrayConfig(cfg: { protocol?: unknown; transport?: unknown }): boolean {
  const v = normalizeProtocol(cfg.protocol);
  if (isXrayProtocol(v)) return true;
  return v === 'trojan' && normalizeTransport(cfg.transport) !== 'tcp';
}
/** sing-box server protocols (1.1.9 Trojan + Shadowsocks 2022). */
export function isSingBoxProtocol(p: unknown): boolean {
  const v = normalizeProtocol(p);
  return v === 'trojan' || v === 'ss2022' || v === 'tuic' || v === 'shadowtls' ||
    v === 'http' || v === 'socks' || v === 'tun';
}
/** UDP-only protocols (own UDP port, ufw UDP rules). */
export function isUdpProtocol(p: unknown): boolean {
  const v = normalizeProtocol(p);
  return v === 'hysteria2' || v === 'tuic' || v === 'amneziawg';
}
/** Kernel-interface protocol (AmneziaWG):
 *  one shared interface per protocol, one peer per user, exact
 *  per-peer counting, direct NAT egress. */
export function isKernelProtocol(p: unknown): boolean {
  const v = normalizeProtocol(p);
  return v === 'amneziawg';
}
/** UUID-credential protocols (client UUID stored in password). */
export function isUuidProtocol(p: unknown): boolean {
  const v = normalizeProtocol(p);
  return v === 'vless' || v === 'vless-ws' || v === 'vless-grpc' || v === 'vmess';
}
/** Display/order rank: TCP protocols first (AnyTLS default), then SSH, then UDP. */
export function protocolRank(p: unknown): number {
  const v = normalizeProtocol(p);
  return v === 'anytls' ? 0 : v === 'vless' ? 1 : v === 'vless-ws' ? 2 : v === 'vless-grpc' ? 3 : v === 'vmess' ? 4 : v === 'trojan' ? 5 : v === 'ss2022' ? 6 : v === 'shadowtls' ? 7 : v === 'ssh' ? 8 : v === 'hysteria2' ? 9 : v === 'tuic' ? 10 : v === 'mtproto' ? 12 : v === 'http' ? 13 : v === 'socks' ? 14 : v === 'dokodemo' ? 15 : v === 'tun' ? 16 : 11;
}
export function protocolLabel(p: unknown): string {
  const v = normalizeProtocol(p);
  return v === 'hysteria2' ? 'Hysteria2' : v === 'ssh' ? 'SSH' : v === 'vless' ? 'VLESS Reality' : v === 'vless-ws' ? 'VLESS WebSocket' : v === 'vless-grpc' ? 'VLESS gRPC' : v === 'vmess' ? 'VMess' : v === 'trojan' ? 'Trojan' : v === 'ss2022' ? 'Shadowsocks 2022' : v === 'tuic' ? 'TUIC' : v === 'shadowtls' ? 'ShadowTLS' : v === 'amneziawg' ? 'AmneziaWG' : v === 'mtproto' ? 'MTProto' : v === 'http' ? 'HTTP' : v === 'socks' ? 'SOCKS5 / Mixed' : v === 'dokodemo' ? 'Dokodemo-door' : v === 'tun' ? 'TUN' : 'AnyTLS';
}

/** Group key of a config: explicit groupId, else its remark (legacy rows). */
export function configGroupKey(cfg: Pick<StoredConfig, 'groupId' | 'remark'>): string {
  const gid = typeof cfg.groupId === 'string' ? cfg.groupId.trim() : '';
  return gid ? `g:${gid}` : `r:${String(cfg.remark || '').trim().toLowerCase()}`;
}

/** All configs in the same user group as `cfg` (itself included, stable order). */
export function groupMembers<T extends Pick<StoredConfig, 'id' | 'groupId' | 'remark' | 'protocol'>>(
  configs: T[],
  cfg: T,
): T[] {
  const key = configGroupKey(cfg);
  const members = configs.filter((c) => configGroupKey(c) === key);
  // AnyTLS first (TCP default), then SSH (TCP), then Hysteria2 (UDP).
  return members.sort((a, b) => protocolRank(a.protocol) - protocolRank(b.protocol));
}

/**
 * Protocols that can honestly run as ONE shared multi-user inbound
 * (1.2.4): Xray clients[] (VLESS/WS/gRPC/VMess), sing-box users[]
 * (Trojan/TUIC/ShadowTLS v3/AnyTLS/SS2022 EIH), Hysteria2 userpass and
 * one sshd with several no-shell accounts. Shared AnyTLS runs on the
 * sing-box core (anytls-go takes a single password); the UI says so.
 */
export const SHARED_INBOUND_PROTOCOLS: ConfigProtocol[] = [
  'anytls', 'vless', 'vless-ws', 'vless-grpc', 'vmess', 'trojan',
  'ss2022', 'shadowtls', 'ssh', 'hysteria2', 'tuic', 'amneziawg',
  // 1.2.36: mtproto users[], http/socks users[] share one port;
  // dokodemo/tun have no per-user auth, so they are not shared.
  'mtproto', 'http', 'socks',
];
export function isSharedInboundProtocol(p: unknown): boolean {
  return SHARED_INBOUND_PROTOCOLS.includes(normalizeProtocol(p));
}

/** All configs sharing cfg's inbound (itself included, creation order). */
export function inboundMembersOf<T extends Pick<StoredConfig, 'id' | 'inboundId' | 'protocol' | 'port' | 'createdAt'>>(
  configs: T[],
  cfg: T,
): T[] {
  if (!cfg.inboundId) return [cfg];
  return configs
    .filter(
      (c) =>
        c.inboundId === cfg.inboundId &&
        normalizeProtocol(c.protocol) === normalizeProtocol(cfg.protocol) &&
        c.port === cfg.port,
    )
    .sort((a, b) => String(a.createdAt).localeCompare(String(b.createdAt)) || a.id.localeCompare(b.id));
}

/** Primary (server-settings owner) of cfg's inbound. */
export function inboundPrimaryOf<T extends Pick<StoredConfig, 'id' | 'inboundId' | 'protocol' | 'port' | 'createdAt'>>(
  configs: T[],
  cfg: T,
): T {
  return inboundMembersOf(configs, cfg)[0] || cfg;
}

export function isSharedInbound<T extends Pick<StoredConfig, 'id' | 'inboundId' | 'protocol' | 'port' | 'createdAt'>>(
  configs: T[],
  cfg: T,
): boolean {
  return inboundMembersOf(configs, cfg).length > 1;
}

/** Hysteria2 userpass username of a shared member (stable, derived). */
export function inboundUsernameOf(cfg: Pick<StoredConfig, 'id' | 'inboundUsername'>): string {
  if (cfg.inboundUsername && /^[A-Za-z0-9_-]{1,32}$/.test(cfg.inboundUsername)) return cfg.inboundUsername;
  return 'u-' + cfg.id.replace(/^cfg-/, '').replace(/[^A-Za-z0-9]/g, '').slice(0, 12);
}

/**
 * Password a client actually sends for cfg. Inside a shared inbound,
 * Hysteria2 userpass is `username:password` and SS2022 EIH is
 * `serverKey:userKey`; every other protocol sends the own credential.
 */
export function effectiveClientPassword(
  cfg: Pick<StoredConfig, 'id' | 'protocol' | 'password' | 'inboundId' | 'inboundUsername'>,
  primary: Pick<StoredConfig, 'sharedServerKey'> | null,
  shared: boolean,
): string {
  if (!shared) return cfg.password;
  const p = normalizeProtocol(cfg.protocol);
  if (p === 'hysteria2') return `${inboundUsernameOf(cfg)}:${cfg.password}`;
  if (p === 'ss2022' && primary?.sharedServerKey) return `${primary.sharedServerKey}:${cfg.password}`;
  return cfg.password;
}


// ---------------------------------------------------------------------------
// First-class inbounds (1.2.35, Sanaei-style section).
// An inbound is a TEMPLATE: protocol + transport + egress location +
// server fields (SNI/host/path/flow/obfs...). A user's membership of an
// inbound is their existing StoredConfig (own credential, own port,
// own counters, same subscription token) stamped with
// inboundTemplateId. Migration groups the historical per-user twins by
// protocol+egress+SNI into templates WITHOUT touching any port,
// credential, token or counter, so live subscriptions keep working.
// A template may carry a fixed port: new members then join ONE shared
// listening port (shared-inbound mechanism, per-client credential).
// port=0 means auto: each new member gets its own unique free port,
// exactly the historical behaviour. Legacy migrated templates are
// port=0; setting a port later applies to future members only and
// never moves existing clients.
// ---------------------------------------------------------------------------

export interface StoredInbound {
  id: string;
  name: string;
  protocol: ConfigProtocol;
  /** 0 = auto per-member port; >0 = fixed shared listening port. */
  port: number;
  enabled: boolean;
  /** Egress outbound id ('direct' or a Tor/Psiphon location id). */
  outboundId: string;
  sni: string;
  /** Ticked rotating-SNI list (1.2.38); rotation only ever uses these. */
  sniList?: string[];
  /** Auto-apply rotating SNI on the interval below (1.2.38). */
  sniRotationEnabled?: boolean;
  sniRotationIntervalMin?: number;
  sniRotatedAt?: string;
  insecure: boolean;
  tlsSource?: TlsSource;
  wsPath?: string;
  grpcServiceName?: string;
  obfsEnabled?: boolean;
  obfsPassword?: string;
  portHopping?: boolean;
  hopIntervalSec?: number;
  tuicCongestion?: TuicCongestion;
  /** 1.2.36 transport (vless/vmess/trojan) + fallbacks + dokodemo target. */
  transport?: TransportType;
  transportPath?: string;
  transportHost?: string;
  mkcpHeaderType?: string;
  mkcpSeed?: string;
  xhttpMode?: string;
  fallbacks?: InboundFallback[];
  dokodemoAddress?: string;
  dokodemoPort?: number;
  dokodemoNetwork?: string;
  /** Included in the default set for new/sales users. */
  isDefault: boolean;
  /** Created by the 1.2.35 migration from historical twins. */
  legacy?: boolean;
  createdAt: string;
  updatedAt: string;
}

/** Transport label shown in the Inbounds section. */
export function inboundTransportOf(protocol: unknown): string {
  const p = normalizeProtocol(protocol);
  return p === 'vless' ? 'TCP + REALITY'
    : p === 'vless-ws' ? 'WebSocket'
    : p === 'vless-grpc' ? 'gRPC'
    : p === 'vmess' ? 'TCP'
    : p === 'hysteria2' || p === 'tuic' ? 'QUIC / UDP'
    : p === 'amneziawg' ? 'UDP (kernel)'
    : p === 'ssh' ? 'TCP (SSH)'
    : p === 'mtproto' ? 'TCP (MTProto)'
    : p === 'http' ? 'TCP (HTTP proxy)'
    : p === 'socks' ? 'TCP+UDP (SOCKS5/Mixed)'
    : p === 'dokodemo' ? 'TCP+UDP (port forward)'
    : p === 'tun' ? 'TUN (not started, see capability)'
    : 'TCP + TLS';
}

/** Grouping key for migrating historical twins into one template. */
export function inboundTemplateKey(
  cfg: Pick<StoredConfig, 'protocol' | 'outboundId' | 'locationTwin' | 'sni' | 'tlsSource'>,
): string {
  const p = normalizeProtocol(cfg.protocol);
  const egress = cfg.outboundId || DIRECT_OUTBOUND_ID;
  // SNI only distinguishes templates where it is a real server field;
  // per-user secret paths (ws/grpc) deliberately do not split groups.
  const sni = ['anytls', 'vless', 'shadowtls'].includes(p) ? (cfg.sni || '') : '';
  return [p, egress, sni, cfg.tlsSource || ''].join('|');
}



/** Clean a ticked rotating-SNI list: hostnames only, deduped, capped. */
export function normalizeSniRotationList(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const out: string[] = [];
  for (const item of raw) {
    if (typeof item !== 'string') continue;
    const d = item.trim().toLowerCase();
    if (d && isValidHostname(d) && !out.includes(d)) out.push(d);
    if (out.length >= 4) break;
  }
  return out;
}

/** Next SNI in the ticked rotation list after `current` (wraps). */
export function nextRotatedSni(list: string[], current: string): string | null {
  const clean = normalizeSniRotationList(list);
  if (clean.length < 2) return null;
  const idx = clean.indexOf((current || '').trim().toLowerCase());
  return clean[(idx + 1) % clean.length];
}

/** Is an inbound's auto SNI rotation due at `nowMs`? */
export function sniRotationDue(
  tpl: Pick<StoredInbound, 'enabled' | 'sniList' | 'sniRotationEnabled' | 'sniRotationIntervalMin' | 'sniRotatedAt' | 'updatedAt'>,
  nowMs: number,
): boolean {
  if (!tpl.enabled || !tpl.sniRotationEnabled) return false;
  if (normalizeSniRotationList(tpl.sniList).length < 2) return false;
  const intervalMin = Math.min(1440, Math.max(5, tpl.sniRotationIntervalMin || 60));
  const last = Date.parse(tpl.sniRotatedAt || tpl.updatedAt || '');
  if (!Number.isFinite(last)) return true;
  return nowMs - last >= intervalMin * 60_000;
}

export function normalizeStoredInbound(raw: unknown): StoredInbound | null {
  if (!raw || typeof raw !== 'object') return null;
  const r = raw as Record<string, unknown>;
  if (typeof r.id !== 'string' || !/^[A-Za-z0-9_-]{1,64}$/.test(r.id)) return null;
  const name = typeof r.name === 'string' ? r.name.trim().slice(0, 64) : '';
  if (!name) return null;
  const port = typeof r.port === 'number' && Number.isInteger(r.port) && r.port >= 0 && r.port <= 65535 ? r.port : 0;
  const now = new Date().toISOString();
  return {
    id: r.id,
    name,
    protocol: normalizeProtocol(r.protocol),
    port,
    enabled: r.enabled !== false,
    outboundId: typeof r.outboundId === 'string' && r.outboundId ? r.outboundId : DIRECT_OUTBOUND_ID,
    sni: typeof r.sni === 'string' ? r.sni.trim().slice(0, 253) : '',
    sniList: normalizeSniRotationList(r.sniList).length ? normalizeSniRotationList(r.sniList) : undefined,
    sniRotationEnabled: r.sniRotationEnabled === true ? true : undefined,
    sniRotationIntervalMin: typeof r.sniRotationIntervalMin === 'number' && r.sniRotationIntervalMin >= 5 && r.sniRotationIntervalMin <= 1440 ? Math.round(r.sniRotationIntervalMin) : undefined,
    sniRotatedAt: typeof r.sniRotatedAt === 'string' && Number.isFinite(Date.parse(r.sniRotatedAt)) ? r.sniRotatedAt : undefined,
    insecure: r.insecure !== false,
    tlsSource: isTlsSourceProtocol(r.protocol) ? normalizeTlsSource(r.tlsSource as TlsSource) : undefined,
    wsPath: typeof r.wsPath === 'string' && /^\/[A-Za-z0-9._~-]{1,64}$/.test(r.wsPath) ? r.wsPath : undefined,
    grpcServiceName: typeof r.grpcServiceName === 'string' && /^[A-Za-z0-9._~-]{1,64}$/.test(r.grpcServiceName) ? r.grpcServiceName : undefined,
    obfsEnabled: r.obfsEnabled === true ? true : undefined,
    obfsPassword: typeof r.obfsPassword === 'string' && r.obfsPassword ? r.obfsPassword : undefined,
    portHopping: r.portHopping === true ? true : undefined,
    hopIntervalSec: typeof r.hopIntervalSec === 'number' && r.hopIntervalSec >= 5 && r.hopIntervalSec <= 120 ? r.hopIntervalSec : undefined,
    tuicCongestion: normalizeProtocol(r.protocol) === 'tuic' ? normalizeTuicCongestion(r.tuicCongestion as TuicCongestion) : undefined,
    ...(transportAppliesTo(normalizeProtocol(r.protocol)) ? normalizeTransportSettings(r) : {}),
    fallbacks: normalizeFallbacks(r.fallbacks).length ? normalizeFallbacks(r.fallbacks) : undefined,
    dokodemoAddress: normalizeProtocol(r.protocol) === 'dokodemo' && typeof r.dokodemoAddress === 'string' && r.dokodemoAddress.trim() ? r.dokodemoAddress.trim().slice(0, 253) : undefined,
    dokodemoPort: normalizeProtocol(r.protocol) === 'dokodemo' && typeof r.dokodemoPort === 'number' && Number.isInteger(r.dokodemoPort) && r.dokodemoPort >= 1 && r.dokodemoPort <= 65535 ? r.dokodemoPort : undefined,
    dokodemoNetwork: normalizeProtocol(r.protocol) === 'dokodemo' && ['tcp', 'udp', 'tcp,udp'].includes(String(r.dokodemoNetwork)) ? String(r.dokodemoNetwork) : undefined,
    isDefault: r.isDefault !== false,
    legacy: r.legacy === true ? true : undefined,
    createdAt: typeof r.createdAt === 'string' ? r.createdAt : now,
    updatedAt: typeof r.updatedAt === 'string' ? r.updatedAt : now,
  };
}

export function normalizeStoredInbounds(raw: unknown): StoredInbound[] {
  if (!Array.isArray(raw)) return [];
  const seen = new Set<string>();
  const out: StoredInbound[] = [];
  for (const item of raw) {
    const ib = normalizeStoredInbound(item);
    if (!ib || seen.has(ib.id)) continue;
    seen.add(ib.id);
    out.push(ib);
  }
  return out;
}

/**
 * Build template inbounds from historical per-user twins and stamp
 * memberships. Pure: returns templates; mutates only
 * cfg.inboundTemplateId. Ports/credentials/tokens/counters untouched.
 * locationName resolves an egress id to a display label.
 */
export function buildInboundTemplatesFromConfigs(
  configs: StoredConfig[],
  locationName: (outboundId: string) => string,
  makeId: () => string,
  existing: StoredInbound[] = [],
): StoredInbound[] {
  const templates = [...existing];
  const byKey = new Map<string, StoredInbound>();
  for (const t of templates) {
    byKey.set(inboundTemplateKey({
      protocol: t.protocol, outboundId: t.outboundId, sni: t.sni, tlsSource: t.tlsSource,
    }), t);
  }
  const now = new Date().toISOString();
  for (const cfg of configs) {
    if (cfg.inboundTemplateId && templates.some((t) => t.id === cfg.inboundTemplateId)) continue;
    const key = inboundTemplateKey(cfg);
    let tpl = byKey.get(key);
    if (!tpl) {
      const egress = cfg.outboundId || DIRECT_OUTBOUND_ID;
      const isLocation = egress !== DIRECT_OUTBOUND_ID;
      tpl = {
        id: makeId(),
        name: `${protocolLabel(cfg.protocol)} · ${isLocation ? locationName(egress) : 'Direct'}`,
        protocol: normalizeProtocol(cfg.protocol),
        port: 0,
        enabled: true,
        outboundId: egress,
        sni: cfg.sni || '',
        sniList: cfg.sniList,
        insecure: cfg.insecure !== false,
        tlsSource: cfg.tlsSource,
        wsPath: cfg.wsPath,
        grpcServiceName: cfg.grpcServiceName,
        obfsEnabled: cfg.obfsPassword ? true : undefined,
        obfsPassword: cfg.obfsPassword,
        portHopping: cfg.portRangeEnd ? true : undefined,
        hopIntervalSec: cfg.hopIntervalSec,
        tuicCongestion: cfg.tuicCongestion,
        isDefault: !isLocation,
        legacy: true,
        createdAt: now,
        updatedAt: now,
      };
      templates.push(tpl);
      byKey.set(key, tpl);
    }
    cfg.inboundTemplateId = tpl.id;
  }
  return templates;
}

/** Members (clients) of a template inbound. */
export function inboundTemplateMembers<T extends Pick<StoredConfig, 'inboundTemplateId'>>(
  configs: T[],
  inboundId: string,
): T[] {
  return configs.filter((c) => c.inboundTemplateId === inboundId);
}

export interface TrafficHistoryPoint {
  t: string;
  usedBytes: number;
}

export interface StoredConfig {
  id: string;
  remark: string;
  /** Missing on pre-1.1.0 rows = anytls (safe migration). */
  protocol?: ConfigProtocol;
  port: number;
  password: string;
  sni: string;
  /** Rotating SNI list (1..4); sni is always the first entry. Optional for legacy data. */
  sniList?: string[];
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
  /** Hysteria2 self-signed cert SHA-256 fingerprint (pinSHA256), when used. */
  certPinSha256?: string;
  /** TLS center (1.2.0): certificate source for Hysteria2/Trojan.
   *  Missing on pre-1.2.0 rows = 'auto' (historical behaviour). */
  tlsSource?: TlsSource;
  /** Hysteria2 Salamander obfs password (1.1.4); absent = obfs off. */
  obfsPassword?: string;
  /** Hysteria2 port-hopping range end (port..portRangeEnd UDP); absent = off. */
  portRangeEnd?: number;
  /** Client hop interval seconds (5..120, default 30). */
  hopIntervalSec?: number;
  /**
   * Multi-protocol user group (1.1.1): configs sharing a groupId — or, for
   * legacy rows, the same remark — form ONE subscription containing every
   * protocol side by side (AnyTLS + Hysteria2), so the user picks in
   * TipPro instead of losing the previous protocol.
   */
  groupId?: string;
  /** SSH tunnel account name (1.1.5), e.g. tip-ab12cd34. No shell. */
  sshUsername?: string;
  /** SSH host public key line delivered to clients for host-key pinning. */
  sshHostKey?: string;
  /** VLESS Reality (1.1.6): client UUID is stored in password. */
  realityPrivateKey?: string;
  realityPublicKey?: string;
  realityShortId?: string;
  /** VLESS WebSocket secret path (1.1.8), e.g. /tip-ab12cd34. */
  wsPath?: string;
  /** VLESS gRPC service name (1.1.8). */
  grpcServiceName?: string;
  /** TUIC (1.2.1): client UUID; the TUIC password stays in password. */
  tuicUuid?: string;
  /** TUIC congestion control; missing = bbr. */
  tuicCongestion?: TuicCongestion;
  /** ShadowTLS v3 (1.2.2): inner Shadowsocks 2022 key + loopback port. */
  shadowtlsInnerKey?: string;
  shadowtlsInnerPort?: number;
  /** User group label (1.2.3), e.g. family / reseller / test. */
  userGroup?: string;
  /** Expiry starts on first real traffic instead of creation (1.2.3). */
  expireOnFirstUse?: boolean;
  firstUsedAt?: string | null;
  /** Auto traffic reset period in days; 0/absent = off (1.2.3). */
  trafficResetDays?: number;
  lastTrafficResetAt?: string | null;
  /** Last time real traffic was counted (online indicator, 1.2.3). */
  lastTrafficAt?: string | null;
  /**
   * Shared multi-user inbound (1.2.4): configs with the same inboundId,
   * protocol and port are users of ONE server process/inbound. Each keeps
   * its own credential, expiry, status and subscription; the earliest
   * created member is the primary and owns the shared server settings
   * (TLS/SNI/Reality keys/obfs/inner key) and the nftables counter.
   * Absent = the historical one-config-one-process behaviour.
   */
  inboundId?: string;
  /** Hysteria2 userpass username inside a shared inbound (1.2.4). */
  inboundUsername?: string;
  /** SS2022 shared-inbound server PSK, stored on the primary (1.2.4).
   *  Client password is `${sharedServerKey}:${ownUserKey}` (SIP022 EIH). */
  sharedServerKey?: string;
  /** Shared inbound total counted bytes, stored on the primary (1.2.4).
   *  nftables sees the shared port only, so per-user attribution inside
   *  a shared inbound is honestly not available; individual
   *  trafficUsedBytes stays frozen at its pre-join value. */
  inboundTrafficUsedBytes?: number;
  /** Extra server addresses (hostname/IP) emitted beside the main host
   *  for this config in every subscription output (1.2.4). */
  extraHosts?: string[];
  /** External subscriptions merged into this config's subscription. */
  externalSubs?: ExternalSub[];
  /** AmneziaWG (1.2.12): per-user peer on the one tipawg0 interface.
   *  Same credential rules as WireGuard; the server key + obfuscation
   *  parameters live in AppData.amneziawg. */
  awgPrivateKey?: string;
  awgPublicKey?: string;
  awgPresharedKey?: string;
  /** Dedicated tunnel address with /32, e.g. 10.67.0.2/32. */
  awgAddress?: string;
  /** Last `awg show transfer` counters for exact per-peer accounting. */
  awgLastRxBytes?: number | null;
  awgLastTxBytes?: number | null;
  awgLastHandshakeAt?: string | null;
  /** Device limit (1.2.14): max distinct recently-seen IPs for this
   *  user profile; 0/absent = unlimited. Warning-only (see core notes). */
  deviceLimit?: number;
  /** Recently seen client IPs (1.2.14): subscription fetches and
   *  AmneziaWG peer endpoints only — the sources the panel
   *  can honestly attribute to this user. Capped + pruned. */
  seenIps?: SeenIpEntry[];
  /** Last device-limit audit warning (spam guard, 1.2.14). */
  lastDeviceWarnAt?: string | null;
  /** Per-inbound egress (1.2.13): outbound id chosen on the PRIMARY
   *  config; absent = the global default outbound. Shared members use
   *  the primary's choice (one inbound process, one egress). */
  outboundId?: string;
  /** Location-rotation twin (1.2.22): sibling of the direct config of
   *  the same protocol/user, egressing via a Tor/Psiphon location so
   *  the subscription carries Direct + location side by side. */
  locationTwin?: boolean;
  /** Sales API (1.2.30): external reference from bot/site (order or
   *  telegram id). Same value on every config of the sold profile. */
  externalRef?: string;
  /** Inbounds section (1.2.35): template inbound this config is a
   *  client/membership of. The config keeps its own port, credential,
   *  counters and subscription token exactly as before. */
  inboundTemplateId?: string;
  /** Per-client IP limit (1.2.35, Sanaei parity): 0/absent = unlimited.
   *  Warning-only like deviceLimit: most engines give the panel no
   *  reliable per-connection client IP, so seen IPs (subscription
   *  fetches + AmneziaWG endpoints) drive an honest over-limit flag,
   *  never a silent hard cut. */
  ipLimit?: number;
  trustedIps?: string[];
  /** 1.2.36: Xray transport for vless/vmess/trojan (tcp = historical). */
  transport?: TransportType;
  transportPath?: string;
  transportHost?: string;
  mkcpHeaderType?: string;
  mkcpSeed?: string;
  xhttpMode?: string;
  /** 1.2.36 one-port fallback list (Xray fallbacks). */
  fallbacks?: InboundFallback[];
  /** 1.2.36 dokodemo-door fixed target. */
  dokodemoAddress?: string;
  dokodemoPort?: number;
  dokodemoNetwork?: string;
  /** 1.2.36 scheduled auto-renew: extend by N days at expiry (0/absent=off). */
  autoRenewDays?: number;
  autoRenewResetTraffic?: boolean;
  lastAutoRenewAt?: string | null;
  /** 1.2.36 hard IP/HWID enforcement state (only when admin opted in). */
  ipBlocked?: boolean;
  ipBlockedReason?: string;
  hwidLimit?: number;
  seenHwids?: string[];
}

/** One external subscription source merged into a config (1.2.4). */
export interface ExternalSub {
  id: string;
  name: string;
  url: string;
  enabled: boolean;
  lastFetchedAt?: string | null;
  lastError?: string | null;
  /** Cached direct links from the last successful fetch. */
  cachedLinks?: string[];
  /** Cached sing-box outbounds from the last successful fetch. */
  cachedOutbounds?: Array<Record<string, unknown>>;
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
    /** Two-factor TOTP (1.2.14). The secret never leaves the server
     *  after activation; API/log/diagnostic views carry only
     *  enabled/enabledAt. Removed by `tip-ui totp-remove` recovery. */
    totp?: AdminTotp;
  };
  serverIp: string;
  panelPort: number;
  isStandalone?: boolean;
  publicHost: string;
  /** Optional secret web base path, e.g. '/my-panel' ('' = panel at root). */
  panelBasePath?: string;
  /**
   * Internal HTTP backend port used only while domain HTTPS is active:
   * Caddy/nginx terminates TLS on the public panel port (x-ui style
   * https://domain:panelPort/secret-path) and proxies to this port on
   * 127.0.0.1. Undefined when HTTPS is off (panel listens on panelPort).
   */
  panelBackendPort?: number;
  /** Domain HTTPS state managed via Caddy (or certbot fallback). */
  ssl?: SslState;
  /** TLS center catalogs (1.2.0); missing = seeded from presets + in-use. */
  tlsCenter?: TlsCenter;
  /** Chained/WARP outbounds + routing rules (1.2.5); missing = direct. */
  outboundSettings?: OutboundSettings;
  /** API access tokens (1.2.6); only SHA-256 hashes are stored. */
  apiTokens?: ApiTokenRecord[];
  /** AmneziaWG server (1.2.12): one kernel interface, one peer per
   *  user. Missing on pre-1.2.12 data = defaults, no key/obfuscation
   *  until first use. */
  amneziawg?: AmneziaWgSettings;
  /** Saved plans (1.2.14); missing = none yet. */
  plans?: SavedPlan[];
  /** Sales API settings + idempotency ledger (1.2.30). */
  sales?: SalesSettings;
  /** First-class inbounds (1.2.35): templates created/edited in the
   *  Inbounds section; user configs are their clients/memberships. */
  inbounds?: StoredInbound[];
  /** 1.2.36 Sanaei superset settings (sub template, panel bot, nodes,
   *  IP enforcement opt-in, PostgreSQL placeholder). Secrets inside are
   *  write-only and stripped from backup exports. */
  sanaei?: SanaeiSettings;
  /** Login guard (1.2.14): per-IP failure/block records, persisted so
   *  a panel restart does not clear a block. */
  loginGuard?: LoginGuardRecord[];
  settings: {
    firewallAuto: boolean;
    trafficAccounting: boolean;
  };
  configs: StoredConfig[];
  auditLog: AuditEntry[];
  /** One-time data migrations already applied, e.g. '1.0.2-sni-insecure'. */
  migrations?: string[];
}


// ---------------------------------------------------------------------------
// Security + plans + CSV (1.2.14), clean-room:
//  1) Admin two-factor TOTP (RFC 6238, SHA-1, 6 digits, 30s step,
//     +/-1 step window, replay-proof via lastUsedStep).
//  2) Login guard: per-IP failure counting with escalating temporary
//     blocks (backoff), persisted in AppData so restarts keep blocks.
//  3) Per-user device limit: distinct recently-seen IPs. Honest scope:
//     most engines give the panel no reliable per-connection client IP,
//     so seen IPs come only from sources the panel can attribute to the
//     user — subscription fetches and AmneziaWG peer
//     endpoints. NAT/shared IPs count once, one person on mobile data
//     can appear as several IPs. Therefore this is display + warning
//     only; it never hard-cuts a real customer.
//  4) Saved plans (name/traffic/days/device limit/group) applied to a
//     user or a whole user group with a preview, and secret-free CSV
//     export/import of users (passwords/tokens are never exported;
//     imported users get fresh generated credentials).
// ---------------------------------------------------------------------------

// --- 1) TOTP (RFC 4226 HOTP / RFC 6238 TOTP) -------------------------------

export interface AdminTotp {
  /** Base32 secret. Server-side only after activation. */
  secret: string;
  enabledAt: string;
  /** Last accepted time step; codes at or before it are replays. */
  lastUsedStep?: number;
}

export const TOTP_DIGITS = 6;
export const TOTP_PERIOD_SEC = 30;
export const TOTP_WINDOW_STEPS = 1;
export const TOTP_SECRET_BYTES = 20;

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(bytes: Buffer): string {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

/** Strict-ish base32 decode: spaces/dashes/case tolerated, junk rejected. */
export function base32Decode(input: unknown): Buffer | null {
  if (typeof input !== 'string') return null;
  const clean = input.toUpperCase().replace(/[\s-]/g, '').replace(/=+$/, '');
  if (!clean || /[^A-Z2-7]/.test(clean)) return null;
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    value = (value << 5) | BASE32_ALPHABET.indexOf(ch);
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export function isValidTotpSecret(input: unknown): input is string {
  const decoded = base32Decode(input);
  return Boolean(decoded && decoded.length >= 10 && decoded.length <= 64);
}

export function generateTotpSecret(): string {
  return base32Encode(crypto.randomBytes(TOTP_SECRET_BYTES));
}

/** Human grouping for manual entry, e.g. ABCD EFGH ... (display only). */
export function formatTotpSecret(secret: string): string {
  return secret.replace(/(.{4})/g, '$1 ').trim();
}

/** RFC 4226 HOTP. `secret` is base32. */
export function hotpCode(secret: string, counter: number, digits = TOTP_DIGITS): string | null {
  const key = base32Decode(secret);
  if (!key || !Number.isSafeInteger(counter) || counter < 0) return null;
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const digest = crypto.createHmac('sha1', key).update(msg).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const binary =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff);
  return String(binary % 10 ** digits).padStart(digits, '0');
}

export function totpStepAt(now: Date = new Date(), periodSec = TOTP_PERIOD_SEC): number {
  return Math.floor(now.getTime() / 1000 / periodSec);
}

export function totpCodeAt(
  secret: string,
  now: Date = new Date(),
  digits = TOTP_DIGITS,
  periodSec = TOTP_PERIOD_SEC,
): string | null {
  return hotpCode(secret, totpStepAt(now, periodSec), digits);
}

/**
 * Verifies a 6-digit code inside the +/-1 step window. Returns the
 * matched step (store it as lastUsedStep to block replays), or null.
 * Comparison is timing-safe; every window step is always checked.
 */
export function verifyTotpCode(
  secret: string,
  code: unknown,
  now: Date = new Date(),
  opts: { lastUsedStep?: number; windowSteps?: number } = {},
): number | null {
  if (typeof code !== 'string') return null;
  const presented = code.replace(/[\s-]/g, '');
  if (!/^\d{6}$/.test(presented)) return null;
  const step = totpStepAt(now);
  const windowSteps = opts.windowSteps ?? TOTP_WINDOW_STEPS;
  let matched: number | null = null;
  for (let delta = -windowSteps; delta <= windowSteps; delta++) {
    const candidate = hotpCode(secret, step + delta);
    if (!candidate) continue;
    const a = Buffer.from(candidate);
    const b = Buffer.from(presented);
    if (a.length === b.length && crypto.timingSafeEqual(a, b)) matched = step + delta;
  }
  if (matched === null) return null;
  if (opts.lastUsedStep !== undefined && matched <= opts.lastUsedStep) return null;
  return matched;
}

/** otpauth:// URL for authenticator apps (QR + manual entry). */
export function buildTotpUrl(secret: string, account: string, issuer = 'TipUI'): string {
  const label = `${issuer}:${account}`;
  const params = new URLSearchParams({
    secret,
    issuer,
    algorithm: 'SHA1',
    digits: String(TOTP_DIGITS),
    period: String(TOTP_PERIOD_SEC),
  });
  return `otpauth://totp/${encodeURIComponent(label)}?${params.toString()}`;
}

/** Secret-free TOTP view for API/UI/diagnostics. */
export function buildTotpView(totp: AdminTotp | undefined): {
  enabled: boolean;
  enabledAt: string | null;
} {
  return {
    enabled: Boolean(totp && isValidTotpSecret(totp.secret)),
    enabledAt: totp?.enabledAt || null,
  };
}

/** Safe migration: a malformed stored TOTP record disables 2FA rather
 *  than locking the admin out with an unverifiable secret. */
export function normalizeAdminTotp(raw: unknown): AdminTotp | undefined {
  if (!isPlainObject(raw) || !isValidTotpSecret(raw.secret)) return undefined;
  return {
    secret: (raw.secret as string).toUpperCase().replace(/[\s-]/g, ''),
    enabledAt:
      typeof raw.enabledAt === 'string' && Number.isFinite(Date.parse(raw.enabledAt))
        ? raw.enabledAt
        : new Date(0).toISOString(),
    lastUsedStep:
      typeof raw.lastUsedStep === 'number' && Number.isSafeInteger(raw.lastUsedStep)
        ? raw.lastUsedStep
        : undefined,
  };
}

// --- 2) Login guard ---------------------------------------------------------

export interface LoginGuardRecord {
  ip: string;
  /** Failures inside the current window. */
  failures: number;
  windowStartedAt: string;
  lastFailureAt: string;
  /** How many times this IP has been blocked (drives backoff). */
  blockCount: number;
  blockedUntil: string | null;
}

export const LOGIN_GUARD_MAX_FAILURES = 5;
export const LOGIN_GUARD_WINDOW_MS = 15 * 60 * 1000;
export const LOGIN_GUARD_BASE_BLOCK_MS = 15 * 60 * 1000;
export const LOGIN_GUARD_MAX_BLOCK_MS = 24 * 60 * 60 * 1000;
export const LOGIN_GUARD_MAX_RECORDS = 200;
/** Records with no block and no failure for this long are pruned. */
export const LOGIN_GUARD_RETENTION_MS = 7 * 24 * 60 * 60 * 1000;

/** Canonical client IP key: strips the IPv4-mapped IPv6 prefix, lowercases. */
export function normalizeClientIp(ip: unknown): string {
  let value = typeof ip === 'string' ? ip.trim().toLowerCase() : '';
  if (value.startsWith('::ffff:')) value = value.slice('::ffff:'.length);
  if (value.startsWith('[') && value.endsWith(']')) value = value.slice(1, -1);
  return value || 'unknown';
}

/** Masked IP for audit/logs/diagnostics (a.b.*.* / first IPv6 group). */
export function maskIp(ip: unknown): string {
  const value = normalizeClientIp(ip);
  const v4 = /^(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}$/.exec(value);
  if (v4) return value === '127.0.0.1' ? value : `${v4[1]}.${v4[2]}.*.*`;
  if (value.includes(':')) {
    const first = value.split(':').find((g) => g.length > 0);
    return first ? `${first}:****` : '****';
  }
  return value;
}

/** Escalating block length: 15m, 30m, 1h, 2h, ... capped at 24h. */
export function loginBlockDurationMs(blockCount: number): number {
  const exponent = Math.max(0, Math.min(10, blockCount - 1));
  return Math.min(LOGIN_GUARD_BASE_BLOCK_MS * 2 ** exponent, LOGIN_GUARD_MAX_BLOCK_MS);
}

export function pruneLoginGuard(
  records: LoginGuardRecord[],
  now: Date = new Date(),
): LoginGuardRecord[] {
  const nowMs = now.getTime();
  const kept = records.filter((r) => {
    const blockedUntil = r.blockedUntil ? Date.parse(r.blockedUntil) : 0;
    if (blockedUntil > nowMs) return true;
    const last = Date.parse(r.lastFailureAt);
    return Number.isFinite(last) && nowMs - last <= LOGIN_GUARD_RETENTION_MS;
  });
  if (kept.length <= LOGIN_GUARD_MAX_RECORDS) return kept;
  // Drop oldest non-blocked first; never drop an active block for space.
  const blocked = kept.filter((r) => r.blockedUntil && Date.parse(r.blockedUntil) > nowMs);
  const rest = kept
    .filter((r) => !blocked.includes(r))
    .sort((a, b) => Date.parse(b.lastFailureAt) - Date.parse(a.lastFailureAt));
  return [...blocked, ...rest].slice(0, LOGIN_GUARD_MAX_RECORDS);
}

export interface LoginGuardStatus {
  blocked: boolean;
  retryAfterSec: number;
  failures: number;
  blockCount: number;
  blockedUntil: string | null;
}

export function loginGuardStatus(
  records: LoginGuardRecord[] | undefined,
  ip: string,
  now: Date = new Date(),
): LoginGuardStatus {
  const key = normalizeClientIp(ip);
  const record = (records || []).find((r) => r.ip === key);
  if (!record) {
    return { blocked: false, retryAfterSec: 0, failures: 0, blockCount: 0, blockedUntil: null };
  }
  const blockedUntilMs = record.blockedUntil ? Date.parse(record.blockedUntil) : 0;
  const blocked = blockedUntilMs > now.getTime();
  return {
    blocked,
    retryAfterSec: blocked ? Math.max(1, Math.ceil((blockedUntilMs - now.getTime()) / 1000)) : 0,
    failures: record.failures,
    blockCount: record.blockCount,
    blockedUntil: blocked ? record.blockedUntil : null,
  };
}

/**
 * Records one failed login (bad password or bad TOTP code). Mutates and
 * returns the records array. `justBlocked` is true exactly on the
 * failure that starts a block, so the caller can audit once.
 */
export function registerLoginFailure(
  records: LoginGuardRecord[],
  ip: string,
  now: Date = new Date(),
): { records: LoginGuardRecord[]; status: LoginGuardStatus; justBlocked: boolean } {
  const key = normalizeClientIp(ip);
  const nowMs = now.getTime();
  let record = records.find((r) => r.ip === key);
  if (!record) {
    record = {
      ip: key,
      failures: 0,
      windowStartedAt: now.toISOString(),
      lastFailureAt: now.toISOString(),
      blockCount: 0,
      blockedUntil: null,
    };
    records.push(record);
  }
  const alreadyBlocked = Boolean(record.blockedUntil && Date.parse(record.blockedUntil) > nowMs);
  if (!alreadyBlocked) {
    const windowStart = Date.parse(record.windowStartedAt);
    if (!Number.isFinite(windowStart) || nowMs - windowStart >= LOGIN_GUARD_WINDOW_MS) {
      record.failures = 0;
      record.windowStartedAt = now.toISOString();
      record.blockedUntil = null;
    }
    record.failures += 1;
    record.lastFailureAt = now.toISOString();
    if (record.failures >= LOGIN_GUARD_MAX_FAILURES) {
      record.blockCount += 1;
      record.blockedUntil = new Date(
        nowMs + loginBlockDurationMs(record.blockCount),
      ).toISOString();
      record.failures = 0;
      record.windowStartedAt = now.toISOString();
      const pruned = pruneLoginGuard(records, now);
      return { records: pruned, status: loginGuardStatus(pruned, key, now), justBlocked: true };
    }
  }
  const pruned = pruneLoginGuard(records, now);
  return { records: pruned, status: loginGuardStatus(pruned, key, now), justBlocked: false };
}

/** Successful login clears the IP's failure/block history entirely. */
export function clearLoginFailures(
  records: LoginGuardRecord[] | undefined,
  ip: string,
): LoginGuardRecord[] {
  const key = normalizeClientIp(ip);
  return (records || []).filter((r) => r.ip !== key);
}

/** Admin unblock from Settings. Returns true when a record was removed. */
export function unblockLoginIp(
  records: LoginGuardRecord[] | undefined,
  ip: string,
): { records: LoginGuardRecord[]; removed: boolean } {
  const key = normalizeClientIp(ip);
  const before = (records || []).length;
  const next = (records || []).filter((r) => r.ip !== key);
  return { records: next, removed: next.length !== before };
}

/** Settings view: active blocks first, then recent failures. Full IPs
 *  are shown only here (authenticated admin) so an unblock is exact;
 *  audit/logs/diagnostics always use maskIp. */
export function buildLoginGuardView(
  records: LoginGuardRecord[] | undefined,
  now: Date = new Date(),
): Array<LoginGuardRecord & { blocked: boolean; retryAfterSec: number }> {
  return pruneLoginGuard([...(records || [])], now)
    .map((r) => {
      const status = loginGuardStatus([r], r.ip, now);
      return { ...r, blocked: status.blocked, retryAfterSec: status.retryAfterSec };
    })
    .sort((a, b) =>
      a.blocked !== b.blocked
        ? a.blocked
          ? -1
          : 1
        : Date.parse(b.lastFailureAt) - Date.parse(a.lastFailureAt),
    );
}

export function normalizeLoginGuard(raw: unknown): LoginGuardRecord[] {
  if (!Array.isArray(raw)) return [];
  const out: LoginGuardRecord[] = [];
  const seen = new Set<string>();
  for (const item of raw) {
    if (!isPlainObject(item)) continue;
    const ip = normalizeClientIp(item.ip);
    if (ip === 'unknown' || seen.has(ip) || ip.length > 64) continue;
    const failures =
      typeof item.failures === 'number' && Number.isInteger(item.failures)
        ? Math.max(0, Math.min(1000, item.failures))
        : 0;
    const blockCount =
      typeof item.blockCount === 'number' && Number.isInteger(item.blockCount)
        ? Math.max(0, Math.min(1000, item.blockCount))
        : 0;
    const iso = (v: unknown) =>
      typeof v === 'string' && Number.isFinite(Date.parse(v)) ? v : null;
    const lastFailureAt = iso(item.lastFailureAt) || new Date(0).toISOString();
    seen.add(ip);
    out.push({
      ip,
      failures,
      windowStartedAt: iso(item.windowStartedAt) || lastFailureAt,
      lastFailureAt,
      blockCount,
      blockedUntil: iso(item.blockedUntil),
    });
    if (out.length >= LOGIN_GUARD_MAX_RECORDS) break;
  }
  return pruneLoginGuard(out);
}

// --- 3) Device limit (seen IPs, warning-only) --------------------------------

export type SeenIpSource = 'subscription' | 'amneziawg';

export interface SeenIpEntry {
  ip: string;
  lastSeenAt: string;
  source: SeenIpSource;
}

export const DEVICE_LIMIT_MAX = 100;
export const DEVICE_SEEN_WINDOW_MS = 24 * 60 * 60 * 1000;
export const DEVICE_SEEN_RETENTION_MS = 30 * 24 * 60 * 60 * 1000;
export const DEVICE_SEEN_MAX_PER_CONFIG = 50;

export function normalizeDeviceLimit(value: unknown): number {
  return typeof value === 'number' && Number.isInteger(value) && value > 0
    ? Math.min(value, DEVICE_LIMIT_MAX)
    : 0;
}

export function normalizeSeenIps(raw: unknown, now: Date = new Date()): SeenIpEntry[] {
  if (!Array.isArray(raw)) return [];
  const byIp = new Map<string, SeenIpEntry>();
  for (const item of raw) {
    if (!isPlainObject(item)) continue;
    const ip = normalizeClientIp(item.ip);
    if (ip === 'unknown' || ip.length > 64) continue;
    if (typeof item.lastSeenAt !== 'string' || !Number.isFinite(Date.parse(item.lastSeenAt))) {
      continue;
    }
    if (now.getTime() - Date.parse(item.lastSeenAt) > DEVICE_SEEN_RETENTION_MS) continue;
    const source: SeenIpSource =
      item.source === 'amneziawg' ? item.source : 'subscription';
    const existing = byIp.get(ip);
    if (!existing || Date.parse(item.lastSeenAt) > Date.parse(existing.lastSeenAt)) {
      byIp.set(ip, { ip, lastSeenAt: item.lastSeenAt, source });
    }
  }
  return [...byIp.values()]
    .sort((a, b) => Date.parse(b.lastSeenAt) - Date.parse(a.lastSeenAt))
    .slice(0, DEVICE_SEEN_MAX_PER_CONFIG);
}

/**
 * Records one seen IP on a config. Returns true when the stored list
 * changed in a way worth persisting (new IP, or lastSeen moved by at
 * least a minute) so subscription refreshes do not write per fetch.
 */
export function recordSeenIp(
  cfg: Pick<StoredConfig, 'seenIps'>,
  ip: string,
  source: SeenIpSource,
  now: Date = new Date(),
): boolean {
  const key = normalizeClientIp(ip);
  if (key === 'unknown') return false;
  const list = normalizeSeenIps(cfg.seenIps, now);
  const existing = list.find((e) => e.ip === key);
  let changed = false;
  if (!existing) {
    list.unshift({ ip: key, lastSeenAt: now.toISOString(), source });
    changed = true;
  } else if (now.getTime() - Date.parse(existing.lastSeenAt) >= 60_000) {
    existing.lastSeenAt = now.toISOString();
    existing.source = source;
    changed = true;
  }
  cfg.seenIps = list
    .sort((a, b) => Date.parse(b.lastSeenAt) - Date.parse(a.lastSeenAt))
    .slice(0, DEVICE_SEEN_MAX_PER_CONFIG);
  return changed;
}

export interface DeviceUsage {
  /** Effective limit for the profile (max member limit; 0 = unlimited). */
  deviceLimit: number;
  /** Distinct IPs seen inside the window, union across the profile. */
  recentIpCount: number;
  /** Masked recent IPs (admin display; never full customer IPs). */
  recentIpsMasked: string[];
  windowHours: number;
  overLimit: boolean;
}

export function deviceUsageForProfile(
  members: Array<Pick<StoredConfig, 'deviceLimit' | 'seenIps'>>,
  now: Date = new Date(),
  windowMs = DEVICE_SEEN_WINDOW_MS,
): DeviceUsage {
  const deviceLimit = members.reduce(
    (max, m) => Math.max(max, normalizeDeviceLimit(m.deviceLimit)),
    0,
  );
  const recent = new Map<string, number>();
  for (const member of members) {
    for (const entry of normalizeSeenIps(member.seenIps, now)) {
      const t = Date.parse(entry.lastSeenAt);
      if (now.getTime() - t <= windowMs && t <= now.getTime() + 60_000) {
        recent.set(entry.ip, Math.max(recent.get(entry.ip) || 0, t));
      }
    }
  }
  const ips = [...recent.entries()].sort((a, b) => b[1] - a[1]).map(([ip]) => ip);
  return {
    deviceLimit,
    recentIpCount: ips.length,
    recentIpsMasked: ips.map(maskIp),
    windowHours: Math.round(windowMs / 3600000),
    overLimit: deviceLimit > 0 && ips.length > deviceLimit,
  };
}

/** Parses `wg show <iface> endpoints` output: pubkey + ip:port / [v6]:port. */
export function parseWireGuardEndpoints(output: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of String(output || '').split('\n')) {
    const parts = line.trim().split(/\s+/);
    if (parts.length < 2) continue;
    const [publicKey, endpoint] = parts;
    if (!/^[A-Za-z0-9+/]{42,44}={0,2}$/.test(publicKey)) continue;
    if (!endpoint || endpoint === '(none)') continue;
    let ip = '';
    const v6 = /^\[([0-9a-fA-F:]+)\]:\d+$/.exec(endpoint);
    const v4 = /^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/.exec(endpoint);
    if (v6) ip = v6[1];
    else if (v4 && isValidIpv4(v4[1])) ip = v4[1];
    else continue;
    out[publicKey] = normalizeClientIp(ip);
  }
  return out;
}

// --- 4) Saved plans ----------------------------------------------------------

export interface SavedPlan {
  id: string;
  name: string;
  trafficLimitGB: number; // 0 = unlimited
  expireDays: number; // 0 = no expiry
  deviceLimit: number; // 0 = unlimited
  userGroup: string; // '' = clear group on apply (shown in preview)
  createdAt: string;
  updatedAt: string;
}

export const PLANS_MAX = 50;

export interface SavedPlanInput {
  name: string;
  trafficLimitGB: number;
  expireDays: number;
  deviceLimit: number;
  userGroup: string;
}

export function validatePlanInput(input: unknown): ValidationResult<SavedPlanInput> {
  if (!isPlainObject(input)) return fail('Request body must be a JSON object');
  const name = typeof input.name === 'string' ? input.name.trim() : '';
  if (name.length < 1 || name.length > 48 || /[\u0000-\u001f\u007f]/.test(name)) {
    return fail('name must be between 1 and 48 characters', 'name');
  }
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
  let deviceLimit = 0;
  if (input.deviceLimit !== undefined && input.deviceLimit !== null) {
    if (
      typeof input.deviceLimit !== 'number' ||
      !Number.isInteger(input.deviceLimit) ||
      input.deviceLimit < 0 ||
      input.deviceLimit > DEVICE_LIMIT_MAX
    ) {
      return fail(`deviceLimit must be an integer between 0 and ${DEVICE_LIMIT_MAX}`, 'deviceLimit');
    }
    deviceLimit = input.deviceLimit;
  }
  let userGroup = '';
  if (input.userGroup !== undefined && input.userGroup !== null) {
    if (
      typeof input.userGroup !== 'string' ||
      input.userGroup.trim().length > 32 ||
      /[\u0000-\u001f\u007f]/.test(input.userGroup)
    ) {
      return fail('userGroup must be at most 32 characters', 'userGroup');
    }
    userGroup = input.userGroup.trim();
  }
  return { ok: true, value: { name, trafficLimitGB, expireDays, deviceLimit, userGroup } };
}

export function normalizePlans(raw: unknown): SavedPlan[] {
  if (!Array.isArray(raw)) return [];
  const out: SavedPlan[] = [];
  const seenIds = new Set<string>();
  const seenNames = new Set<string>();
  for (const item of raw) {
    if (!isPlainObject(item)) continue;
    const id = typeof item.id === 'string' ? item.id.trim() : '';
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(id) || seenIds.has(id)) continue;
    const validated = validatePlanInput(item);
    if (!validated.ok) continue;
    const nameKey = validated.value.name.toLowerCase();
    if (seenNames.has(nameKey)) continue;
    const iso = (v: unknown) =>
      typeof v === 'string' && Number.isFinite(Date.parse(v)) ? v : new Date(0).toISOString();
    seenIds.add(id);
    seenNames.add(nameKey);
    out.push({
      id,
      ...validated.value,
      createdAt: iso(item.createdAt),
      updatedAt: iso(item.updatedAt),
    });
    if (out.length >= PLANS_MAX) break;
  }
  return out;
}

export interface PlanApplyChange {
  configId: string;
  remark: string;
  protocol: ConfigProtocol;
  before: {
    trafficLimitGB: number;
    expireDays: number;
    expireAt: string | null;
    deviceLimit: number;
    userGroup: string;
  };
  after: {
    trafficLimitGB: number;
    expireDays: number;
    expireAt: string | null;
    deviceLimit: number;
    userGroup: string;
  };
}

/**
 * Pure plan application over target configs. Expiry restarts from the
 * apply moment (renewal semantics), except a first-use clock that has
 * not started yet stays waiting. Returns preview changes; mutates the
 * configs only when `apply` is true.
 */
export function planApplyChanges(
  plan: SavedPlan,
  targets: StoredConfig[],
  now: Date = new Date(),
  apply = false,
): PlanApplyChange[] {
  const changes: PlanApplyChange[] = [];
  for (const cfg of targets) {
    const expireAt =
      plan.expireDays <= 0
        ? null
        : cfg.expireOnFirstUse && !cfg.firstUsedAt
          ? null
          : new Date(now.getTime() + plan.expireDays * 86400000).toISOString();
    const change: PlanApplyChange = {
      configId: cfg.id,
      remark: cfg.remark,
      protocol: normalizeProtocol(cfg.protocol),
      before: {
        trafficLimitGB: cfg.trafficLimitGB,
        expireDays: cfg.expireDays,
        expireAt: cfg.expireAt,
        deviceLimit: normalizeDeviceLimit(cfg.deviceLimit),
        userGroup: cfg.userGroup || '',
      },
      after: {
        trafficLimitGB: plan.trafficLimitGB,
        expireDays: plan.expireDays,
        expireAt,
        deviceLimit: plan.deviceLimit,
        userGroup: plan.userGroup,
      },
    };
    changes.push(change);
    if (apply) {
      cfg.trafficLimitGB = plan.trafficLimitGB;
      cfg.expireDays = plan.expireDays;
      cfg.expireAt = expireAt;
      cfg.deviceLimit = plan.deviceLimit || undefined;
      cfg.userGroup = plan.userGroup || undefined;
      if (cfg.status === 'expired' && !isExpired(cfg, now)) cfg.status = 'active';
      if (cfg.status === 'active' && isExpired(cfg, now)) cfg.status = 'expired';
    }
  }
  return changes;
}

// --- 4b) Users CSV (secret-free) ---------------------------------------------

export const CSV_EXPORT_COLUMNS = [
  'remark',
  'protocol',
  'port',
  'trafficLimitGB',
  'trafficUsedBytes',
  'expireDays',
  'expireAt',
  'status',
  'userGroup',
  'deviceLimit',
  'tags',
  'notes',
  'createdAt',
] as const;

export const CSV_IMPORT_MAX_ROWS = 200;
export const CSV_IMPORT_MAX_CHARS = 256 * 1024;

function csvEscape(value: string): string {
  return /[",\r\n]/.test(value) ? `"${value.replace(/"/g, '""')}"` : value;
}

/**
 * Secret-free users export: no password, sub token, keys or external
 * subscription URLs ever appear. UTF-8 BOM so Excel reads Persian.
 */
export function buildUsersCsv(configs: StoredConfig[]): string {
  const lines = [CSV_EXPORT_COLUMNS.join(',')];
  for (const cfg of configs) {
    const row: Record<(typeof CSV_EXPORT_COLUMNS)[number], string> = {
      remark: cfg.remark,
      protocol: normalizeProtocol(cfg.protocol),
      port: String(cfg.port),
      trafficLimitGB: String(cfg.trafficLimitGB),
      trafficUsedBytes: String(Math.max(0, Math.round(cfg.trafficUsedBytes || 0))),
      expireDays: String(cfg.expireDays),
      expireAt: cfg.expireAt || '',
      status: cfg.status,
      userGroup: cfg.userGroup || '',
      deviceLimit: String(normalizeDeviceLimit(cfg.deviceLimit)),
      tags: (cfg.tags || []).join(';'),
      notes: cfg.notes || '',
      createdAt: cfg.createdAt,
    };
    lines.push(CSV_EXPORT_COLUMNS.map((col) => csvEscape(row[col])).join(','));
  }
  return '\uFEFF' + lines.join('\r\n') + '\r\n';
}

/** RFC 4180 CSV parser: quoted fields, embedded commas/quotes/newlines. */
export function parseCsv(text: string): { rows: string[][]; error?: string } {
  const input = String(text ?? '').replace(/^\uFEFF/, '');
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;
  let fieldQuoted = false;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (inQuotes) {
      if (ch === '"') {
        if (input[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
      continue;
    }
    if (ch === '"' && field === '' && !fieldQuoted) {
      inQuotes = true;
      fieldQuoted = true;
    } else if (ch === ',') {
      row.push(field);
      field = '';
      fieldQuoted = false;
    } else if (ch === '\n' || ch === '\r') {
      if (ch === '\r' && input[i + 1] === '\n') i++;
      row.push(field);
      field = '';
      fieldQuoted = false;
      if (row.length > 1 || row[0].trim() !== '') rows.push(row);
      row = [];
    } else {
      field += ch;
    }
  }
  if (inQuotes) return { rows: [], error: 'Unclosed quoted field in CSV' };
  if (field !== '' || row.length > 0) {
    row.push(field);
    if (row.length > 1 || row[0].trim() !== '') rows.push(row);
  }
  return { rows };
}

export interface CsvImportRow {
  /** 1-based data row number (header is row 0 in reports as "header"). */
  row: number;
  remark: string;
  protocol: ConfigProtocol;
  port?: number;
  trafficLimitGB: number;
  expireDays: number;
  userGroup: string;
  deviceLimit: number;
  tags: string[];
  notes: string;
  sni?: string;
}

export interface CsvImportResult {
  rows: CsvImportRow[];
  errors: Array<{ row: number; error: string }>;
}

/**
 * Validates an import CSV. Only `remark` is required; protocol/port/
 * limits/group/deviceLimit/tags/notes/sni are optional. Any password
 * column is rejected outright: imported users always get fresh
 * generated credentials, secrets never travel through CSV.
 */
export function validateUsersCsv(text: unknown): CsvImportResult {
  if (typeof text !== 'string' || !text.trim()) {
    return { rows: [], errors: [{ row: 0, error: 'CSV text is empty' }] };
  }
  if (text.length > CSV_IMPORT_MAX_CHARS) {
    return { rows: [], errors: [{ row: 0, error: 'CSV is too large (max 256KB)' }] };
  }
  const parsed = parseCsv(text);
  if (parsed.error) return { rows: [], errors: [{ row: 0, error: parsed.error }] };
  if (parsed.rows.length < 1) {
    return { rows: [], errors: [{ row: 0, error: 'CSV has no header row' }] };
  }
  const header = parsed.rows[0].map((h) => h.trim());
  const lower = header.map((h) => h.toLowerCase());
  const secretColumn = lower.find((h) =>
    ['password', 'subtoken', 'sub_token', 'token', 'secret', 'privatekey', 'obfspassword'].includes(h),
  );
  if (secretColumn) {
    return {
      rows: [],
      errors: [
        {
          row: 0,
          error: `Column "${secretColumn}" is not allowed: secrets never travel through CSV; imported users get fresh generated credentials`,
        },
      ],
    };
  }
  const col = (name: string) => lower.indexOf(name.toLowerCase());
  if (col('remark') < 0) {
    return { rows: [], errors: [{ row: 0, error: 'CSV header must include a "remark" column' }] };
  }
  const dataRows = parsed.rows.slice(1);
  if (dataRows.length > CSV_IMPORT_MAX_ROWS) {
    return {
      rows: [],
      errors: [{ row: 0, error: `At most ${CSV_IMPORT_MAX_ROWS} users per import` }],
    };
  }
  const protocols: ConfigProtocol[] = [
    'anytls', 'hysteria2', 'ssh', 'vless', 'vless-ws', 'vless-grpc', 'vmess',
    'trojan', 'ss2022', 'tuic', 'shadowtls', 'amneziawg',
  ];
  const rows: CsvImportRow[] = [];
  const errors: Array<{ row: number; error: string }> = [];
  const seenRemarks = new Set<string>();
  dataRows.forEach((cells, index) => {
    const rowNumber = index + 1;
    const get = (name: string) => {
      const i = col(name);
      return i >= 0 && i < cells.length ? cells[i].trim() : '';
    };
    const remark = get('remark');
    if (!remark) {
      errors.push({ row: rowNumber, error: 'remark is required' });
      return;
    }
    if (remark.length > 64 || /[\u0000-\u001f\u007f]/.test(remark)) {
      errors.push({ row: rowNumber, error: 'remark must be 1 to 64 characters' });
      return;
    }
    const remarkKey = remark.toLowerCase();
    if (seenRemarks.has(remarkKey)) {
      errors.push({ row: rowNumber, error: `duplicate remark "${remark}" in this CSV` });
      return;
    }
    let protocol: ConfigProtocol = 'anytls';
    const protocolRaw = get('protocol').toLowerCase();
    if (protocolRaw) {
      if (!protocols.includes(protocolRaw as ConfigProtocol)) {
        errors.push({ row: rowNumber, error: `unknown protocol "${protocolRaw}"` });
        return;
      }
      protocol = protocolRaw as ConfigProtocol;
    }
    let port: number | undefined;
    const portRaw = get('port');
    if (portRaw) {
      const parsedPort = Number(portRaw);
      if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
        errors.push({ row: rowNumber, error: 'port must be an integer between 1 and 65535' });
        return;
      }
      port = parsedPort;
    }
    const numberField = (
      name: string,
      fallback: number,
      min: number,
      max: number,
      integer: boolean,
    ): number | null => {
      const raw = get(name);
      if (!raw) return fallback;
      const value = Number(raw);
      if (
        !Number.isFinite(value) ||
        value < min ||
        value > max ||
        (integer && !Number.isInteger(value))
      ) {
        errors.push({
          row: rowNumber,
          error: `${name} must be ${integer ? 'an integer ' : 'a number '}between ${min} and ${max}`,
        });
        return null;
      }
      return value;
    };
    const trafficLimitGB = numberField('trafficLimitGB', 0, 0, 100000, false);
    if (trafficLimitGB === null) return;
    const expireDays = numberField('expireDays', 30, 0, 3650, true);
    if (expireDays === null) return;
    const deviceLimit = numberField('deviceLimit', 0, 0, DEVICE_LIMIT_MAX, true);
    if (deviceLimit === null) return;
    const userGroup = get('userGroup');
    if (userGroup.length > 32 || /[\u0000-\u001f\u007f]/.test(userGroup)) {
      errors.push({ row: rowNumber, error: 'userGroup must be at most 32 characters' });
      return;
    }
    const notes = get('notes');
    if (notes.length > 500) {
      errors.push({ row: rowNumber, error: 'notes must be at most 500 characters' });
      return;
    }
    const sni = get('sni').toLowerCase();
    if (sni && !isValidHostname(sni)) {
      errors.push({ row: rowNumber, error: 'sni must be a valid hostname' });
      return;
    }
    let tags: string[] = [];
    try {
      tags = sanitizeTags(
        get('tags')
          ? get('tags').split(';').map((t) => t.trim()).filter(Boolean)
          : [],
      );
    } catch (err: any) {
      errors.push({ row: rowNumber, error: err.message });
      return;
    }
    seenRemarks.add(remarkKey);
    rows.push({
      row: rowNumber,
      remark,
      protocol,
      port,
      trafficLimitGB,
      expireDays,
      userGroup,
      deviceLimit,
      tags,
      notes,
      sni: sni || undefined,
    });
  });
  return { rows, errors };
}




// ---------------------------------------------------------------------------
// Token API (1.2.6): programmatic access for bots / reseller panels.
//
// Design (clean-room, TipUI's own):
// - A token is `tipui_` + 32 random bytes (base64url). It is shown to the
//   admin exactly once at creation; only its SHA-256 hash is stored, so a
//   leaked data file or backup never contains a usable token. Hashing a
//   256-bit random secret with plain SHA-256 is safe (no dictionary to
//   attack); comparison is timing-safe over the hashes.
// - Scopes: 'read' (status/profiles/config lists, no secrets) and 'write'
//   (create/delete/enable/disable/renew + subscription links, which carry
//   the user's sub token and therefore need write). Write implies read.
// - Optional expiry in days; revocation deletes the record. The server
//   adds per-token/IP rate limiting and audit entries on top of this.
// - Public views below NEVER carry config passwords, sub tokens, obfs /
//   Reality / inner keys or external-sub URLs.
// ---------------------------------------------------------------------------

export type ApiTokenScope = 'read' | 'write' | 'sales';
export const API_TOKEN_PREFIX = 'tipui_';
export const API_TOKENS_MAX = 20;
/** Default per-token request budget; server may override via env. */
export const API_RATE_LIMIT_PER_MIN = 120;
export const API_AUTH_FAIL_LIMIT_PER_MIN = 20;

export interface ApiTokenRecord {
  id: string;
  name: string;
  /** SHA-256 hex of the raw token. The raw token is never stored. */
  tokenHash: string;
  /** Non-secret identifier shown in the UI, e.g. tipui_ab12…wxyz. */
  tokenHint: string;
  scopes: ApiTokenScope[];
  createdAt: string;
  lastUsedAt: string | null;
  expiresAt: string | null;
}

export interface ApiTokenView extends Omit<ApiTokenRecord, 'tokenHash'> {
  expired: boolean;
}

export function hashApiToken(raw: string): string {
  return crypto.createHash('sha256').update(String(raw), 'utf8').digest('hex');
}

export function apiTokenHint(raw: string): string {
  const clean = String(raw || '');
  if (clean.length <= 14) return API_TOKEN_PREFIX + '…';
  return `${clean.slice(0, 10)}…${clean.slice(-4)}`;
}

export interface ApiTokenInput {
  name: string;
  scopes: ApiTokenScope[];
  expiresInDays: number; // 0 = never expires
}

export function validateApiTokenInput(input: unknown): ValidationResult<ApiTokenInput> {
  if (!isPlainObject(input)) return fail('Request body must be a JSON object');
  const name = typeof input.name === 'string' ? input.name.trim() : '';
  if (name.length < 1 || name.length > 48 || /[\u0000-\u001f\u007f]/.test(name)) {
    return fail('name must be between 1 and 48 characters', 'name');
  }
  let scopes: ApiTokenScope[] = ['read'];
  if (input.scopes !== undefined && input.scopes !== null) {
    if (!Array.isArray(input.scopes) || input.scopes.length < 1 || input.scopes.length > 3) {
      return fail("scopes must be a non-empty array containing 'read', 'write' and/or 'sales'", 'scopes');
    }
    const cleaned: ApiTokenScope[] = [];
    for (const scope of input.scopes) {
      if (scope !== 'read' && scope !== 'write' && scope !== 'sales') {
        return fail("scopes entries must be 'read', 'write' or 'sales'", 'scopes');
      }
      if (!cleaned.includes(scope)) cleaned.push(scope);
    }
    scopes = cleaned;
  }
  // Write implies read, stored explicitly so the UI/audit stay honest.
  if (scopes.includes('write') && !scopes.includes('read')) scopes = ['read', 'write'];
  let expiresInDays = 0;
  if (input.expiresInDays !== undefined && input.expiresInDays !== null) {
    if (
      typeof input.expiresInDays !== 'number' ||
      !Number.isInteger(input.expiresInDays) ||
      input.expiresInDays < 0 ||
      input.expiresInDays > 3650
    ) {
      return fail('expiresInDays must be an integer between 0 (never) and 3650', 'expiresInDays');
    }
    expiresInDays = input.expiresInDays;
  }
  return { ok: true, value: { name, scopes, expiresInDays } };
}

/** Creates a token + its stored record. `token` is returned ONCE. */
export function createApiToken(
  input: ApiTokenInput,
  now: Date = new Date(),
): { token: string; record: ApiTokenRecord } {
  const token = API_TOKEN_PREFIX + crypto.randomBytes(32).toString('base64url');
  return {
    token,
    record: {
      id: 'tok-' + crypto.randomBytes(6).toString('hex'),
      name: input.name,
      tokenHash: hashApiToken(token),
      tokenHint: apiTokenHint(token),
      scopes: [...input.scopes],
      createdAt: now.toISOString(),
      lastUsedAt: null,
      expiresAt:
        input.expiresInDays > 0
          ? new Date(now.getTime() + input.expiresInDays * 86400000).toISOString()
          : null,
    },
  };
}

export function isApiTokenExpired(
  record: Pick<ApiTokenRecord, 'expiresAt'>,
  now: Date = new Date(),
): boolean {
  return Boolean(record.expiresAt && new Date(record.expiresAt).getTime() <= now.getTime());
}

/**
 * Verifies a presented bearer token against stored hashes (timing-safe,
 * every record checked so timing does not reveal which one matched).
 * Returns the record, or null for unknown/expired/malformed tokens.
 */
export function verifyApiToken(
  records: ApiTokenRecord[] | undefined,
  presented: unknown,
  now: Date = new Date(),
): ApiTokenRecord | null {
  if (typeof presented !== 'string') return null;
  const raw = presented.trim();
  if (!raw.startsWith(API_TOKEN_PREFIX) || raw.length < API_TOKEN_PREFIX.length + 32 || raw.length > 128) {
    return null;
  }
  const presentedHash = Buffer.from(hashApiToken(raw), 'hex');
  let matched: ApiTokenRecord | null = null;
  for (const record of records || []) {
    try {
      const stored = Buffer.from(record.tokenHash || '', 'hex');
      if (stored.length === presentedHash.length && crypto.timingSafeEqual(stored, presentedHash)) {
        matched = record;
      }
    } catch {
      /* malformed stored hash: never matches */
    }
  }
  if (!matched || isApiTokenExpired(matched, now)) return null;
  return matched;
}

export function apiTokenHasScope(
  record: Pick<ApiTokenRecord, 'scopes'>,
  scope: ApiTokenScope,
): boolean {
  if (scope === 'read') return record.scopes.includes('read') || record.scopes.includes('write');
  if (scope === 'sales') return record.scopes.includes('sales');
  return record.scopes.includes('write');
}

export function buildApiTokenView(record: ApiTokenRecord, now: Date = new Date()): ApiTokenView {
  const { tokenHash: _tokenHash, ...view } = record;
  return { ...view, scopes: [...record.scopes], expired: isApiTokenExpired(record, now) };
}

/** Safe migration / backup normalization: drop malformed or duplicate rows. */
export function normalizeApiTokens(raw: unknown): ApiTokenRecord[] {
  if (!Array.isArray(raw)) return [];
  const out: ApiTokenRecord[] = [];
  const seenIds = new Set<string>();
  const seenHashes = new Set<string>();
  for (const item of raw) {
    if (!isPlainObject(item)) continue;
    const id = typeof item.id === 'string' ? item.id.trim() : '';
    const name = typeof item.name === 'string' ? item.name.trim().slice(0, 48) : '';
    const tokenHash = typeof item.tokenHash === 'string' ? item.tokenHash.trim().toLowerCase() : '';
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(id) || seenIds.has(id)) continue;
    if (!name || /[\u0000-\u001f\u007f]/.test(name)) continue;
    if (!/^[0-9a-f]{64}$/.test(tokenHash) || seenHashes.has(tokenHash)) continue;
    const scopesRaw = Array.isArray(item.scopes) ? item.scopes : [];
    const scopes: ApiTokenScope[] = [];
    for (const scope of scopesRaw) {
      if ((scope === 'read' || scope === 'write' || scope === 'sales') && !scopes.includes(scope)) scopes.push(scope);
    }
    if (scopes.length === 0) continue;
    if (scopes.includes('write') && !scopes.includes('read')) scopes.unshift('read');
    const createdAt =
      typeof item.createdAt === 'string' && !Number.isNaN(Date.parse(item.createdAt))
        ? item.createdAt
        : new Date(0).toISOString();
    const lastUsedAt =
      typeof item.lastUsedAt === 'string' && !Number.isNaN(Date.parse(item.lastUsedAt))
        ? item.lastUsedAt
        : null;
    const expiresAt =
      typeof item.expiresAt === 'string' && !Number.isNaN(Date.parse(item.expiresAt))
        ? item.expiresAt
        : null;
    const tokenHint =
      typeof item.tokenHint === 'string' && item.tokenHint.length <= 32
        ? item.tokenHint
        : API_TOKEN_PREFIX + '…';
    seenIds.add(id);
    seenHashes.add(tokenHash);
    out.push({ id, name, tokenHash, tokenHint, scopes, createdAt, lastUsedAt, expiresAt });
    if (out.length >= API_TOKENS_MAX) break;
  }
  return out;
}

// --- Sales API (1.2.30) -----------------------------------------------------
// External sales (Telegram bot / sales site) auto-provisioning on top of
// the existing user/plan/subscription model. A sales token carries ONLY
// the 'sales' scope: it can create/renew/disable/status sold profiles
// and list plans, nothing else in the panel. Prices live in bot/site.

export const SALES_LOCATION_CAP = 4;
export const SALES_IDEMPOTENCY_MAX = 500;
export const SALES_IDEMPOTENCY_TTL_MS = 30 * 86400000;

export interface SalesIdempotencyRecord {
  key: string;
  action: 'create' | 'renew';
  externalRef: string;
  userId: string;
  createdAt: string;
}

export interface SalesSettings {
  /** Tor/Psiphon location outbound ids twinned into every sold profile.
   *  Empty (default) = direct only, so a 1GB-RAM server stays lean. */
  locationOutboundIds: string[];
  idempotency: SalesIdempotencyRecord[];
}

export function defaultSalesSettings(): SalesSettings {
  return { locationOutboundIds: [], idempotency: [] };
}

export function normalizeSalesSettings(raw: unknown, now: Date = new Date()): SalesSettings {
  const out = defaultSalesSettings();
  if (!isPlainObject(raw)) return out;
  if (Array.isArray(raw.locationOutboundIds)) {
    for (const id of raw.locationOutboundIds) {
      if (typeof id === 'string' && id.trim() && !out.locationOutboundIds.includes(id.trim())) {
        out.locationOutboundIds.push(id.trim());
      }
      if (out.locationOutboundIds.length >= SALES_LOCATION_CAP) break;
    }
  }
  if (Array.isArray(raw.idempotency)) {
    for (const item of raw.idempotency) {
      if (!isPlainObject(item)) continue;
      const key = typeof item.key === 'string' ? item.key.trim() : '';
      const action = item.action === 'create' || item.action === 'renew' ? item.action : null;
      const externalRef = typeof item.externalRef === 'string' ? item.externalRef.trim() : '';
      const userId = typeof item.userId === 'string' ? item.userId.trim() : '';
      const createdAt =
        typeof item.createdAt === 'string' && Number.isFinite(Date.parse(item.createdAt))
          ? item.createdAt
          : null;
      if (!key || key.length > 128 || !action || !userId || !createdAt) continue;
      if (now.getTime() - Date.parse(createdAt) > SALES_IDEMPOTENCY_TTL_MS) continue;
      if (out.idempotency.some((r) => r.key === key && r.action === action)) continue;
      out.idempotency.push({ key, action, externalRef, userId, createdAt });
      if (out.idempotency.length >= SALES_IDEMPOTENCY_MAX) break;
    }
  }
  return out;
}

/** Ready 1/3/6/12-month plans, seeded only when the admin has none. */
export function seedSalesPlans(existing: SavedPlan[], now: Date = new Date()): SavedPlan[] {
  if (existing.length > 0) return existing;
  const iso = now.toISOString();
  return [
    { id: 'plan-1m', name: '1 ماهه', trafficLimitGB: 0, expireDays: 30, deviceLimit: 0, userGroup: 'sales', createdAt: iso, updatedAt: iso },
    { id: 'plan-3m', name: '3 ماهه', trafficLimitGB: 0, expireDays: 90, deviceLimit: 0, userGroup: 'sales', createdAt: iso, updatedAt: iso },
    { id: 'plan-6m', name: '6 ماهه', trafficLimitGB: 0, expireDays: 180, deviceLimit: 0, userGroup: 'sales', createdAt: iso, updatedAt: iso },
    { id: 'plan-12m', name: '12 ماهه', trafficLimitGB: 0, expireDays: 365, deviceLimit: 0, userGroup: 'sales', createdAt: iso, updatedAt: iso },
  ];
}

export interface SalesCreateInput {
  externalRef: string;
  planId: string;
  username: string;
  expireDays: number | null;
  trafficLimitGB: number | null;
  deviceLimit: number | null;
  idempotencyKey: string;
}

const cleanRef = (v: unknown): string =>
  typeof v === 'string' ? v.trim().slice(0, 128) : '';

export function validateSalesCreateInput(
  input: unknown,
  idempotencyHeader?: string,
): ValidationResult<SalesCreateInput> {
  if (!isPlainObject(input)) return fail('Request body must be a JSON object');
  const externalRef = cleanRef(input.externalRef);
  if (!externalRef || /[\u0000-\u001f\u007f]/.test(externalRef)) {
    return fail('externalRef is required (bot order id or telegram id)', 'externalRef');
  }
  const planId = typeof input.planId === 'string' ? input.planId.trim() : '';
  const username = typeof input.username === 'string' ? input.username.trim() : '';
  if (username.length > 48 || /[\u0000-\u001f\u007f]/.test(username)) {
    return fail('username must be at most 48 characters', 'username');
  }
  const num = (
    v: unknown,
    field: string,
    max: number,
    integer: boolean,
  ): { value: number | null; error?: string } => {
    if (v === undefined || v === null) return { value: null };
    if (typeof v !== 'number' || !Number.isFinite(v) || v < 0 || v > max || (integer && !Number.isInteger(v))) {
      return { value: null, error: `${field} must be a number between 0 and ${max}` };
    }
    return { value: v };
  };
  const days = num(input.expireDays, 'expireDays', 3650, true);
  if (days.error) return fail(days.error, 'expireDays');
  const traffic = num(input.trafficLimitGB, 'trafficLimitGB', 100000, false);
  if (traffic.error) return fail(traffic.error, 'trafficLimitGB');
  const devices = num(input.deviceLimit, 'deviceLimit', DEVICE_LIMIT_MAX, true);
  if (devices.error) return fail(devices.error, 'deviceLimit');
  if (!planId && days.value === null) {
    return fail('planId or expireDays is required', 'planId');
  }
  const idempotencyKey = cleanRef(idempotencyHeader) || cleanRef(input.idempotencyKey);
  return {
    ok: true,
    value: {
      externalRef,
      planId,
      username,
      expireDays: days.value,
      trafficLimitGB: traffic.value,
      deviceLimit: devices.value,
      idempotencyKey,
    },
  };
}

export interface SalesRenewInput {
  planId: string;
  addDays: number | null;
  addTrafficGB: number;
  idempotencyKey: string;
}

export function validateSalesRenewInput(
  input: unknown,
  idempotencyHeader?: string,
): ValidationResult<SalesRenewInput> {
  const body = isPlainObject(input) ? input : {};
  const planId = typeof body.planId === 'string' ? body.planId.trim() : '';
  let addDays: number | null = null;
  if (body.addDays !== undefined && body.addDays !== null) {
    if (typeof body.addDays !== 'number' || !Number.isInteger(body.addDays) || body.addDays < 0 || body.addDays > 3650) {
      return fail('addDays must be an integer between 0 and 3650', 'addDays');
    }
    addDays = body.addDays;
  }
  let addTrafficGB = 0;
  if (body.addTrafficGB !== undefined && body.addTrafficGB !== null) {
    if (typeof body.addTrafficGB !== 'number' || !Number.isFinite(body.addTrafficGB) || body.addTrafficGB < 0 || body.addTrafficGB > 100000) {
      return fail('addTrafficGB must be a number between 0 and 100000', 'addTrafficGB');
    }
    addTrafficGB = body.addTrafficGB;
  }
  if (!planId && addDays === null) return fail('planId or addDays is required', 'planId');
  return {
    ok: true,
    value: {
      planId,
      addDays,
      addTrafficGB,
      idempotencyKey: cleanRef(idempotencyHeader) || cleanRef(body.idempotencyKey),
    },
  };
}

/** Aggregate view of one sold profile (all configs of the group). */
export function buildSalesUserView(
  members: StoredConfig[],
  subscription: Record<string, string>,
  now: Date = new Date(),
): Record<string, unknown> {
  const primary = members[0];
  const expireAt = members.reduce<string | null>(
    (max, c) => (c.expireAt && (!max || c.expireAt > max) ? c.expireAt : max),
    null,
  );
  const usedBytes = members.reduce((sum, c) => sum + (c.trafficUsedBytes || 0), 0);
  const limitGB = primary?.trafficLimitGB || 0;
  const enabled = members.some((c) => c.status === 'active');
  const expired = Boolean(expireAt && Date.parse(expireAt) <= now.getTime());
  return {
    userId: primary?.groupId || primary?.id || '',
    externalRef: primary?.externalRef || '',
    username: primary?.remark || '',
    enabled: enabled && !expired,
    expired,
    expireAt,
    expireDays: primary?.expireDays || 0,
    trafficLimitGB: limitGB,
    trafficUsedBytes: usedBytes,
    trafficRemainingBytes:
      limitGB > 0 ? Math.max(0, Math.round(limitGB * 1024 ** 3) - usedBytes) : null,
    deviceLimit: primary?.deviceLimit || 0,
    protocols: [...new Set(members.map((c) => normalizeProtocol(c.protocol)))],
    configCount: members.length,
    subscription,
  };
}

/** Backup export must never carry API keys (even hashed) or the
 *  idempotency ledger; the admin re-creates keys after a restore. */
export function stripBackupSecrets<T extends Record<string, any>>(data: T): T {
  const clone = JSON.parse(JSON.stringify(data)) as Record<string, any>;
  delete clone.apiTokens;
  if (clone.sales && typeof clone.sales === 'object') {
    clone.sales = { locationOutboundIds: clone.sales.locationOutboundIds || [] };
  }
  // 1.2.36: panel-bot token/webhook and node tokens never leave in a backup.
  if (clone.sanaei && typeof clone.sanaei === 'object') {
    clone.sanaei = stripSanaeiSecrets(clone.sanaei);
  }
  return clone as T;
}


// --- Public (secret-free) views for the token API ---------------------------

export interface PublicConfigView {
  id: string;
  remark: string;
  protocol: ConfigProtocol;
  port: number;
  status: ConfigStatus;
  groupId: string | null;
  userGroup: string | null;
  tags: string[];
  trafficLimitGB: number;
  trafficUsedBytes: number;
  trafficRemainingBytes: number | null;
  expireDays: number;
  expireAt: string | null;
  daysRemaining: number | null;
  expireOnFirstUse: boolean;
  waitingFirstUse: boolean;
  createdAt: string;
  online: boolean;
  processStatus: string | null;
  sharedInbound: boolean;
  sharedMemberCount: number;
  /** Device limit (1.2.14, warning-only) + distinct IPs seen in 24h. */
  deviceLimit: number;
  recentIpCount: number;
  overDeviceLimit: boolean;
}

export function buildPublicConfigView(
  cfg: StoredConfig,
  opts: { online?: boolean; processStatus?: string | null; sharedMemberCount?: number; now?: Date } = {},
): PublicConfigView {
  const now = opts.now || new Date();
  const summary = subscriptionSummary(cfg, now);
  const sharedMemberCount = Math.max(1, opts.sharedMemberCount || 1);
  const device = deviceUsageForProfile([cfg], now);
  return {
    id: cfg.id,
    remark: cfg.remark,
    protocol: normalizeProtocol(cfg.protocol),
    port: cfg.port,
    status: cfg.status,
    groupId: cfg.groupId || null,
    userGroup: cfg.userGroup || null,
    tags: [...(cfg.tags || [])],
    trafficLimitGB: cfg.trafficLimitGB,
    trafficUsedBytes: summary.trafficUsedBytes,
    trafficRemainingBytes: summary.trafficRemainingBytes,
    expireDays: cfg.expireDays,
    expireAt: cfg.expireAt,
    daysRemaining: summary.daysRemaining,
    expireOnFirstUse: Boolean(cfg.expireOnFirstUse),
    waitingFirstUse: Boolean(summary.waitingFirstUse),
    createdAt: cfg.createdAt,
    online: Boolean(opts.online),
    processStatus: opts.processStatus ?? null,
    sharedInbound: sharedMemberCount > 1,
    sharedMemberCount,
    deviceLimit: device.deviceLimit,
    recentIpCount: device.recentIpCount,
    overDeviceLimit: device.overLimit,
  };
}

export interface PublicProfileView {
  profileId: string;
  remark: string;
  userGroup: string | null;
  configIds: string[];
  protocols: ConfigProtocol[];
  status: SubscriptionStatus;
  trafficUsedBytes: number;
  trafficLimitBytes: number | null;
  trafficRemainingBytes: number | null;
  daysRemaining: number | null;
  onlineCount: number;
}

/** One entry per user profile (config group). Carries no sub token. */
export function buildPublicProfilesView(
  configs: StoredConfig[],
  now: Date = new Date(),
): PublicProfileView[] {
  const groups = new Map<string, StoredConfig[]>();
  for (const cfg of configs) {
    const key = configGroupKey(cfg);
    groups.set(key, [...(groups.get(key) || []), cfg]);
  }
  const profiles: PublicProfileView[] = [];
  for (const members of groups.values()) {
    const sorted = [...members].sort((a, b) => protocolRank(a.protocol) - protocolRank(b.protocol));
    const summary = subscriptionGroupSummary(sorted, now);
    profiles.push({
      profileId: sorted[0].groupId || sorted[0].id,
      remark: sorted[0].remark,
      userGroup: sorted.find((m) => m.userGroup)?.userGroup || null,
      configIds: sorted.map((m) => m.id),
      protocols: sorted.map((m) => normalizeProtocol(m.protocol)),
      status: summary.status,
      trafficUsedBytes: summary.trafficUsedBytes,
      trafficLimitBytes: summary.trafficLimitBytes,
      trafficRemainingBytes: summary.trafficRemainingBytes,
      daysRemaining: summary.daysRemaining,
      onlineCount: sorted.filter((m) => isRecentlyOnline(m, now)).length,
    });
  }
  return profiles.sort((a, b) => a.remark.localeCompare(b.remark));
}

export interface ApiStatsView {
  totalConfigs: number;
  activeConfigs: number;
  disabledConfigs: number;
  expiredConfigs: number;
  totalProfiles: number;
  /** 1.2.43: users are profiles, never configs. */
  activeUsers: number;
  totalUsers: number;
  onlineUsers: number;
  onlineCount: number;
  trafficUsedBytes: number;
  expiringWithin7Days: number;
  protocolStats: ReturnType<typeof protocolTrafficStats>;
}

export function buildApiStats(configs: StoredConfig[], now: Date = new Date()): ApiStatsView {
  const profileKeys = new Set(configs.map((c) => configGroupKey(c)));
  const activeProfileKeys = new Set(
    configs.filter((c) => c.status === 'active' && !isExpired(c, now)).map((c) => configGroupKey(c)),
  );
  const onlineProfileKeys = new Set(
    configs.filter((c) => isRecentlyOnline(c, now)).map((c) => configGroupKey(c)),
  );
  return {
    totalConfigs: configs.length,
    activeConfigs: configs.filter((c) => c.status === 'active' && !isExpired(c, now)).length,
    disabledConfigs: configs.filter((c) => c.status === 'disabled').length,
    expiredConfigs: configs.filter((c) => c.status === 'expired' || isExpired(c, now)).length,
    totalProfiles: profileKeys.size,
    activeUsers: activeProfileKeys.size,
    totalUsers: profileKeys.size,
    onlineUsers: onlineProfileKeys.size,
    onlineCount: onlineProfileKeys.size,
    trafficUsedBytes: configs.reduce((sum, c) => sum + Math.max(0, c.trafficUsedBytes || 0), 0),
    expiringWithin7Days: configs.filter((c) => {
      const days = daysRemaining(c.expireAt, now);
      return c.status === 'active' && days !== null && days >= 0 && days <= 7;
    }).length,
    protocolStats: protocolTrafficStats(configs, now),
  };
}


// ---------------------------------------------------------------------------
// Outbounds + routing (1.2.5): chained egress (SOCKS/HTTP), WARP over
// WireGuard, and domain/IP/protocol routing rules with a default outbound.
//
// Semantics (same on every engine): a rule matches when ANY of its listed
// domains (suffix match), IPs/CIDRs or sniffed protocols matches; the
// optional network (tcp/udp) restricts every condition. Rules are tried in
// order; the first match wins; otherwise the default outbound is used.
// Explicit rules are evaluated before the private-IP block, so an admin can
// deliberately route a private range through a chain; unmatched private
// destinations stay blocked on sing-box/Xray like Xray always did.
//
// Engine honesty: sing-box (Trojan/SS2022/TUIC/ShadowTLS/shared AnyTLS) and
// Xray (VLESS/WS/gRPC/VMess) apply everything, WARP included. Hysteria2
// applies direct/SOCKS/HTTP + domain/IP/network ACL rules, but has no
// WireGuard outbound and no protocol sniffing, so WARP targets and the
// protocol part of a rule do not apply there. Single AnyTLS (anytls-go)
// and SSH (sshd) have no outbound support and always egress direct.
// With the factory settings (direct default, no rules) every generated
// core config is byte-identical to 1.2.4.
// ---------------------------------------------------------------------------

export type OutboundType = 'direct' | 'socks' | 'http' | 'warp' | 'tailscale' | 'tor' | 'psiphon';
export const DIRECT_OUTBOUND_ID = 'direct';
export const OUTBOUNDS_MAX = 24;
export const ROUTING_RULES_MAX = 64;
export const ROUTING_CONDITIONS_MAX = 64;
export const WARP_DEFAULT_ENDPOINT_PORT = 2408;
export const WARP_DEFAULT_LOCAL_ADDRESS = '172.16.0.2/32';
export const WARP_DEFAULT_MTU = 1280;
/** Location outbounds (1.2.13): Tor/Psiphon sidecars, one local SOCKS5
 *  each on 127.0.0.1. Ports are server-allocated, unique, in this range. */
export const LOCATION_OUTBOUND_PORT_MIN = 19000;
export const LOCATION_OUTBOUND_PORT_MAX = 19999;
export const LOCATION_OUTBOUND_MAX_EACH = 8;

export interface OutboundDef {
  id: string;
  name: string;
  type: OutboundType;
  enabled: boolean;
  /** SOCKS/HTTP chain proxy address. */
  host?: string;
  port?: number;
  username?: string;
  /** Chain proxy password. Stored server-side only; never sent to the UI. */
  password?: string;
  /** WARP/WireGuard client private key (base64, 32 bytes). Never sent to UI. */
  privateKey?: string;
  /** WARP/WireGuard peer (Cloudflare) public key (base64, 32 bytes). */
  peerPublicKey?: string;
  endpointHost?: string;
  endpointPort?: number;
  /** Local WireGuard address with prefix, e.g. 172.16.0.2/32. */
  localAddress?: string;
  localAddress6?: string;
  /** WARP reserved bytes (3 values 0-255), when the account provides them. */
  reserved?: number[];
  mtu?: number;
  /** Tailscale (1.2.7) auth key. Write-only: stored server-side, masked
   *  in every API view/log/report, never sent back to the browser. */
  authKey?: string;
  /** Tailscale node hostname (tailnet device name). */
  hostname?: string;
  /** Coordination server URL (Headscale); empty = Tailscale SaaS. */
  controlUrl?: string;
  /** Exit node name or tailnet IP to egress through. */
  exitNode?: string;
  acceptRoutes?: boolean;
  advertiseExitNode?: boolean;
  /** CIDRs advertised into the tailnet as reachable via this node. */
  advertiseRoutes?: string[];
  /** Tor/Psiphon (1.2.13) exit country, ISO 3166-1 alpha-2 uppercase. */
  country?: string;
  /** Tor/Psiphon sidecar SOCKS5 port on 127.0.0.1 (server-allocated). */
  localPort?: number;
}

/** Sniffed application protocols a routing rule can match. */
export type RoutingProtocol =
  | 'http' | 'tls' | 'quic' | 'dns' | 'bittorrent' | 'ssh' | 'rdp' | 'ntp' | 'stun';
export const ROUTING_PROTOCOLS: RoutingProtocol[] = [
  'http', 'tls', 'quic', 'dns', 'bittorrent', 'ssh', 'rdp', 'ntp', 'stun',
];

export interface RoutingRule {
  id: string;
  name: string;
  enabled: boolean;
  outboundId: string;
  /** Domain suffixes (example.com also matches www.example.com). */
  domains: string[];
  /** IPs or CIDRs (plain IPs are stored as /32 or /128). */
  ips: string[];
  protocols: RoutingProtocol[];
  network: 'any' | 'tcp' | 'udp';
  /** 1.2.36: target a load balancer instead of a single outbound. */
  balancerId?: string;
  /** 1.2.59: drop matching traffic (lite QUIC block for AI domains). */
  block?: boolean;
  /** 1.2.60: destination port spec, Xray form ("25,465,587" / "6881-6889").
   *  Used by the Railway lite anti-abuse rules; empty = any port. */
  ports?: string;
}

/** Validates an Xray port spec; returns normalized form or null. */
export function normalizePortSpec(value: unknown): string | null {
  if (typeof value !== 'string' || !value.trim()) return null;
  const parts = value.split(',').map((x) => x.trim()).filter(Boolean);
  if (!parts.length || parts.length > 32) return null;
  const out: string[] = [];
  for (const part of parts) {
    const m = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(part);
    if (!m) return null;
    const a = Number(m[1]); const b = m[2] ? Number(m[2]) : a;
    if (a < 1 || b > 65535 || a > b) return null;
    out.push(a === b ? String(a) : `${a}-${b}`);
  }
  return [...new Set(out)].join(',');
}

export interface OutboundSettings {
  outbounds: OutboundDef[];
  defaultOutboundId: string;
  rules: RoutingRule[];
  /** 1.2.36 load balancers (Xray balancers / sing-box urltest). */
  balancers?: BalancerDef[];
  /** Psiphon base config JSON pasted by the admin (1.2.13). Write-only:
   *  stored server-side, never returned; the panel only overwrites
   *  EgressRegion/LocalSocksProxyPort/ListenInterface/DataRootDirectory
   *  per instance. Absent = Psiphon outbounds cannot start. */
  psiphonBaseConfig?: string;
}

export function defaultOutboundSettings(): OutboundSettings {
  return {
    outbounds: [{ id: DIRECT_OUTBOUND_ID, name: 'Direct', type: 'direct', enabled: true }],
    defaultOutboundId: DIRECT_OUTBOUND_ID,
    rules: [],
  };
}

/** WireGuard key check: base64 of exactly 32 bytes. */
export function isValidWireGuardKey(v: unknown): v is string {
  if (typeof v !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(v.trim())) return false;
  try {
    return Buffer.from(v.trim(), 'base64').length === 32;
  } catch {
    return false;
  }
}

/** Normalizes an IP or CIDR rule entry; null when invalid. */
export function normalizeIpRule(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const raw = value.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!raw) return null;
  const slash = raw.lastIndexOf('/');
  const addr = slash >= 0 ? raw.slice(0, slash) : raw;
  const prefixRaw = slash >= 0 ? raw.slice(slash + 1) : '';
  if (isValidIpv4(addr)) {
    const prefix = slash >= 0 ? Number(prefixRaw) : 32;
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32 || (slash >= 0 && !/^\d{1,2}$/.test(prefixRaw))) return null;
    const parts = addr.split('.').map(Number);
    const num = ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    const net = (num & mask) >>> 0;
    return `${net >>> 24}.${(net >>> 16) & 0xff}.${(net >>> 8) & 0xff}.${net & 0xff}/${prefix}`;
  }
  if (isValidIpv6(addr)) {
    const prefix = slash >= 0 ? Number(prefixRaw) : 128;
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128 || (slash >= 0 && !/^\d{1,3}$/.test(prefixRaw))) return null;
    return `${addr}/${prefix}`;
  }
  return null;
}

/** Normalizes a domain-suffix rule entry; null when invalid. */
export function normalizeDomainRule(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const d = value.trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
  return d && isValidHostname(d) ? d : null;
}

function cleanOutboundName(value: unknown): string {
  return typeof value === 'string' ? value.trim().slice(0, 48) : '';
}
function hasControlChars(v: string): boolean {
  return /[\u0000-\u001f\u007f]/.test(v);
}
function validOutboundId(v: unknown): v is string {
  return typeof v === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(v);
}
function normalizeReserved(value: unknown): number[] | null {
  const parts = Array.isArray(value)
    ? value
    : typeof value === 'string' && value.trim()
      ? value.split(',').map((p) => Number(p.trim()))
      : null;
  if (!parts) return null;
  if (parts.length !== 3 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return parts.map(Number);
}

/** Tailscale/Headscale auth key shape: opaque, no whitespace/control. */
export function isValidTailscaleAuthKey(v: unknown): v is string {
  return typeof v === 'string' && v.trim().length >= 8 && v.trim().length <= 256 &&
    !/[\s\u0000-\u001f\u007f]/.test(v.trim());
}
export function normalizeTailscaleHostname(v: unknown): string | null {
  if (typeof v !== 'string' || !v.trim()) return null;
  const h = v.trim().toLowerCase();
  return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(h) ? h : null;
}
export function normalizeTailscaleControlUrl(v: unknown): string | null {
  if (typeof v !== 'string' || !v.trim()) return null;
  try {
    const u = new URL(v.trim());
    const local = u.hostname === 'localhost' || u.hostname === '127.0.0.1';
    if (u.protocol !== 'https:' && !(local && u.protocol === 'http:')) return null;
    if (u.username || u.password || u.search || u.hash) return null;
    return u.toString().replace(/\/$/, '');
  } catch { return null; }
}
function cleanAdvertiseRoutes(raw: unknown): string[] | null {
  if (raw === undefined || raw === null || raw === '') return [];
  const list = Array.isArray(raw) ? raw : typeof raw === 'string' ? raw.split(/[\s,]+/).filter(Boolean) : null;
  if (!list || list.length > 16) return null;
  const out: string[] = [];
  for (const item of list) {
    const cidr = normalizeIpRule(item);
    if (!cidr) return null;
    if (!out.includes(cidr)) out.push(cidr);
  }
  return out;
}


/** ISO 3166-1 alpha-2 country for Tor/Psiphon exits; null when invalid. */
export function normalizeCountryCode(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const cc = v.trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(cc) || cc === 'XX' || cc === 'ZZ') return null;
  try {
    const regions = (Intl as any).supportedValuesOf?.('region') as string[] | undefined;
    if (Array.isArray(regions) && regions.length && !regions.includes(cc)) return null;
  } catch { /* older ICU: shape check above is the floor */ }
  return cc;
}
export function isLocationOutboundType(t: unknown): t is 'tor' | 'psiphon' {
  return t === 'tor' || t === 'psiphon';
}
/** Regions Psiphon actually has servers in (1.2.21, from the core's own
 *  AvailableEgressRegions notice on a live server). Asking for any other
 *  region (e.g. FI) can NEVER connect: no candidate servers exist. */
export const PSIPHON_REGIONS = ['AT','AU','BE','BR','CA','CH','CZ','DE','DK','ES','FR','GB','ID','IE','IN','IT','JP','LT','NL','NO','PL','RO','RS','SE','SG','US'];
const PSIPHON_NEAREST: Record<string,string> = { FI:'SE', EE:'SE', LV:'LT', IS:'NO', IE:'GB', PT:'ES', GR:'IT', HR:'AT', SI:'AT', SK:'CZ', HU:'AT', BG:'RO', UA:'PL', BY:'PL', RU:'PL', TR:'RO', IL:'IT', AE:'IN', SA:'IN', PK:'IN', BD:'IN', LK:'IN', NP:'IN', TH:'SG', VN:'SG', MY:'SG', PH:'SG', HK:'SG', TW:'JP', KR:'JP', CN:'JP', NZ:'AU', MX:'US', AR:'BR', CL:'BR', CO:'BR', PE:'BR', ZA:'GB', EG:'IT', NG:'GB', KE:'GB', MA:'ES', DZ:'ES', TN:'IT', IR:'DE', IQ:'DE', AF:'IN', KZ:'PL', GE:'RO', AM:'RO', AZ:'RO', MD:'RO', AL:'IT', MK:'RS', BA:'RS', ME:'RS', LU:'DE', MT:'IT', CY:'IT', MC:'FR', AD:'ES', LI:'CH', SM:'IT', VA:'IT', XK:'RS' };
/** Map any country to a region Psiphon can really serve (nearest known,
 *  else NL default). Stored FI data migrates instead of hanging forever. */
export function normalizePsiphonRegion(v: unknown): string {
  const cc = normalizeCountryCode(v);
  if (cc && PSIPHON_REGIONS.includes(cc)) return cc;
  if (cc && PSIPHON_NEAREST[cc]) return PSIPHON_NEAREST[cc];
  return 'NL';
}
/** Assigns unique localPort values (19000-19999) to Tor/Psiphon entries,
 *  keeping an existing valid unique port so restarts keep the same SOCKS
 *  address the cores already point at. Mutates and returns the list. */
export const TOR_CONTROL_PORT_OFFSET = 500;
export function torControlPort(localPort: number): number { return localPort + TOR_CONTROL_PORT_OFFSET; }
export function allocateLocationPorts(outbounds: OutboundDef[]): OutboundDef[] {
  // 1.2.21: SOCKS ports live in 19000-19499 and Tor control ports at
  // +500 (19500-19999), all inside the reserved sidecar range. The old
  // +1000 put Tor's control port on 20000 = the user's AnyTLS port.
  const used = new Set<number>();
  for (const o of outbounds) {
    if (!isLocationOutboundType(o.type)) continue;
    const port = Number(o.localPort);
    if (Number.isInteger(port) && port >= LOCATION_OUTBOUND_PORT_MIN &&
        port < LOCATION_OUTBOUND_PORT_MIN + TOR_CONTROL_PORT_OFFSET && !used.has(port)) {
      o.localPort = port; used.add(port);
      if (o.type === 'tor') used.add(torControlPort(port));
    } else {
      o.localPort = undefined;
    }
  }
  for (const o of outbounds) {
    if (!isLocationOutboundType(o.type) || o.localPort) continue;
    for (let port = LOCATION_OUTBOUND_PORT_MIN; port < LOCATION_OUTBOUND_PORT_MIN + TOR_CONTROL_PORT_OFFSET; port++) {
      if (!used.has(port) && (o.type !== 'tor' || !used.has(torControlPort(port)))) {
        o.localPort = port; used.add(port);
        if (o.type === 'tor') used.add(torControlPort(port));
        break;
      }
    }
  }
  return outbounds;
}
/** Psiphon base config must be a JSON object; returns normalized text. */
/**
 * Built-in Psiphon base config (1.2.18): the panel supplies it
 * automatically, so the admin never pastes anything. These are the
 * long-standing public placeholder channel/sponsor IDs plus
 * Psiphon's public signed remote server list; the core fetches the
 * current server entries itself at startup. A pasted custom base
 * config (advanced, optional) still overrides this.
 */
export const DEFAULT_PSIPHON_BASE_CONFIG = JSON.stringify({
  PropagationChannelId: 'FFFFFFFFFFFFFFFF',
  SponsorId: 'FFFFFFFFFFFFFFFF',
  RemoteServerListUrl: 'https://s3.amazonaws.com//psiphon/web/mjr4-p23r-puwl/server_list_compressed',
  RemoteServerListDownloadFilename: 'remote_server_list',
  RemoteServerListSignaturePublicKey: 'MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42KcotLFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7GstZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1OgeF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xalKxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM=',
  UseIndistinguishableTLS: true,
});

export function validatePsiphonBaseConfig(v: unknown): string | null {
  if (typeof v !== 'string' || !v.trim() || v.length > 262144) return null;
  try {
    const parsed = JSON.parse(v);
    if (!isPlainObject(parsed)) return null;
    return JSON.stringify(parsed);
  } catch { return null; }
}
/** Per-instance Psiphon config: admin base + only the fields we own. */
export function buildPsiphonConfig(
  baseConfig: string | null | undefined, country: string, localPort: number, dataDir: string,
): Record<string, unknown> | null {
  // No pasted base config -> the built-in automatic one.
  const clean = validatePsiphonBaseConfig(baseConfig) || DEFAULT_PSIPHON_BASE_CONFIG;
  const cc = normalizeCountryCode(country);
  if (!clean || !cc) return null;
  const cfg = JSON.parse(clean) as Record<string, unknown>;
  cfg.EgressRegion = cc;
  cfg.LocalSocksProxyPort = localPort;
  // ListenInterface is an interface NAME in Psiphon, not an IP:
  // '127.0.0.1' made the core die with 'no such network interface'
  // (verified against the official binary); 'lo' binds loopback only.
  cfg.ListenInterface = 'lo';
  cfg.DataRootDirectory = dataDir;
  // Notices on stdout are how the panel learns region/egress honestly.
  cfg.EmitDiagnosticNotices = true;
  cfg.EmitBytesTransferred = false;
  // 1.2.20: the core's default EstablishTunnelTimeout (~5 min) made it
  // exit code 0 whenever no tunnel was up yet, and the panel restart
  // loop reset its server-list/DSL progress every cycle (seen live:
  // exits at 5-minute intervals, never ConnectedServerRegion). 0 = no
  // timeout; the panel supervises and the core keeps trying.
  cfg.EstablishTunnelTimeoutSeconds = 0;
  // One tunnel is plenty for a location exit; fewer parallel tunnels
  // = less load and faster first connect.
  cfg.TunnelPoolSize = 1;
  // Only the SOCKS port is used; do not open an extra HTTP proxy.
  cfg.DisableLocalHTTPProxy = true;
  return cfg;
}
/** Per-instance torrc: local-only SOCKS, pinned exit country. */
export function buildTorrc(opts: {
  country: string; localPort: number; controlPort: number;
  dataDir: string; cookieAuthFile: string;
}): string {
  const cc = normalizeCountryCode(opts.country) || 'US';
  return [
    'ClientOnly 1',
    `SocksPort 127.0.0.1:${opts.localPort}`,
    'SocksPolicy accept 127.0.0.1',
    'SocksPolicy reject *',
    `ControlPort 127.0.0.1:${opts.controlPort}`,
    'CookieAuthentication 1',
    `CookieAuthFile ${opts.cookieAuthFile}`,
    `DataDirectory ${opts.dataDir}`,
    `ExitNodes {${cc}}`,
    'StrictNodes 1',
    'GeoIPExcludeUnknown 1',
    // 1.2.20 tuning: faster circuit builds, fresher circuits for a
    // location exit, no IPv6 (panel servers are IPv4-egress), less
    // disk churn. Exit country stays strictly pinned above.
    'CircuitBuildTimeout 30',
    'LearnCircuitBuildTimeout 0',
    'NewCircuitPeriod 30',
    'MaxCircuitDirtiness 600',
    'KeepalivePeriod 60',
    'AvoidDiskWrites 1',
    'ClientUseIPv4 1',
    'ClientUseIPv6 0',
    'Log notice stdout',
    'SafeLogging 1',
    '',
  ].join('\n');
}
/** Tor bootstrap percent from a log/control line; null when absent. */
export function parseTorBootstrap(line: string): number | null {
  const m = /Bootstrapped\s+(\d{1,3})%/.exec(line) ||
    /PROGRESS=(\d{1,3})/.exec(line);
  if (!m) return null;
  const n = Number(m[1]);
  return Number.isInteger(n) && n >= 0 && n <= 100 ? n : null;
}
export interface PsiphonNotice {
  type: string;
  region?: string;
  regions?: string[];
  /** Sanitized diagnostic message (Info/Warning/Error), 1.2.20. */
  message?: string;
  /** CandidateServers count for the requested region, 1.2.20. */
  candidateCount?: number;
}
/** One Psiphon stdout notice line (JSON) -> typed facts; null otherwise.
 *  Never echoes the raw line: notices can carry server details. */
export function parsePsiphonNotice(line: string): PsiphonNotice | null {
  const text = line.trim();
  if (!text.startsWith('{')) return null;
  try {
    const obj = JSON.parse(text);
    if (!isPlainObject(obj) || typeof obj.noticeType !== 'string') return null;
    const data = isPlainObject(obj.data) ? obj.data : {};
    const out: PsiphonNotice = { type: obj.noticeType };
    // ConnectedServerRegion carries the region as `serverRegion`
    // (verified against the official binary, 1.2.20): missing it
    // meant connectedRegion never set and Psiphon looked forever
    // "starting" even with a live tunnel.
    const region = normalizeCountryCode(
      (data as any).serverRegion ?? (data as any).region ?? (data as any).Region ?? (data as any).egressRegion,
    );
    if (region) out.region = region;
    const regionsRaw = (data as any).regions ?? (data as any).Regions;
    if (Array.isArray(regionsRaw)) {
      out.regions = [...new Set(regionsRaw.map(normalizeCountryCode).filter(Boolean) as string[])].sort();
    }
    // 1.2.20: keep the human diagnostic (why no tunnel yet) instead of
    // a bare "notice Info". IPs/ports are masked by the caller; cap
    // length and drop anything that looks like a server entry blob.
    const rawMsg = (data as any).message ?? (data as any).error;
    if (typeof rawMsg === 'string' && rawMsg.trim() && rawMsg.length <= 600) {
      out.message = rawMsg.replace(/\s+/g, ' ').trim().slice(0, 300);
    }
    const count = (data as any).count;
    if (Number.isInteger(count) && count >= 0) out.candidateCount = count;
    return out;
  } catch { return null; }
}

/**
 * Sanitizes one stored outbound; null when it cannot work at all (missing
 * host/key). Used by migration so old/hand-edited data never breaks boot:
 * unusable entries are dropped and references fall back to direct.
 */
function sanitizeOutbound(raw: unknown): OutboundDef | null {
  if (!isPlainObject(raw) || !validOutboundId(raw.id)) return null;
  const type = raw.type;
  if (type !== 'direct' && type !== 'socks' && type !== 'http' && type !== 'warp' && type !== 'tailscale' && type !== 'tor' && type !== 'psiphon') return null;
  if (type === 'direct') {
    return { id: DIRECT_OUTBOUND_ID, name: 'Direct', type, enabled: true };
  }
  const name = cleanOutboundName(raw.name);
  if (!name || hasControlChars(name)) return null;
  const enabled = raw.enabled !== false;
  if (type === 'warp') {
    const endpointHost = typeof raw.endpointHost === 'string' ? raw.endpointHost.trim().toLowerCase().replace(/^\[|\]$/g, '') : '';
    const endpointPort = Number(raw.endpointPort ?? WARP_DEFAULT_ENDPOINT_PORT);
    const localAddress = normalizeIpRule(raw.localAddress ?? WARP_DEFAULT_LOCAL_ADDRESS);
    const localAddress6 = raw.localAddress6 ? normalizeIpRule(raw.localAddress6) : undefined;
    if (!isValidWireGuardKey(raw.privateKey) || !isValidWireGuardKey(raw.peerPublicKey)) return null;
    if (!isValidHost(endpointHost)) return null;
    if (!Number.isInteger(endpointPort) || endpointPort < 1 || endpointPort > 65535) return null;
    if (!localAddress || !isValidIpv4(localAddress.split('/')[0])) return null;
    if (raw.localAddress6 && (!localAddress6 || !isValidIpv6(localAddress6.split('/')[0]))) return null;
    const reserved = raw.reserved === undefined ? undefined : normalizeReserved(raw.reserved) || undefined;
    const mtu = Number(raw.mtu ?? WARP_DEFAULT_MTU);
    return {
      id: raw.id, name, type, enabled,
      privateKey: (raw.privateKey as string).trim(),
      peerPublicKey: (raw.peerPublicKey as string).trim(),
      endpointHost, endpointPort, localAddress,
      ...(localAddress6 ? { localAddress6 } : {}),
      ...(reserved ? { reserved } : {}),
      mtu: Number.isInteger(mtu) && mtu >= 576 && mtu <= 1500 ? mtu : WARP_DEFAULT_MTU,
    };
  }
  if (type === 'tailscale') {
    if (!isValidTailscaleAuthKey(raw.authKey)) return null;
    const hostname = raw.hostname ? normalizeTailscaleHostname(raw.hostname) : undefined;
    if (raw.hostname && !hostname) return null;
    const controlUrl = raw.controlUrl ? normalizeTailscaleControlUrl(raw.controlUrl) : undefined;
    if (raw.controlUrl && !controlUrl) return null;
    const exitNode = typeof raw.exitNode === 'string' ? raw.exitNode.trim().toLowerCase() : '';
    if (exitNode && !isValidHost(exitNode)) return null;
    const advertiseRoutes = cleanAdvertiseRoutes(raw.advertiseRoutes);
    if (!advertiseRoutes) return null;
    if (exitNode && raw.advertiseExitNode === true) return null;
    return {
      id: raw.id, name, type, enabled,
      authKey: (raw.authKey as string).trim(),
      ...(hostname ? { hostname } : {}),
      ...(controlUrl ? { controlUrl } : {}),
      ...(exitNode ? { exitNode } : {}),
      acceptRoutes: raw.acceptRoutes === true,
      advertiseExitNode: raw.advertiseExitNode === true,
      ...(advertiseRoutes.length ? { advertiseRoutes } : {}),
    };
  }
  if (type === 'tor' || type === 'psiphon') {
    const rawCountry = normalizeCountryCode(raw.country);
    if (!rawCountry) return null;
    const country = type === 'psiphon' ? normalizePsiphonRegion(rawCountry) : rawCountry;
    const localPort = Number(raw.localPort);
    return {
      id: raw.id, name, type, enabled, country,
      ...(Number.isInteger(localPort) ? { localPort } : {}),
    };
  }
  const host = typeof raw.host === 'string' ? raw.host.trim().toLowerCase().replace(/^\[|\]$/g, '') : '';
  const port = Number(raw.port);
  if (!isValidHost(host)) return null;
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  const username = typeof raw.username === 'string' ? raw.username.trim().slice(0, 128) : '';
  const password = typeof raw.password === 'string' ? raw.password.slice(0, 256) : '';
  if (hasControlChars(username) || hasControlChars(password)) return null;
  return {
    id: raw.id, name, type, enabled, host, port,
    ...(username ? { username } : {}),
    ...(password ? { password } : {}),
  };
}

function sanitizeRoutingRule(raw: unknown, knownIds: Set<string>): RoutingRule | null {
  if (!isPlainObject(raw) || !validOutboundId(raw.id)) return null;
  const domains = Array.isArray(raw.domains)
    ? [...new Set(raw.domains.map(normalizeDomainRule).filter((d): d is string => Boolean(d)))].slice(0, ROUTING_CONDITIONS_MAX)
    : [];
  const ips = Array.isArray(raw.ips)
    ? [...new Set(raw.ips.map(normalizeIpRule).filter((d): d is string => Boolean(d)))].slice(0, ROUTING_CONDITIONS_MAX)
    : [];
  const protocols = Array.isArray(raw.protocols)
    ? ROUTING_PROTOCOLS.filter((p) => (raw.protocols as unknown[]).includes(p))
    : [];
  const network = raw.network === 'tcp' || raw.network === 'udp' ? raw.network : 'any';
  const ports = normalizePortSpec(raw.ports) || undefined;
  if (!domains.length && !ips.length && !protocols.length && network === 'any' && !ports) return null;
  const outboundId = typeof raw.outboundId === 'string' && knownIds.has(raw.outboundId)
    ? raw.outboundId
    : DIRECT_OUTBOUND_ID;
  const name = cleanOutboundName(raw.name);
  const balancerId = typeof raw.balancerId === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(raw.balancerId)
    ? raw.balancerId : undefined;
  return {
    id: raw.id,
    name: name && !hasControlChars(name) ? name : 'Rule',
    enabled: raw.enabled !== false,
    outboundId, domains, ips, protocols, network,
    ...(ports ? { ports } : {}),
    ...(balancerId ? { balancerId } : {}),
    ...(raw.block === true ? { block: true } : {}),
  };
}

/**
 * Safe migration for stored outbound settings: missing data (every pre-1.2.5
 * install and backup) becomes direct-only with no rules, which reproduces
 * the previous egress exactly. Existing configs/profiles are untouched.
 */
export function normalizeOutboundSettings(raw: unknown): OutboundSettings {
  const stored = isPlainObject(raw) ? raw : null;
  const outbounds: OutboundDef[] = [defaultOutboundSettings().outbounds[0]];
  const seen = new Set<string>([DIRECT_OUTBOUND_ID]);
  const seenNames = new Set<string>(['direct']);
  if (stored && Array.isArray(stored.outbounds)) {
    for (const item of stored.outbounds) {
      if (outbounds.length >= OUTBOUNDS_MAX) break;
      const clean = sanitizeOutbound(item);
      if (!clean || clean.type === 'direct' || seen.has(clean.id)) continue;
      if (seenNames.has(clean.name.toLowerCase())) continue;
      seen.add(clean.id);
      seenNames.add(clean.name.toLowerCase());
      outbounds.push(clean);
    }
  }
  const enabledIds = new Set(outbounds.filter((o) => o.enabled).map((o) => o.id));
  const rules: RoutingRule[] = [];
  const seenRuleIds = new Set<string>();
  if (stored && Array.isArray(stored.rules)) {
    for (const item of stored.rules) {
      if (rules.length >= ROUTING_RULES_MAX) break;
      const clean = sanitizeRoutingRule(item, enabledIds);
      if (!clean || seenRuleIds.has(clean.id)) continue;
      seenRuleIds.add(clean.id);
      rules.push(clean);
    }
  }
  // Location sidecars (1.2.13): cap active instances, allocate ports.
  for (const kind of ['tor', 'psiphon'] as const) {
    let active = 0;
    for (const o of outbounds) {
      if (o.type === kind && o.enabled && ++active > LOCATION_OUTBOUND_MAX_EACH) o.enabled = false;
    }
  }
  allocateLocationPorts(outbounds);
  const enabledAfterCap = new Set(outbounds.filter((o) => o.enabled).map((o) => o.id));
  const defaultOutboundId =
    stored && typeof stored.defaultOutboundId === 'string' && enabledAfterCap.has(stored.defaultOutboundId)
      ? stored.defaultOutboundId
      : DIRECT_OUTBOUND_ID;
  const psiphonBaseConfig = stored ? validatePsiphonBaseConfig(stored.psiphonBaseConfig) : null;
  const balancers = normalizeBalancers(stored?.balancers, new Set(outbounds.map((o) => o.id)));
  return {
    outbounds, defaultOutboundId, rules,
    ...(balancers.length ? { balancers } : {}),
    ...(psiphonBaseConfig ? { psiphonBaseConfig } : {}),
  };
}

/**
 * Strict validation for the panel API. Secrets are write-only: an empty
 * password/privateKey keeps the stored value for the same outbound id+type,
 * so the UI never has to receive or echo them.
 */
export function validateOutboundSettingsInput(
  input: unknown,
  existing?: OutboundSettings | null,
): ValidationResult<OutboundSettings> {
  if (!isPlainObject(input)) return fail('Request body must be a JSON object', 'outbounds');
  if (!Array.isArray(input.outbounds) || input.outbounds.length < 1 || input.outbounds.length > OUTBOUNDS_MAX) {
    return fail(`outbounds must contain 1 to ${OUTBOUNDS_MAX} entries`, 'outbounds');
  }
  if (!Array.isArray(input.rules) || input.rules.length > ROUTING_RULES_MAX) {
    return fail(`rules must contain at most ${ROUTING_RULES_MAX} entries`, 'rules');
  }
  const existingById = new Map((existing?.outbounds || []).map((o) => [o.id, o]));
  const outbounds: OutboundDef[] = [];
  const seenIds = new Set<string>();
  const seenNames = new Set<string>();
  let directCount = 0;
  for (const raw of input.outbounds as unknown[]) {
    if (!isPlainObject(raw)) return fail('Each outbound must be an object', 'outbounds');
    const type = raw.type;
    if (type !== 'direct' && type !== 'socks' && type !== 'http' && type !== 'warp' && type !== 'tailscale' && type !== 'tor' && type !== 'psiphon') {
      return fail('Outbound type must be direct, socks, http, warp, tailscale, tor or psiphon', 'outbounds');
    }
    let id = typeof raw.id === 'string' ? raw.id.trim() : '';
    if (type === 'direct') {
      id = DIRECT_OUTBOUND_ID;
      directCount++;
    } else if (!validOutboundId(id) || id === DIRECT_OUTBOUND_ID) {
      id = 'ob-' + crypto.randomBytes(6).toString('hex');
    }
    if (seenIds.has(id)) return fail(`Duplicate outbound id: ${id}`, 'outbounds');
    seenIds.add(id);
    if (type === 'direct') {
      outbounds.push({ id, name: 'Direct', type, enabled: true });
      seenNames.add('direct');
      continue;
    }
    const name = cleanOutboundName(raw.name);
    if (!name || hasControlChars(name)) return fail('Each outbound needs a name (1-48 characters)', 'outbounds');
    if (seenNames.has(name.toLowerCase())) return fail(`Duplicate outbound name: ${name}`, 'outbounds');
    seenNames.add(name.toLowerCase());
    const prior = existingById.get(id);
    const keepSecret = (value: unknown, priorValue?: string): string => {
      if (typeof value === 'string' && value.length > 0) return value;
      if (value === null) return '';
      return prior && prior.type === type ? priorValue || '' : '';
    };
    if (type === 'warp') {
      const privateKey = keepSecret(raw.privateKey, prior?.privateKey).trim();
      const peerPublicKey = typeof raw.peerPublicKey === 'string' ? raw.peerPublicKey.trim() : '';
      if (!isValidWireGuardKey(privateKey)) {
        return fail(`WARP outbound "${name}": private key must be a base64 WireGuard key (44 characters)`, 'outbounds');
      }
      if (!isValidWireGuardKey(peerPublicKey)) {
        return fail(`WARP outbound "${name}": peer public key must be a base64 WireGuard key (44 characters)`, 'outbounds');
      }
      const endpointHost = typeof raw.endpointHost === 'string' ? raw.endpointHost.trim().toLowerCase().replace(/^\[|\]$/g, '') : '';
      if (!isValidHost(endpointHost)) return fail(`WARP outbound "${name}": endpoint host is not a valid hostname or IP`, 'outbounds');
      const endpointPort = raw.endpointPort === undefined || raw.endpointPort === '' ? WARP_DEFAULT_ENDPOINT_PORT : Number(raw.endpointPort);
      if (!Number.isInteger(endpointPort) || endpointPort < 1 || endpointPort > 65535) {
        return fail(`WARP outbound "${name}": endpoint port must be 1-65535`, 'outbounds');
      }
      const localAddress = normalizeIpRule(
        typeof raw.localAddress === 'string' && raw.localAddress.trim() ? raw.localAddress : WARP_DEFAULT_LOCAL_ADDRESS,
      );
      if (!localAddress || !isValidIpv4(localAddress.split('/')[0])) {
        return fail(`WARP outbound "${name}": local address must be an IPv4 CIDR such as ${WARP_DEFAULT_LOCAL_ADDRESS}`, 'outbounds');
      }
      let localAddress6: string | undefined;
      if (typeof raw.localAddress6 === 'string' && raw.localAddress6.trim()) {
        const parsed = normalizeIpRule(raw.localAddress6);
        if (!parsed || !isValidIpv6(parsed.split('/')[0])) {
          return fail(`WARP outbound "${name}": local IPv6 address must be an IPv6 CIDR`, 'outbounds');
        }
        localAddress6 = parsed;
      }
      let reserved: number[] | undefined;
      if (raw.reserved !== undefined && raw.reserved !== null && raw.reserved !== '') {
        const parsed = normalizeReserved(raw.reserved);
        if (!parsed) return fail(`WARP outbound "${name}": reserved must be three numbers 0-255, e.g. 1,2,3`, 'outbounds');
        reserved = parsed;
      }
      const mtu = raw.mtu === undefined || raw.mtu === '' ? WARP_DEFAULT_MTU : Number(raw.mtu);
      if (!Number.isInteger(mtu) || mtu < 576 || mtu > 1500) {
        return fail(`WARP outbound "${name}": MTU must be 576-1500`, 'outbounds');
      }
      outbounds.push({
        id, name, type, enabled: raw.enabled !== false,
        privateKey, peerPublicKey, endpointHost, endpointPort, localAddress,
        ...(localAddress6 ? { localAddress6 } : {}),
        ...(reserved ? { reserved } : {}),
        mtu,
      });
      continue;
    }
    if (type === 'tailscale') {
      const authKey = keepSecret(raw.authKey, prior?.authKey).trim();
      if (!isValidTailscaleAuthKey(authKey)) {
        return fail(`Tailscale outbound "${name}": auth key is required (create one in the Tailscale/Headscale admin; it is stored write-only)`, 'outbounds');
      }
      let hostname: string | undefined;
      if (typeof raw.hostname === 'string' && raw.hostname.trim()) {
        hostname = normalizeTailscaleHostname(raw.hostname) || undefined;
        if (!hostname) return fail(`Tailscale outbound "${name}": hostname must be a single DNS label (a-z, 0-9, -)`, 'outbounds');
      }
      let controlUrl: string | undefined;
      if (typeof raw.controlUrl === 'string' && raw.controlUrl.trim()) {
        controlUrl = normalizeTailscaleControlUrl(raw.controlUrl) || undefined;
        if (!controlUrl) return fail(`Tailscale outbound "${name}": control URL must be an https URL (Headscale), without credentials/query`, 'outbounds');
      }
      const exitNode = typeof raw.exitNode === 'string' ? raw.exitNode.trim().toLowerCase() : '';
      if (exitNode && !isValidHost(exitNode)) {
        return fail(`Tailscale outbound "${name}": exit node must be a device name or tailnet IP`, 'outbounds');
      }
      const advertiseExitNode = raw.advertiseExitNode === true;
      if (exitNode && advertiseExitNode) {
        return fail(`Tailscale outbound "${name}": choose either using an exit node or advertising as one, not both`, 'outbounds');
      }
      const advertiseRoutes = cleanAdvertiseRoutes(raw.advertiseRoutes);
      if (!advertiseRoutes) {
        return fail(`Tailscale outbound "${name}": advertise routes must be at most 16 CIDRs such as 192.168.1.0/24`, 'outbounds');
      }
      outbounds.push({
        id, name, type, enabled: raw.enabled !== false, authKey,
        ...(hostname ? { hostname } : {}),
        ...(controlUrl ? { controlUrl } : {}),
        ...(exitNode ? { exitNode } : {}),
        acceptRoutes: raw.acceptRoutes === true,
        advertiseExitNode,
        ...(advertiseRoutes.length ? { advertiseRoutes } : {}),
      });
      continue;
    }
    if (type === 'tor' || type === 'psiphon') {
      const rawCountry = normalizeCountryCode(raw.country);
      if (!rawCountry) {
        return fail(`${type === 'tor' ? 'Tor' : 'Psiphon'} outbound "${name}": country must be an ISO alpha-2 code such as NL or US`, 'outbounds');
      }
      const country = type === 'psiphon' ? normalizePsiphonRegion(rawCountry) : rawCountry;
      outbounds.push({
        id, name, type, enabled: raw.enabled !== false, country,
        // Keep the previously allocated SOCKS port for the same id+type;
        // the client never chooses it (server-allocated, 19000-19999).
        ...(prior && prior.type === type && prior.localPort ? { localPort: prior.localPort } : {}),
      });
      continue;
    }
    const host = typeof raw.host === 'string' ? raw.host.trim().toLowerCase().replace(/^\[|\]$/g, '') : '';
    if (!isValidHost(host)) return fail(`Outbound "${name}": host is not a valid hostname or IP`, 'outbounds');
    const port = Number(raw.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return fail(`Outbound "${name}": port must be 1-65535`, 'outbounds');
    }
    const username = typeof raw.username === 'string' ? raw.username.trim().slice(0, 128) : '';
    const password = keepSecret(raw.password, prior?.password).slice(0, 256);
    if (hasControlChars(username) || hasControlChars(password)) {
      return fail(`Outbound "${name}": username/password must not contain control characters`, 'outbounds');
    }
    outbounds.push({
      id, name, type, enabled: raw.enabled !== false, host, port,
      ...(username ? { username } : {}),
      ...(password ? { password } : {}),
    });
  }
  if (directCount !== 1) return fail('Exactly one direct outbound is required', 'outbounds');
  // Direct always first, like the stored order.
  outbounds.sort((a, b) => (a.type === 'direct' ? -1 : b.type === 'direct' ? 1 : 0));
  const byId = new Map(outbounds.map((o) => [o.id, o]));
  const defaultOutboundId = typeof input.defaultOutboundId === 'string' ? input.defaultOutboundId : DIRECT_OUTBOUND_ID;
  const defaultOutbound = byId.get(defaultOutboundId);
  if (!defaultOutbound) return fail('Default outbound does not exist', 'defaultOutboundId');
  if (!defaultOutbound.enabled) return fail('Default outbound is disabled; enable it or choose another default', 'defaultOutboundId');

  const rules: RoutingRule[] = [];
  const seenRuleIds = new Set<string>();
  for (const raw of input.rules as unknown[]) {
    if (!isPlainObject(raw)) return fail('Each routing rule must be an object', 'rules');
    let id = typeof raw.id === 'string' ? raw.id.trim() : '';
    if (!validOutboundId(id)) id = 'rule-' + crypto.randomBytes(6).toString('hex');
    if (seenRuleIds.has(id)) return fail(`Duplicate routing rule id: ${id}`, 'rules');
    seenRuleIds.add(id);
    const name = cleanOutboundName(raw.name) || 'Rule';
    if (hasControlChars(name)) return fail('Routing rule name must not contain control characters', 'rules');
    const target = typeof raw.outboundId === 'string' ? byId.get(raw.outboundId) : undefined;
    if (!target) return fail(`Routing rule "${name}": target outbound does not exist`, 'rules');
    if (!target.enabled && raw.enabled !== false) {
      return fail(`Routing rule "${name}": target outbound "${target.name}" is disabled`, 'rules');
    }
    const parseList = (value: unknown, parse: (v: unknown) => string | null, label: string): ValidationResult<string[]> => {
      if (value === undefined || value === null) return { ok: true, value: [] };
      if (!Array.isArray(value) || value.length > ROUTING_CONDITIONS_MAX) {
        return fail(`Routing rule "${name}": ${label} must contain at most ${ROUTING_CONDITIONS_MAX} entries`, 'rules');
      }
      const out: string[] = [];
      for (const item of value) {
        const parsed = parse(item);
        if (!parsed) return fail(`Routing rule "${name}": invalid ${label} entry: ${String(item).slice(0, 64)}`, 'rules');
        if (!out.includes(parsed)) out.push(parsed);
      }
      return { ok: true, value: out };
    };
    const domains = parseList(raw.domains, normalizeDomainRule, 'domain');
    if (!domains.ok) return fail(domains.error || 'Invalid domains', 'rules');
    const ips = parseList(raw.ips, normalizeIpRule, 'IP/CIDR');
    if (!ips.ok) return fail(ips.error || 'Invalid IPs', 'rules');
    if (raw.protocols !== undefined && !Array.isArray(raw.protocols)) {
      return fail(`Routing rule "${name}": protocols must be an array`, 'rules');
    }
    const protocolsRaw = Array.isArray(raw.protocols) ? raw.protocols : [];
    for (const p of protocolsRaw) {
      if (!ROUTING_PROTOCOLS.includes(p as RoutingProtocol)) {
        return fail(`Routing rule "${name}": unknown protocol ${String(p).slice(0, 32)}`, 'rules');
      }
    }
    const protocols = ROUTING_PROTOCOLS.filter((p) => protocolsRaw.includes(p));
    const network = raw.network === 'tcp' || raw.network === 'udp' ? raw.network : 'any';
    if (raw.network !== undefined && raw.network !== 'any' && network === 'any') {
      return fail(`Routing rule "${name}": network must be any, tcp or udp`, 'rules');
    }
    const ports = raw.ports === undefined || raw.ports === '' ? undefined : normalizePortSpec(raw.ports);
    if (raw.ports !== undefined && raw.ports !== '' && !ports) {
      return fail(`Routing rule "${name}": ports must look like 25,465,587 or 6881-6889`, 'rules');
    }
    if (!domains.value.length && !ips.value.length && !protocols.length && network === 'any' && !ports) {
      return fail(`Routing rule "${name}": add at least one domain, IP/CIDR, protocol, port or a tcp/udp network`, 'rules');
    }
    rules.push({
      id, name, enabled: raw.enabled !== false, outboundId: target.id,
      domains: domains.value, ips: ips.value, protocols, network,
      ...(ports ? { ports } : {}),
      ...(raw.block === true ? { block: true } : {}),
      ...(typeof raw.balancerId === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(raw.balancerId)
        ? { balancerId: raw.balancerId } : {}),
    });
  }
  for (const kind of ['tor', 'psiphon'] as const) {
    const active = outbounds.filter((o) => o.type === kind && o.enabled).length;
    if (active > LOCATION_OUTBOUND_MAX_EACH) {
      return fail(`At most ${LOCATION_OUTBOUND_MAX_EACH} active ${kind === 'tor' ? 'Tor' : 'Psiphon'} outbounds are allowed`, 'outbounds');
    }
  }
  allocateLocationPorts(outbounds);
  // Psiphon base config is write-only like other secrets: absent/empty
  // keeps the stored one, explicit null clears it.
  let psiphonBaseConfig: string | undefined;
  if (input.psiphonBaseConfig === null) {
    psiphonBaseConfig = undefined;
  } else if (typeof input.psiphonBaseConfig === 'string' && input.psiphonBaseConfig.trim()) {
    const clean = validatePsiphonBaseConfig(input.psiphonBaseConfig);
    if (!clean) return fail('Psiphon base config must be a JSON object (paste the full psiphon.config)', 'psiphonBaseConfig');
    psiphonBaseConfig = clean;
  } else if (input.psiphonBaseConfig !== undefined && typeof input.psiphonBaseConfig !== 'string') {
    return fail('Psiphon base config must be a JSON object (paste the full psiphon.config)', 'psiphonBaseConfig');
  } else {
    psiphonBaseConfig = existing?.psiphonBaseConfig
      ? validatePsiphonBaseConfig(existing.psiphonBaseConfig) || undefined
      : undefined;
  }
  const balancers = normalizeBalancers(
    (input as Record<string, unknown>).balancers !== undefined
      ? (input as Record<string, unknown>).balancers
      : existing?.balancers,
    new Set(outbounds.map((o) => o.id)),
  );
  return {
    ok: true,
    value: {
      outbounds, defaultOutboundId, rules,
      ...(balancers.length ? { balancers } : {}),
      ...(psiphonBaseConfig ? { psiphonBaseConfig } : {}),
    },
  };
}

/** True when egress differs from the factory direct-only behaviour. */
export function isOutboundRoutingActive(settings?: OutboundSettings | null): boolean {
  if (!settings) return false;
  const s = normalizeOutboundSettings(settings);
  return (
    s.defaultOutboundId !== DIRECT_OUTBOUND_ID ||
    s.rules.some((r) => r.enabled) ||
    s.outbounds.some((o) => o.type === 'tailscale' && o.enabled) ||
    s.outbounds.some((o) => isLocationOutboundType(o.type) && o.enabled)
  );
}

/** Secrets that must be masked in logs/diagnostics. */
export function outboundSecrets(settings?: OutboundSettings | null): string[] {
  if (!settings) return [];
  const out: string[] = [];
  if (settings.psiphonBaseConfig) out.push(settings.psiphonBaseConfig);
  for (const o of settings.outbounds || []) {
    if (o.password) out.push(o.password);
    if (o.privateKey) out.push(o.privateKey);
    if (o.authKey) out.push(o.authKey);
  }
  return out;
}

/** One-line, secret-free summary for process logs. */
export function outboundSummary(settings?: OutboundSettings | null): string {
  const s = normalizeOutboundSettings(settings);
  const def = s.outbounds.find((o) => o.id === s.defaultOutboundId);
  const activeRules = s.rules.filter((r) => r.enabled).length;
  return `default=${def ? `${def.name} (${def.type})` : 'Direct (direct)'} rules=${activeRules}`;
}


// ---------------------------------------------------------------------------
// AmneziaWG server (1.2.12; plain WireGuard removed in 1.2.29 —
// blocked on Iranian paths, Armin's order): ONE kernel interface
// (tipawg0), one peer per user config, under the same unified
// profile/subscription as every other protocol. The shared key/
// subnet/transfer helpers below keep their WireGuard names because
// AmneziaWG is wire-format compatible and uses the same tooling.
// - Server keypair + obfuscation + UDP port + tunnel subnet + DNS +
//   MTU live in AppData.amneziawg; each user config carries its own
//   client keypair, preshared key and dedicated /32 tunnel address.
// - Traffic is counted EXACTLY per peer from `awg show tipawg0
//   transfer` (rx+tx deltas); nftables port counters are deliberately
//   NOT used (double-count, cannot separate peers on the shared port).
// - Egress is kernel NAT (masquerade) + forwarding in the panel's own
//   nftables table; chained/WARP/Tailscale routing does not apply and
//   the UI says so honestly. IPv4 tunnel only (AllowedIPs 0.0.0.0/0).
// ---------------------------------------------------------------------------

export const WG_DEFAULT_DNS = ['1.1.1.1', '1.0.0.1'];
export const WG_DEFAULT_MTU = 1420;
export const WG_ALLOWED_IPS = ['0.0.0.0/0'];
export const WG_KEEPALIVE_SEC = 25;

export interface WireGuardSettings {
  /** Shared UDP listen port of the tipawg0 interface. */
  port: number;
  /** Private IPv4 tunnel subnet, e.g. 10.67.0.0/24 (server is .1). */
  subnet: string;
  /** DNS servers handed to clients (inside the tunnel). */
  dns: string[];
  mtu: number;
  /** Server private key. Server-side only; never sent to UI/API/logs. */
  serverPrivateKey?: string;
  serverPublicKey?: string;
}

function ipv4ToNum(ip: string): number {
  const p = ip.split('.').map(Number);
  return ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0;
}
function numToIpv4(num: number): string {
  const n = num >>> 0;
  return `${n >>> 24}.${(n >>> 16) & 0xff}.${(n >>> 8) & 0xff}.${n & 0xff}`;
}

/** Valid tunnel subnet: private IPv4 CIDR, prefix 16..28, network address. */
export function normalizeWireGuardSubnet(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const m = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(value.trim());
  if (!m || !isValidIpv4(m[1])) return null;
  const prefix = Number(m[2]);
  if (prefix < 16 || prefix > 28) return null;
  const num = ipv4ToNum(m[1]);
  const mask = (0xffffffff << (32 - prefix)) >>> 0;
  if ((num & mask) >>> 0 !== num) return null; // host bits set
  const a = num >>> 24;
  const b = (num >>> 16) & 0xff;
  const isPrivate = a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
  if (!isPrivate) return null;
  return `${m[1]}/${prefix}`;
}

/** Server tunnel address (first host of the subnet) with prefix. */
export function wireGuardServerAddress(settings: WireGuardSettings): string {
  const [net, prefix] = settings.subnet.split('/');
  return `${numToIpv4(ipv4ToNum(net) + 1)}/${prefix}`;
}

function cleanWireGuardDns(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const out: string[] = [];
  for (const item of raw) {
    if (typeof item !== 'string') continue;
    const v = item.trim();
    if ((isValidIpv4(v) || isValidIpv6(v)) && !out.includes(v)) out.push(v);
    if (out.length >= 4) break;
  }
  return out;
}

export interface WireGuardSettingsInput {
  port: number;
  subnet: string;
  dns: string[];
  mtu: number;
}

export interface WireGuardView {
  port: number;
  subnet: string;
  serverAddress: string;
  dns: string[];
  mtu: number;
  interfaceName: string;
  serverPublicKey: string | null;
  hasServerKey: boolean;
  peerCount: number;
  activePeerCount: number;
  counting: 'per-peer';
}

/**
 * Real X25519 keypair in WireGuard encoding (base64, clamped private
 * scalar exactly like `wg genkey`). Node's X25519 does the same
 * clamping internally, so the derived public key matches `wg pubkey`.
 */
export function generateWireGuardKeyPair(): { privateKey: string; publicKey: string } {
  const raw = crypto.randomBytes(32);
  raw[0] &= 248;
  raw[31] = (raw[31] & 127) | 64;
  const privateKey = raw.toString('base64');
  const publicKey = wireGuardPublicKeyFromPrivate(privateKey);
  if (!publicKey) throw new Error('WireGuard key generation failed');
  return { privateKey, publicKey };
}

export function wireGuardPublicKeyFromPrivate(privateKey: unknown): string | null {
  if (!isValidWireGuardKey(privateKey)) return null;
  try {
    // PKCS#8 DER wrapping of the raw 32-byte scalar. (Node rejects a
    // JWK OKP private key without the public `x` member, which is
    // exactly what we are trying to derive.)
    const der = Buffer.concat([
      Buffer.from('302e020100300506032b656e04220420', 'hex'),
      Buffer.from((privateKey as string).trim(), 'base64'),
    ]);
    const priv = crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
    const pub = crypto.createPublicKey(priv).export({ format: 'jwk' }) as { x?: string };
    if (!pub.x) return null;
    return Buffer.from(pub.x, 'base64url').toString('base64');
  } catch {
    return null;
  }
}

export function generateWireGuardPresharedKey(): string {
  return crypto.randomBytes(32).toString('base64');
}

/** True when addr is a usable host /32 inside the settings subnet. */
export function isValidWireGuardAddress(
  settings: WireGuardSettings,
  addr: unknown,
): addr is string {
  if (typeof addr !== 'string') return false;
  const m = /^(\d{1,3}(?:\.\d{1,3}){3})\/32$/.exec(addr.trim());
  if (!m || !isValidIpv4(m[1])) return false;
  const [net, prefixRaw] = settings.subnet.split('/');
  const prefix = Number(prefixRaw);
  const base = ipv4ToNum(net);
  const num = ipv4ToNum(m[1]);
  const size = 2 ** (32 - prefix);
  // .0 network, .1 server, last = broadcast: peers start at .2.
  return num >= base + 2 && num <= base + size - 2;
}

function allocateKernelAddress(
  settings: WireGuardSettings,
  configs: StoredConfig[],
  excludeId: string | undefined,
  protocol: 'amneziawg',
): string | null {
  const used = new Set<string>();
  for (const c of configs) {
    if (c.id === excludeId) continue;
    if (normalizeProtocol(c.protocol) !== protocol) continue;
    const ip = (c.awgAddress || '').split('/')[0];
    if (ip) used.add(ip);
  }
  const [net, prefixRaw] = settings.subnet.split('/');
  const prefix = Number(prefixRaw);
  const base = ipv4ToNum(net);
  const size = 2 ** (32 - prefix);
  for (let host = 2; host <= size - 2; host++) {
    const ip = numToIpv4(base + host);
    if (!used.has(ip)) return `${ip}/32`;
  }
  return null;
}

export interface WireGuardPeer {
  publicKey: string;
  presharedKey?: string;
  address: string;
  remark?: string;
}

/** Parse `wg show <iface> transfer` (pubkey \t rx \t tx per line). */
export function parseWireGuardTransfer(
  output: string,
): Record<string, { rxBytes: number; txBytes: number }> {
  const out: Record<string, { rxBytes: number; txBytes: number }> = {};
  for (const line of String(output || '').split(/\r?\n/)) {
    const parts = line.trim().split(/\s+/);
    if (parts.length !== 3 || !isValidWireGuardKey(parts[0])) continue;
    const rx = Number(parts[1]);
    const tx = Number(parts[2]);
    if (!Number.isFinite(rx) || !Number.isFinite(tx) || rx < 0 || tx < 0) continue;
    out[parts[0]] = { rxBytes: rx, txBytes: tx };
  }
  return out;
}

/** Parse `wg show <iface> latest-handshakes` (pubkey \t unix-seconds). */
export function parseWireGuardHandshakes(output: string): Record<string, number> {
  const out: Record<string, number> = {};
  for (const line of String(output || '').split(/\r?\n/)) {
    const parts = line.trim().split(/\s+/);
    if (parts.length !== 2 || !isValidWireGuardKey(parts[0])) continue;
    const ts = Number(parts[1]);
    if (Number.isFinite(ts) && ts > 0) out[parts[0]] = ts;
  }
  return out;
}

function applyKernelTraffic(
  cfg: StoredConfig,
  rxBytes: number,
  txBytes: number,
  now: Date,
  prefix: 'awg',
): number {
  const delta = counterDelta(rxBytes, cfg.awgLastRxBytes) + counterDelta(txBytes, cfg.awgLastTxBytes);
  cfg.awgLastRxBytes = rxBytes;
  cfg.awgLastTxBytes = txBytes;
  if (delta > 0) {
    cfg.trafficUsedBytes += delta;
    markTrafficUse(cfg, delta, now);
    cfg.trafficHistory = [
      ...(cfg.trafficHistory || []),
      { t: now.toISOString(), usedBytes: cfg.trafficUsedBytes },
    ].slice(-72);
  }
  return delta;
}


// ---------------------------------------------------------------------------
// AmneziaWG server (1.2.12): ONE kernel interface (tipawg0, type
// amneziawg, managed with the `awg` tool), one peer per user config,
// mirroring the WireGuard design above with its own settings, subnet,
// port and nftables table. The difference is the obfuscation layer:
// junk packets (Jc/Jmin/Jmax), padded handshake packets (S1/S2) and
// custom magic headers (H1-H4) so the handshake does not fingerprint
// as plain WireGuard. Parameters are generated randomly (valid by
// construction) together with the server key on first use and must
// match on server and every client; rotating the server key also
// regenerates them. Honest limits, stated in the UI: it is still UDP,
// so an operator/provider that blocks or throttles UDP can break it,
// and the UDP port must be open in the provider firewall.
// ---------------------------------------------------------------------------

export const AWG_INTERFACE = 'tipawg0';
export const AWG_INBOUND_ID = 'amneziawg-tipawg0';
export const AWG_DEFAULT_PORT = 51821;
export const AWG_DEFAULT_SUBNET = '10.67.0.0/24';

/** AmneziaWG obfuscation parameters (all integers).
 *  jc: junk packet count before the handshake; jmin/jmax: junk packet
 *  size range; s1/s2: junk bytes prepended to the init/response
 *  handshake packets; h1-h4: magic header values replacing the
 *  standard WireGuard message types 1-4. */
export interface AmneziaObfuscation {
  jc: number;
  jmin: number;
  jmax: number;
  s1: number;
  s2: number;
  h1: number;
  h2: number;
  h3: number;
  h4: number;
}

/**
 * Valid parameter set, per the AmneziaWG rules:
 * - jc in 1..128, 0 <= jmin < jmax <= 1280
 * - s1/s2 in 0..1132 and the padded init/response packets must not
 *   collide in size: 148 + s1 != 92 + s2
 * - h1..h4 unique, never the standard WireGuard types 1..4, uint32
 */
export function isValidAmneziaObfuscation(raw: unknown): raw is AmneziaObfuscation {
  if (!isPlainObject(raw)) return false;
  const o = raw as Record<string, unknown>;
  const int = (v: unknown): v is number => typeof v === 'number' && Number.isInteger(v);
  const { jc, jmin, jmax, s1, s2, h1, h2, h3, h4 } = o;
  if (![jc, jmin, jmax, s1, s2, h1, h2, h3, h4].every(int)) return false;
  const v = o as unknown as AmneziaObfuscation;
  if (v.jc < 1 || v.jc > 128) return false;
  if (v.jmin < 0 || v.jmax > 1280 || v.jmin >= v.jmax) return false;
  if (v.s1 < 0 || v.s1 > 1132 || v.s2 < 0 || v.s2 > 1132) return false;
  if (148 + v.s1 === 92 + v.s2) return false;
  const hs = [v.h1, v.h2, v.h3, v.h4];
  if (new Set(hs).size !== 4) return false;
  if (hs.some((h) => h < 5 || h > 0xffffffff)) return false;
  return true;
}

/** Random valid parameter set: modest junk (handshake stays fast on
 *  mobile links), large unique magic headers. */
export function generateAmneziaObfuscation(): AmneziaObfuscation {
  const jc = crypto.randomInt(3, 11); // 3..10 junk packets
  const jmin = crypto.randomInt(40, 81); // 40..80
  const jmax = jmin + crypto.randomInt(30, 121); // jmin+30 .. jmin+120
  let s1 = crypto.randomInt(15, 151);
  let s2 = crypto.randomInt(15, 151);
  while (148 + s1 === 92 + s2) {
    s1 = crypto.randomInt(15, 151);
    s2 = crypto.randomInt(15, 151);
  }
  const hs = new Set<number>();
  while (hs.size < 4) {
    // Large headers, kept below 2^31 so every client parser (signed
    // or unsigned) reads the same value.
    hs.add(crypto.randomInt(100_000_000, 2_147_483_647));
  }
  const [h1, h2, h3, h4] = [...hs];
  return { jc, jmin, jmax, s1, s2, h1, h2, h3, h4 };
}

export interface AmneziaWgSettings extends WireGuardSettings {
  /** Obfuscation parameters; absent until the server key is created. */
  obfuscation?: AmneziaObfuscation;
}

export function defaultAmneziaWgSettings(): AmneziaWgSettings {
  return {
    port: AWG_DEFAULT_PORT,
    subnet: AWG_DEFAULT_SUBNET,
    dns: [...WG_DEFAULT_DNS],
    mtu: WG_DEFAULT_MTU,
  };
}

/**
 * Safe migration for stored AmneziaWG settings: missing data (every
 * pre-1.2.12 install/backup) becomes the defaults with NO server key
 * and NO obfuscation parameters — both are generated lazily on first
 * AmneziaWG use, so upgrading alone changes nothing on the server.
 * A valid stored keypair/parameter set is preserved untouched; an
 * invalid parameter set is dropped (regenerated with the next key
 * ensure) rather than emitted to clients that would reject it.
 */
export function normalizeAmneziaWgSettings(raw: unknown): AmneziaWgSettings {
  const d = defaultAmneziaWgSettings();
  if (!isPlainObject(raw)) return d;
  const port = Number(raw.port);
  const mtu = Number(raw.mtu);
  const dns = cleanWireGuardDns(raw.dns);
  const out: AmneziaWgSettings = {
    port: Number.isInteger(port) && port >= 1 && port <= 65535 ? port : d.port,
    subnet: normalizeWireGuardSubnet(raw.subnet) || d.subnet,
    dns: dns.length ? dns : d.dns,
    mtu: Number.isInteger(mtu) && mtu >= 576 && mtu <= 1500 ? mtu : d.mtu,
  };
  if (isValidWireGuardKey(raw.serverPrivateKey)) {
    out.serverPrivateKey = (raw.serverPrivateKey as string).trim();
    out.serverPublicKey = wireGuardPublicKeyFromPrivate(out.serverPrivateKey) || undefined;
  }
  if (isValidAmneziaObfuscation(raw.obfuscation)) {
    const o = raw.obfuscation;
    out.obfuscation = {
      jc: o.jc, jmin: o.jmin, jmax: o.jmax, s1: o.s1, s2: o.s2,
      h1: o.h1, h2: o.h2, h3: o.h3, h4: o.h4,
    };
  }
  return out;
}

export interface AmneziaWgSettingsInput extends WireGuardSettingsInput {
  /** Present only when the caller explicitly sets parameters. */
  obfuscation?: AmneziaObfuscation;
}

/** Strict validation for the panel API (server key is never an input). */
export function validateAmneziaWgSettingsInput(
  input: unknown,
): ValidationResult<AmneziaWgSettingsInput> {
  if (!isPlainObject(input)) return fail('Request body must be a JSON object', 'amneziawg');
  const port = Number(input.port ?? AWG_DEFAULT_PORT);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return fail('AmneziaWG port must be an integer between 1 and 65535', 'port');
  }
  const subnet = normalizeWireGuardSubnet(input.subnet ?? AWG_DEFAULT_SUBNET);
  if (!subnet) {
    return fail(
      'AmneziaWG subnet must be a private IPv4 network such as 10.67.0.0/24 (prefix 16-28)',
      'subnet',
    );
  }
  const dnsRaw = Array.isArray(input.dns)
    ? input.dns
    : typeof input.dns === 'string'
      ? input.dns.split(/[,\s]+/).filter(Boolean)
      : WG_DEFAULT_DNS;
  if (dnsRaw.length < 1 || dnsRaw.length > 4) {
    return fail('AmneziaWG DNS must contain 1 to 4 IP addresses', 'dns');
  }
  const dns = cleanWireGuardDns(dnsRaw);
  if (dns.length !== dnsRaw.length) {
    return fail('AmneziaWG DNS entries must be valid IP addresses', 'dns');
  }
  const mtu = Number(input.mtu ?? WG_DEFAULT_MTU);
  if (!Number.isInteger(mtu) || mtu < 576 || mtu > 1500) {
    return fail('AmneziaWG MTU must be an integer between 576 and 1500', 'mtu');
  }
  let obfuscation: AmneziaObfuscation | undefined;
  if (input.obfuscation !== undefined && input.obfuscation !== null) {
    if (!isValidAmneziaObfuscation(input.obfuscation)) {
      return fail(
        'AmneziaWG obfuscation parameters are invalid (jc 1-128, jmin<jmax<=1280, s1/s2 0-1132 with 148+s1 != 92+s2, h1-h4 unique and not 1-4)',
        'obfuscation',
      );
    }
    const o = input.obfuscation;
    obfuscation = {
      jc: o.jc, jmin: o.jmin, jmax: o.jmax, s1: o.s1, s2: o.s2,
      h1: o.h1, h2: o.h2, h3: o.h3, h4: o.h4,
    };
  }
  return { ok: true, value: { port, subnet, dns, mtu, obfuscation } };
}

export interface AmneziaWgView extends WireGuardView {
  /** Obfuscation parameters (client-visible by design, not a secret);
   *  null until the server key is created. */
  obfuscation: AmneziaObfuscation | null;
}

/** Masked view for the panel API: the server private key never leaves. */
export function buildAmneziaWgView(
  settings: AmneziaWgSettings | null | undefined,
  configs: StoredConfig[] = [],
): AmneziaWgView {
  const s = normalizeAmneziaWgSettings(settings);
  const peers = configs.filter((c) => normalizeProtocol(c.protocol) === 'amneziawg');
  return {
    port: s.port,
    subnet: s.subnet,
    serverAddress: wireGuardServerAddress(s),
    dns: s.dns,
    mtu: s.mtu,
    interfaceName: AWG_INTERFACE,
    serverPublicKey: s.serverPublicKey || null,
    hasServerKey: Boolean(s.serverPrivateKey),
    peerCount: peers.length,
    activePeerCount: peers.filter((c) => c.status === 'active' && !isExpired(c)).length,
    counting: 'per-peer',
    obfuscation: s.obfuscation ? { ...s.obfuscation } : null,
  };
}

/** Next free dedicated AmneziaWG tunnel address (see WireGuard twin). */
export function allocateAmneziaWgAddress(
  settings: AmneziaWgSettings,
  configs: StoredConfig[],
  excludeId?: string,
): string | null {
  return allocateKernelAddress(settings, configs, excludeId, 'amneziawg');
}

/**
 * Server interface config for `awg syncconf tipawg0 <file>` (mode 600:
 * contains the server private key + preshared keys). The [Interface]
 * obfuscation lines must match every client exactly.
 */
export function buildAmneziaWgServerConfig(
  settings: AmneziaWgSettings,
  peers: WireGuardPeer[],
): string {
  const o = settings.obfuscation;
  const lines = [
    '# TipUI AmneziaWG server (tipawg0) — managed by the panel, do not edit',
    '[Interface]',
    `PrivateKey = ${settings.serverPrivateKey || ''}`,
    `ListenPort = ${settings.port}`,
    ...(o
      ? [
          `Jc = ${o.jc}`,
          `Jmin = ${o.jmin}`,
          `Jmax = ${o.jmax}`,
          `S1 = ${o.s1}`,
          `S2 = ${o.s2}`,
          `H1 = ${o.h1}`,
          `H2 = ${o.h2}`,
          `H3 = ${o.h3}`,
          `H4 = ${o.h4}`,
        ]
      : []),
    '',
  ];
  for (const peer of peers) {
    if (peer.remark) lines.push(`# ${peer.remark.replace(/[\r\n]/g, ' ').slice(0, 64)}`);
    lines.push('[Peer]', `PublicKey = ${peer.publicKey}`);
    if (peer.presharedKey) lines.push(`PresharedKey = ${peer.presharedKey}`);
    lines.push(`AllowedIPs = ${peer.address}`, '');
  }
  return lines.join('\n');
}

/** Apply one AmneziaWG peer's cumulative kernel counters (see twin). */
export function applyAmneziaWgTraffic(
  cfg: StoredConfig,
  rxBytes: number,
  txBytes: number,
  now: Date = new Date(),
): number {
  return applyKernelTraffic(cfg, rxBytes, txBytes, now, 'awg');
}

// --- Engine support matrix (honest per-core capabilities) ------------------

export type OutboundEngine = 'sing-box' | 'xray' | 'hysteria2' | 'anytls-go' | 'sshd' | 'amneziawg-kernel';
export interface OutboundEngineSupport {
  protocol: ConfigProtocol;
  /** Shared-inbound variant (AnyTLS on sing-box instead of anytls-go). */
  shared: boolean;
  engine: OutboundEngine;
  /** SOCKS/HTTP chained egress applies. */
  chain: boolean;
  /** WARP/WireGuard egress applies. */
  warp: boolean;
  /** Tailscale endpoint egress applies (sing-box only, 1.2.7). */
  tailscale: boolean;
  /** Tor/Psiphon location egress applies (local SOCKS5, TCP only, 1.2.13). */
  tor: boolean;
  psiphon: boolean;
  domainRouting: boolean;
  ipRouting: boolean;
  /** Sniffed protocols this engine can route on. */
  protocolRouting: RoutingProtocol[];
  networkRouting: boolean;
  /** No outbound support at all: always direct. */
  directOnly: boolean;
}

export function outboundEngineSupport(protocol: unknown, shared = false): OutboundEngineSupport {
  const p = normalizeProtocol(protocol);
  // 1.2.27: AnyTLS always runs on the consolidated sing-box core
  // (one process per profile); anytls-go per-instance processes are
  // gone, so location egress/routing now apply to solo AnyTLS too.
  if (isSingBoxProtocol(p) || p === 'anytls') {
    return {
      protocol: p, shared: p === 'anytls' ? shared : false, engine: 'sing-box',
      chain: true, warp: true, tailscale: true, tor: true, psiphon: true, domainRouting: true, ipRouting: true,
      protocolRouting: [...ROUTING_PROTOCOLS], networkRouting: true, directOnly: false,
    };
  }
  if (isXrayProtocol(p)) {
    return {
      protocol: p, shared: false, engine: 'xray',
      chain: true, warp: true, tailscale: false, tor: true, psiphon: true, domainRouting: true, ipRouting: true,
      protocolRouting: ['http', 'tls', 'quic', 'bittorrent'], networkRouting: true, directOnly: false,
    };
  }
  if (p === 'hysteria2') {
    return {
      protocol: p, shared: false, engine: 'hysteria2',
      chain: true, warp: false, tailscale: false, tor: true, psiphon: true, domainRouting: true, ipRouting: true,
      protocolRouting: [], networkRouting: true, directOnly: false,
    };
  }
  return {
    protocol: p, shared: false,
    engine: p === 'ssh' ? 'sshd' : p === 'amneziawg' ? 'amneziawg-kernel' : 'anytls-go',
    chain: false, warp: false, tailscale: false, tor: false, psiphon: false, domainRouting: false, ipRouting: false,
    protocolRouting: [], networkRouting: false, directOnly: true,
  };
}

/** Every protocol's support row for the panel. */
export function outboundEngineMatrix(): OutboundEngineSupport[] {
  const protocols: ConfigProtocol[] = [
    'anytls', 'vless', 'vless-ws', 'vless-grpc', 'vmess', 'trojan',
    'ss2022', 'shadowtls', 'tuic', 'hysteria2', 'ssh', 'amneziawg',
    'mtproto', 'http', 'socks', 'dokodemo', 'tun',
  ];
  return protocols.map((p) => outboundEngineSupport(p, false));
}

/** All protocols the All create mode builds for one user (1.2.22). */
export const ALL_CONFIG_PROTOCOLS: ConfigProtocol[] = [
  'anytls', 'hysteria2', 'ssh', 'vless', 'vless-ws', 'vless-grpc', 'vmess',
  'trojan', 'ss2022', 'tuic', 'shadowtls', 'amneziawg',
];

/** Default inbound templates for a zero panel (1.2.47). A fresh install
 *  used to start with no inbounds at all, so the user-create dropdown
 *  was empty and no user could be created from it. Seed one enabled
 *  Direct template per All protocol (auto port, default SNI) so the
 *  dropdown is populated from the first login; members get their own
 *  ports/credentials on creation, exactly like a manual inbound. */

// --- Railway lite edition (TIPUI_LITE=railway) -------------------------
// Railway gives one HTTPS domain + ONE TCP proxy and no inbound UDP,
// no NET_ADMIN/TUN/kernel modules. Lite therefore keeps exactly one
// shared fixed-port VLESS Reality inbound on Xray; every UDP and
// sing-box protocol is disabled. Full panel is unchanged without env.
export const RAILWAY_LITE_PROTOCOL: ConfigProtocol = 'vless';
export const RAILWAY_LITE_DEFAULT_PORT = 8443;
export function isRailwayLite(env: Record<string, string | undefined> = process.env): boolean {
  return String(env.TIPUI_LITE || '').trim().toLowerCase() === 'railway';
}
export function railwayLitePort(env: Record<string, string | undefined> = process.env): number {
  const p = Number(env.TIPUI_LITE_PORT);
  return Number.isInteger(p) && p >= 1 && p <= 65535 ? p : RAILWAY_LITE_DEFAULT_PORT;
}
/** External address clients dial: Railway TCP proxy domain+random port. */
export function railwayProxyAddress(
  env: Record<string, string | undefined> = process.env,
): { host: string; port: number } | null {
  const host = String(env.RAILWAY_TCP_PROXY_DOMAIN || '').trim();
  const port = Number(env.RAILWAY_TCP_PROXY_PORT);
  if (!host || !/^[A-Za-z0-9._-]+$/.test(host)) return null;
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return { host, port };
}
export const RAILWAY_LITE_AUTO_USERS = ['armin', 'maman'] as const;
/** Zero-input lite: which auto users still need creating (marker gates re-creation). */
export function liteAutoUsersToCreate(existingRemarks: string[], markerDone: boolean): string[] {
  if (markerDone) return [];
  const have = new Set(existingRemarks.map((r) => String(r || '').trim().toLowerCase()));
  return RAILWAY_LITE_AUTO_USERS.filter((u) => !have.has(u));
}
export function isLiteAllowedProtocol(p: unknown): boolean {
  return normalizeProtocol(p) === RAILWAY_LITE_PROTOCOL;
}
export function liteDefaultInboundTemplates(
  makeId: () => string,
  port: number = RAILWAY_LITE_DEFAULT_PORT,
  now: string = new Date().toISOString(),
): StoredInbound[] {
  return [{
    id: makeId(), name: 'VLESS Reality · Railway', protocol: 'vless',
    port, enabled: true, outboundId: DIRECT_OUTBOUND_ID,
    sni: DEFAULT_REALITY_SNI, sniList: [DEFAULT_REALITY_SNI],
    insecure: true, isDefault: true, createdAt: now, updatedAt: now,
  }];
}
/** Override link host/port with the Railway proxy address in lite mode. */
export function applyLiteLinkAddress<T extends { host: string; port: number; protocol?: unknown }>(
  params: T, env: Record<string, string | undefined> = process.env,
): T {
  if (!isRailwayLite(env) || !isLiteAllowedProtocol(params.protocol)) return params;
  const proxy = railwayProxyAddress(env);
  return proxy ? { ...params, host: proxy.host, port: proxy.port } : params;
}

/** 1.2.57: AI services reject Railway datacenter IPs, so in lite mode
 * their domains egress via a Psiphon US sidecar; everything else stays
 * direct on Railway for speed. Fail-closed: if Psiphon is down AI
 * traffic does not leak to the rejected datacenter IP. */
export const LITE_PSIPHON_US_ID = 'lite-psiphon-us';
export const LITE_PSIPHON_US_PORT = 19001;
export const AI_ROUTE_DOMAINS: string[] = [
  'openai.com','chatgpt.com','oaistatic.com','oaiusercontent.com',
  'anthropic.com','claude.ai','claude.com',
  'gemini.google.com','aistudio.google.com','generativelanguage.googleapis.com','ai.google.dev','notebooklm.google.com','labs.google',
  'meta.ai','meta.com','facebook.com','fbcdn.net','fb.com','messenger.com','instagram.com','cdninstagram.com','whatsapp.net','whatsapp.com','oculus.com','threads.net',
  'googleapis.com','gstatic.com','googleusercontent.com',
  'perplexity.ai','pplx.ai',
  'x.ai','grok.com',
  'deepseek.com','mistral.ai','cohere.com','cohere.ai','huggingface.co','hf.co',
  'copilot.microsoft.com',
  'poe.com','character.ai','you.com','phind.com','kagi.com',
  'runwayml.com','midjourney.com','stability.ai','replicate.com','together.ai','groq.com','openrouter.ai',
  'cursor.com','cursor.sh','windsurf.com','codeium.com','replit.com','v0.dev','lovable.dev','bolt.new',
  'elevenlabs.io','suno.com','udio.com','leonardo.ai','ideogram.ai','firefly.adobe.com',
  'notion.so','grammarly.com','quillbot.com','jasper.ai','copy.ai','writesonic.com',
  'gamma.app','tome.app','descript.com','otter.ai','fireflies.ai','fathom.video',
  'genspark.ai','manus.im','devin.ai','cognition.ai','aider.chat','continue.dev','tabnine.com','sourcegraph.com',
  'qwen.ai','moonshot.cn','kimi.com','zhipuai.cn','bigmodel.cn','minimax.io','hailuoai.video','klingai.com','luma.ai','pika.art','heygen.com','synthesia.io',
];
export function litePsiphonOutboundSettings(): OutboundSettings {
  const rules: RoutingRule[] = [];
  // 1.2.59: Meta/AI apps prefer QUIC (UDP 443); Psiphon SOCKS is
  // TCP-only, so UDP to AI domains leaked direct from the rejected
  // Railway IP and Muse showed Connection error. Block UDP to AI
  // domains first, forcing TCP fallback via Psiphon. Other UDP direct.
  for (let i = 0; i < AI_ROUTE_DOMAINS.length; i += 32) {
    rules.push({
      id: `lite-ai-block-udp-${i / 32 + 1}`, name: 'Block AI QUIC/UDP', enabled: true,
      outboundId: LITE_PSIPHON_US_ID, domains: AI_ROUTE_DOMAINS.slice(i, i + 32),
      ips: [], protocols: [], network: 'udp', block: true,
    });
  }
  for (let i = 0; i < AI_ROUTE_DOMAINS.length; i += 32) {
    rules.push({
      id: `lite-ai-psiphon-${i / 32 + 1}`, name: 'AI via Psiphon US', enabled: true,
      outboundId: LITE_PSIPHON_US_ID, domains: AI_ROUTE_DOMAINS.slice(i, i + 32),
      ips: [], protocols: [], network: 'tcp',
    });
  }
  return {
    outbounds: [
      { id: DIRECT_OUTBOUND_ID, name: 'Direct', type: 'direct', enabled: true },
      { id: LITE_PSIPHON_US_ID, name: 'Psiphon US · AI', type: 'psiphon', enabled: true, country: 'US', localPort: LITE_PSIPHON_US_PORT },
    ],
    defaultOutboundId: DIRECT_OUTBOUND_ID,
    rules,
  };
}


/** 1.2.60: Psiphon in lite is opt-in (TIPUI_LITE_PSIPHON=1). On the
 *  Railway free plan (0.5GB RAM) its sidecar is the heaviest optional
 *  process; default off keeps lite lean, AI domains then egress
 *  direct from the Railway IP like everything else. */
export function litePsiphonEnabled(
  env: Record<string, string | undefined> = process.env,
): boolean {
  return ['1', 'true', 'on', 'yes'].includes(
    String(env.TIPUI_LITE_PSIPHON || '').trim().toLowerCase(),
  );
}

/** Anti-abuse routing for the Railway account (1.2.60): torrent,
 *  mail/scan ports and private/reserved destinations are blocked in
 *  the core, with explicit CIDRs (no geoip file dependency for these
 *  rules). Keeps a personal lite panel from getting the Railway
 *  account banned for abuse it never intended. */
export function liteAntiAbuseRules(): RoutingRule[] {
  const base = {
    enabled: true, outboundId: DIRECT_OUTBOUND_ID, domains: [] as string[],
    ips: [] as string[], protocols: [] as RoutingProtocol[],
    network: 'any' as const, block: true,
  };
  return [
    { ...base, id: 'lite-abuse-bittorrent', name: 'Block BitTorrent', protocols: ['bittorrent'] },
    {
      ...base, id: 'lite-abuse-ports', name: 'Block mail/scan ports',
      ports: '25,465,587,2525,22,23,3389,3306,5432,6379,27017,11211,9200,2375,2376,6881-6889,6969',
    },
    {
      ...base, id: 'lite-abuse-private', name: 'Block private/reserved IPs',
      ips: [
        '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
        '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24',
        '192.88.99.0/24', '192.168.0.0/16', '198.18.0.0/15',
        '198.51.100.0/24', '203.0.113.0/24', '240.0.0.0/4',
        '255.255.255.255/32', '::1/128', 'fc00::/7', 'fe80::/10',
      ],
    },
  ];
}

/** The outbound settings lite actually runs (1.2.60): anti-abuse
 *  first, then Psiphon AI routing only when explicitly enabled. */
export function liteOutboundSettings(
  env: Record<string, string | undefined> = process.env,
): OutboundSettings {
  if (litePsiphonEnabled(env)) {
    const s = litePsiphonOutboundSettings();
    return { ...s, rules: [...liteAntiAbuseRules(), ...s.rules] };
  }
  return {
    outbounds: [{ id: DIRECT_OUTBOUND_ID, name: 'Direct', type: 'direct', enabled: true }],
    defaultOutboundId: DIRECT_OUTBOUND_ID,
    rules: liteAntiAbuseRules(),
  };
}

/** Internal loopback port of the lite WS inbound (never public). */
export const RAILWAY_LITE_WS_DEFAULT_PORT = 10000;
export function railwayLiteWsPort(
  env: Record<string, string | undefined> = process.env,
): number {
  const p = Number(env.TIPUI_LITE_WS_PORT);
  return Number.isInteger(p) && p >= 1 && p <= 65535 && p !== railwayLitePort(env)
    ? p : RAILWAY_LITE_WS_DEFAULT_PORT;
}
/** Secret WS path shape (stored on the Volume, stable across restarts). */
export function isValidLiteWsPath(v: unknown): v is string {
  return typeof v === 'string' && /^\/[A-Za-z0-9._~-]{8,64}$/.test(v);
}
/** Actual Railway region of this replica, when Railway reports it.
 *  On the free plan the region is Railway's choice (Virginia cannot
 *  be pinned); showing the real one beats guessing. */
export function railwayRegion(
  env: Record<string, string | undefined> = process.env,
): string | null {
  const r = String(env.RAILWAY_REPLICA_REGION || '').trim();
  return /^[A-Za-z0-9._-]{2,64}$/.test(r) ? r : null;
}

/** Cascading Xray config fallbacks (1.2.60): full config first, then
 *  without the optional lite WS inbound, then without the Psiphon
 *  SOCKS outbound (its rules retargeted to direct), then Reality-only
 *  inbounds. The panel tests each level with the real binary
 *  (`xray run -test`) and runs the first that validates, so one
 *  unknown transport/outbound can never sleep the whole core. */
export function xrayConfigFallbackLevels(
  config: Record<string, unknown>,
): Array<Record<string, unknown>> {
  const clone = () => JSON.parse(JSON.stringify(config)) as Record<string, any>;
  const levels: Array<Record<string, unknown>> = [clone()];
  const inboundsOf = (c: any) => (Array.isArray(c.inbounds) ? c.inbounds : []);
  // Level 2: drop the lite WS inbound.
  if (inboundsOf(config).some((i: any) => i.tag === 'lite-ws-in')) {
    const c = clone();
    c.inbounds = inboundsOf(c).filter((i: any) => i.tag !== 'lite-ws-in');
    if (c.routing?.rules) {
      c.routing.rules = c.routing.rules.filter(
        (r: any) => !(Array.isArray(r.inboundTag) && r.inboundTag.includes('lite-ws-in')),
      );
    }
    levels.push(c);
  }
  // Level 3: also drop Psiphon SOCKS outbounds; their rules go direct
  // (block rules keep blocking).
  const hasPsiphon = Array.isArray((config as any).outbounds)
    && (config as any).outbounds.some((o: any) => o.tag === LITE_PSIPHON_US_ID);
  if (hasPsiphon) {
    const c = clone();
    c.inbounds = inboundsOf(c).filter((i: any) => i.tag !== 'lite-ws-in');
    c.outbounds = c.outbounds.filter((o: any) => o.tag !== LITE_PSIPHON_US_ID);
    if (c.routing?.rules) {
      c.routing.rules = c.routing.rules
        .filter((r: any) => !(Array.isArray(r.inboundTag) && r.inboundTag.includes('lite-ws-in')))
        .map((r: any) => (r.outboundTag === LITE_PSIPHON_US_ID
          ? { ...r, outboundTag: 'direct' } : r));
    }
    levels.push(c);
  }
  // Level 4: Reality inbounds only, plain direct/block outbounds.
  const reality = inboundsOf(config).filter(
    (i: any) => i.streamSettings?.security === 'reality',
  );
  if (reality.length && reality.length < inboundsOf(config).length) {
    const c = clone();
    c.inbounds = reality;
    c.outbounds = [
      { tag: 'direct', protocol: 'freedom', settings: { domainStrategy: 'UseIPv4' } },
      { tag: 'block', protocol: 'blackhole' },
    ];
    c.routing = {
      domainStrategy: 'IPIfNonMatch',
      rules: [{ type: 'field', ip: ['geoip:private'], outboundTag: 'block' }],
    };
    delete c.observatory;
    levels.push(c);
  }
  // Dedupe identical levels.
  const seen = new Set<string>();
  return levels.filter((l) => {
    const k = JSON.stringify(l);
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

export function defaultInboundTemplates(
  makeId: () => string,
  now: string = new Date().toISOString(),
): StoredInbound[] {
  return ALL_CONFIG_PROTOCOLS.map((protocol) => {
    const sni = protocol === 'anytls'
      ? DEFAULT_SNI
      : protocol === 'vless' || protocol === 'shadowtls'
        ? DEFAULT_REALITY_SNI
        : '';
    return {
      id: makeId(),
      name: `${protocolLabel(protocol)} · Direct`,
      protocol,
      port: 0,
      enabled: true,
      outboundId: DIRECT_OUTBOUND_ID,
      sni,
      sniList: sni ? [sni] : [],
      insecure: true,
      tlsSource: protocol === 'hysteria2' || protocol === 'trojan' || protocol === 'tuic'
        ? 'auto' as const
        : undefined,
      obfsEnabled: protocol === 'hysteria2' ? true : undefined,
      portHopping: protocol === 'hysteria2' ? true : undefined,
      hopIntervalSec: protocol === 'hysteria2' ? 30 : undefined,
      tuicCongestion: protocol === 'tuic' ? 'bbr' as const : undefined,
      isDefault: true,
      createdAt: now,
      updatedAt: now,
    };
  });
}

// ---------------------------------------------------------------------------
// External tip-ui CLI edits (1.2.47). tip-ui writes admin credentials,
// panel port/path, settings, SSL state and login-guard directly to
// data/config.json while the panel process keeps its own in-memory copy.
// The panel used to overwrite the CLI change on its next save (even the
// failed-login save), so a username/password reset via SSH silently
// reverted and login kept saying "wrong password". The panel now
// fingerprints the CLI-managed fields it last loaded/wrote; when the
// disk copy differs from that fingerprint (and from memory), it is an
// external edit and is adopted into memory before login/save instead of
// being overwritten.
// ---------------------------------------------------------------------------
const CLI_MANAGED_FIELDS = [
  'admin', 'panelPort', 'panelBasePath', 'panelBackendPort',
  'publicHost', 'settings', 'ssl', 'loginGuard',
] as const;

export function cliManagedFingerprint(data: any): string {
  return JSON.stringify(CLI_MANAGED_FIELDS.map((f) => data?.[f] ?? null));
}

export function adoptExternalCliState(
  memory: any,
  disk: any,
  lastKnownFingerprint: string | null,
): { adopted: boolean; adminChanged: boolean; fingerprint: string } {
  const diskFp = cliManagedFingerprint(disk);
  const memFp = cliManagedFingerprint(memory);
  if (!disk || typeof disk !== 'object' || diskFp === lastKnownFingerprint || diskFp === memFp) {
    return { adopted: false, adminChanged: false, fingerprint: diskFp === memFp ? diskFp : (lastKnownFingerprint ?? memFp) };
  }
  const adminBefore = JSON.stringify(memory.admin ?? null);
  // Only adopt a structurally sane admin; a corrupt external write must
  // never lock the operator out of the running panel.
  const diskAdmin = disk.admin;
  const adminSane = diskAdmin && typeof diskAdmin === 'object'
    && typeof diskAdmin.username === 'string' && diskAdmin.username.trim()
    && ((typeof diskAdmin.passwordHash === 'string' && diskAdmin.passwordHash)
      || (typeof diskAdmin.password === 'string' && diskAdmin.password));
  if (adminSane) memory.admin = diskAdmin;
  if (Number.isInteger(disk.panelPort) && disk.panelPort >= 1 && disk.panelPort <= 65535) {
    memory.panelPort = disk.panelPort;
  }
  if (typeof disk.panelBasePath === 'string') memory.panelBasePath = disk.panelBasePath;
  if (disk.panelBackendPort === undefined) delete memory.panelBackendPort;
  else if (Number.isInteger(disk.panelBackendPort)) memory.panelBackendPort = disk.panelBackendPort;
  if (typeof disk.publicHost === 'string') memory.publicHost = disk.publicHost;
  if (disk.settings && typeof disk.settings === 'object') memory.settings = disk.settings;
  if (disk.ssl && typeof disk.ssl === 'object') memory.ssl = disk.ssl;
  if (Array.isArray(disk.loginGuard)) memory.loginGuard = disk.loginGuard;
  // Merge audit entries the CLI appended (e.g. TOTP removal) without
  // dropping the panel's own recent entries.
  if (Array.isArray(disk.auditLog) && Array.isArray(memory.auditLog)) {
    const seen = new Set(memory.auditLog.map((a: any) => `${a?.t}|${a?.action}|${a?.detail}`));
    for (const entry of disk.auditLog) {
      const key = `${entry?.t}|${entry?.action}|${entry?.detail}`;
      if (!seen.has(key)) { memory.auditLog.push(entry); seen.add(key); }
    }
    memory.auditLog.sort((a: any, b: any) => String(a?.t || '').localeCompare(String(b?.t || '')));
    if (memory.auditLog.length > 200) memory.auditLog = memory.auditLog.slice(-200);
  }
  return {
    adopted: true,
    adminChanged: JSON.stringify(memory.admin ?? null) !== adminBefore,
    fingerprint: cliManagedFingerprint(memory),
  };
}
/** Protocols that get a Tor/Psiphon location twin (1.2.28).
 *  UDP-native transports (TUIC, Hysteria2) are excluded: the location
 *  sidecars are TCP-only SOCKS, so a twin can never carry the UDP
 *  payload those protocols exist for (native UDP relay / QUIC datagrams
 *  die at the SOCKS hop) and on the live server every TUIC twin was a
 *  dead entry. They stay direct-only; TCP-carrying protocols keep
 *  their location twins. */
export function supportsLocationEgress(protocol: unknown): boolean {
  const p = normalizeProtocol(protocol);
  if (p === 'tuic' || p === 'hysteria2' || p === 'tun' || p === 'dokodemo') return false;
  const s = outboundEngineSupport(p, false);
  return s.tor && s.psiphon;
}

/** Location twins that must be migrated away (1.2.28): UDP-native
 *  protocols whose twin can never work through a TCP-only exit. */
export function isImpossibleLocationTwin(protocol: unknown, locationTwin: unknown): boolean {
  const p = normalizeProtocol(protocol);
  return locationTwin === true && (p === 'tuic' || p === 'hysteria2');
}
/** Entry label for a location outbound, e.g. 'Tor DE' / 'Psiphon US'. */
export function locationOutboundLabel(o: Pick<OutboundDef, 'type' | 'country' | 'name'>): string {
  const kind = o.type === 'tor' ? 'Tor' : o.type === 'psiphon' ? 'Psiphon' : o.name;
  return o.country ? `${kind} ${o.country}` : kind;
}

export interface OutboundViewEntry extends Omit<OutboundDef, 'password' | 'privateKey' | 'authKey'> {
  hasPassword: boolean;
  hasPrivateKey: boolean;
  hasAuthKey: boolean;
}
export type OutboundRuntimeState = 'starting' | 'ready' | 'degraded' | 'down';
export interface OutboundRuntimeStatus {
  state: OutboundRuntimeState;
  /** Why, when not ready (secret-free, honest). */
  reason?: string;
  exitIp?: string | null;
  exitCountry?: string | null;
  latencyMs?: number | null;
  lastCheckAt?: string | null;
  bootstrapPercent?: number | null;
  availableRegions?: string[];
  /** Masked tail of the sidecar log (ring buffer). */
  logTail?: string[];
}
export interface OutboundView {
  outbounds: OutboundViewEntry[];
  defaultOutboundId: string;
  rules: RoutingRule[];
  balancers: BalancerDef[];
  engines: OutboundEngineSupport[];
  routingActive: boolean;
  /** Psiphon base config present? (value itself never leaves, 1.2.13) */
  hasPsiphonBaseConfig: boolean;
  /** Sidecar binaries installed on this server. */
  binaries: { tor: boolean; psiphon: boolean };
  /** Live sidecar status per outbound id (Tor/Psiphon only). */
  runtime: Record<string, OutboundRuntimeStatus>;
  /** Honest warnings, e.g. UDP rules aimed at TCP-only exits. */
  warnings: string[];
}

/** Masked view for the panel API: secrets never leave the server. */
export function buildOutboundView(
  settings?: OutboundSettings | null,
  extra: {
    runtime?: Record<string, OutboundRuntimeStatus>;
    binaries?: { tor: boolean; psiphon: boolean };
  } = {},
): OutboundView {
  const s = normalizeOutboundSettings(settings);
  const warnings: string[] = [];
  for (const rule of s.rules) {
    if (!rule.enabled) continue;
    const target = s.outbounds.find((o) => o.id === rule.outboundId);
    if (target && isLocationOutboundType(target.type) && rule.network === 'udp') {
      warnings.push(
        `Routing rule "${rule.name}" sends UDP to ${target.name} (${target.type === 'tor' ? 'Tor' : 'Psiphon'}), which is TCP-only: UDP traffic to that exit will fail, it is never silently sent direct.`,
      );
    }
  }
  return {
    outbounds: s.outbounds.map((o) => {
      const { password, privateKey, authKey, ...rest } = o;
      return { ...rest, hasPassword: Boolean(password), hasPrivateKey: Boolean(privateKey), hasAuthKey: Boolean(authKey) };
    }),
    defaultOutboundId: s.defaultOutboundId,
    rules: s.rules,
    balancers: s.balancers || [],
    engines: outboundEngineMatrix(),
    routingActive: isOutboundRoutingActive(s),
    hasPsiphonBaseConfig: Boolean(s.psiphonBaseConfig),
    binaries: extra.binaries || { tor: false, psiphon: false },
    runtime: extra.runtime || {},
    warnings,
  };
}

/** Settings as one inbound sees them (1.2.13): the primary config's
 *  outboundId becomes that inbound's default; rules still win first.
 *  Unknown/disabled ids fall back to the global default. */
export function outboundSettingsForConfig(
  settings: OutboundSettings | null | undefined,
  outboundId: string | null | undefined,
): OutboundSettings {
  const s = normalizeOutboundSettings(settings);
  if (!outboundId) return s;
  const target = s.outbounds.find((o) => o.id === outboundId && o.enabled);
  if (!target) return s;
  return { ...s, defaultOutboundId: target.id };
}

// --- Per-engine effective settings + core config parts ---------------------

interface EffectiveOutbounds {
  list: OutboundDef[];
  defaultId: string;
  rules: RoutingRule[];
  balancers: BalancerDef[];
  active: boolean;
}

function effectiveOutbounds(
  settings: OutboundSettings | null | undefined,
  engine: OutboundEngine,
): EffectiveOutbounds {
  const s = normalizeOutboundSettings(settings);
  const support = engine === 'sing-box'
    ? outboundEngineSupport('trojan')
    : engine === 'xray'
      ? outboundEngineSupport('vless')
      : engine === 'hysteria2'
        ? outboundEngineSupport('hysteria2')
        : outboundEngineSupport('anytls');
  const list = s.outbounds.filter(
    (o) => o.enabled && (o.type !== 'warp' || support.warp) && (o.type !== 'tailscale' || support.tailscale) && (support.chain || o.type === 'direct'),
  );
  const ids = new Set(list.map((o) => o.id));
  const defaultId = ids.has(s.defaultOutboundId) ? s.defaultOutboundId : DIRECT_OUTBOUND_ID;
  // 1.2.36 balancers: only members this engine can actually emit.
  const balancers = (support.chain ? activeBalancers(s.balancers) : [])
    .map((b) => ({
      ...b,
      outboundIds: b.outboundIds.filter((id) => ids.has(id)),
      fallbackOutboundId: b.fallbackOutboundId && ids.has(b.fallbackOutboundId) ? b.fallbackOutboundId : undefined,
    }))
    .filter((b) => b.outboundIds.length > 0);
  const balancerIds = new Set(balancers.map((b) => b.id));
  const rules = s.rules
    .filter((r) => r.enabled && (ids.has(r.outboundId) || (r.balancerId && balancerIds.has(r.balancerId))))
    .map((r) => (r.balancerId && !balancerIds.has(r.balancerId) ? { ...r, balancerId: undefined } : r))
    .map((r) => ({
      ...r,
      protocols: r.protocols.filter((p) => support.protocolRouting.includes(p)),
    }))
    .filter(
      (r) => r.domains.length > 0 || r.ips.length > 0 || r.protocols.length > 0 || r.network !== 'any' || Boolean(r.ports),
    );
  // Only emit outbounds that can actually be selected (default, rule
  // targets, direct): an unused WARP endpoint would otherwise start
  // handshaking on every core for no reason.
  const usedIds = new Set([DIRECT_OUTBOUND_ID, defaultId, ...rules.map((r) => r.outboundId),
    ...balancers.flatMap((b) => [...b.outboundIds, ...(b.fallbackOutboundId ? [b.fallbackOutboundId] : [])])]);
  // A Tailscale endpoint is always emitted on sing-box: the automatic
  // 100.64.0.0/10 tailnet route must work even when it is neither the
  // default nor a rule target. (WARP stays unused-until-selected.)
  for (const o of list) if (o.type === 'tailscale') usedIds.add(o.id);
  const emitted = list.filter((o) => usedIds.has(o.id));
  return {
    list: emitted, defaultId, rules, balancers,
    active:
      defaultId !== DIRECT_OUTBOUND_ID || rules.length > 0 ||
      rules.some((r) => r.balancerId) ||
      emitted.some((o) => o.type === 'tailscale'),
  };
}

function outboundTag(id: string): string {
  return id === DIRECT_OUTBOUND_ID ? 'direct' : id;
}

/** sing-box outbounds/endpoints/route for the server config.
 *  opts.tailscaleStateRoot: directory under which each Tailscale
 *  endpoint keeps its node state. The server passes an absolute path
 *  plus a per-inbound suffix so several sing-box processes never share
 *  (and corrupt) one node identity — each inbound joins as its own
 *  tailnet device, which the UI states honestly. */
export function buildSingBoxOutboundParts(
  settings?: OutboundSettings | null,
  opts: { tailscaleStateRoot?: string } = {},
): {
  outbounds: Array<Record<string, unknown>>;
  endpoints?: Array<Record<string, unknown>>;
  route: Record<string, unknown>;
} {
  const eff = effectiveOutbounds(settings, 'sing-box');
  if (!eff.active) {
    return {
      outbounds: [{ type: 'direct', tag: 'direct' }],
      route: { final: 'direct', auto_detect_interface: true },
    };
  }
  const outbounds: Array<Record<string, unknown>> = [];
  const endpoints: Array<Record<string, unknown>> = [];
  for (const o of eff.list) {
    if (o.type === 'direct') {
      outbounds.push({ type: 'direct', tag: 'direct' });
    } else if (o.type === 'socks' || o.type === 'http' || isLocationOutboundType(o.type)) {
      // Tor/Psiphon (1.2.13) are local SOCKS5 sidecars, TCP only.
      const location = isLocationOutboundType(o.type);
      outbounds.push({
        type: location ? 'socks' : o.type, tag: outboundTag(o.id),
        server: location ? '127.0.0.1' : o.host,
        server_port: location ? o.localPort : o.port,
        ...(o.username && !location ? { username: o.username } : {}),
        ...(o.password && !location ? { password: o.password } : {}),
        ...(o.type === 'socks' || location ? { version: '5' } : {}),
        ...(location ? { network: 'tcp' } : {}),
      });
    } else if (o.type === 'tailscale') {
      const root = (opts.tailscaleStateRoot || 'tailscale-state').replace(/\/+$/, '');
      endpoints.push({
        type: 'tailscale', tag: outboundTag(o.id),
        state_directory: `${root}/${o.id}`,
        auth_key: o.authKey,
        ...(o.hostname ? { hostname: o.hostname } : {}),
        ...(o.controlUrl ? { control_url: o.controlUrl } : {}),
        accept_routes: Boolean(o.acceptRoutes),
        ...(o.exitNode ? { exit_node: o.exitNode } : {}),
        ...(o.advertiseExitNode ? { advertise_exit_node: true } : {}),
        ...(o.advertiseRoutes?.length ? { advertise_routes: o.advertiseRoutes } : {}),
      });
    } else {
      endpoints.push({
        type: 'wireguard', tag: outboundTag(o.id),
        mtu: o.mtu || WARP_DEFAULT_MTU,
        address: [o.localAddress || WARP_DEFAULT_LOCAL_ADDRESS, ...(o.localAddress6 ? [o.localAddress6] : [])],
        private_key: o.privateKey,
        peers: [{
          address: o.endpointHost, port: o.endpointPort || WARP_DEFAULT_ENDPOINT_PORT,
          public_key: o.peerPublicKey,
          allowed_ips: ['0.0.0.0/0', '::/0'],
          persistent_keepalive_interval: 25,
          ...(o.reserved ? { reserved: o.reserved } : {}),
        }],
      });
    }
  }
  // 1.2.36: sing-box equivalent of a balancer is a urltest group.
  for (const b of eff.balancers) {
    outbounds.push({
      type: 'urltest', tag: balancerTag(b.id),
      outbounds: b.outboundIds.map((id) => outboundTag(id)),
      url: b.probeUrl || 'https://www.gstatic.com/generate_204',
      interval: `${b.probeIntervalSec || 180}s`, tolerance: 50,
    });
  }
  const routeRules: Array<Record<string, unknown>> = [];
  if (eff.rules.some((r) => r.domains.length > 0 || r.protocols.length > 0)) {
    routeRules.push({ action: 'sniff', timeout: '1s' });
  }
  for (const rule of eff.rules) {
    const tag = rule.balancerId ? balancerTag(rule.balancerId) : outboundTag(rule.outboundId);
    const dest = rule.block ? { action: 'reject' } : { outbound: tag };
    const network = rule.network !== 'any' ? { network: rule.network } : {};
    const portCond = rule.ports
      ? {
          port: rule.ports.split(',').filter((x) => !x.includes('-')).map(Number),
          port_range: rule.ports.split(',').filter((x) => x.includes('-')),
        }
      : {};
    if (portCond.port && !portCond.port.length) delete (portCond as any).port;
    if (portCond.port_range && !portCond.port_range.length) delete (portCond as any).port_range;
    // OR semantics: one core rule per condition group.
    if (rule.domains.length) routeRules.push({ domain_suffix: rule.domains, ...network, ...portCond, ...dest });
    if (rule.ips.length) routeRules.push({ ip_cidr: rule.ips, ...network, ...portCond, ...dest });
    if (rule.protocols.length) routeRules.push({ protocol: rule.protocols, ...network, ...portCond, ...dest });
    if (!rule.domains.length && !rule.ips.length && !rule.protocols.length && (rule.network !== 'any' || rule.ports)) {
      routeRules.push({ ...network, ...portCond, ...dest });
    }
  }
  // Tailnet addresses (100.64.0.0/10) are "private" to the reject rule
  // below; when a Tailscale endpoint is in use they must reach it.
  for (const o of eff.list) {
    if (o.type === 'tailscale') {
      routeRules.push({ ip_cidr: ['100.64.0.0/10'], outbound: outboundTag(o.id) });
    }
  }
  routeRules.push({ ip_is_private: true, action: 'reject' });
  // 1.2.28: location exits are TCP-only SOCKS; UDP arriving on a
  // location-default inbound (client DNS/QUIC relay) used to die with
  // "UDP is not supported by outbound" and sites never opened. UDP
  // falls back to direct server egress (stated in the UI); TCP keeps
  // the location exit. Private destinations stay rejected above.
  const defaultDef = eff.list.find((o) => o.id === eff.defaultId);
  if (defaultDef && isLocationOutboundType(defaultDef.type)) {
    routeRules.push({ network: 'udp', outbound: 'direct' });
  }
  return {
    outbounds,
    ...(endpoints.length ? { endpoints } : {}),
    // No auto_detect_interface while routing: binding egress sockets to
    // the default device breaks localhost/private chain proxies and the
    // WireGuard endpoint to a local/private peer; kernel routing is used.
    route: { rules: routeRules, final: outboundTag(eff.defaultId), auto_detect_interface: false },
  };
}

/** Xray outbounds/routing for the server config (default outbound first). */
export function buildXrayOutboundParts(settings?: OutboundSettings | null): {
  outbounds: Array<Record<string, unknown>>;
  routing: Record<string, unknown>;
  observatory?: Record<string, unknown>;
} {
  const eff = effectiveOutbounds(settings, 'xray');
  const direct = { tag: 'direct', protocol: 'freedom', settings: { domainStrategy: 'UseIPv4' } };
  const block = { tag: 'block', protocol: 'blackhole' };
  if (!eff.active) {
    return {
      outbounds: [direct, block],
      routing: { domainStrategy: 'IPIfNonMatch', rules: [{ type: 'field', ip: ['geoip:private'], outboundTag: 'block' }] },
    };
  }
  const built = new Map<string, Record<string, unknown>>();
  for (const o of eff.list) {
    if (o.type === 'direct') {
      built.set(o.id, direct);
    } else if (o.type === 'socks' || o.type === 'http' || isLocationOutboundType(o.type)) {
      const location = isLocationOutboundType(o.type);
      built.set(o.id, {
        tag: outboundTag(o.id), protocol: location ? 'socks' : o.type,
        settings: {
          servers: [{
            address: location ? '127.0.0.1' : o.host,
            port: location ? o.localPort : o.port,
            ...(o.username && !location ? { users: [{ user: o.username, pass: o.password || '' }] } : {}),
          }],
        },
      });
    } else {
      const endpointHost = o.endpointHost || '';
      const endpoint = isValidIpv6(endpointHost)
        ? `[${endpointHost}]:${o.endpointPort || WARP_DEFAULT_ENDPOINT_PORT}`
        : `${endpointHost}:${o.endpointPort || WARP_DEFAULT_ENDPOINT_PORT}`;
      built.set(o.id, {
        tag: outboundTag(o.id), protocol: 'wireguard',
        settings: {
          secretKey: o.privateKey,
          address: [o.localAddress || WARP_DEFAULT_LOCAL_ADDRESS, ...(o.localAddress6 ? [o.localAddress6] : [])],
          peers: [{
            publicKey: o.peerPublicKey, endpoint,
            allowedIPs: ['0.0.0.0/0', '::/0'], keepAlive: 25,
          }],
          mtu: o.mtu || WARP_DEFAULT_MTU,
          ...(o.reserved ? { reserved: o.reserved } : {}),
        },
      });
    }
  }
  const ordered = [
    built.get(eff.defaultId) as Record<string, unknown>,
    ...eff.list.filter((o) => o.id !== eff.defaultId).map((o) => built.get(o.id) as Record<string, unknown>),
    block,
  ];
  const rules: Array<Record<string, unknown>> = [];
  for (const rule of eff.rules) {
    const target = rule.block
      ? { outboundTag: 'block' }
      : rule.balancerId
        ? { balancerTag: balancerTag(rule.balancerId) }
        : { outboundTag: outboundTag(rule.outboundId) };
    const network = rule.network !== 'any' ? { network: rule.network } : {};
    const port = rule.ports ? { port: rule.ports } : {};
    if (rule.domains.length) {
      rules.push({ type: 'field', domain: rule.domains.map((d) => `domain:${d}`), ...network, ...port, ...target });
    }
    if (rule.ips.length) rules.push({ type: 'field', ip: rule.ips, ...network, ...port, ...target });
    if (rule.protocols.length) rules.push({ type: 'field', protocol: rule.protocols, ...network, ...port, ...target });
    if (!rule.domains.length && !rule.ips.length && !rule.protocols.length && (rule.network !== 'any' || rule.ports)) {
      rules.push({ type: 'field', ...network, ...port, ...target });
    }
  }
  rules.push({ type: 'field', ip: ['geoip:private'], outboundTag: 'block' });
  // 1.2.28: same location UDP fallback as sing-box (Tor/Psiphon are
  // TCP-only; client UDP/DNS relay egresses direct from the server).
  const defaultDef = eff.list.find((o) => o.id === eff.defaultId);
  if (defaultDef && isLocationOutboundType(defaultDef.type)) {
    rules.push({ type: 'field', network: 'udp', outboundTag: 'direct' });
  }
  const routing: Record<string, unknown> = { domainStrategy: 'IPIfNonMatch', rules };
  let observatory: Record<string, unknown> | undefined;
  if (eff.balancers.length) {
    routing.balancers = eff.balancers.map((b) => ({
      tag: balancerTag(b.id),
      selector: b.outboundIds.map((id) => outboundTag(id)),
      strategy: { type: b.strategy },
      ...(b.fallbackOutboundId ? { fallbackTag: outboundTag(b.fallbackOutboundId) } : {}),
    }));
    observatory = {
      subjectSelector: [...new Set(eff.balancers.flatMap((b) => b.outboundIds.map((id) => outboundTag(id))))],
      probeUrl: eff.balancers[0].probeUrl || 'https://www.gstatic.com/generate_204',
      probeInterval: `${eff.balancers[0].probeIntervalSec || 180}s`,
      enableConcurrency: true,
    };
  }
  return { outbounds: ordered, routing, ...(observatory ? { observatory } : {}) };
}

function hysteriaOutboundName(id: string): string {
  return 'tip_' + id.replace(/[^A-Za-z0-9_]/g, '_');
}

/**
 * Hysteria2 YAML lines for outbounds + ACL. Empty when egress is plain
 * direct (the 1.2.4 YAML stays identical). WARP and protocol conditions
 * cannot apply here and are honestly dropped for this engine only.
 */
export function buildHysteriaOutboundYamlLines(settings?: OutboundSettings | null): string[] {
  const eff = effectiveOutbounds(settings, 'hysteria2');
  if (!eff.active) return [];
  const lines: string[] = ['outbounds:'];
  const ordered = [
    ...eff.list.filter((o) => o.id === eff.defaultId),
    ...eff.list.filter((o) => o.id !== eff.defaultId),
  ];
  for (const o of ordered) {
    lines.push(`  - name: ${JSON.stringify(hysteriaOutboundName(o.id))}`);
    if (o.type === 'direct') {
      lines.push('    type: direct');
    } else if (o.type === 'socks' || isLocationOutboundType(o.type)) {
      const location = isLocationOutboundType(o.type);
      const addr = location
        ? `127.0.0.1:${o.localPort}`
        : isValidIpv6(o.host || '') ? `[${o.host}]:${o.port}` : `${o.host}:${o.port}`;
      lines.push('    type: socks5', '    socks5:', `      addr: ${JSON.stringify(addr)}`);
      if (o.username && !location) lines.push(`      username: ${JSON.stringify(o.username)}`);
      if (o.password && !location) lines.push(`      password: ${JSON.stringify(o.password)}`);
    } else if (o.type === 'http') {
      const auth = o.username
        ? `${encodeURIComponent(o.username)}${o.password ? `:${encodeURIComponent(o.password)}` : ''}@`
        : '';
      const host = isValidIpv6(o.host || '') ? `[${o.host}]` : o.host;
      lines.push(
        '    type: http', '    http:',
        `      url: ${JSON.stringify(`http://${auth}${host}:${o.port}`)}`,
        '      insecure: false',
      );
    }
  }
  const acl: string[] = [];
  for (const rule of eff.rules) {
    const name = hysteriaOutboundName(rule.outboundId);
    const qualifier = rule.network !== 'any' ? `, ${rule.network}` : '';
    for (const d of rule.domains) acl.push(`${name}(suffix:${d}${qualifier})`);
    for (const ip of rule.ips) acl.push(`${name}(${ip}${qualifier})`);
    if (!rule.domains.length && !rule.ips.length && rule.network !== 'any') {
      acl.push(`${name}(all${qualifier})`);
    }
  }
  acl.push(`${hysteriaOutboundName(eff.defaultId)}(all)`);
  lines.push('acl:', '  inline:');
  for (const line of acl) lines.push(`    - ${JSON.stringify(line)}`);
  return lines;
}

export type SslProvider = 'caddy' | 'cloudflare' | 'certbot' | 'acme-ip';
export type SslStatus = 'none' | 'pending' | 'active' | 'error';

export interface SslState {
  domain: string;
  provider: SslProvider;
  status: SslStatus;
  /** Public TLS port for the panel (x-ui style); null = panelPort. */
  httpsPort?: number | null;
  /** ISO date the current certificate expires, when known. */
  expiresAt: string | null;
  /** Certificate issuer (e.g. Let's Encrypt), when read from the live cert. */
  issuer?: string | null;
  /** ISO date the current certificate was issued, when known. */
  issuedAt?: string | null;
  /** DNS names on the certificate (SAN), when known. */
  certDomains?: string[];
  lastError: string | null;
  updatedAt: string;
}

export const EMPTY_SSL: SslState = {
  domain: '',
  provider: 'caddy',
  status: 'none',
  httpsPort: null,
  expiresAt: null,
  issuer: null,
  issuedAt: null,
  certDomains: [],
  lastError: null,
  updatedAt: '',
};

/** The one unified update one-liner (README, panel and tip-ui menu). */
export const UPDATE_COMMAND =
  'rm -rf /tmp/anytls-update && git clone --depth 1 https://github.com/armin7270/AnyTls-go-Manager.git /tmp/anytls-update && bash /tmp/anytls-update/install.sh';

/**
 * Validates a domain for Let's Encrypt: a real FQDN (has a dot), not an IP,
 * not localhost, no scheme/port/path. Returns normalized lowercase domain.
 */
export function validateSslDomain(value: unknown): ValidationResult<string> {
  if (typeof value !== 'string') return fail('Domain is required', 'domain');
  const domain: string = value.trim().toLowerCase().replace(/\.$/, '');
  if (!domain) return fail('Domain is required', 'domain');
  if (domain.includes('://') || domain.includes('/') || domain.includes(':') || domain.includes('*')) {
    return fail('Enter the domain only, without https://, port or path', 'domain');
  }
  if (isValidIpv4(domain as unknown) || isValidIpv6(domain as unknown)) {
    return fail('That is an IP address, not a domain. Use a domain for HTTPS, or the IP-certificate option in the tip-ui menu.', 'domain');
  }
  if (!domain.includes('.') || domain === 'localhost' || domain.endsWith('.local') || domain.endsWith('.internal')) {
    return fail('Domain must be a public domain like panel.example.com', 'domain');
  }
  if (!isValidHostname(domain)) return fail('Domain is not a valid hostname', 'domain');
  const tld = domain.split('.').pop() || '';
  if (!/^[a-z]{2,}$/.test(tld)) return fail('Domain ending (TLD) looks invalid', 'domain');
  return { ok: true, value: domain };
}

/** Extracts the domain from a panel-managed Caddy/nginx site (state recovery). */
export function parseManagedProxyDomain(content: string): string {
  const text = String(content || '');
  if (!text.includes('Managed by TipsTopNetwork TipUI') && !text.includes('Managed by TipsTopNetwork AnyTLS Panel')) return '';
  const nginx = text.match(/^\s*server_name\s+([a-z0-9.-]+)\s*;/im);
  const caddy = text.match(/^([a-z0-9.-]+)(?::\d+)?\s*\{/im);
  const candidate = (nginx?.[1] || caddy?.[1] || '').toLowerCase();
  const check = validateSslDomain(candidate);
  return check.ok ? check.value : '';
}

/** Ports the HTTPS reverse proxy must own; AnyTLS configs cannot use them. */
export function sslReservedPorts(httpsPort?: number | null): number[] {
  return [...new Set([80, 443, ...(httpsPort ? [httpsPort] : [])])];
}

export function findSslPortConflicts(
  configs: Array<{ remark?: string; port: number }>,
  httpsPort?: number | null,
): Array<{ remark: string; port: number }> {
  const reserved = new Set(sslReservedPorts(httpsPort));
  return configs
    .filter((c) => reserved.has(c.port))
    .map((c) => ({ remark: String(c.remark || '(unnamed)'), port: c.port }));
}

export function sslPortConflictMessage(
  conflicts: Array<{ remark: string; port: number }>,
): string {
  const list = conflicts.map((c) => `"${c.remark}" on port ${c.port}`).join(', ');
  return (
    `Domain HTTPS needs ports 80 and 443 for Caddy/nginx (443 serves the subscription page), ` +
    `but AnyTLS config ${list} uses a reserved port. Edit that config to a free port such as 8443, ` +
    `update the subscription in TipPro, then enable SSL again. Nothing was changed and no process was killed.`
  );
}

/** Normalizes a web base path: '' or '/segment' (single segment, URL-safe). */
export function normalizeBasePath(value: unknown): ValidationResult<string> {
  if (value === undefined || value === null) return { ok: true, value: '' };
  if (typeof value !== 'string') return fail('Base path must be a string', 'panelBasePath');
  const trimmed = value.trim().replace(/^\/+|\/+$/g, '');
  if (!trimmed) return { ok: true, value: '' };
  if (trimmed.length < 3 || trimmed.length > 48) {
    return fail('Secret path must be 3 to 48 characters', 'panelBasePath');
  }
  if (!/^[A-Za-z0-9][A-Za-z0-9_-]*$/.test(trimmed)) {
    return fail(
      'Secret path may only contain letters, digits, - and _ (no slashes, dots or spaces)',
      'panelBasePath',
    );
  }
  const reserved = ['api', 'sub', 'assets', 'login', 'admin', 'static'];
  if (reserved.includes(trimmed.toLowerCase())) {
    return fail(`Secret path "${trimmed}" is reserved`, 'panelBasePath');
  }
  return { ok: true, value: `/${trimmed}` };
}

/**
 * Validates a user-chosen secret panel path (x-ui style custom name).
 * Same rules as normalizeBasePath, but empty is rejected when `required`
 * (domain HTTPS is active, so the panel must never sit on the bare domain).
 */
export function validateSecretPath(
  value: unknown,
  options: { required?: boolean } = {},
): ValidationResult<string> {
  const check = normalizeBasePath(value);
  if (!check.ok) return check;
  if (options.required && !check.value) {
    return fail(
      'A secret path is required while domain HTTPS is active (the panel must not open on the bare domain)',
      'panelBasePath',
    );
  }
  return check;
}

/** Random secret path like '/tip-x7k2p9q4m1za' (12 base36 chars, ~62 bits). */
export function generateSecretPath(): string {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789';
  const bytes = crypto.randomBytes(12);
  let suffix = '';
  for (const b of bytes) suffix += alphabet[b % alphabet.length];
  return `/tip-${suffix}`;
}

/**
 * Picks the internal backend port used while domain HTTPS is active.
 * Deterministic offsets from the public panel port, never 80/443, never a
 * config port, never the public port itself.
 */
export function pickBackendPort(panelPort: number, usedPorts: number[] = []): number {
  const used = new Set<number>([80, 443, panelPort, ...usedPorts]);
  for (const offset of [10000, -10000, 20000, -20000, 30000, 12345, -12345]) {
    const candidate = panelPort + offset;
    if (candidate >= 1024 && candidate <= 65535 && !used.has(candidate)) return candidate;
  }
  for (let candidate = 20000; candidate <= 65535; candidate++) {
    if (!used.has(candidate)) return candidate;
  }
  return 20000;
}

/**
 * x-ui style panel address after domain HTTPS:
 * https://domain:PORT/secret-path (port omitted only when it is 443).
 */
export function buildPanelHttpsUrl(
  domain: string,
  httpsPort: number | null | undefined,
  basePath: string | null | undefined,
): string {
  const portPart = httpsPort && httpsPort !== 443 ? `:${httpsPort}` : '';
  const path = basePath ? (basePath.startsWith('/') ? basePath : `/${basePath}`) : '';
  return `https://${domain}${portPart}${path}`;
}

/**
 * Same-origin redirect target after a secret-path change (1.0.6). The UI
 * must navigate on the origin the admin is already using — building an
 * absolute URL from the stored public host/IP sent admins to a different
 * host (or 127.0.0.1) and lost the session, so the panel looked dead.
 */
export function basePathRedirectPath(basePath: string | null | undefined): string {
  const clean = String(basePath || '').trim().replace(/^\/+|\/+$/g, '');
  return clean ? `/${clean}` : '/';
}

/** Masks a secret path for diagnostics: '/nino' -> '/n***'. */
export function maskSecretPath(basePath: string | null | undefined): string {
  const clean = String(basePath || '').trim().replace(/^\/+|\/+$/g, '');
  if (!clean) return '(none)';
  return `/${clean[0]}***`;
}

/** Masks the secret-path segment of a panel URL for diagnostics. */
export function maskPanelUrl(url: string, basePath: string | null | undefined): string {
  const clean = String(basePath || '').trim().replace(/^\/+|\/+$/g, '');
  if (!clean) return url;
  return url.replace(new RegExp(`/${clean}(?=$|[/?#])`), maskSecretPath(clean));
}

/** Sliding-window rate limit check (pure; caller stores the hits). */
export function rateLimitExceeded(
  hits: number[],
  now: number,
  max: number,
  windowMs: number,
): { limited: boolean; retryAfterSec: number; kept: number[] } {
  const kept = hits.filter((t) => now - t < windowMs);
  if (kept.length >= max) {
    return {
      limited: true,
      retryAfterSec: Math.max(1, Math.ceil((kept[0] + windowMs - now) / 1000)),
      kept,
    };
  }
  return { limited: false, retryAfterSec: 0, kept };
}

export interface ProxySiteOptions {
  cert?: string;
  key?: string;
  /** Public TLS port for the panel; omit for the legacy single-block site. */
  httpsPort?: number | null;
}

/**
 * Managed Caddy site. With httpsPort set (1.0.5+, x-ui style):
 *  - https://domain (443) serves ONLY the public subscription surface
 *    (/sub/*, /api/sub/*, /api/system-info); everything else is 404, so
 *    the panel never opens on the bare domain.
 *  - https://domain:httpsPort serves the full panel (the secret base path
 *    is enforced by the panel itself) and proxies to the internal
 *    backend port on 127.0.0.1.
 * httpsPort 443 collapses to one full block (panel at https://domain/path).
 */
export function buildCaddyfile(domain: string, backendPort: number, options: ProxySiteOptions = {}): string {
  const tls = options.cert && options.key ? `\n\ttls ${options.cert} ${options.key}` : '';
  const proxy = [
    `\treverse_proxy 127.0.0.1:${backendPort} {`,
    '\t\theader_up X-Forwarded-Proto {scheme}',
    '\t}',
  ];
  const header = [
    '# Managed by TipsTopNetwork TipUI (tip-ui). Do not edit by hand;',
    '# use the panel Settings > Domain & HTTPS or the tip-ui menu instead.',
  ];
  const httpsPort = options.httpsPort || null;
  if (!httpsPort || httpsPort === 443) {
    return [...header, `${domain} {${tls}`, '\tencode gzip', ...proxy, '}', ''].join('\n');
  }
  return [
    ...header,
    `${domain} {${tls}`,
    '\tencode gzip',
    '\t@sub path /sub/* /api/sub/* /api/system-info',
    '\thandle @sub {',
    ...proxy.map((line) => `\t${line}`),
    '\t}',
    '\thandle {',
    '\t\trespond "Not found" 404',
    '\t}',
    '}',
    '',
    `${domain}:${httpsPort} {${tls}`,
    '\tencode gzip',
    ...proxy,
    '}',
    '',
  ].join('\n');
}

/**
 * Nginx fallback site (used only when Caddy cannot be installed).
 * Without cert paths it is the plain HTTP site certbot --nginx upgrades;
 * with cert paths + httpsPort it mirrors the Caddy layout: 443 serves the
 * subscription surface only, httpsPort serves the full panel.
 */
export function buildNginxSite(domain: string, backendPort: number, options: ProxySiteOptions = {}): string {
  const proxyLines = [
    `\t\tproxy_pass http://127.0.0.1:${backendPort};`,
    '\t\tproxy_set_header Host $host;',
    '\t\tproxy_set_header X-Real-IP $remote_addr;',
    '\t\tproxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;',
    '\t\tproxy_set_header X-Forwarded-Proto $scheme;',
  ];
  const header = ['# Managed by TipsTopNetwork TipUI (tip-ui).'];
  if (!options.cert || !options.key) {
    return [
      ...header,
      'server {',
      '\tlisten 80;',
      `\tserver_name ${domain};`,
      '\tlocation / {',
      ...proxyLines,
      '\t}',
      '}',
      '',
    ].join('\n');
  }
  const sslLines = [
    `\tssl_certificate ${options.cert};`,
    `\tssl_certificate_key ${options.key};`,
  ];
  const httpsPort = options.httpsPort || 443;
  const blocks: string[] = [
    ...header,
    'server {',
    '\tlisten 80;',
    `\tserver_name ${domain};`,
    '\treturn 301 https://$host$request_uri;',
    '}',
    'server {',
    '\tlisten 443 ssl;',
    `\tserver_name ${domain};`,
    ...sslLines,
  ];
  if (httpsPort === 443) {
    blocks.push('\tlocation / {', ...proxyLines, '\t}', '}', '');
    return blocks.join('\n');
  }
  blocks.push(
    '\tlocation /sub/ {',
    ...proxyLines,
    '\t}',
    '\tlocation /api/sub/ {',
    ...proxyLines,
    '\t}',
    '\tlocation = /api/system-info {',
    ...proxyLines,
    '\t}',
    '\tlocation / {',
    '\t\treturn 404;',
    '\t}',
    '}',
    'server {',
    `\tlisten ${httpsPort} ssl;`,
    `\tserver_name ${domain};`,
    ...sslLines,
    '\tlocation / {',
    ...proxyLines,
    '\t}',
    '}',
    '',
  );
  return blocks.join('\n');
}

/** Parses `openssl x509 -noout -enddate` output into an ISO string. */
export function parseCertEndDate(opensslOutput: string): string | null {
  const m = String(opensslOutput || '').match(/notAfter=(.+)/);
  if (!m) return null;
  const d = new Date(m[1].trim());
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

/**
 * True when a peer certificate's subjectAltName (Node tls format, e.g.
 * "DNS:api.example.com, DNS:*.example.com" or "IP Address:1.2.3.4")
 * covers the domain/IP. Used by the loopback HTTPS self-check, which
 * connects to 127.0.0.1 with SNI and therefore cannot rely on the
 * default hostname verification against the dialed address.
 */
export function certCoversDomain(subjectAltName: string | null | undefined, domain: string): boolean {
  const target = String(domain || '').trim().toLowerCase().replace(/\.$/, '');
  if (!target || !subjectAltName) return false;
  for (const part of String(subjectAltName).split(',')) {
    const entry = part.trim();
    const m = entry.match(/^(?:DNS|IP Address):(.+)$/i);
    if (!m) continue;
    const name = m[1].trim().toLowerCase().replace(/\.$/, '');
    if (name === target) return true;
    if (name.startsWith('*.')) {
      const suffix = name.slice(1); // ".example.com"
      if (target.endsWith(suffix) && target.slice(0, -suffix.length).indexOf('.') === -1 && target.length > suffix.length) return true;
    }
  }
  return false;
}

export interface SslLiveCheck {
  reachable: boolean;
  certValid: boolean;
  expiresAt: string | null;
  error: string | null;
  issuer?: string | null;
  issuedAt?: string | null;
  certDomains?: string[];
}


/** Human probe error naming the certificate actually presented, so a
 *  diagnostic shows WHICH SAN/expiry loopback saw instead of a bare
 *  "not valid yet" (1.2.9). */
export function formatSslProbeError(
  port: number,
  domain: string,
  certDomains: string[],
  expiresAt: string | null,
): string {
  const san = certDomains.length ? certDomains.join(', ') : '(none presented)';
  return (
    `Certificate on port ${port} is not valid for ${domain} yet ` +
    `(presented SAN: ${san}; expires: ${expiresAt || 'unknown'}); ` +
    'issuance may still be running.'
  );
}

/**
 * Decides the persisted SSL status after a live check (1.0.8 root fix).
 * Before, /ssl/status only flipped pending -> active when the expiry
 * string changed, so a recovered state whose certificate was already
 * valid (or whose expiry probe returned null over the public hairpin
 * route) stayed "pending" forever and the share UI fell back to the
 * panel origin, breaking the TipPro import fetch. Now: reachable +
 * valid cert = active, always; unreachable keeps the state but records
 * the real reason instead of a stale "recovered" note.
 */
export function sslStateAfterLiveCheck(current: SslState, live: SslLiveCheck): SslState {
  if (!current.domain) return current;
  // 1.2.9: a reachable certificate whose SAN covers the domain and
  // which is not expired IS the active certificate, even when the
  // probe's stricter validity flag was false (e.g. valid_from/clock
  // skew during a Caddy reload right after an update). Before, that
  // transient probe stuck a "Certificate on port 443 is not valid"
  // lastError onto an otherwise active SSL state and it stayed in
  // every diagnostic until Settings happened to be reopened.
  const sanCovers = (live.certDomains || []).some(
    (d) => certCoversDomain(`DNS:${d}`, current.domain),
  );
  const notExpired = Boolean(
    live.expiresAt && new Date(live.expiresAt).getTime() > Date.now(),
  );
  if (live.reachable && (live.certValid || (sanCovers && notExpired))) {
    return {
      ...current,
      status: 'active',
      expiresAt: live.expiresAt || current.expiresAt,
      issuer: live.issuer || current.issuer || null,
      issuedAt: live.issuedAt || current.issuedAt || null,
      certDomains: live.certDomains?.length ? live.certDomains : current.certDomains || [],
      lastError: null,
    };
  }
  const reason =
    live.error ||
    (live.reachable
      ? 'HTTPS answers but the certificate is not valid for this domain yet (issuance may still be running).'
      : 'HTTPS did not answer on this server yet.');
  return {
    ...current,
    status: current.status === 'active' ? 'active' : 'pending',
    expiresAt: live.expiresAt || current.expiresAt,
    lastError: reason.slice(0, 500),
  };
}

/** ACME issuance methods the panel/menu offer, with their requirements. */
export const ACME_METHODS = [
  { id: 'caddy', challenge: 'HTTP-01 + TLS-ALPN-01 (automatic)', needs: 'ports 80+443 open, DNS A -> server' },
  { id: 'cloudflare', challenge: 'DNS-01 via Cloudflare API', needs: 'Cloudflare zone + API token, no inbound port needed for issuance' },
  { id: 'certbot', challenge: 'HTTP-01 via certbot+nginx', needs: 'port 80 open, DNS A -> server' },
  { id: 'acme-ip', challenge: 'HTTP-01 short-lived IP certificate (acme.sh, tip-ui only)', needs: 'port 80 free/open, renews every few days' },
] as const;

export function sslDaysLeft(expiresAt: string | null | undefined, now: Date = new Date()): number | null {
  if (!expiresAt) return null;
  const t = new Date(expiresAt).getTime();
  if (Number.isNaN(t)) return null;
  return Math.floor((t - now.getTime()) / 86400000);
}

/* ------------------------------------------------------------------ */
/* Live SSL issuance steps (1.0.9, x-ui style). Every step is driven  */
/* by a real event in runSslSetup / tip-ui — never fabricated: DNS    */
/* lookup, proxy site write, the ACME request itself (Caddy reload /  */
/* certbot exec), waiting for the certificate to answer, installing   */
/* it on panel+subscription, and the final SAN/expiry verification.   */
/* ------------------------------------------------------------------ */

export const SSL_JOB_STEP_IDS = ['dns', 'proxy', 'acme', 'wait', 'install', 'verify'] as const;
export type SslJobStepId = (typeof SSL_JOB_STEP_IDS)[number];
export type SslJobStepStatus = 'queued' | 'running' | 'done' | 'error' | 'skipped';

export interface SslJobStep {
  id: SslJobStepId;
  status: SslJobStepStatus;
  startedAt: string | null;
  finishedAt: string | null;
  detail: string | null;
}

export interface SslJob {
  domain: string;
  provider: SslProvider;
  status: 'running' | 'done' | 'error';
  startedAt: string;
  finishedAt: string | null;
  steps: SslJobStep[];
  log: string[];
}

export function createSslJob(domain: string, provider: SslProvider, now: Date = new Date()): SslJob {
  return {
    domain,
    provider,
    status: 'running',
    startedAt: now.toISOString(),
    finishedAt: null,
    steps: SSL_JOB_STEP_IDS.map((id) => ({ id, status: 'queued' as const, startedAt: null, finishedAt: null, detail: null })),
    log: [],
  };
}

/** Advances one real step; running stamps the start, done/error the end. */
export function sslJobStep(
  job: SslJob,
  id: SslJobStepId,
  status: SslJobStepStatus,
  detail?: string | null,
  now: Date = new Date(),
): SslJob {
  const step = job.steps.find((x) => x.id === id);
  if (!step) return job;
  step.status = status;
  if (status === 'running' && !step.startedAt) step.startedAt = now.toISOString();
  if (status === 'done' || status === 'error' || status === 'skipped') {
    if (!step.startedAt) step.startedAt = now.toISOString();
    step.finishedAt = now.toISOString();
  }
  if (detail !== undefined) step.detail = detail ? detail.slice(0, 300) : null;
  return job;
}

/** Appends one already-redacted log line with a real elapsed timer. */
export function sslJobLog(job: SslJob, line: string, now: Date = new Date()): SslJob {
  const elapsed = Math.max(0, Math.floor((now.getTime() - Date.parse(job.startedAt)) / 1000));
  const mm = String(Math.floor(elapsed / 60)).padStart(2, '0');
  const ss = String(elapsed % 60).padStart(2, '0');
  job.log.push(`[${mm}:${ss}] ${String(line).slice(0, 400)}`);
  if (job.log.length > 200) job.log = job.log.slice(-200);
  return job;
}

export function sslJobFinish(job: SslJob, ok: boolean, now: Date = new Date()): SslJob {
  job.status = ok ? 'done' : 'error';
  job.finishedAt = now.toISOString();
  if (!ok) {
    const running = job.steps.find((x) => x.status === 'running');
    if (running) sslJobStep(job, running.id, 'error', running.detail, now);
    for (const step of job.steps) if (step.status === 'queued') sslJobStep(job, step.id, 'skipped', null, now);
  }
  return job;
}

/** Parses `openssl x509 -noout -issuer -dates -ext subjectAltName` text. */
export function parseOpensslCertInfo(output: string): {
  issuer: string | null;
  issuedAt: string | null;
  expiresAt: string | null;
  certDomains: string[];
} {
  const text = String(output || '');
  const issuerMatch = text.match(/^issuer=(.+)$/m);
  let issuer: string | null = null;
  if (issuerMatch) {
    const raw = issuerMatch[1].trim();
    const o = raw.match(/(?:^|,\s*)O\s*=\s*([^,]+)/);
    const cn = raw.match(/(?:^|,\s*)CN\s*=\s*([^,]+)/);
    issuer = (o?.[1] || cn?.[1] || raw).trim().slice(0, 120) || null;
  }
  const parseDate = (label: string): string | null => {
    const m = text.match(new RegExp(`^${label}=(.+)$`, 'm'));
    if (!m) return null;
    const d = new Date(m[1].trim());
    return Number.isNaN(d.getTime()) ? null : d.toISOString();
  };
  const certDomains: string[] = [];
  for (const m of text.matchAll(/DNS:([a-z0-9.*-]+)/gi)) {
    const d = m[1].toLowerCase();
    if (!certDomains.includes(d)) certDomains.push(d);
  }
  return { issuer, issuedAt: parseDate('notBefore'), expiresAt: parseDate('notAfter'), certDomains };
}

/** Compares dotted versions: -1 a<b, 0 equal, 1 a>b. Non-numeric parts = 0. */
export function compareVersions(a: string, b: string): number {
  const pa = String(a || '').replace(/^v/, '').split('.').map((x) => parseInt(x, 10) || 0);
  const pb = String(b || '').replace(/^v/, '').split('.').map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] || 0) - (pb[i] || 0);
    if (d !== 0) return d > 0 ? 1 : -1;
  }
  return 0;
}

/* ------------------------------------------------------------------ */
/* Panel self-update (1.0.7 fix): the check payload the UI reads, the   */
/* persisted update state, and the detached updater script.            */
/*                                                                     */
/* Root causes fixed here: (1) /update/check returned panelRepo/       */
/* anytlsGo while the UI read panelLatest/coreLatest/error, so the     */
/* latest version and errors never showed; (2) the updater was a       */
/* plain detached child of the panel service, so when the installer    */
/* restarted anytls-panel, systemd killed the whole cgroup — updater   */
/* included — mid-install. The script below is launched via             */
/* systemd-run (its own transient unit) or setsid, and records its     */
/* result in a state file outside the install dir so the panel can     */
/* report progress/result after it comes back.                         */
/* ------------------------------------------------------------------ */

export interface UpdateCheckSummary {
  panelVersion: string;
  panelLatest: string | null;
  updateAvailable: boolean | null;
  coreCurrent: string;
  coreLatest: string | null;
  error: string | null;
}

export function summarizeUpdateCheck(input: {
  panelVersion: string;
  panelLatest?: string | null;
  coreCurrent?: string | null;
  coreLatest?: string | null;
  panelError?: string | null;
  coreError?: string | null;
}): UpdateCheckSummary {
  const panelLatest =
    typeof input.panelLatest === 'string' && input.panelLatest.trim() ? input.panelLatest.trim() : null;
  return {
    panelVersion: input.panelVersion,
    panelLatest,
    updateAvailable: panelLatest ? compareVersions(panelLatest, input.panelVersion) > 0 : null,
    coreCurrent: input.coreCurrent || 'unknown',
    coreLatest:
      typeof input.coreLatest === 'string' && input.coreLatest.trim() ? input.coreLatest.trim() : null,
    // Panel-repo errors matter to the admin; a core-release hiccup alone
    // must not hide a working panel update check.
    error: input.panelError || null,
  };
}

/**
 * Latest-version resolution that cannot be fooled by a stale CDN copy
 * (1.2.4): raw.githubusercontent.com serves main/package.json with
 * `Cache-Control: max-age=300`, so right after a push the menu/panel
 * could read the previous version and claim "up to date". The fix is
 * to ask the GitHub API for the current main commit (cache-busted,
 * no-cache) and read package.json at that immutable commit SHA; the
 * cache-busted raw-main read stays only as a fallback, and when both
 * answers exist the HIGHER version wins so a stale copy never hides
 * a newer release.
 */
export function pickLatestPanelVersion(
  candidates: Array<string | null | undefined>,
): string | null {
  let best: string | null = null;
  for (const candidate of candidates) {
    if (typeof candidate !== 'string') continue;
    const version = candidate.trim().replace(/^v/, '');
    if (!/^\d+\.\d+\.\d+$/.test(version)) continue;
    if (!best || compareVersions(version, best) > 0) best = version;
  }
  return best;
}

export function panelVersionCheckUrls(fork: string, sha: string | null, nowMs: number): {
  commitApi: string;
  packageAtCommit: string | null;
  packageAtMain: string;
} {
  const bust = `?_=${nowMs}`;
  return {
    commitApi: `https://api.github.com/repos/${fork}/commits/main${bust}`,
    packageAtCommit:
      sha && /^[0-9a-f]{40}$/i.test(sha)
        ? `https://raw.githubusercontent.com/${fork}/${sha}/package.json`
        : null,
    packageAtMain: `https://raw.githubusercontent.com/${fork}/main/package.json${bust}`,
  };
}

export type PanelUpdateStatus = 'idle' | 'running' | 'success' | 'failed';

export interface PanelUpdateState {
  status: PanelUpdateStatus;
  fromVersion: string | null;
  toVersion: string | null;
  startedAt: string | null;
  finishedAt: string | null;
  error: string | null;
  backupPath: string | null;
}

export const IDLE_UPDATE_STATE: PanelUpdateState = {
  status: 'idle',
  fromVersion: null,
  toVersion: null,
  startedAt: null,
  finishedAt: null,
  error: null,
  backupPath: null,
};

export function parseUpdateState(raw: unknown): PanelUpdateState {
  if (!isPlainObject(raw)) return { ...IDLE_UPDATE_STATE };
  const r = raw as Record<string, unknown>;
  const status = ['idle', 'running', 'success', 'failed'].includes(r.status as string)
    ? (r.status as PanelUpdateStatus)
    : 'idle';
  const str = (v: unknown) => (typeof v === 'string' && v ? v.slice(0, 300) : null);
  return {
    status,
    fromVersion: str(r.fromVersion),
    toVersion: str(r.toVersion),
    startedAt: str(r.startedAt),
    finishedAt: str(r.finishedAt),
    error: str(r.error),
    backupPath: str(r.backupPath),
  };
}

/** A running update older than this is treated as dead, not blocking. */
export const UPDATE_STALE_MS = 30 * 60 * 1000;

export function isUpdateRunning(state: PanelUpdateState, now: Date = new Date()): boolean {
  if (state.status !== 'running') return false;
  const started = state.startedAt ? new Date(state.startedAt).getTime() : NaN;
  if (Number.isNaN(started)) return false;
  return now.getTime() - started < UPDATE_STALE_MS;
}

function shellQuote(value: string): string {
  return `'${String(value).replace(/'/g, `'\\''`)}'`;
}

/**
 * Bash updater: fresh clone + non-interactive installer (data, configs,
 * secret path and SSL are preserved by install.sh), with the result
 * written to the state file on both success and failure. On failure the
 * current panel is left running as-is; nothing here kills it.
 */
export function buildPanelUpdateScript(opts: {
  backupRoot: string;
  stateFile: string;
  dataDir: string;
  fork: string;
  installDir: string;
  fromVersion: string;
}): string {
  const q = shellQuote;
  return [
    '#!/usr/bin/env bash',
    'set -u',
    `BACKUP_ROOT=${q(opts.backupRoot)}`,
    `STATE_FILE=${q(opts.stateFile)}`,
    `DATA_DIR=${q(opts.dataDir)}`,
    `INSTALL_DIR=${q(opts.installDir)}`,
    `FROM_VERSION=${q(opts.fromVersion)}`,
    'write_state() {',
    '  local status="$1" to_version="$2" error="$3"',
    '  mkdir -p "$(dirname "$STATE_FILE")"',
    '  TIP_U_STATUS="$status" TIP_U_FROM="$FROM_VERSION" TIP_U_TO="$to_version" \\',
    '  TIP_U_ERROR="$error" TIP_U_BACKUP="$BACKUP_ROOT" TIP_U_FILE="$STATE_FILE" \\',
    "  node -e 'const fs=require(\"fs\");const prev=(()=>{try{return JSON.parse(fs.readFileSync(process.env.TIP_U_FILE,\"utf8\"))}catch{return{}}})();const s={status:process.env.TIP_U_STATUS,fromVersion:process.env.TIP_U_FROM||null,toVersion:process.env.TIP_U_TO||null,startedAt:prev.startedAt||null,finishedAt:new Date().toISOString(),error:process.env.TIP_U_ERROR||null,backupPath:process.env.TIP_U_BACKUP||null};fs.writeFileSync(process.env.TIP_U_FILE,JSON.stringify(s),{mode:0o600})' || true",
    '}',
    'fail() { write_state failed "" "$1"; echo "[update] FAILED: $1"; exit 1; }',
    'mkdir -p "$BACKUP_ROOT" || fail "could not create backup directory"',
    'cp -a "$DATA_DIR" "$BACKUP_ROOT/data" 2>/dev/null || true',
    'rm -rf /tmp/anytls-update',
    `git clone --depth 1 ${q(`https://github.com/${opts.fork}.git`)} /tmp/anytls-update || fail "git clone of the panel fork failed; current panel untouched"`,
    'TIP_NONINTERACTIVE=1 bash /tmp/anytls-update/install.sh || fail "installer failed; see update.log — current panel data is backed up"',
    'NEW_VERSION="$(node -e \'try{console.log(require(process.argv[1]).version||"")}catch{console.log("")}\' "$INSTALL_DIR/package.json" 2>/dev/null)"',
    '[ -n "$NEW_VERSION" ] || fail "installer finished but installed version could not be read"',
    'write_state success "$NEW_VERSION" ""',
    'echo "[update] OK: $FROM_VERSION -> $NEW_VERSION"',
    '',
  ].join('\n');
}

/** Sanitizes a persisted ssl object from disk/backup (never throws). */
export function normalizeSslState(raw: unknown): SslState {
  if (!isPlainObject(raw)) return { ...EMPTY_SSL };
  const rawDomain = typeof (raw as any).domain === 'string' ? (raw as any).domain.trim().toLowerCase() : '';
  const domainCheck =
    (raw as any).provider === 'acme-ip' && (isValidIpv4(rawDomain) || isValidIpv6(rawDomain))
      ? { ok: true, value: rawDomain }
      : validateSslDomain((raw as any).domain);
  const provider = ['caddy', 'cloudflare', 'certbot', 'acme-ip'].includes((raw as any).provider)
    ? (raw as any).provider
    : 'caddy';
  const status = ['none', 'pending', 'active', 'error'].includes((raw as any).status)
    ? (raw as any).status
    : 'none';
  const httpsPortRaw = (raw as any).httpsPort;
  const httpsPort =
    typeof httpsPortRaw === 'number' && Number.isInteger(httpsPortRaw) && httpsPortRaw >= 1 && httpsPortRaw <= 65535
      ? httpsPortRaw
      : null;
  return {
    domain: domainCheck.ok ? domainCheck.value : '',
    provider,
    status: domainCheck.ok ? status : 'none',
    httpsPort,
    expiresAt: typeof (raw as any).expiresAt === 'string' ? (raw as any).expiresAt : null,
    issuer: typeof (raw as any).issuer === 'string' ? (raw as any).issuer.slice(0, 120) : null,
    issuedAt: typeof (raw as any).issuedAt === 'string' ? (raw as any).issuedAt : null,
    certDomains: Array.isArray((raw as any).certDomains)
      ? (raw as any).certDomains.filter((d: unknown) => typeof d === 'string').slice(0, 20)
      : [],
    lastError: typeof (raw as any).lastError === 'string' ? (raw as any).lastError.slice(0, 500) : null,
    updatedAt: typeof (raw as any).updatedAt === 'string' ? (raw as any).updatedAt : '',
  };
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
// Extra hosts + external subscriptions (1.2.4)
// ---------------------------------------------------------------------------

export const EXTRA_HOSTS_MAX = 8;
export const EXTERNAL_SUBS_MAX = 8;

/** Extra addresses for one config: hostnames or IP literals, deduped. */
export function validateExtraHosts(input: unknown): ValidationResult<string[]> {
  if (input === undefined || input === null) return { ok: true, value: [] };
  if (!Array.isArray(input) || input.length > EXTRA_HOSTS_MAX) {
    return fail(`extraHosts must be an array of at most ${EXTRA_HOSTS_MAX} hostnames or IPs`, 'extraHosts');
  }
  const out: string[] = [];
  for (const item of input) {
    if (typeof item !== 'string') return fail('extraHosts entries must be strings', 'extraHosts');
    const host = item.trim().toLowerCase().replace(/^\[|\]$/g, '');
    if (!host) continue;
    if (!isValidHost(host)) return fail(`extraHosts entry is not a valid hostname or IP: ${item}`, 'extraHosts');
    if (!out.includes(host)) out.push(host);
  }
  return { ok: true, value: out };
}

/**
 * External subscription URL gate (SSRF first line; the fetcher also
 * resolves DNS, requires every address to be public and pins the
 * connection to a validated address, re-checking every redirect).
 * Only http/https, no embedded credentials, no local/internal names,
 * and IP literals must already be public.
 */
export function validateExternalSubUrl(input: unknown): ValidationResult<string> {
  if (typeof input !== 'string' || !input.trim()) return fail('external subscription url is required', 'externalSubs');
  const raw = input.trim();
  if (raw.length > 2048) return fail('external subscription url is too long', 'externalSubs');
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return fail('external subscription url is not a valid URL', 'externalSubs');
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    return fail('external subscription url must start with https:// or http://', 'externalSubs');
  }
  if (url.username || url.password) {
    return fail('external subscription url must not contain credentials', 'externalSubs');
  }
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!host || host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal') || host.endsWith('.lan') || host.endsWith('.home.arpa')) {
    return fail('external subscription url must not point to a local/internal host', 'externalSubs');
  }
  if (isValidIpv4(host) || isValidIpv6(host)) {
    if (isPrivateOrReservedIp(host)) {
      return fail('external subscription url must not point to a private/reserved IP', 'externalSubs');
    }
  } else if (!isValidHostname(host)) {
    return fail('external subscription url host is not a valid hostname or IP', 'externalSubs');
  }
  return { ok: true, value: url.toString() };
}

/** Normalized external-sub inputs (cache fields are server-managed). */
export function validateExternalSubs(
  input: unknown,
): ValidationResult<Array<{ id?: string; name: string; url: string; enabled: boolean }>> {
  if (input === undefined || input === null) return { ok: true, value: [] };
  if (!Array.isArray(input) || input.length > EXTERNAL_SUBS_MAX) {
    return fail(`externalSubs must be an array of at most ${EXTERNAL_SUBS_MAX} subscriptions`, 'externalSubs');
  }
  const out: Array<{ id?: string; name: string; url: string; enabled: boolean }> = [];
  const seen = new Set<string>();
  for (const item of input) {
    if (!isPlainObject(item)) return fail('externalSubs entries must be objects', 'externalSubs');
    const checked = validateExternalSubUrl(item.url);
    if (!checked.ok) return fail(checked.error || 'invalid external subscription url', 'externalSubs');
    if (seen.has(checked.value)) continue;
    seen.add(checked.value);
    const name = typeof item.name === 'string' ? item.name.trim().slice(0, 48) : '';
    if (/[\u0000-\u001f\u007f]/.test(name)) return fail('external subscription name must not contain control characters', 'externalSubs');
    out.push({
      id: typeof item.id === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(item.id) ? item.id : undefined,
      name: name || new URL(checked.value).hostname,
      url: checked.value,
      enabled: item.enabled !== false,
    });
  }
  return { ok: true, value: out };
}

// ---------------------------------------------------------------------------
// Config input validation
// ---------------------------------------------------------------------------

export interface NormalizedConfigInput {
  remark: string;
  protocol: ConfigProtocol;
  port: number;
  /** undefined means "generate one" (create) or "keep current" (update). */
  password?: string;
  sni: string;
  sniList: string[];
  trafficLimitGB: number;
  expireDays: number;
  notes: string;
  tags: string[];
  insecure: boolean;
  /** Hysteria2 Salamander obfs (default on for new Hysteria2 configs). */
  obfsEnabled: boolean;
  obfsPassword?: string;
  /** Hysteria2 port hopping over UDP port..portRangeEnd. */
  portHopping: boolean;
  portRangeEnd?: number;
  hopIntervalSec: number;
  /** TLS center (1.2.0) certificate source; Hysteria2/Trojan/TUIC only. */
  tlsSource: TlsSource;
  /** TUIC (1.2.1) client UUID; undefined = generate/keep. */
  tuicUuid?: string;
  /** TUIC congestion control (default bbr). */
  tuicCongestion: TuicCongestion;
  userGroup: string;
  expireOnFirstUse: boolean;
  trafficResetDays: number;
  /** Extra addresses emitted beside the main host (1.2.4). */
  extraHosts: string[];
  /** External subscriptions merged into this config's outputs (1.2.4). */
  externalSubs: Array<{ id?: string; name: string; url: string; enabled: boolean }>;
  /** AmneziaWG requested tunnel address /32; undefined = auto. */
  /** AmneziaWG (1.2.12) requested tunnel address /32; undefined = auto. */
  awgAddress?: string;
  /** Per-inbound egress outbound id (1.2.13); undefined = global default. */
  outboundId?: string;
  /** Device limit (1.2.14); 0 = unlimited, warning-only. */
  deviceLimit: number;
  /** 1.2.36 transport + fallbacks + dokodemo + auto-renew. */
  transport: TransportType;
  transportPath?: string;
  transportHost?: string;
  mkcpHeaderType?: string;
  mkcpSeed?: string;
  xhttpMode?: string;
  fallbacks: InboundFallback[];
  dokodemoAddress?: string;
  dokodemoPort?: number;
  dokodemoNetwork?: string;
  autoRenewDays: number;
  autoRenewResetTraffic: boolean;
  hwidLimit: number;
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

  // protocol (1.1.0): missing = anytls for legacy clients/data.
  let protocol: ConfigProtocol = 'anytls';
  if (input.protocol !== undefined && input.protocol !== null && input.protocol !== '') {
    if (!['anytls', 'hysteria2', 'ssh', 'vless', 'vless-ws', 'vless-grpc', 'vmess', 'trojan', 'ss2022', 'tuic', 'shadowtls', 'amneziawg', 'mtproto', 'http', 'socks', 'dokodemo', 'tun'].includes(input.protocol as string)) {
      return fail("protocol must be a known TipUI protocol", 'protocol');
    }
    protocol = input.protocol as ConfigProtocol;
  }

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

  if (protocol === 'ss2022' && password !== undefined && !isValidSs2022Key(password)) {
    return fail('Shadowsocks 2022 password must be a base64 key (leave empty to generate one)', 'password');
  }
  if (isUuidProtocol(protocol) && password !== undefined && !isValidUuid(password)) {
    return fail('VLESS/VMess password must be a UUID (leave empty to generate one)', 'password');
  }
  if (protocol === 'mtproto' && password !== undefined && !isValidMtprotoSecret(password)) {
    return fail('MTProto secret must be 32 hex characters (leave empty to generate one)', 'password');
  }
  // TUIC (1.2.1): separate UUID + password; congestion selectable, bbr default.
  let tuicUuid: string | undefined;
  if (protocol === 'tuic' && input.tuicUuid !== undefined && input.tuicUuid !== null && input.tuicUuid !== '') {
    if (!isValidUuid(input.tuicUuid)) return fail('tuicUuid must be a UUID (leave empty to generate one)', 'tuicUuid');
    tuicUuid = input.tuicUuid;
  }
  let tuicCongestion: TuicCongestion = 'bbr';
  if (input.tuicCongestion !== undefined && input.tuicCongestion !== null && input.tuicCongestion !== '') {
    if (!TUIC_CONGESTIONS.includes(input.tuicCongestion as TuicCongestion)) {
      return fail("tuicCongestion must be 'bbr', 'cubic' or 'new_reno'", 'tuicCongestion');
    }
    tuicCongestion = input.tuicCongestion as TuicCongestion;
  }

  // sni — required since 1.0.2. AnyTLS serves a self-signed certificate;
  // without a clean camouflage SNI the client TLS handshake is rejected
  // (TipPro never connects). Stored legacy configs are migrated to
  // DEFAULT_SNI on load instead of being rejected (allowEmptySni).
  // TLS center (1.2.0): certificate source for Hysteria2/Trojan.
  // Missing = 'auto', the exact pre-1.2.0 behaviour.
  let tlsSource: TlsSource = 'auto';
  if (input.tlsSource !== undefined && input.tlsSource !== null && input.tlsSource !== '') {
    if (!['auto', 'panel', 'self-signed'].includes(input.tlsSource as string)) {
      return fail("tlsSource must be 'auto', 'panel' or 'self-signed'", 'tlsSource');
    }
    tlsSource = input.tlsSource as TlsSource;
  }

  let sni = '';
  if (protocol === 'hysteria2' || protocol === 'trojan' || protocol === 'tuic') {
    // With an explicit self-signed source the user may pick the
    // certificate name from the TLS center; panel/auto keep the
    // historical rule (panel domain wins, supplied SNI ignored).
    if (tlsSource === 'self-signed' && input.sni !== undefined && input.sni !== null && input.sni !== '') {
      if (typeof input.sni !== 'string' || !isValidHostname(input.sni.trim().toLowerCase())) {
        return fail('sni must be a valid hostname', 'sni');
      }
      sni = input.sni.trim().toLowerCase();
    }
  } else if (protocol === 'ssh' || protocol === 'vless-ws' || protocol === 'vless-grpc' || protocol === 'vmess' || protocol === 'ss2022' || protocol === 'amneziawg' || protocol === 'mtproto' || protocol === 'http' || protocol === 'socks' || protocol === 'dokodemo' || protocol === 'tun') {
    // SSH/WS/gRPC/VMess/SS2022/AmneziaWG/MTProto/HTTP/SOCKS/Dokodemo/TUN: no SNI.
    sni = '';
  } else if (input.sni !== undefined && input.sni !== null) {
    if (typeof input.sni !== 'string') return fail('sni must be a string', 'sni');
    sni = input.sni.trim().toLowerCase();
  }
  if (sni === '') {
    if (protocol === 'hysteria2' || protocol === 'ssh' || protocol === 'vless-ws' || protocol === 'vless-grpc' || protocol === 'vmess' || protocol === 'trojan' || protocol === 'ss2022' || protocol === 'tuic' || protocol === 'amneziawg' || protocol === 'mtproto' || protocol === 'http' || protocol === 'socks' || protocol === 'dokodemo' || protocol === 'tun') {
      // Hysteria2 TLS server_name must match its real/self-signed cert;
      // the AnyTLS camouflage SNI scan does not apply. Empty = host/domain.
    } else if (protocol === 'vless' || protocol === 'shadowtls') {
      sni = DEFAULT_REALITY_SNI;
    } else if (!opts.allowEmptySni) {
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

  let userGroup = '';
  if (input.userGroup !== undefined && input.userGroup !== null) {
    if (typeof input.userGroup !== 'string' || input.userGroup.trim().length > 32 || /[\u0000-\u001f\u007f]/.test(input.userGroup)) return fail('userGroup must be at most 32 characters', 'userGroup');
    userGroup = input.userGroup.trim();
  }
  let expireOnFirstUse = false;
  if (input.expireOnFirstUse !== undefined && input.expireOnFirstUse !== null) {
    if (typeof input.expireOnFirstUse !== 'boolean') return fail('expireOnFirstUse must be a boolean', 'expireOnFirstUse');
    expireOnFirstUse = input.expireOnFirstUse;
  }
  let trafficResetDays = 0;
  if (input.trafficResetDays !== undefined && input.trafficResetDays !== null) {
    if (typeof input.trafficResetDays !== 'number' || !Number.isInteger(input.trafficResetDays) || input.trafficResetDays < 0 || input.trafficResetDays > 365) return fail('trafficResetDays must be an integer between 0 and 365', 'trafficResetDays');
    trafficResetDays = input.trafficResetDays;
  }
  let deviceLimit = 0;
  if (input.deviceLimit !== undefined && input.deviceLimit !== null) {
    if (typeof input.deviceLimit !== 'number' || !Number.isInteger(input.deviceLimit) || input.deviceLimit < 0 || input.deviceLimit > DEVICE_LIMIT_MAX) return fail(`deviceLimit must be an integer between 0 and ${DEVICE_LIMIT_MAX}`, 'deviceLimit');
    deviceLimit = input.deviceLimit;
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

  // Rotating SNI list (optional, 1..4). Primary sni stays first.
  // AnyTLS: same port, client-side server_name rotation. VLESS Reality
  // (1.1.8): each dest becomes its own sub-config/port (one dest per
  // Reality inbound) grouped under the profile with a urltest group.
  // Hysteria2 has no SNI rotation: keep at most the single server_name.
  let sniList: string[] = sni ? [sni] : [];
  if ((protocol === 'anytls' || protocol === 'vless') && input.sniList !== undefined && input.sniList !== null) {
    if (!Array.isArray(input.sniList) || input.sniList.length > 4) {
      return fail('sniList must be an array of 1 to 4 hostnames', 'sniList');
    }
    const cleaned: string[] = [];
    for (const item of input.sniList) {
      if (typeof item !== 'string' || !isValidHostname(item.trim().toLowerCase())) {
        return fail('sniList entries must be valid hostnames', 'sniList');
      }
      const d = item.trim().toLowerCase();
      if (!cleaned.includes(d)) cleaned.push(d);
    }
    sniList = [...(sni ? [sni] : []), ...cleaned.filter((d) => d !== sni)].slice(0, 4);
  }

  // Hysteria2 Salamander obfs + port hopping (1.1.4). AnyTLS ignores both.
  const isHy2 = protocol === 'hysteria2';
  let obfsEnabled = false;
  if (isHy2) {
    if (input.obfsEnabled !== undefined && input.obfsEnabled !== null) {
      if (typeof input.obfsEnabled !== 'boolean') return fail('obfsEnabled must be a boolean', 'obfsEnabled');
      obfsEnabled = input.obfsEnabled;
    } else if (typeof input.obfsPassword === 'string' && input.obfsPassword) {
      obfsEnabled = true;
    } else {
      obfsEnabled = true; // default on: plain QUIC is easily fingerprinted
    }
  }
  let obfsPassword: string | undefined;
  if (isHy2 && obfsEnabled && input.obfsPassword !== undefined && input.obfsPassword !== null && input.obfsPassword !== '') {
    if (typeof input.obfsPassword !== 'string' || input.obfsPassword.length < 8 || input.obfsPassword.length > 128 || /[\s\u0000-\u001f\u007f]/.test(input.obfsPassword)) {
      return fail('obfsPassword must be 8 to 128 characters without spaces', 'obfsPassword');
    }
    obfsPassword = input.obfsPassword;
  }
  let portHopping = false;
  if (isHy2) {
    if (input.portHopping !== undefined && input.portHopping !== null) {
      if (typeof input.portHopping !== 'boolean') return fail('portHopping must be a boolean', 'portHopping');
      portHopping = input.portHopping;
    } else if (typeof input.portRangeEnd === 'number') {
      portHopping = true;
    }
  }
  let portRangeEnd: number | undefined;
  if (isHy2 && portHopping) {
    const end = input.portRangeEnd === undefined || input.portRangeEnd === null
      ? Math.min(port + 99, 65535) : input.portRangeEnd;
    if (typeof end !== 'number' || !Number.isInteger(end) || end <= port || end > 65535) {
      return fail('portRangeEnd must be an integer greater than port and at most 65535', 'portRangeEnd');
    }
    if (end - port > 1000) return fail('Port-hopping range must be at most 1000 ports', 'portRangeEnd');
    if (port < 1024) return fail('Port hopping needs a base port of 1024 or higher', 'port');
    portRangeEnd = end;
  }
  let hopIntervalSec = 30;
  if (input.hopIntervalSec !== undefined && input.hopIntervalSec !== null) {
    if (typeof input.hopIntervalSec !== 'number' || !Number.isInteger(input.hopIntervalSec) || input.hopIntervalSec < 5 || input.hopIntervalSec > 120) {
      return fail('hopIntervalSec must be an integer between 5 and 120', 'hopIntervalSec');
    }
    hopIntervalSec = input.hopIntervalSec;
  }

  let awgAddress: string | undefined;
  if (protocol === 'amneziawg' && input.awgAddress !== undefined && input.awgAddress !== null && input.awgAddress !== '') {
    if (typeof input.awgAddress !== 'string' || !/^\d{1,3}(?:\.\d{1,3}){3}\/32$/.test(input.awgAddress.trim()) || !isValidIpv4(input.awgAddress.trim().split('/')[0])) {
      return fail('awgAddress must be an IPv4 /32 such as 10.67.0.2/32 (leave empty to auto-assign)', 'awgAddress');
    }
    awgAddress = input.awgAddress.trim();
  }
  let outboundId: string | undefined;
  if (input.outboundId !== undefined && input.outboundId !== null && input.outboundId !== '') {
    if (!validOutboundId(input.outboundId)) {
      return fail('outboundId must be an existing outbound id (leave empty for the global default)', 'outboundId');
    }
    outboundId = input.outboundId;
  }
  const extraHostsChecked = validateExtraHosts(input.extraHosts);
  if (!extraHostsChecked.ok) return fail(extraHostsChecked.error || 'invalid extraHosts', 'extraHosts');
  const externalSubsChecked = validateExternalSubs(input.externalSubs);
  if (!externalSubsChecked.ok) return fail(externalSubsChecked.error || 'invalid externalSubs', 'externalSubs');

  // 1.2.36: transport (vless/vmess/trojan), fallbacks, dokodemo, auto-renew.
  let transportSettings: TransportSettings = {};
  if (input.transport !== undefined && input.transport !== null && input.transport !== '') {
    if (!['tcp', 'mkcp', 'httpupgrade', 'xhttp'].includes(input.transport as string)) {
      return fail("transport must be 'tcp', 'mkcp', 'httpupgrade' or 'xhttp'", 'transport');
    }
    if (input.transport !== 'tcp' && !transportAppliesTo(protocol)) {
      return fail('mKCP/HTTPUpgrade/XHTTP transports apply to VLESS, VMess and Trojan only', 'transport');
    }
    transportSettings = normalizeTransportSettings(input);
  }
  let fallbacks: InboundFallback[] = [];
  if (input.fallbacks !== undefined && input.fallbacks !== null) {
    if (!Array.isArray(input.fallbacks)) return fail('fallbacks must be an array', 'fallbacks');
    fallbacks = normalizeFallbacks(input.fallbacks);
    if (fallbacks.length !== Math.min(input.fallbacks.length, 8)) {
      return fail('each fallback needs a destPort between 1 and 65535', 'fallbacks');
    }
  }
  let dokodemoAddress: string | undefined;
  let dokodemoPort: number | undefined;
  let dokodemoNetwork: string | undefined;
  if (protocol === 'dokodemo') {
    dokodemoAddress = typeof input.dokodemoAddress === 'string' && input.dokodemoAddress.trim()
      ? input.dokodemoAddress.trim().toLowerCase() : '127.0.0.1';
    if (!isValidHost(dokodemoAddress)) return fail('dokodemoAddress must be a valid hostname or IP', 'dokodemoAddress');
    dokodemoPort = typeof input.dokodemoPort === 'number' ? input.dokodemoPort : 443;
    if (!Number.isInteger(dokodemoPort) || dokodemoPort < 1 || dokodemoPort > 65535) {
      return fail('dokodemoPort must be between 1 and 65535', 'dokodemoPort');
    }
    dokodemoNetwork = ['tcp', 'udp', 'tcp,udp'].includes(String(input.dokodemoNetwork))
      ? String(input.dokodemoNetwork) : 'tcp,udp';
  }
  let autoRenewDays = 0;
  if (input.autoRenewDays !== undefined && input.autoRenewDays !== null) {
    if (typeof input.autoRenewDays !== 'number' || !Number.isInteger(input.autoRenewDays) || input.autoRenewDays < 0 || input.autoRenewDays > 3650) {
      return fail('autoRenewDays must be an integer between 0 and 3650', 'autoRenewDays');
    }
    autoRenewDays = input.autoRenewDays;
  }
  const autoRenewResetTraffic = input.autoRenewResetTraffic !== false;
  let hwidLimit = 0;
  if (input.hwidLimit !== undefined && input.hwidLimit !== null) {
    if (typeof input.hwidLimit !== 'number' || !Number.isInteger(input.hwidLimit) || input.hwidLimit < 0 || input.hwidLimit > 100) {
      return fail('hwidLimit must be an integer between 0 and 100', 'hwidLimit');
    }
    hwidLimit = input.hwidLimit;
  }

  return { ok: true, value: { remark, protocol, port, password, sni, sniList: protocol === 'anytls' || protocol === 'vless' ? sniList : sni ? [sni] : [], trafficLimitGB, expireDays, notes, tags, insecure, obfsEnabled, obfsPassword, portHopping, portRangeEnd, hopIntervalSec, tlsSource, tuicUuid, tuicCongestion, userGroup, expireOnFirstUse, trafficResetDays, extraHosts: extraHostsChecked.value, externalSubs: externalSubsChecked.value, awgAddress, outboundId, deviceLimit, transport: normalizeTransport(transportSettings.transport), transportPath: transportSettings.transportPath, transportHost: transportSettings.transportHost, mkcpHeaderType: transportSettings.mkcpHeaderType, mkcpSeed: transportSettings.mkcpSeed, xhttpMode: transportSettings.xhttpMode, fallbacks, dokodemoAddress, dokodemoPort, dokodemoNetwork, autoRenewDays, autoRenewResetTraffic, hwidLimit } };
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

/**
 * 1.2.51: one health-probe round (panel TCP-connects to every config
 * port from loopback and drops) moves each nft counter by only a few
 * hundred bytes (328–1150B seen on Armin's server, SSH banner the
 * largest), and an external port scan is the same order. Counting
 * that as user traffic marked every profile "online" and filled
 * traffic1h on all 180 configs. A sync delta at or below this size
 * is probe/scan noise: the counter baseline still advances, but it
 * does not add usage, history (traffic1h) or online/first-use marks.
 * Real browsing in one 60s sync interval is far above this.
 */
export const PROBE_TRAFFIC_MAX_DELTA_BYTES = 4096;
export function isRealTrafficDelta(deltaBytes: number): boolean {
  return Number.isFinite(deltaBytes) && deltaBytes > PROBE_TRAFFIC_MAX_DELTA_BYTES;
}

/** First real traffic starts a first-use expiry clock (1.2.3). */
export function markTrafficUse(cfg: StoredConfig, deltaBytes: number, now: Date = new Date()): boolean {
  if (!(deltaBytes > 0)) return false;
  let changed = false;
  const iso = now.toISOString();
  if (cfg.lastTrafficAt !== iso) { cfg.lastTrafficAt = iso; changed = true; }
  if (!cfg.firstUsedAt) {
    cfg.firstUsedAt = iso; changed = true;
    if (cfg.expireOnFirstUse && cfg.expireDays > 0 && !cfg.expireAt) {
      cfg.expireAt = new Date(now.getTime() + cfg.expireDays * 86400000).toISOString();
    }
  }
  return changed;
}
/** Auto-reset due check; anchor is last reset, else creation/first use. */
export function applyTrafficResetIfDue(cfg: StoredConfig, now: Date = new Date()): boolean {
  const days = cfg.trafficResetDays || 0;
  if (days <= 0) return false;
  const anchorRaw = cfg.lastTrafficResetAt || cfg.firstUsedAt || cfg.createdAt;
  const anchor = new Date(anchorRaw).getTime();
  if (!Number.isFinite(anchor) || now.getTime() < anchor + days * 86400000) return false;
  cfg.trafficUsedBytes = 0;
  cfg.lastTrafficResetAt = now.toISOString();
  cfg.trafficHistory = [...(cfg.trafficHistory || []), { t: now.toISOString(), usedBytes: 0 }].slice(-72);
  if (cfg.status === 'expired' && !isExpired(cfg, now)) cfg.status = 'active';
  return true;
}
/** Online = real counted traffic inside the window (honest definition). */
export function isRecentlyOnline(cfg: Pick<StoredConfig,'lastTrafficAt'>, now: Date = new Date(), windowMs = 5*60*1000): boolean {
  if (!cfg.lastTrafficAt) return false;
  const t = new Date(cfg.lastTrafficAt).getTime();
  return Number.isFinite(t) && now.getTime() - t <= windowMs && t <= now.getTime() + 60000;
}
export function protocolTrafficStats(configs: StoredConfig[], now: Date = new Date()) {
  const by = new Map<string,{protocol:string;configs:number;online:number;usedBytes:number}>();
  for (const c of configs) {
    const p = normalizeProtocol(c.protocol);
    const row = by.get(p) || { protocol:p, configs:0, online:0, usedBytes:0 };
    row.configs++; row.usedBytes += Math.max(0, c.trafficUsedBytes || 0);
    if (isRecentlyOnline(c, now)) row.online++;
    by.set(p,row);
  }
  return [...by.values()].sort((a,b)=>b.usedBytes-a.usedBytes);
}

export type SubscriptionStatus = 'active' | 'disabled' | 'expired' | 'traffic-exhausted';

export interface SubscriptionSummary {
  status: SubscriptionStatus;
  trafficUsedBytes: number;
  trafficLimitBytes: number | null; // null = unlimited
  trafficRemainingBytes: number | null; // null = unlimited
  trafficPercent: number | null; // null = unlimited
  daysRemaining: number | null; // null = no expiry date
  waitingFirstUse?: boolean;
  expireDays?: number;
  updatedAt: string;
}

/** Public subscription-page summary. Carries usage/time only — never the
 *  config password, sub token or any admin data. */
export function subscriptionSummary(
  cfg: Pick<StoredConfig, 'status' | 'expireAt' | 'trafficLimitGB' | 'trafficUsedBytes'> & Partial<Pick<StoredConfig, 'expireOnFirstUse' | 'firstUsedAt' | 'expireDays'>>,
  now: Date = new Date(),
): SubscriptionSummary {
  const used = Math.max(0, Math.round(cfg.trafficUsedBytes || 0));
  const limitBytes = cfg.trafficLimitGB > 0 ? Math.round(cfg.trafficLimitGB * 1024 ** 3) : null;
  const timeExpired = !!cfg.expireAt && new Date(cfg.expireAt).getTime() <= now.getTime();
  const trafficExhausted = limitBytes !== null && used >= limitBytes;
  const status: SubscriptionStatus =
    cfg.status === 'disabled'
      ? 'disabled'
      : trafficExhausted
        ? 'traffic-exhausted'
        : timeExpired || cfg.status === 'expired'
          ? 'expired'
          : 'active';
  return {
    status,
    trafficUsedBytes: used,
    trafficLimitBytes: limitBytes,
    trafficRemainingBytes: limitBytes === null ? null : Math.max(0, limitBytes - used),
    trafficPercent: limitBytes === null ? null : Math.min(100, (used / limitBytes) * 100),
    daysRemaining: daysRemaining(cfg.expireAt, now),
    waitingFirstUse: Boolean(cfg.expireOnFirstUse && !cfg.firstUsedAt && !cfg.expireAt),
    expireDays: cfg.expireDays,
    updatedAt: now.toISOString(),
  };
}

/**
 * Group subscription summary (1.1.1): usage is the SUM of members (each
 * protocol counted separately by nftables), the limit is the sum of member
 * limits (unlimited if any member is unlimited), expiry is the earliest
 * member expiry. Transparent in the UI; per-protocol detail stays visible.
 */
export function subscriptionGroupSummary(
  members: Array<Pick<StoredConfig, 'status' | 'expireAt' | 'trafficLimitGB' | 'trafficUsedBytes'>>,
  now: Date = new Date(),
): SubscriptionSummary {
  if (members.length <= 1) return subscriptionSummary(members[0], now);
  const used = members.reduce((a, m) => a + Math.max(0, Math.round(m.trafficUsedBytes || 0)), 0);
  const anyUnlimited = members.some((m) => !(m.trafficLimitGB > 0));
  const limitGB = anyUnlimited ? 0 : members.reduce((a, m) => a + m.trafficLimitGB, 0);
  const expiries = members.map((m) => m.expireAt).filter(Boolean) as string[];
  const expireAt = expiries.length ? expiries.sort()[0] : null;
  const anyActive = members.some((m) => m.status === 'active' && !isExpired(m, now));
  return subscriptionSummary(
    {
      status: anyActive ? 'active' : members.every((m) => m.status === 'disabled') ? 'disabled' : 'expired',
      expireAt,
      trafficLimitGB: limitGB,
      trafficUsedBytes: used,
    },
    now,
  );
}

// ---------------------------------------------------------------------------
// Client link / outbound generators
// ---------------------------------------------------------------------------

export interface LinkParams {
  host: string;
  protocol?: ConfigProtocol;
  port: number;
  password: string;
  sni?: string;
  sniList?: string[];
  insecure?: boolean;
  remark: string;
  /** Hysteria2 self-signed certificate SHA-256 fingerprint (pinSHA256). */
  certPinSha256?: string;
  /** Active panel certificate domain; wins over any stored Hysteria2 SNI. */
  certDomain?: string;
  /** TLS center (1.2.0) chosen source; 'panel' suppresses any stale pin,
   *  'self-signed' suppresses the panel domain in outputs. */
  tlsSource?: TlsSource;
  obfsPassword?: string;
  portRangeEnd?: number;
  hopIntervalSec?: number;
  sshUsername?: string;
  sshHostKey?: string;
  realityPublicKey?: string;
  realityShortId?: string;
  wsPath?: string;
  /** 1.2.60 Railway lite: WS rides the panel HTTPS domain (TLS at the
   *  Railway edge, plain WS to the loopback Xray inbound). */
  liteWsTls?: boolean;
  grpcServiceName?: string;
  /** TUIC client UUID (password field carries the TUIC password). */
  uuid?: string;
  /** TUIC congestion control; missing = bbr. */
  congestionControl?: TuicCongestion;
  shadowtlsInnerKey?: string;
  /** AmneziaWG client credential + server peer data. */
  /** AmneziaWG (1.2.12) client credential + server peer data. */
  awgPrivateKey?: string;
  awgServerPublicKey?: string;
  awgPresharedKey?: string;
  awgAddress?: string;
  awgDns?: string[];
  awgMtu?: number;
  awgObfuscation?: AmneziaObfuscation;
  /** Server public IPv4 literal (1.2.28) for WG/AWG peer endpoints
   *  and the TUIC outbound server. TipPro resolves peer/server domains
   *  at runtime through plain direct DNS (1.1.1.1/8.8.8.8) before any
   *  tunnel exists; on filtered paths that lookup can fail and the
   *  handshake never leaves the phone. The literal removes DNS from
   *  the handshake path (TUIC keeps its TLS server_name). */
  kernelEndpointHost?: string;
  /** Extra addresses for the same config (1.2.4); expanded by
   *  expandLinkParamsHosts into one entry per address. */
  extraHosts?: string[];
  /** Subscription entry label for location rotation (1.2.22), e.g.
   *  'Direct' or 'Tor DE' / 'Psiphon US'; appended to the entry tag. */
  locationLabel?: string;
  /** 1.2.36 transport + new-protocol fields. */
  transport?: TransportType;
  transportPath?: string;
  transportHost?: string;
  mkcpHeaderType?: string;
  mkcpSeed?: string;
  xhttpMode?: string;
  proxyUsername?: string;
  dokodemoAddress?: string;
  dokodemoPort?: number;
  dokodemoNetwork?: string;
}

/** One params entry per address: main host first, then extraHosts
 *  (deduped, remark suffixed with the address). */
export function expandLinkParamsHosts(list: LinkParams[]): LinkParams[] {
  const out: LinkParams[] = [];
  for (const params of list) {
    out.push(params);
    const seen = new Set([params.host.toLowerCase()]);
    for (const host of params.extraHosts || []) {
      const h = host.trim().toLowerCase();
      if (!h || seen.has(h) || !isValidHost(h)) continue;
      seen.add(h);
      out.push({ ...params, host: h, remark: `${params.remark} · ${h}`, extraHosts: undefined });
    }
  }
  return out;
}

/** Endpoint host for kernel WG/AWG entries (1.2.28): public IPv4
 *  literal when the panel knows it, else the link host. */
export function kernelEndpointHost(params: LinkParams): string {
  const ip = (params.kernelEndpointHost || '').trim();
  return ip && isValidIpv4(ip) ? ip : params.host;
}

/**
 * TLS server_name actually emitted for Hysteria2. With a panel domain
 * certificate (no self-signed pin) it is always that certificate domain,
 * even when an older stored SNI is empty or a leftover AnyTLS camouflage
 * name. With a pin, the self-signed certificate name is used.
 */
/** Pin actually emitted: an explicit panel-cert choice never carries one. */
export function effectiveCertPin(params: Pick<LinkParams, 'certPinSha256' | 'tlsSource'>): string | undefined {
  return normalizeTlsSource(params.tlsSource) === 'panel' ? undefined : params.certPinSha256 || undefined;
}

export function effectiveHysteriaServerName(params: LinkParams): string {
  const certDomain = typeof params.certDomain === 'string' ? params.certDomain.trim().toLowerCase() : '';
  if (
    normalizeTlsSource(params.tlsSource) !== 'self-signed' &&
    !effectiveCertPin(params) &&
    certDomain &&
    isValidHostname(certDomain)
  ) {
    return certDomain;
  }
  const sni = typeof params.sni === 'string' ? params.sni.trim().toLowerCase() : '';
  if (sni && isValidHostname(sni)) return sni;
  return isValidHostname(params.host) ? params.host.toLowerCase() : '';
}

function hostForUrl(host: string): string {
  return isValidIpv6(host) ? `[${host}]` : host;
}

/** SNI actually emitted: the stored one, or the clean default for legacy rows. */
export function effectiveSni(sni?: string | null): string {
  const v = typeof sni === 'string' ? sni.trim().toLowerCase() : '';
  return v && isValidHostname(v) ? v : DEFAULT_SNI;
}

export const SNI_ROTATION_MAX = 4;

/** Rotating SNI list actually emitted (1..4, primary first, deduped). */
export function effectiveSniList(params: Pick<LinkParams, 'sni' | 'sniList'>): string[] {
  const out: string[] = [effectiveSni(params.sni)];
  for (const item of params.sniList || []) {
    const d = typeof item === 'string' ? item.trim().toLowerCase() : '';
    if (d && isValidHostname(d) && !out.includes(d)) out.push(d);
    if (out.length >= SNI_ROTATION_MAX) break;
  }
  return out;
}

/** Latency band for the SNI scan UI. Thresholds are shown in the UI. */
export const SNI_BAND_GREEN_MAX_MS = 300;
export const SNI_BAND_YELLOW_MAX_MS = 800;
export type SniLatencyBand = 'green' | 'yellow' | 'red';
export function sniLatencyBand(ms: number | null, ok: boolean): SniLatencyBand {
  if (!ok || ms === null) return 'red';
  if (ms <= SNI_BAND_GREEN_MAX_MS) return 'green';
  if (ms <= SNI_BAND_YELLOW_MAX_MS) return 'yellow';
  return 'red';
}

export function generateAnyTlsLink(params: LinkParams): string {
  const query = new URLSearchParams();
  // Always emit sni + insecure=1: the server certificate is self-signed,
  // so a link without them cannot connect in TipPro/sing-box.
  query.set('sni', effectiveSni(params.sni));
  query.set('insecure', '1');
  const qs = query.toString();
  return (
    `anytls://${encodeURIComponent(params.password)}@${hostForUrl(params.host)}:${params.port}` +
    (qs ? `?${qs}` : '') +
    `#${encodeURIComponent(params.remark)}`
  );
}

/** Standard Hysteria2 URI: hysteria2://password@host:port/?sni=&insecure=&pinSHA256=#remark */
export function generateHysteria2Link(params: LinkParams): string {
  const query = new URLSearchParams();
  const serverName = effectiveHysteriaServerName(params);
  if (serverName) query.set('sni', serverName);
  query.set('alpn', 'h3');
  const pin = effectiveCertPin(params);
  if (pin) {
    query.set('pinSHA256', pin);
    query.set('insecure', '1');
  }
  // Domain-certificate Hysteria2 is never insecure, even if an old stored
  // config still carries insecure=true from its AnyTLS life.
  if (params.obfsPassword) {
    query.set('obfs', 'salamander');
    query.set('obfs-password', params.obfsPassword);
  }
  const hopping = params.portRangeEnd && params.portRangeEnd > params.port;
  if (hopping) query.set('mport', `${params.port}-${params.portRangeEnd}`);
  const qs = query.toString();
  // 1.2.40: authority stays a valid single port for strict URL parsers
  // (router panels); the hop range rides in ?mport= as clients expect.
  const authorityPort = String(params.port);
  return (
    `hysteria2://${encodeURIComponent(params.password)}@${hostForUrl(params.host)}:${authorityPort}/` +
    (qs ? `?${qs}` : '') +
    `#${encodeURIComponent(params.remark)}`
  );
}

/** Direct link for the config protocol (anytls:// or hysteria2://). */
export function generateSshLink(params: LinkParams): string {
  const user = encodeURIComponent(params.sshUsername || 'tip-tunnel');
  return `ssh://${user}:${encodeURIComponent(params.password)}@${hostForUrl(params.host)}:${params.port}#${encodeURIComponent(params.remark)}`;
}

/** Dedicated sshd config for tunnel accounts: forwarding only, no shell.
 *  Shared inbound (1.2.4): one sshd, several no-shell accounts. */
export function buildSshdConfig(opts: { port: number; username: string; usernames?: string[]; hostKeyFile: string; pidFile: string }): string {
  const users = [...new Set((opts.usernames?.length ? opts.usernames : [opts.username]).filter((u) => /^tip-[a-z0-9-]{1,24}$/.test(u)))];
  return [
    `Port ${opts.port}`,
    'ListenAddress 0.0.0.0',
    `HostKey ${opts.hostKeyFile}`,
    `PidFile ${opts.pidFile}`,
    'Protocol 2',
    'PasswordAuthentication yes',
    'PubkeyAuthentication no',
    'ChallengeResponseAuthentication no',
    'KbdInteractiveAuthentication no',
    'PermitRootLogin no',
    `AllowUsers ${users.join(' ') || opts.username}`,
    'ForceCommand /bin/false',
    'PermitTTY no',
    'X11Forwarding no',
    'AllowAgentForwarding no',
    'AllowTcpForwarding local',
    'PermitOpen *:*',
    'GatewayPorts no',
    'PermitTunnel no',
    'MaxSessions 0',
    'MaxAuthTries 3',
    'LoginGraceTime 30',
    'ClientAliveInterval 30',
    'ClientAliveCountMax 3',
    // 1.2.20 tuning: fast AEAD ciphers first, no DNS lookups on
    // connect, keepalive + generous unauthenticated headroom so
    // mobile reconnect storms do not queue behind MaxStartups.
    'Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com',
    'MACs hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com',
    'KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org',
    'UseDNS no',
    'TCPKeepAlive yes',
    'Compression no',
    'MaxStartups 30:50:100',
    'UsePAM no',
    'StrictModes no',
    'LogLevel INFO',
    '',
  ].join('\n');
}

export function generateVlessRealityLink(params: LinkParams): string {
  if (normalizeTransport(params.transport) !== 'tcp') {
    const q = new URLSearchParams({ encryption: 'none', security: 'none', ...transportLinkParams(params) });
    return `vless://${encodeURIComponent(params.password)}@${hostForUrl(params.host)}:${params.port}?${q.toString()}#${encodeURIComponent(params.remark)}`;
  }
  const query = new URLSearchParams();
  query.set('encryption', 'none');
  query.set('flow', REALITY_FLOW);
  query.set('security', 'reality');
  query.set('sni', effectiveSni(params.sni || DEFAULT_REALITY_SNI));
  query.set('fp', 'chrome');
  if (params.realityPublicKey) query.set('pbk', params.realityPublicKey);
  if (params.realityShortId) query.set('sid', params.realityShortId);
  query.set('type', 'tcp');
  return `vless://${encodeURIComponent(params.password)}@${hostForUrl(params.host)}:${params.port}?${query.toString()}#${encodeURIComponent(params.remark)}`;
}

/** Xray server JSON for VLESS Reality users (written mode 600).
 *  Shared inbound (1.2.4): one inbound, one Reality keypair/dest,
 *  a separate client UUID per user. */
export function buildXrayRealityServerConfig(opts: {
  port: number; uuid: string; uuids?: string[]; sni: string; privateKey: string; shortId: string;
  outboundSettings?: OutboundSettings | null;
  fallbacks?: InboundFallback[];
}): Record<string, unknown> {
  const dest = effectiveSni(opts.sni || DEFAULT_REALITY_SNI);
  const uuids = [...new Set(opts.uuids?.length ? opts.uuids : [opts.uuid])];
  return {
    log: { loglevel: 'warning' },
    inbounds: [{
      tag: 'vless-reality-in', listen: '0.0.0.0', port: opts.port, protocol: 'vless',
      settings: {
        clients: uuids.map((id) => ({ id, flow: REALITY_FLOW })), decryption: 'none',
        ...(xrayFallbacks(opts.fallbacks).length ? { fallbacks: xrayFallbacks(opts.fallbacks) } : {}),
      },
      streamSettings: {
        network: 'tcp', security: 'reality', sockopt: XRAY_SOCKOPT,
        realitySettings: {
          show: false, dest: `${dest}:443`, xver: 0,
          serverNames: [dest], privateKey: opts.privateKey, shortIds: [opts.shortId],
        },
      },
      sniffing: { enabled: true, destOverride: ['http', 'tls', 'quic'] },
    }],
    policy: XRAY_POLICY,
    ...buildXrayOutboundParts(opts.outboundSettings),
  };
}

/** Xray tuning (1.2.20): bigger per-connection buffer, idle reaping. */
export const XRAY_POLICY = {
  levels: { '0': { handshake: 4, connIdle: 300, uplinkOnly: 1, downlinkOnly: 1, bufferSize: 1024 } },
};
/** TCP tuning for Xray inbounds: Fast Open + keepalive. */
export const XRAY_SOCKOPT = { tcpFastOpen: true, tcpKeepAliveInterval: 30 };

/** Secret WS path / gRPC service name actually emitted (stored or derived). */
export function effectiveWsPath(params: Pick<LinkParams, 'wsPath'>): string {
  const v = typeof params.wsPath === 'string' ? params.wsPath.trim() : '';
  return /^\/[A-Za-z0-9._~-]{1,64}$/.test(v) ? v : '/tip-ws';
}
export function effectiveGrpcServiceName(params: Pick<LinkParams, 'grpcServiceName'>): string {
  const v = typeof params.grpcServiceName === 'string' ? params.grpcServiceName.trim() : '';
  return /^[A-Za-z0-9._~-]{1,64}$/.test(v) ? v : 'tip-grpc';
}

/** VLESS over WebSocket (1.1.8). Honest: no TLS camouflage on a direct
 *  port — the secret path is the only obscurity; Reality stays the
 *  recommended stealth option. */
export function generateVlessWsLink(params: LinkParams): string {
  const query = new URLSearchParams();
  query.set('encryption', 'none');
  query.set('security', params.liteWsTls ? 'tls' : 'none');
  if (params.liteWsTls) query.set('sni', params.host);
  query.set('type', 'ws');
  query.set('path', effectiveWsPath(params));
  query.set('host', params.host);
  return `vless://${encodeURIComponent(params.password)}@${hostForUrl(params.host)}:${params.port}?${query.toString()}#${encodeURIComponent(params.remark)}`;
}

/** VLESS over gRPC (1.1.8), same honesty note as WebSocket. */
export function generateVlessGrpcLink(params: LinkParams): string {
  const query = new URLSearchParams();
  query.set('encryption', 'none');
  query.set('security', 'none');
  query.set('type', 'grpc');
  query.set('serviceName', effectiveGrpcServiceName(params));
  query.set('mode', 'gun');
  return `vless://${encodeURIComponent(params.password)}@${hostForUrl(params.host)}:${params.port}?${query.toString()}#${encodeURIComponent(params.remark)}`;
}

/** VMess AEAD link (1.1.8): vmess:// + base64 JSON (v2rayN format). */
export function generateVmessLink(params: LinkParams): string {
  const t = normalizeTransport(params.transport);
  const payload = {
    v: '2', ps: params.remark, add: params.host, port: String(params.port),
    id: params.password, aid: '0', scy: 'auto',
    net: t === 'tcp' ? 'tcp' : t,
    type: t === 'mkcp' ? (params.mkcpHeaderType || 'none') : 'none',
    host: params.transportHost || '',
    path: t === 'httpupgrade' || t === 'xhttp' ? (params.transportPath || '/tip-x') : '',
    tls: '', sni: '', alpn: '', fp: '',
    ...(t === 'xhttp' ? { mode: params.xhttpMode || 'auto' } : {}),
    ...(t === 'mkcp' && params.mkcpSeed ? { seed: params.mkcpSeed } : {}),
  };
  return `vmess://${Buffer.from(JSON.stringify(payload), 'utf8').toString('base64')}`;
}

/** Xray server JSON for WS/gRPC/VMess users (written mode 600).
 *  Shared inbound (1.2.4): clients[] carries one UUID per user. */
export function buildXrayServerConfig(opts: {
  protocol: ConfigProtocol; port: number; uuid: string; uuids?: string[];
  sni?: string; privateKey?: string; shortId?: string;
  wsPath?: string; grpcServiceName?: string;
  outboundSettings?: OutboundSettings | null;
  /** 1.2.36 */
  transport?: TransportType; transportPath?: string; transportHost?: string;
  mkcpHeaderType?: string; mkcpSeed?: string; xhttpMode?: string;
  fallbacks?: InboundFallback[];
  users?: Array<{ name: string; password: string }>;
  dokodemoAddress?: string; dokodemoPort?: number; dokodemoNetwork?: string;
  certFile?: string; keyFile?: string; serverName?: string;
  /** Bind address override (Railway lite WS inbound stays loopback). */
  listen?: string;
}): Record<string, unknown> {
  const uuids = [...new Set(opts.uuids?.length ? opts.uuids : [opts.uuid])];
  const transport = normalizeTransport(opts.transport);
  // 1.2.36 new Xray protocols.
  if (opts.protocol === 'mtproto' || opts.protocol === 'dokodemo') {
    const inbound: Record<string, unknown> = opts.protocol === 'mtproto'
      ? {
          tag: 'mtproto-in', listen: '0.0.0.0', port: opts.port, protocol: 'mtproto',
          settings: {
            users: (opts.users?.length ? opts.users : [{ name: 'user', password: opts.uuid }])
              .map((u) => ({ email: u.name, secret: u.password })),
          },
        }
      : {
          tag: 'dokodemo-in', listen: '0.0.0.0', port: opts.port, protocol: 'dokodemo-door',
          settings: {
            address: opts.dokodemoAddress || '127.0.0.1',
            port: opts.dokodemoPort || 443,
            network: opts.dokodemoNetwork || 'tcp,udp',
            followRedirect: false,
          },
        };
    inbound.sniffing = { enabled: true, destOverride: ['http', 'tls', 'quic'] };
    return {
      log: { loglevel: 'warning' },
      inbounds: [inbound],
      policy: XRAY_POLICY,
      ...buildXrayOutboundParts(opts.outboundSettings),
    };
  }
  // 1.2.36 transports for vless/vmess/trojan.
  if (transport !== 'tcp' && transportAppliesTo(opts.protocol)) {
    const fallbacks = xrayFallbacks(opts.fallbacks);
    const settings: Record<string, unknown> =
      opts.protocol === 'trojan'
        ? {
            clients: (opts.users?.length ? opts.users : [{ name: 'user', password: opts.uuid }])
              .map((u) => ({ password: u.password, email: u.name })),
            ...(fallbacks.length ? { fallbacks } : {}),
          }
        : opts.protocol === 'vmess'
          ? { clients: uuids.map((id) => ({ id, alterId: 0 })) }
          : {
              clients: uuids.map((id) => ({ id })), decryption: 'none',
              ...(fallbacks.length ? { fallbacks } : {}),
            };
    const inbound: Record<string, unknown> = {
      tag: `${opts.protocol}-${transport}-in`, listen: '0.0.0.0', port: opts.port,
      protocol: opts.protocol, settings,
      streamSettings: {
        ...xrayStreamSettingsForTransport(opts, 'none'),
        sockopt: XRAY_SOCKOPT,
      },
      sniffing: { enabled: true, destOverride: ['http', 'tls', 'quic'] },
    };
    return {
      log: { loglevel: 'warning' },
      inbounds: [inbound],
      policy: XRAY_POLICY,
      ...buildXrayOutboundParts(opts.outboundSettings),
    };
  }
  if (opts.protocol === 'vless') {
    return buildXrayRealityServerConfig({
      port: opts.port, uuid: opts.uuid, uuids, sni: opts.sni || DEFAULT_REALITY_SNI,
      privateKey: opts.privateKey || '', shortId: opts.shortId || '',
      outboundSettings: opts.outboundSettings,
      fallbacks: opts.fallbacks,
    });
  }
  const inbound: Record<string, unknown> =
    opts.protocol === 'vmess'
      ? {
          tag: 'vmess-in', listen: '0.0.0.0', port: opts.port, protocol: 'vmess',
          settings: { clients: uuids.map((id) => ({ id, alterId: 0 })) },
          streamSettings: { network: 'tcp', security: 'none' },
        }
      : opts.protocol === 'vless-grpc'
        ? {
            tag: 'vless-grpc-in', listen: '0.0.0.0', port: opts.port, protocol: 'vless',
            settings: { clients: uuids.map((id) => ({ id })), decryption: 'none' },
            streamSettings: {
              network: 'grpc', security: 'none',
              grpcSettings: { serviceName: effectiveGrpcServiceName(opts) },
            },
          }
        : {
            tag: 'vless-ws-in', listen: opts.listen || '0.0.0.0', port: opts.port, protocol: 'vless',
            settings: { clients: uuids.map((id) => ({ id })), decryption: 'none' },
            streamSettings: {
              network: 'ws', security: 'none',
              wsSettings: { path: effectiveWsPath(opts) },
            },
          };
  inbound.sniffing = { enabled: true, destOverride: ['http', 'tls', 'quic'] };
  (inbound.streamSettings as Record<string, unknown>).sockopt = XRAY_SOCKOPT;
  const fallbacks = xrayFallbacks(opts.fallbacks);
  if (fallbacks.length && (opts.protocol === 'vless-ws' || opts.protocol === 'vless-grpc')) {
    (inbound.settings as Record<string, unknown>).fallbacks = fallbacks;
  }
  return {
    log: { loglevel: 'warning' },
    inbounds: [inbound],
    policy: XRAY_POLICY,
    ...buildXrayOutboundParts(opts.outboundSettings),
  };
}

/** Trojan link (1.1.9): TLS with panel domain cert, or self-signed pin. */
export function generateTrojanLink(params: LinkParams): string {
  const query = new URLSearchParams();
  const serverName = effectiveHysteriaServerName(params);
  if (serverName) query.set('sni', serverName);
  query.set('allowInsecure', effectiveCertPin(params) ? '1' : '0');
  if (normalizeTransport(params.transport) !== 'tcp') {
    for (const [k, v] of Object.entries(transportLinkParams(params))) query.set(k, v);
  } else {
    query.set('type', 'tcp');
  }
  return `trojan://${encodeURIComponent(params.password)}@${hostForUrl(params.host)}:${params.port}?${query.toString()}#${encodeURIComponent(params.remark)}`;
}

/** Shadowsocks 2022 link (1.1.9): ss://base64(method:key)@host:port#remark */
export function generateSs2022Link(params: LinkParams): string {
  const userinfo = Buffer.from(`${SS2022_METHOD}:${params.password}`, 'utf8').toString('base64url');
  return `ss://${userinfo}@${hostForUrl(params.host)}:${params.port}#${encodeURIComponent(params.remark)}`;
}

/** TUIC link (1.2.1): tuic://uuid:password@host:port?sni=&alpn=h3&congestion_control=bbr#remark.
 *  Self-signed certs carry insecure/allow_insecure + pinSHA256 like Hysteria2. */
export function generateTuicLink(params: LinkParams): string {
  const query = new URLSearchParams();
  const serverName = effectiveHysteriaServerName(params);
  if (serverName) query.set('sni', serverName);
  query.set('alpn', 'h3');
  query.set('congestion_control', normalizeTuicCongestion(params.congestionControl));
  query.set('udp_relay_mode', 'native');
  const pin = effectiveCertPin(params);
  if (pin) {
    query.set('pinSHA256', pin);
    query.set('insecure', '1');
    query.set('allow_insecure', '1');
  }
  return (
    `tuic://${encodeURIComponent(params.uuid || '')}:${encodeURIComponent(params.password)}@${hostForUrl(params.host)}:${params.port}` +
    `?${query.toString()}#${encodeURIComponent(params.remark)}`
  );
}

/**
 * sing-box server JSON (written mode 600). Shared inbound (1.2.4):
 * users[] carries one credential per user for Trojan/TUIC/ShadowTLS/
 * AnyTLS; SS2022 uses the SIP022 server PSK plus per-user keys.
 * Shared AnyTLS runs here because anytls-go takes a single password.
 */
export function buildSingBoxServerConfig(opts: {
  protocol: ConfigProtocol; port: number; password: string;
  users?: Array<{ name: string; password: string; uuid?: string }>;
  serverKey?: string;
  certFile?: string; keyFile?: string; serverName?: string;
  uuid?: string; congestionControl?: TuicCongestion; shadowtlsInnerKey?: string; shadowtlsInnerPort?: number; handshakeServer?: string;
  outboundSettings?: OutboundSettings | null;
  tailscaleStateRoot?: string;
}): Record<string, unknown> {
  const users = opts.users?.length
    ? opts.users
    : [{ name: 'user', password: opts.password, uuid: opts.uuid }];
  if (opts.protocol === 'shadowtls') {
    const innerPort = opts.shadowtlsInnerPort || 0;
    const handshakeServer = opts.handshakeServer || DEFAULT_REALITY_SNI;
    const parts = buildSingBoxOutboundParts(opts.outboundSettings, { tailscaleStateRoot: opts.tailscaleStateRoot });
    // 1.2.28: the ShadowTLS handshake dial to the SNI host is routed
    // like inbound traffic; on a location inbound it egressed via
    // Tor/Psiphon and the handshake reset (live: ShadowTLS location
    // dead, direct fine). The handshake is server infrastructure, not
    // user traffic: always dial it direct. User traffic to that one
    // SNI domain on this inbound also goes direct — stated tradeoff.
    const route = parts.route as { rules?: Array<Record<string, unknown>>; final?: string };
    if (route.final && route.final !== 'direct') {
      const rules = route.rules || [];
      const privIdx = rules.findIndex((r) => r.ip_is_private === true && r.action === 'reject');
      const handshakeRule = { domain: [handshakeServer], outbound: 'direct' };
      route.rules = privIdx >= 0
        ? [...rules.slice(0, privIdx), handshakeRule, ...rules.slice(privIdx)]
        : [...rules, handshakeRule];
    }
    return { log:{level:'warn',timestamp:true}, inbounds:[
      { type:'shadowtls', tag:'shadowtls-in', listen:'::', listen_port:opts.port, tcp_fast_open:true, version:3, strict_mode:true, users:users.map((u) => ({ name: u.name, password: u.password })), handshake:{server:handshakeServer, server_port:443}, detour:'shadowtls-ss-in' },
      { type:'shadowsocks', tag:'shadowtls-ss-in', listen:'127.0.0.1', listen_port:innerPort, network:['tcp','udp'], method:SHADOWTLS_INNER_METHOD, password:opts.shadowtlsInnerKey||'', multiplex:{enabled:true} },
    ], ...parts };
  }
  // NOTE (1.2.8): sing-box TUIC *inbound* has no `network` field
  // (that is outbound-only); emitting it made the real server die
  // with: inbounds[0].network: json: unknown field "network".
  const inbound: Record<string, unknown> =
    opts.protocol === 'tuic'
      ? {
          type: 'tuic', tag: 'tuic-in', listen: '::', listen_port: opts.port,
          users: users.map((u) => ({ name: u.name, uuid: u.uuid || '', password: u.password })),
          congestion_control: normalizeTuicCongestion(opts.congestionControl),
          auth_timeout: '3s',
          // 1.2.20: 0-RTT handshake (client matches) cuts reconnect
          // latency on lossy mobile links; heartbeat stays 10s.
          zero_rtt_handshake: true,
          heartbeat: '10s',
          tls: {
            enabled: true,
            ...(opts.serverName ? { server_name: opts.serverName } : {}),
            alpn: ['h3'],
            certificate_path: opts.certFile || '',
            key_path: opts.keyFile || '',
          },
        }
      : opts.protocol === 'ss2022'
      ? {
          type: 'shadowsocks', tag: 'ss2022-in', listen: '::', listen_port: opts.port, tcp_fast_open: true, multiplex: { enabled: true },
          network: ['tcp', 'udp'], method: SS2022_METHOD,
          password: opts.serverKey || opts.password,
          ...(opts.serverKey
            ? { users: users.map((u) => ({ name: u.name, password: u.password })) }
            : {}),
        }
      : opts.protocol === 'anytls'
      ? {
          type: 'anytls', tag: 'anytls-in', listen: '::', listen_port: opts.port, tcp_fast_open: true,
          users: users.map((u) => ({ name: u.name, password: u.password })),
          tls: {
            enabled: true,
            ...(opts.serverName ? { server_name: opts.serverName } : {}),
            certificate_path: opts.certFile || '',
            key_path: opts.keyFile || '',
          },
        }
      : opts.protocol === 'http' || opts.protocol === 'socks'
      ? {
          // 1.2.36: sing-box mixed = SOCKS5 + HTTP on one port with
          // per-user auth. 'http' and 'socks' both use it; the link
          // scheme differs, the wire behaviour is identical and honest.
          type: 'mixed', tag: `${opts.protocol}-in`, listen: '::', listen_port: opts.port,
          tcp_fast_open: true,
          users: users.map((u) => ({ username: u.name, password: u.password })),
        }
      : opts.protocol === 'tun'
      ? {
          // Generated for completeness; the panel does not start TUN
          // server inbounds (host routing capture, no per-user auth).
          type: 'tun', tag: 'tun-in', address: ['172.19.0.1/30'],
          auto_route: false, strict_route: false, stack: 'mixed',
        }
      : {
          type: 'trojan', tag: 'trojan-in', listen: '::', listen_port: opts.port, tcp_fast_open: true, multiplex: { enabled: true },
          users: users.map((u) => ({ name: u.name, password: u.password })),
          tls: {
            enabled: true,
            ...(opts.serverName ? { server_name: opts.serverName } : {}),
            certificate_path: opts.certFile || '',
            key_path: opts.keyFile || '',
          },
        };
  return {
    log: { level: 'warn', timestamp: true },
    inbounds: [inbound],
    ...buildSingBoxOutboundParts(opts.outboundSettings, { tailscaleStateRoot: opts.tailscaleStateRoot }),
  };
}

/**
 * Consolidated core configs (1.2.27): one sing-box / one Xray process
 * per user profile hosting every inbound of that family, instead of
 * one Go process per config instance. On a 1GB server two All
 * profiles with locations spawned ~76 tunnel processes and died with
 * spawn EAGAIN; consolidation brings that to a handful. Each entry is
 * built by the exact per-instance builder above, then inbounds are
 * retagged per config, outbounds/endpoints unioned by tag, global
 * routing rules kept first (deduped), and each inbound's own default
 * egress (direct vs Tor/Psiphon location) becomes an inbound-scoped
 * route rule — so ports, credentials and detours are unchanged.
 */
export type SingBoxConsolidatedEntry = Parameters<typeof buildSingBoxServerConfig>[0] & { key: string };
export type XrayConsolidatedEntry = Parameters<typeof buildXrayServerConfig>[0] & { key: string };

function dedupeJson<T>(items: T[]): T[] {
  const seen = new Set<string>();
  const out: T[] = [];
  for (const item of items) {
    const k = JSON.stringify(item);
    if (seen.has(k)) continue;
    seen.add(k);
    out.push(item);
  }
  return out;
}

export function buildConsolidatedSingBoxServerConfig(
  entries: SingBoxConsolidatedEntry[],
): Record<string, unknown> {
  const inbounds: Array<Record<string, unknown>> = [];
  const outboundsByTag = new Map<string, Record<string, unknown>>();
  const endpointsByTag = new Map<string, Record<string, unknown>>();
  const sniffRules: Array<Record<string, unknown>> = [];
  const globalRules: Array<Record<string, unknown>> = [];
  const privateRejectRules: Array<Record<string, unknown>> = [];
  const handshakeRules: Array<Record<string, unknown>> = [];
  const defaultRules: Array<Record<string, unknown>> = [];
  for (const entry of entries) {
    const { key, ...opts } = entry;
    const built = buildSingBoxServerConfig(opts) as {
      inbounds: Array<Record<string, unknown>>;
      outbounds?: Array<Record<string, unknown>>;
      endpoints?: Array<Record<string, unknown>>;
      route?: { rules?: Array<Record<string, unknown>>; final?: string };
    };
    const tags: string[] = [];
    for (const inbound of built.inbounds) {
      const isInner = inbound.tag === 'shadowtls-ss-in';
      const tag = isInner ? `${key}-inner` : key;
      tags.push(tag);
      inbounds.push({
        ...inbound,
        tag,
        ...(inbound.detour ? { detour: `${key}-inner` } : {}),
      });
    }
    for (const o of built.outbounds || []) {
      if (!outboundsByTag.has(String(o.tag))) outboundsByTag.set(String(o.tag), o);
    }
    for (const e of built.endpoints || []) {
      if (!endpointsByTag.has(String(e.tag))) endpointsByTag.set(String(e.tag), e);
    }
    let hadPrivateReject = false;
    let udpDirectFallback = false;
    const handshakeDomains: string[] = [];
    for (const rule of built.route?.rules || []) {
      if (rule.action === 'sniff') sniffRules.push(rule);
      else if (rule.ip_is_private === true && rule.action === 'reject') hadPrivateReject = true;
      // 1.2.28 location UDP fallback: scope it to this inbound, never
      // global (a WARP-default inbound must keep its UDP).
      else if (rule.network === 'udp' && rule.outbound === 'direct' && Object.keys(rule).length === 2) udpDirectFallback = true;
      // 1.2.28 ShadowTLS handshake-direct: inbound-scoped too.
      else if (Array.isArray(rule.domain) && rule.outbound === 'direct' && Object.keys(rule).length === 2) {
        handshakeDomains.push(...(rule.domain as string[]));
      }
      else globalRules.push(rule);
    }
    // Private-destination reject only where the per-instance config
    // had it (routing active), scoped to this inbound so a plain
    // direct inbound keeps its historical behaviour.
    if (hadPrivateReject) {
      privateRejectRules.push({ inbound: tags, ip_is_private: true, action: 'reject' });
    }
    const defaultTag = built.route?.final || 'direct';
    if (handshakeDomains.length) {
      handshakeRules.push({ inbound: tags, domain: handshakeDomains, outbound: 'direct' });
    }
    if (udpDirectFallback) defaultRules.push({ inbound: tags, network: 'udp', outbound: 'direct' });
    defaultRules.push({ inbound: tags, outbound: defaultTag });
  }
  if (!outboundsByTag.has('direct')) {
    outboundsByTag.set('direct', { type: 'direct', tag: 'direct' });
  }
  const endpoints = [...endpointsByTag.values()];
  return {
    log: { level: 'warn', timestamp: true },
    inbounds,
    outbounds: [...outboundsByTag.values()],
    ...(endpoints.length ? { endpoints } : {}),
    route: {
      rules: [
        ...dedupeJson(sniffRules),
        ...dedupeJson(globalRules),
        ...handshakeRules,
        ...privateRejectRules,
        ...defaultRules,
      ],
      final: 'direct',
      auto_detect_interface: false,
    },
  };
}

export function buildConsolidatedXrayServerConfig(
  entries: XrayConsolidatedEntry[],
): Record<string, unknown> {
  const inbounds: Array<Record<string, unknown>> = [];
  const outboundsByTag = new Map<string, Record<string, unknown>>();
  const globalRules: Array<Record<string, unknown>> = [];
  const defaultRules: Array<Record<string, unknown>> = [];
  const balancersByTag = new Map<string, Record<string, unknown>>();
  let observatory: Record<string, unknown> | undefined;
  for (const entry of entries) {
    const { key, ...opts } = entry;
    const built = buildXrayServerConfig(opts) as {
      inbounds: Array<Record<string, unknown>>;
      outbounds?: Array<Record<string, unknown>>;
      routing?: { rules?: Array<Record<string, unknown>> };
    };
    for (const inbound of built.inbounds) inbounds.push({ ...inbound, tag: key });
    for (const o of built.outbounds || []) {
      if (!outboundsByTag.has(String(o.tag))) outboundsByTag.set(String(o.tag), o);
    }
    if ((built as any).observatory && !observatory) observatory = (built as any).observatory;
    for (const b of ((built.routing as any)?.balancers || []) as Array<Record<string, unknown>>) {
      if (!balancersByTag.has(String(b.tag))) balancersByTag.set(String(b.tag), b);
    }
    let udpDirectFallback = false;
    for (const rule of built.routing?.rules || []) {
      // The private-IP block is re-added once, after global rules and
      // before per-inbound defaults, matching per-instance order.
      // Other block rules (lite anti-abuse / AI QUIC block) must
      // survive consolidation; dropping them silently unblocked
      // exactly the traffic they exist to stop.
      if (rule.outboundTag === 'block'
        && Array.isArray(rule.ip) && rule.ip.length === 1 && rule.ip[0] === 'geoip:private'
        && !rule.domain && !rule.protocol && !rule.port && !rule.network) continue;
      // 1.2.28 location UDP fallback: inbound-scoped, never global.
      if (rule.network === 'udp' && rule.outboundTag === 'direct' && !rule.domain && !rule.ip && !rule.protocol) {
        udpDirectFallback = true;
        continue;
      }
      globalRules.push(rule);
    }
    const defaultTag = outboundTag(effectiveOutbounds(opts.outboundSettings, 'xray').defaultId);
    if (udpDirectFallback) {
      defaultRules.push({ type: 'field', inboundTag: [key], network: 'udp', outboundTag: 'direct' });
    }
    defaultRules.push({ type: 'field', inboundTag: [key], outboundTag: defaultTag });
  }
  const direct = outboundsByTag.get('direct') || {
    tag: 'direct', protocol: 'freedom', settings: { domainStrategy: 'UseIPv4' },
  };
  const block = outboundsByTag.get('block') || { tag: 'block', protocol: 'blackhole' };
  const rest = [...outboundsByTag.values()].filter((o) => o.tag !== 'direct' && o.tag !== 'block');
  return {
    log: { loglevel: 'warning' },
    inbounds,
    policy: XRAY_POLICY,
    outbounds: [direct, ...rest, block],
    routing: {
      domainStrategy: 'IPIfNonMatch',
      ...(balancersByTag.size ? { balancers: [...balancersByTag.values()] } : {}),
      rules: [
        ...dedupeJson(globalRules),
        { type: 'field', ip: ['geoip:private'], outboundTag: 'block' },
        ...defaultRules,
      ],
    },
    ...(observatory ? { observatory } : {}),
  };
}

export function generateShadowTlsLink(params: LinkParams): string {
  const query = new URLSearchParams();
  query.set('version','3'); query.set('sni', effectiveSni(params.sni || DEFAULT_REALITY_SNI));
  if (params.shadowtlsInnerKey) query.set('inner_key', params.shadowtlsInnerKey);
  query.set('inner_method', SHADOWTLS_INNER_METHOD);
  return `shadowtls://${encodeURIComponent(params.password)}@${hostForUrl(params.host)}:${params.port}?${query.toString()}#${encodeURIComponent(params.remark)}`;
}
/** AmneziaWG client .conf (also the QR payload: the AmneziaVPN /
 *  AmneziaWG apps import exactly this text). There is no standard
 *  amneziawg:// share-link form, so the direct link IS this .conf —
 *  never a fabricated URL. */
export function generateAmneziaWgClientConfig(params: LinkParams): string {
  const epHost = kernelEndpointHost(params);
  const endpoint = isValidIpv6(epHost) ? `[${epHost}]:${params.port}` : `${epHost}:${params.port}`;
  const o = params.awgObfuscation;
  const lines = [
    `# ${params.remark.replace(/[\r\n]/g, ' ').slice(0, 64)} — TipUI AmneziaWG`,
    '[Interface]',
    `PrivateKey = ${params.awgPrivateKey || ''}`,
    `Address = ${params.awgAddress || ''}`,
  ];
  if (params.awgDns?.length) lines.push(`DNS = ${params.awgDns.join(', ')}`);
  lines.push(`MTU = ${params.awgMtu || WG_DEFAULT_MTU}`);
  if (o) {
    lines.push(
      `Jc = ${o.jc}`,
      `Jmin = ${o.jmin}`,
      `Jmax = ${o.jmax}`,
      `S1 = ${o.s1}`,
      `S2 = ${o.s2}`,
      `H1 = ${o.h1}`,
      `H2 = ${o.h2}`,
      `H3 = ${o.h3}`,
      `H4 = ${o.h4}`,
    );
  }
  lines.push(
    '',
    '[Peer]',
    `PublicKey = ${params.awgServerPublicKey || ''}`,
  );
  if (params.awgPresharedKey) lines.push(`PresharedKey = ${params.awgPresharedKey}`);
  lines.push(
    `Endpoint = ${endpoint}`,
    `AllowedIPs = ${WG_ALLOWED_IPS.join(', ')}`,
    `PersistentKeepalive = ${WG_KEEPALIVE_SEC}`,
    '',
  );
  return lines.join('\n');
}

/** MTProto link (1.2.36): tg://proxy deep link Telegram understands. */
export function generateMtprotoLink(params: LinkParams): string {
  const q = new URLSearchParams({ server: params.host, port: String(params.port), secret: params.password });
  return `tg://proxy?${q.toString()}`;
}
/** HTTP proxy link (1.2.36). */
export function generateHttpProxyLink(params: LinkParams): string {
  const user = encodeURIComponent(params.proxyUsername || 'user');
  return `http://${user}:${encodeURIComponent(params.password)}@${hostForUrl(params.host)}:${params.port}#${encodeURIComponent(params.remark)}`;
}
/** SOCKS5 link (1.2.36); the same port also speaks HTTP (mixed). */
export function generateSocksLink(params: LinkParams): string {
  const user = encodeURIComponent(params.proxyUsername || 'user');
  return `socks5://${user}:${encodeURIComponent(params.password)}@${hostForUrl(params.host)}:${params.port}#${encodeURIComponent(params.remark)}`;
}
/** Dokodemo-door has no share-link standard; this documents the forward. */
export function generateDokodemoLink(params: LinkParams): string {
  const q = new URLSearchParams({
    address: params.dokodemoAddress || '127.0.0.1',
    port: String(params.dokodemoPort || 443),
    network: params.dokodemoNetwork || 'tcp,udp',
  });
  return `dokodemo://${hostForUrl(params.host)}:${params.port}?${q.toString()}#${encodeURIComponent(params.remark)}`;
}
/** TUN is client-side only; no honest share link exists. */
export function generateTunLink(params: LinkParams): string {
  return `tun://${hostForUrl(params.host)}:${params.port}#${encodeURIComponent(params.remark + ' (client-side TUN, not a server tunnel)')}`;
}

export function generateDirectLink(params: LinkParams): string {
  const p = normalizeProtocol(params.protocol);
  return p === 'hysteria2' ? generateHysteria2Link(params)
    : p === 'ssh' ? generateSshLink(params)
    : p === 'vless' ? generateVlessRealityLink(params)
    : p === 'vless-ws' ? generateVlessWsLink(params)
    : p === 'vless-grpc' ? generateVlessGrpcLink(params)
    : p === 'vmess' ? generateVmessLink(params)
    : p === 'trojan' ? generateTrojanLink(params)
    : p === 'ss2022' ? generateSs2022Link(params)
    : p === 'tuic' ? generateTuicLink(params)
    : p === 'shadowtls' ? generateShadowTlsLink(params)
    : p === 'amneziawg' ? generateAmneziaWgClientConfig(params)
    : p === 'mtproto' ? generateMtprotoLink(params)
    : p === 'http' ? generateHttpProxyLink(params)
    : p === 'socks' ? generateSocksLink(params)
    : p === 'dokodemo' ? generateDokodemoLink(params)
    : p === 'tun' ? generateTunLink(params)
    : generateAnyTlsLink(params);
}

/**
 * Hysteria2 server YAML. Single user = password auth; shared inbound
 * (1.2.4) = userpass map, client sends `username:password`.
 * Written by the panel with mode 600 because it contains passwords.
 * Masquerade proxies plain HTTPS probes to a real site so the UDP port
 * does not fingerprint as an open proxy to casual scanners.
 */
export function buildHysteria2ServerYaml(opts: {
  port: number;
  password: string;
  users?: Array<{ username: string; password: string }>;
  certFile: string;
  keyFile: string;
  masqueradeUrl?: string;
  obfsPassword?: string;
  outboundSettings?: OutboundSettings | null;
}): string {
  const authLines = opts.users?.length
    ? [
        'auth:',
        '  type: userpass',
        '  userpass:',
        ...opts.users.map(
          (u) => `    ${JSON.stringify(u.username)}: ${JSON.stringify(u.password)}`,
        ),
      ]
    : ['auth:', '  type: password', `  password: ${JSON.stringify(opts.password)}`];
  const lines = [
    `listen: ${JSON.stringify(`:${opts.port}`)}`,
    'tls:',
    `  cert: ${JSON.stringify(opts.certFile)}`,
    `  key: ${JSON.stringify(opts.keyFile)}`,
    ...authLines,
    ...(opts.obfsPassword
      ? ['obfs:', '  type: salamander', '  salamander:', `    password: ${JSON.stringify(opts.obfsPassword)}`]
      : []),
    'masquerade:',
    '  type: proxy',
    '  proxy:',
    `    url: ${JSON.stringify(opts.masqueradeUrl || 'https://www.microsoft.com/')}`,
    '    rewriteHost: true',
    // 1.2.20: do not cap by the client's claimed bandwidth (Brutal
    // claim from a phone is usually wrong); BBR-style fairness is
    // handled by QUIC itself. Bigger flow-control windows for
    // high-BDP Iran->EU paths.
    'ignoreClientBandwidth: true',
    'quic:',
    '  maxIdleTimeout: 60s',
    '  maxIncomingStreams: 1024',
    '  initialStreamReceiveWindow: 8388608',
    '  maxStreamReceiveWindow: 8388608',
    '  initialConnectionReceiveWindow: 20971520',
    '  maxConnectionReceiveWindow: 20971520',
    ...buildHysteriaOutboundYamlLines(opts.outboundSettings),
    '',
  ];
  return lines.join('\n');
}

export function generateSingBox(params: LinkParams): Record<string, unknown> {
  if (normalizeProtocol(params.protocol) !== 'anytls') {
    return singBoxOutbounds(params)[0];
  }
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
 * Note: the TipPro app only takes outbounds/endpoints from a full JSON and
 * builds DNS/routing from its own settings, so TipPro users also need the
 * in-app guide; this file is exact for sing-box clients.
 */

/**
 * sing-box outbounds: one AnyTLS outbound, or — with a rotating SNI list —
 * identical AnyTLS outbounds differing only by TLS server_name inside a
 * urltest group (tag "proxy") so the client auto-picks the fastest healthy
 * SNI and switches on failure/slowness. urltest params per sing-box docs:
 * url generate_204, interval 3m, tolerance 50ms.
 */
export function singBoxOutbounds(
  params: LinkParams,
  options: { hiddify?: boolean; tagBase?: string; includeDirect?: boolean } = {},
): Record<string, unknown>[] {
  const tagBase = options.tagBase || 'proxy';
  const direct = options.includeDirect === false ? [] : [{ type: 'direct', tag: 'direct' }];
  // 1.2.36: HTTP/SOCKS client outbounds; MTProto/Dokodemo/TUN and
  // mKCP/XHTTP transports have no sing-box client outbound — they are
  // filtered out of sing-box subscriptions (direct links carry them)
  // and only reach here when they are the sole entry.
  if (normalizeProtocol(params.protocol) === 'http' || normalizeProtocol(params.protocol) === 'socks') {
    const isSocks = normalizeProtocol(params.protocol) === 'socks';
    return [
      {
        type: isSocks ? 'socks' : 'http', tag: tagBase, server: params.host,
        server_port: params.port,
        username: params.proxyUsername || 'user', password: params.password,
        ...(isSocks ? { version: '5' } : {}),
        ...(options.hiddify ? {} : { domain_resolver: { server: 'dns-bootstrap', strategy: 'ipv4_only' } }),
      },
      ...direct,
    ];
  }
  if (['mtproto', 'dokodemo', 'tun'].includes(normalizeProtocol(params.protocol)) ||
      ['mkcp', 'xhttp'].includes(normalizeTransport(params.transport))) {
    return [{ type: 'direct', tag: tagBase }, ...direct];
  }
  if (normalizeProtocol(params.protocol) === 'hysteria2') {
    const serverName = effectiveHysteriaServerName(params);
    return [
      {
        type: 'hysteria2',
        tag: tagBase,
        server: params.host,
        ...(params.portRangeEnd && params.portRangeEnd > params.port
          ? {
              server_ports: [`${params.port}:${params.portRangeEnd}`],
              hop_interval: `${params.hopIntervalSec || 30}s`,
            }
          : { server_port: params.port }),
        password: params.password,
        ...(params.obfsPassword
          ? { obfs: { type: 'salamander', password: params.obfsPassword } }
          : {}),
        tls: {
          enabled: true,
          ...(serverName ? { server_name: serverName } : {}),
          alpn: ['h3'],
          insecure: Boolean(effectiveCertPin(params)),
        },
        ...(options.hiddify
          ? {}
          : { domain_resolver: { server: 'dns-bootstrap', strategy: 'ipv4_only' } }),
      },
      ...direct,
    ];
  }
  if (normalizeProtocol(params.protocol) === 'vless' && normalizeTransport(params.transport) === 'httpupgrade') {
    return [
      {
        type: 'vless', tag: tagBase, server: params.host, server_port: params.port,
        uuid: params.password, packet_encoding: 'xudp',
        transport: { type: 'httpupgrade', path: params.transportPath || '/tip-x', ...(params.transportHost ? { host: params.transportHost } : {}) },
        ...(options.hiddify ? {} : { domain_resolver: { server: 'dns-bootstrap', strategy: 'ipv4_only' } }),
      },
      ...direct,
    ];
  }
  if (normalizeProtocol(params.protocol) === 'vless') {
    return [
      {
        type: 'vless',
        tag: tagBase,
        server: params.host,
        server_port: params.port,
        uuid: params.password,
        flow: REALITY_FLOW,
        packet_encoding: 'xudp',
        tls: {
          enabled: true,
          server_name: effectiveSni(params.sni || DEFAULT_REALITY_SNI),
          utls: { enabled: true, fingerprint: 'chrome' },
          reality: { enabled: true, public_key: params.realityPublicKey || '', short_id: params.realityShortId || '' },
        },
        ...(options.hiddify ? {} : { domain_resolver: { server: 'dns-bootstrap', strategy: 'ipv4_only' } }),
      },
      ...direct,
    ];
  }
  if (normalizeProtocol(params.protocol) === 'vless-ws' || normalizeProtocol(params.protocol) === 'vless-grpc') {
    const isWs = normalizeProtocol(params.protocol) === 'vless-ws';
    return [
      {
        type: 'vless',
        tag: tagBase,
        server: params.host,
        server_port: params.port,
        uuid: params.password,
        ...(isWs && params.liteWsTls
          ? { tls: { enabled: true, server_name: params.host, utls: { enabled: true, fingerprint: 'chrome' } } }
          : {}),
        transport: isWs
          ? { type: 'ws', path: effectiveWsPath(params), headers: { Host: params.host } }
          : { type: 'grpc', service_name: effectiveGrpcServiceName(params), idle_timeout: '15s', ping_timeout: '15s' },
        ...(options.hiddify ? {} : { domain_resolver: { server: 'dns-bootstrap', strategy: 'ipv4_only' } }),
      },
      ...direct,
    ];
  }
  if (normalizeProtocol(params.protocol) === 'vmess') {
    return [
      {
        type: 'vmess',
        tag: tagBase,
        server: params.host,
        server_port: params.port,
        uuid: params.password,
        security: 'auto',
        alter_id: 0,
        ...(normalizeTransport(params.transport) === 'httpupgrade'
          ? { transport: { type: 'httpupgrade', path: params.transportPath || '/tip-x', ...(params.transportHost ? { host: params.transportHost } : {}) } }
          : {}),
        ...(options.hiddify ? {} : { domain_resolver: { server: 'dns-bootstrap', strategy: 'ipv4_only' } }),
      },
      ...direct,
    ];
  }
  if (normalizeProtocol(params.protocol) === 'trojan') {
    const serverName = effectiveHysteriaServerName(params);
    return [
      {
        type: 'trojan', tag: tagBase, server: params.host, server_port: params.port,
        password: params.password,
        ...(normalizeTransport(params.transport) === 'httpupgrade'
          ? { transport: { type: 'httpupgrade', path: params.transportPath || '/tip-x', ...(params.transportHost ? { host: params.transportHost } : {}) } }
          : {}),
        // 1.2.28: no client multiplex. h2mux over Tor/Psiphon location
        // exits made health checks and site opens time out on the live
        // server (SS/ShadowTLS location entries dead, VLESS/Hysteria2
        // location fine); plain streams work direct and via location,
        // and carry UDP relay for DNS. Server inbounds accept both.
        tls: {
          enabled: true,
          ...(serverName ? { server_name: serverName } : {}),
          insecure: Boolean(effectiveCertPin(params)),
        },
        ...(options.hiddify ? {} : { domain_resolver: { server: 'dns-bootstrap', strategy: 'ipv4_only' } }),
      },
      ...direct,
    ];
  }
  if (normalizeProtocol(params.protocol) === 'ss2022') {
    return [
      {
        type: 'shadowsocks', tag: tagBase, server: params.host, server_port: params.port,
        // 1.2.28: no network:'tcp' (UDP relay/DNS must pass) and no
        // client multiplex (see Trojan note above).
        method: SS2022_METHOD, password: params.password,
        ...(options.hiddify ? {} : { domain_resolver: { server: 'dns-bootstrap', strategy: 'ipv4_only' } }),
      },
      ...direct,
    ];
  }
  if (normalizeProtocol(params.protocol) === 'tuic') {
    const serverName = effectiveHysteriaServerName(params);
    return [
      {
        // 1.2.28: IP-literal server (DNS-free handshake), SNI unchanged.
        type: 'tuic', tag: tagBase, server: kernelEndpointHost(params), server_port: params.port,
        uuid: params.uuid || '', password: params.password,
        congestion_control: normalizeTuicCongestion(params.congestionControl),
        // 1.2.26: no `network` field. TipPro's core accepts the array on
        // first parse but its config builder re-marshals it as the string
        // "tcp\nudp", which then fails re-parse ("unknown network") and
        // the entry shows Invalid. Omitted = tcp+udp default.
        udp_relay_mode: 'native',
        zero_rtt_handshake: true,
        heartbeat: '10s',
        tls: {
          enabled: true,
          ...(serverName ? { server_name: serverName } : {}),
          alpn: ['h3'],
          insecure: Boolean(effectiveCertPin(params)),
        },
        ...(options.hiddify ? {} : { domain_resolver: { server: 'dns-bootstrap', strategy: 'ipv4_only' } }),
      },
      ...direct,
    ];
  }
  if (normalizeProtocol(params.protocol) === 'shadowtls') {
    return [
      // 1.2.28: plain inner stream (no mux, UDP relay allowed) — mux
      // over location exits timed out on the live server.
      { type:'shadowsocks', tag:tagBase, method:SHADOWTLS_INNER_METHOD, password:params.shadowtlsInnerKey||'', detour:`${tagBase}-shadowtls`, ...(options.hiddify?{}:{domain_resolver:{server:'dns-bootstrap',strategy:'ipv4_only'}}) },
      { type:'shadowtls', tag:`${tagBase}-shadowtls`, server:params.host, server_port:params.port, version:3, password:params.password, tls:{enabled:true, server_name:effectiveSni(params.sni||DEFAULT_REALITY_SNI), utls:{enabled:true,fingerprint:'chrome'}}, ...(options.hiddify?{}:{domain_resolver:{server:'dns-bootstrap',strategy:'ipv4_only'}}) },
      ...direct,
    ];
  }
  if (normalizeProtocol(params.protocol) === 'amneziawg') {
    // TipPro core models AmneziaWG as an ENDPOINT of type "awg"
    // (like WireGuard), with obfuscation parameters in an `awg`
    // block (jc/jmin/jmax/s1/s2 integers, h1-h4 strings). The
    // full-config builder moves it to
    // endpoints[]; the selector references its tag like any outbound.
    const o = params.awgObfuscation;
    return [
      {
        type: 'awg',
        tag: tagBase,
        mtu: params.awgMtu || WG_DEFAULT_MTU,
        address: [params.awgAddress || ''],
        private_key: params.awgPrivateKey || '',
        peers: [
          {
            address: kernelEndpointHost(params),
            port: params.port,
            public_key: params.awgServerPublicKey || '',
            // 1.2.26: TipPro's awg peer schema spells it preshared_key
            // (unlike wireguard's pre_shared_key); the old spelling was
            // an unknown field and poisoned the endpoint as Invalid.
            ...(params.awgPresharedKey ? { preshared_key: params.awgPresharedKey } : {}),
            allowed_ips: [...WG_ALLOWED_IPS],
            persistent_keepalive_interval: WG_KEEPALIVE_SEC,
          },
        ],
        ...(o
          ? {
              // 1.2.26: jc/jmin/jmax/s1/s2 are integers in TipPro's
              // core schema (h1-h4 stay strings); string values failed
              // unmarshal and the endpoint showed Invalid.
              awg: {
                jc: o.jc,
                jmin: o.jmin,
                jmax: o.jmax,
                s1: o.s1,
                s2: o.s2,
                h1: String(o.h1),
                h2: String(o.h2),
                h3: String(o.h3),
                h4: String(o.h4),
              },
            }
          : {}),
        ...(options.hiddify
          ? {}
          : { domain_resolver: { server: 'dns-bootstrap', strategy: 'ipv4_only' } }),
      },
      ...direct,
    ];
  }
  if (normalizeProtocol(params.protocol) === 'ssh') {
    return [
      {
        type: 'ssh',
        tag: tagBase,
        server: params.host,
        server_port: params.port,
        user: params.sshUsername || 'tip-tunnel',
        password: params.password,
        ...(params.sshHostKey ? { host_key: [params.sshHostKey] } : {}),
        ...(options.hiddify ? {} : { domain_resolver: { server: 'dns-bootstrap', strategy: 'ipv4_only' } }),
      },
      ...direct,
    ];
  }
  const list = effectiveSniList(params);
  const make = (tag: string, sni: string): Record<string, unknown> => ({
    type: 'anytls',
    tag,
    server: params.host,
    server_port: params.port,
    password: params.password,
    idle_session_check_interval: '30s',
    idle_session_timeout: '30s',
    min_idle_session: 1,
    tls: { enabled: true, server_name: sni, insecure: true },
    ...(options.hiddify
      ? {}
      : { domain_resolver: { server: 'dns-bootstrap', strategy: 'ipv4_only' } }),
  });
  if (list.length === 1) {
    return [make(tagBase, list[0]), ...direct];
  }
  const tags = list.map((_, i) => `${tagBase}-${i + 1}`);
  return [
    {
      type: 'urltest',
      tag: tagBase,
      outbounds: tags,
      url: 'https://www.gstatic.com/generate_204',
      interval: '3m',
      tolerance: 50,
    },
    ...list.map((sni, i) => make(tags[i], sni)),
    ...direct,
  ];
}

export function generateSingBoxFull(
  params: LinkParams,
  options: { hiddify?: boolean } = {},
): Record<string, unknown> {
  return generateSingBoxFullMulti([params], options);
}

export function generateSingBoxFullMulti(
  paramsList: LinkParams[],
  options: { hiddify?: boolean; extraOutbounds?: Array<Record<string, unknown>> } = {},
): Record<string, unknown> {
  const expanded = [...expandLinkParamsHosts(paramsList)].sort((a, b) => protocolRank(a.protocol) - protocolRank(b.protocol));
  // 1.2.36: entries sing-box cannot express stay in direct links only.
  const supported = expanded.filter((x) =>
    !['mtproto', 'dokodemo', 'tun'].includes(normalizeProtocol(x.protocol)) &&
    !['mkcp', 'xhttp'].includes(normalizeTransport(x.transport)));
  const list = supported.length ? supported : expanded;
  const memberOutbounds: Record<string, unknown>[] = [];
  const selectorTags: string[] = [];
  // External subscription outbounds (1.2.4) join the same selector;
  // tags are deduped against ours, detour chains are kept as parsed.
  const extras: Array<Record<string, unknown>> = [];
  const extraTags: string[] = [];
  for (const raw of options.extraOutbounds || []) {
    if (!isPlainObject(raw) || typeof raw.type !== 'string' || typeof raw.tag !== 'string') continue;
    if (['direct', 'block', 'selector', 'urltest', 'dns'].includes(raw.type)) continue;
    let tag = raw.tag.slice(0, 96);
    if (extraTags.includes(tag)) tag = `${tag} · ext`;
    if (extraTags.includes(tag)) continue;
    const { __detourOnly, ...rest } = raw as Record<string, unknown>;
    const clean = Object.fromEntries(Object.entries(rest).filter(([k]) => !k.startsWith('__')));
    extras.push({ ...clean, tag });
    // Detour helpers (e.g. ShadowTLS under Shadowsocks) are emitted
    // but never selectable on their own.
    if (!__detourOnly) extraTags.push(tag);
  }
  if (list.length === 1 && extras.length === 0) {
    memberOutbounds.push(...singBoxOutbounds(list[0], { ...options, includeDirect: false }));
  } else if (list.length === 1) {
    const label = protocolLabel(list[0].protocol);
    const tagBase = `${list[0].remark} · ${label}`;
    selectorTags.push(tagBase);
    memberOutbounds.push(...singBoxOutbounds(list[0], { ...options, tagBase, includeDirect: false }));
  } else {
    // Reality rotation (1.1.8): several VLESS Reality sub-configs (one dest
    // per inbound) collapse into ONE urltest group inside the selector, so
    // the client auto-picks the fastest healthy dest. Honest mechanics —
    // a single Reality inbound cannot rotate dests by itself.
    const realityMembers = list.filter((x) => normalizeProtocol(x.protocol) === 'vless');
    // Location rotation (1.2.22): Direct and Tor/Psiphon Reality twins
    // must stay separately selectable — only same-location dests rotate.
    const realityByLocation = new Map<string, LinkParams[]>();
    for (const m of realityMembers) {
      const key = m.locationLabel || '';
      realityByLocation.set(key, [...(realityByLocation.get(key) || []), m]);
    }
    const rotatingLocations = new Set(
      [...realityByLocation.entries()].filter(([, v]) => v.length > 1).map(([k]) => k),
    );
    const realityTagsByGroup = new Map<string, string[]>();
    for (const params of list) {
      const label = protocolLabel(params.protocol);
      const rotating =
        normalizeProtocol(params.protocol) === 'vless' && rotatingLocations.has(params.locationLabel || '');
      let tagBase = rotating
        ? `${params.remark} · ${label} · ${effectiveSni(params.sni || DEFAULT_REALITY_SNI)}`
        : `${params.remark} · ${label}`;
      if (params.locationLabel && !params.remark.endsWith(params.locationLabel)) tagBase = `${tagBase} · ${params.locationLabel}`;
      const allRealityTags = [...realityTagsByGroup.values()].flat();
      if (selectorTags.includes(tagBase) || allRealityTags.includes(tagBase)) tagBase = `${tagBase} · ${params.port}`;
      if (rotating) {
        const groupTag = `${params.remark} · VLESS Reality (rotating)`;
        if (!realityTagsByGroup.has(groupTag)) {
          realityTagsByGroup.set(groupTag, []);
          selectorTags.push(groupTag);
        }
        realityTagsByGroup.get(groupTag)?.push(tagBase);
      } else {
        selectorTags.push(tagBase);
      }
      memberOutbounds.push(
        ...singBoxOutbounds(params, { ...options, tagBase, includeDirect: false }),
      );
    }
    for (const [groupTag, tags] of realityTagsByGroup) {
      memberOutbounds.push({
        type: 'urltest',
        tag: groupTag,
        outbounds: tags,
        url: 'https://www.gstatic.com/generate_204',
        interval: '3m',
        tolerance: 50,
      });
    }
  }
  // Our own entries stay first (AnyTLS is the selector default);
  // external entries follow inside the same one profile.
  const allSelectorTags = [...selectorTags, ...extraTags.filter((tag) => !selectorTags.includes(tag))];
  // AmneziaWG (and any external endpoint) belongs in endpoints[], not
  // outbounds[] — sing-box rejects it there. Selector tags reference
  // endpoint tags exactly like outbound tags.
  const isEndpoint = (o: Record<string, unknown>) => o.type === 'wireguard' || o.type === 'awg' || o.type === 'tailscale';
  const endpoints = [
    ...memberOutbounds.filter(isEndpoint),
    ...extras.filter((e) => isEndpoint(e) && !selectorTags.includes(e.tag as string)),
  ];
  const plainOutbounds = memberOutbounds.filter((o) => !isEndpoint(o));
  const plainExtras = extras.filter((e) => !isEndpoint(e));
  const outbounds =
    list.length === 1 && extras.length === 0
      ? [...plainOutbounds, { type: 'direct', tag: 'direct' }]
      : [
          { type: 'selector', tag: 'proxy', outbounds: allSelectorTags, default: allSelectorTags[0] },
          ...plainOutbounds,
          ...plainExtras.filter((e) => !selectorTags.includes(e.tag as string)),
          { type: 'direct', tag: 'direct' },
        ];
  return {
    log: { level: 'warn', timestamp: true },
    experimental: { cache_file: { enabled: true, store_fakeip: true } },
    dns: {
      independent_cache: true,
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
    ...(endpoints.length ? { endpoints } : {}),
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
    outbounds,
    route: {
      rules: [
        { action: 'sniff' },
        { protocol: 'dns', action: 'hijack-dns' },
        { ip_is_private: true, outbound: 'direct' },
      ],
      final: 'proxy',
      auto_detect_interface: true,
      ...(options.hiddify
        ? {}
        : { default_domain_resolver: { server: 'dns-bootstrap', strategy: 'ipv4_only' } }),
    },
  };
}

export function generateHiddifySingBox(params: LinkParams): Record<string, unknown> {
  return generateSingBoxFull(params, { hiddify: true });
}

export function generateHiddifySingBoxMulti(
  paramsList: LinkParams[],
  options: { extraOutbounds?: Array<Record<string, unknown>> } = {},
): Record<string, unknown> {
  return generateSingBoxFullMulti(paramsList, { hiddify: true, extraOutbounds: options.extraOutbounds });
}

/** Direct links of one config (AnyTLS SNI rotation = one link per SNI). */
export function directLinksFor(params: LinkParams): string[] {
  // AmneziaWG has no standard share link: its .conf is multi-line and
  // would corrupt the one-link-per-line direct list, so it is omitted
  // here and served honestly via the amneziawg-conf format instead.
  if (normalizeProtocol(params.protocol) === 'amneziawg') return [];
  if (normalizeProtocol(params.protocol) !== 'anytls') return [generateDirectLink(params)];
  const list = effectiveSniList(params);
  return list.map((sni) =>
    generateAnyTlsLink({
      ...params,
      sni,
      remark: list.length === 1 ? params.remark : `${params.remark} · ${sni}`,
    }),
  );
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
  return generateClashMulti([params]);
}

/** Mihomo/Clash group config (1.1.1): all member protocols in one PROXY
 *  select group. Single member keeps the exact pre-1.1.1 shape.
 *  1.2.4: extra addresses expand per config and external subscription
 *  outbounds join the same PROXY group after our own entries. */
export function generateClashMulti(
  paramsList: LinkParams[],
  options: { extraOutbounds?: Array<Record<string, unknown>>; router?: boolean } = {},
): string {
  const list = expandLinkParamsHosts(paramsList.length ? paramsList : []);
  const params = list[0];
  const name = yamlString(params.remark);
  // 1.2.40 router form: portable Clash subscription (proxies/groups/
  // rules only). Full Mihomo form keeps TUN/DNS/sniffer anti-leak.
  const lines = options.router ? [
    '# TipsTopNetwork — Clash subscription for router panels',
    'mixed-port: 7890',
    'allow-lan: false',
    'mode: rule',
    'log-level: info',
    'ipv6: false',
    '',
    'proxies:',
  ] : [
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
  const proxyNames: string[] = [];
  const multi = list.length > 1;
  for (const item of list) {
    if (normalizeProtocol(item.protocol) === 'amneziawg') {
      lines.push('  # AmneziaWG omitted: Mihomo/Clash has no AmneziaWG support (use TipPro or the .conf)');
      continue;
    }
    if (['mtproto', 'dokodemo', 'tun'].includes(normalizeProtocol(item.protocol))) {
      lines.push(`  # ${protocolLabel(item.protocol)} omitted: no Mihomo/Clash proxy type (use the direct link)`);
      continue;
    }
    const isHy2 = normalizeProtocol(item.protocol) === 'hysteria2';
    const isSsh = normalizeProtocol(item.protocol) === 'ssh';
    const proto = normalizeProtocol(item.protocol);
    const isVless = proto === 'vless';
    const label = protocolLabel(item.protocol);
    const sniList = proto !== 'anytls' ? [item.sni || ''] : effectiveSniList(item);
    const realityCount = list.filter((x) => normalizeProtocol(x.protocol) === 'vless').length;
    const baseName = (!multi
      ? item.remark
      : isVless && realityCount > 1
        ? `${item.remark} · ${label} · ${effectiveSni(item.sni || DEFAULT_REALITY_SNI)}`
        : `${item.remark} · ${label}`) + (item.locationLabel && !item.remark.endsWith(item.locationLabel) ? ` · ${item.locationLabel}` : '');
    const names = sniList.map((sni) => (sniList.length === 1 ? baseName : `${baseName} · ${sni}`));
    names.forEach((n, i) => {
      let unique = n;
      if (proxyNames.includes(unique)) unique = `${n} · ${item.port}`;
      if (proxyNames.includes(unique)) unique = `${unique} · ${proxyNames.length + 1}`;
      names[i] = unique;
      proxyNames.push(unique);
    });
    if (isHy2) {
      const serverName = effectiveHysteriaServerName(item);
      lines.push(
        `  - name: ${yamlString(names[0])}`,
        '    type: hysteria2',
        `    server: ${yamlString(item.host)}`,
        `    port: ${item.port}`,
        `    password: ${yamlString(item.password)}`,
        ...(serverName ? [`    sni: ${yamlString(serverName)}`] : []),
        `    skip-cert-verify: ${effectiveCertPin(item) ? 'true' : 'false'}`,
        '    alpn: [h3]',
        ...(effectiveCertPin(item) ? [`    fingerprint: ${yamlString(effectiveCertPin(item) as string)}`] : []),
        ...(item.portRangeEnd && item.portRangeEnd > item.port
          ? [`    ports: ${yamlString(`${item.port}-${item.portRangeEnd}`)}`, `    hop-interval: ${item.hopIntervalSec || 30}`]
          : []),
        ...(item.obfsPassword
          ? ['    obfs: salamander', `    obfs-password: ${yamlString(item.obfsPassword)}`]
          : []),
        '    udp: true',
      );
    } else if (isVless) {
      lines.push(
        `  - name: ${yamlString(names[0])}`,
        '    type: vless',
        `    server: ${yamlString(item.host)}`,
        `    port: ${item.port}`,
        `    uuid: ${yamlString(item.password)}`,
        '    network: tcp',
        '    tls: true',
        '    udp: true',
        `    flow: ${REALITY_FLOW}`,
        `    servername: ${yamlString(effectiveSni(item.sni || DEFAULT_REALITY_SNI))}`,
        '    client-fingerprint: chrome',
        '    reality-opts:',
        `      public-key: ${yamlString(item.realityPublicKey || '')}`,
        `      short-id: ${yamlString(item.realityShortId || '')}`,
      );
    } else if (proto === 'vless-ws' || proto === 'vless-grpc') {
      const isWs = proto === 'vless-ws';
      lines.push(
        `  - name: ${yamlString(names[0])}`,
        '    type: vless',
        `    server: ${yamlString(item.host)}`,
        `    port: ${item.port}`,
        `    uuid: ${yamlString(item.password)}`,
        `    network: ${isWs ? 'ws' : 'grpc'}`,
        `    tls: ${isWs && item.liteWsTls ? 'true' : 'false'}`,
        ...(isWs && item.liteWsTls ? [`    servername: ${yamlString(item.host)}`] : []),
        '    udp: true',
        ...(isWs
          ? ['    ws-opts:', `      path: ${yamlString(effectiveWsPath(item))}`,
             '      headers:', `        Host: ${yamlString(item.host)}`]
          : ['    grpc-opts:', `      grpc-service-name: ${yamlString(effectiveGrpcServiceName(item))}`]),
      );
    } else if (proto === 'vmess') {
      lines.push(
        `  - name: ${yamlString(names[0])}`,
        '    type: vmess',
        `    server: ${yamlString(item.host)}`,
        `    port: ${item.port}`,
        `    uuid: ${yamlString(item.password)}`,
        '    alterId: 0',
        '    cipher: auto',
        '    network: tcp',
        '    tls: false',
        '    udp: true',
      );
    } else if (proto === 'trojan') {
      const serverName = effectiveHysteriaServerName(item);
      lines.push(
        `  - name: ${yamlString(names[0])}`,
        '    type: trojan',
        `    server: ${yamlString(item.host)}`,
        `    port: ${item.port}`,
        `    password: ${yamlString(item.password)}`,
        ...(serverName ? [`    sni: ${yamlString(serverName)}`] : []),
        `    skip-cert-verify: ${effectiveCertPin(item) ? 'true' : 'false'}`,
        '    udp: true',
      );
    } else if (proto === 'tuic') {
      const serverName = effectiveHysteriaServerName(item);
      lines.push(
        `  - name: ${yamlString(names[0])}`,
        '    type: tuic',
        `    server: ${yamlString(item.host)}`,
        `    port: ${item.port}`,
        `    uuid: ${yamlString(item.uuid || '')}`,
        `    password: ${yamlString(item.password)}`,
        ...(serverName ? [`    sni: ${yamlString(serverName)}`] : []),
        '    alpn: [h3]',
        `    skip-cert-verify: ${effectiveCertPin(item) ? 'true' : 'false'}`,
        ...(effectiveCertPin(item) ? [`    fingerprint: ${yamlString(effectiveCertPin(item) as string)}`] : []),
        `    congestion-controller: ${normalizeTuicCongestion(item.congestionControl)}`,
        '    udp-relay-mode: native',
        '    reduce-rtt: false',
        '    udp: true',
      );
    } else if (proto === 'ss2022') {
      lines.push(
        `  - name: ${yamlString(names[0])}`,
        '    type: ss',
        `    server: ${yamlString(item.host)}`,
        `    port: ${item.port}`,
        `    cipher: ${SS2022_METHOD}`,
        `    password: ${yamlString(item.password)}`,
        '    udp: true',
      );
    } else if (proto === 'shadowtls') {
      lines.push(
        `  - name: ${yamlString(names[0])}`,'    type: ss',`    server: ${yamlString(item.host)}`,`    port: ${item.port}`,
        `    cipher: ${SHADOWTLS_INNER_METHOD}`,`    password: ${yamlString(item.shadowtlsInnerKey || '')}`,'    udp: false',
        '    plugin: shadow-tls','    plugin-opts:',`      host: ${yamlString(effectiveSni(item.sni || DEFAULT_REALITY_SNI))}`,
        `      password: ${yamlString(item.password)}`,'      version: 3',
      );
    } else if (proto === 'http' || proto === 'socks') {
      lines.push(
        `  - name: ${yamlString(names[0])}`,
        `    type: ${proto === 'socks' ? 'socks5' : 'http'}`,
        `    server: ${yamlString(item.host)}`,
        `    port: ${item.port}`,
        `    username: ${yamlString(item.proxyUsername || 'user')}`,
        `    password: ${yamlString(item.password)}`,
        '    udp: true',
      );
    } else if (isSsh) {
      lines.push(
        `  - name: ${yamlString(names[0])}`,
        '    type: ssh',
        `    server: ${yamlString(item.host)}`,
        `    port: ${item.port}`,
        `    username: ${yamlString(item.sshUsername || 'tip-tunnel')}`,
        `    password: ${yamlString(item.password)}`,
        ...(item.sshHostKey ? [`    host-key: ${yamlString(item.sshHostKey)}`] : []),
        '    udp: false',
      );
    } else {
      sniList.forEach((sni, idx) => {
        lines.push(
          `  - name: ${yamlString(names[idx])}`,
          '    type: anytls',
          `    server: ${yamlString(item.host)}`,
          `    port: ${item.port}`,
          `    password: ${yamlString(item.password)}`,
          `    sni: ${yamlString(sni)}`,
          '    skip-cert-verify: true',
          '    udp: true',
          '    idle-session-check-interval: 30',
          '    idle-session-timeout: 30',
          '    min-idle-session: 1',
        );
      });
    }
  }
  // External subscription proxies (1.2.4) after our own entries.
  for (const outbound of options.extraOutbounds || []) {
    const converted = clashProxyLines(outbound, proxyNames);
    if (!converted) continue;
    proxyNames.push(converted.name);
    lines.push(...converted.lines);
  }
  const rotationOnly =
    !multi && proxyNames.length === effectiveSniList(params).length &&
    normalizeProtocol(params.protocol) === 'anytls' && effectiveSniList(params).length > 1;
  const realityNames = proxyNames.filter((n) => n.includes('· VLESS Reality ·'));
  const realityGroup = multi && realityNames.length > 1 ? 'VLESS Reality (rotating)' : '';
  const selectNames = realityGroup
    ? [...proxyNames.filter((n) => !realityNames.includes(n)), realityGroup]
    : proxyNames;
  lines.push(
    '',
    'proxy-groups:',
    ...(realityGroup
      ? [
          `  - name: ${yamlString(realityGroup)}`,
          '    type: url-test',
          "    url: 'https://www.gstatic.com/generate_204'",
          '    interval: 180',
          '    tolerance: 50',
          '    lazy: true',
          '    proxies:',
          ...realityNames.map((n) => `      - ${yamlString(n)}`),
        ]
      : []),
    '  - name: PROXY',
    rotationOnly ? '    type: url-test' : '    type: select',
    ...(rotationOnly
      ? [
          "    url: 'https://www.gstatic.com/generate_204'",
          '    interval: 180',
          '    tolerance: 50',
          '    lazy: true',
        ]
      : []),
    ...(selectNames.length
      ? ['    proxies:', ...selectNames.map((n) => `      - ${yamlString(n)}`)]
      : ['    proxies: []']),
  );
  lines.push(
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


/** 1.2.40: standard share links a router/common client can import.
 *  AmneziaWG (.conf), MTProto (Telegram-only) and the non-standard
 *  Dokodemo/TUN placeholders are omitted so one unsupported entry
 *  cannot poison the whole subscription import. */
export function subscriptionRawLinks(
  paramsList: LinkParams[],
  extraLinks: string[] = [],
): string[] {
  const own = expandLinkParamsHosts(paramsList)
    .filter((x) => !['amneziawg', 'mtproto', 'dokodemo', 'tun'].includes(normalizeProtocol(x.protocol)))
    .flatMap((x) => directLinksFor(x));
  const supported = /^(anytls|hysteria2|hy2|vless|vmess|trojan|ss|tuic|ssh|shadowtls|wireguard|http|socks5?):\/\//i;
  return [...own, ...extraLinks.filter((x) => supported.test(String(x).trim()))];
}

/** Standard subscription base64: one padded line, UTF-8 links. */
export function encodeSubscriptionBase64(links: string[]): string {
  return Buffer.from(links.join('\n') + '\n', 'utf8').toString('base64');
}

function stripRouterUnsafe(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(stripRouterUnsafe);
  if (!isPlainObject(value)) return value;
  return Object.fromEntries(
    Object.entries(value)
      .filter(([k]) => !k.startsWith('__') && k !== 'domain_resolver')
      .map(([k, v]) => [k, stripRouterUnsafe(v)]),
  );
}

/** 1.2.40: portable sing-box JSON for router panels — outbounds only
 *  (plus standard WireGuard endpoints). The full TipPro config keeps
 *  DNS/TUN/route/selector and the custom AmneziaWG endpoint; strict
 *  router parsers rejected that whole document as "no valid config".
 *  Detour helpers (ShadowTLS) are kept and tags are made unique. */
export function generateSingBoxRouterMulti(
  paramsList: LinkParams[],
  options: { extraOutbounds?: Array<Record<string, unknown>> } = {},
): Record<string, unknown> {
  const full = generateHiddifySingBoxMulti(paramsList, options) as {
    outbounds?: Array<Record<string, unknown>>;
    endpoints?: Array<Record<string, unknown>>;
  };
  const raw = [
    ...(full.outbounds || []).filter((o) => !['selector', 'urltest', 'direct', 'block', 'dns'].includes(String(o.type))),
    ...(full.endpoints || []).filter((o) => o.type === 'wireguard'),
  ];
  const seen = new Set<string>();
  const rename = new Map<string, string>();
  const outbounds: Array<Record<string, unknown>> = raw.map((o) => {
    const clean = stripRouterUnsafe(o) as Record<string, unknown>;
    const base = String(clean.tag || clean.type || 'proxy');
    let tag = base;
    let n = 2;
    while (seen.has(tag)) tag = `${base} · ${n++}`;
    if (!rename.has(base)) rename.set(base, tag);
    seen.add(tag);
    return { ...clean, tag };
  });
  for (const o of outbounds) {
    if (typeof o.detour === 'string' && rename.has(o.detour)) o.detour = rename.get(o.detour);
  }
  const endpoints = outbounds.filter((o) => o.type === 'wireguard');
  const plain = outbounds.filter((o) => o.type !== 'wireguard');
  return {
    outbounds: plain,
    ...(endpoints.length ? { endpoints } : {}),
  };
}

/** Portable Clash YAML for router panels (see generateClashMulti). */
export function generateClashRouterMulti(
  paramsList: LinkParams[],
  options: { extraOutbounds?: Array<Record<string, unknown>> } = {},
): string {
  return generateClashMulti(paramsList, { ...options, router: true });
}

// ---------------------------------------------------------------------------
// External subscription parsing (1.2.4)
// ---------------------------------------------------------------------------
//
// Accepts what real providers return: a base64 link list, plain links
// (anytls/hysteria2/vless/vmess/trojan/ss/tuic/ssh/shadowtls), a
// sing-box JSON config (outbounds), or a Clash/Mihomo YAML (proxies).
// Everything is validated (host/port/credential shape), capped, and
// converted to sing-box outbounds + direct links so it can merge into
// the one TipPro profile and the existing clash/direct outputs.
// Unparseable entries are counted as skipped, never guessed.

export const EXTERNAL_SUB_MAX_ENTRIES = 200;

export interface ExternalSubParseResult {
  links: string[];
  outbounds: Array<Record<string, unknown>>;
  skipped: number;
}

function extName(raw: string, fallback: string): string {
  const name = String(raw || '').trim().slice(0, 80);
  return name && !/[\u0000-\u001f\u007f]/.test(name) ? name : fallback;
}

function validServerPort(host: string, port: number): boolean {
  return isValidHost(host) && Number.isInteger(port) && port >= 1 && port <= 65535;
}

/** One share link -> sing-box outbound(s), or null when unsupported. */
export function outboundFromLink(link: string): Array<Record<string, unknown>> | null {
  const raw = String(link || '').trim();
  if (!raw || raw.length > 4096) return null;
  const schemeMatch = /^([a-z0-9+.-]+):\/\//i.exec(raw);
  if (!schemeMatch) return null;
  const scheme = schemeMatch[1].toLowerCase();

  if (scheme === 'vmess') {
    try {
      const payload = JSON.parse(Buffer.from(raw.slice('vmess://'.length), 'base64').toString('utf8'));
      const host = String(payload.add || '');
      const port = Number(payload.port);
      if (!validServerPort(host, port) || !isValidUuid(payload.id)) return null;
      const name = extName(payload.ps, `VMess ${host}`);
      const outbound: Record<string, unknown> = {
        type: 'vmess', tag: name, server: host, server_port: port,
        uuid: payload.id, security: payload.scy || 'auto', alter_id: Number(payload.aid) || 0,
      };
      if (payload.net === 'ws') {
        outbound.transport = { type: 'ws', path: payload.path || '/', headers: payload.host ? { Host: payload.host } : undefined };
      } else if (payload.net === 'httpupgrade') {
        outbound.transport = { type: 'httpupgrade', path: payload.path || '/', ...(payload.host ? { host: payload.host } : {}) };
      } else if (payload.net === 'grpc') {
        outbound.transport = { type: 'grpc', service_name: payload.path || '' };
      }
      if (payload.tls === 'tls') {
        outbound.tls = { enabled: true, server_name: payload.sni || payload.host || host, insecure: false };
      }
      return [outbound];
    } catch {
      return null;
    }
  }

  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  const host = url.hostname.replace(/^\[|\]$/g, '');
  // Hysteria2 port hopping writes host:port-range in the authority.
  const portText = url.port || (/^(\d+)-\d+$/.exec(decodeURIComponent(url.pathname.replace(/^\//, '')))?.[1] ?? '');
  const port = Number(portText || (scheme === 'ssh' ? 22 : 443));
  if (!validServerPort(host, port)) return null;
  const q = url.searchParams;
  const name = extName(decodeURIComponent(url.hash.replace(/^#/, '')), `${scheme} ${host}`);
  const user = decodeURIComponent(url.username || '');
  const pass = decodeURIComponent(url.password || '');
  const sni = q.get('sni') || q.get('peer') || '';
  const insecure = ['1', 'true'].includes((q.get('insecure') || q.get('allowInsecure') || q.get('allow_insecure') || '').toLowerCase());
  const tls = (alpn?: string[]) => ({
    enabled: true,
    ...(sni && isValidHostname(sni) ? { server_name: sni } : {}),
    insecure,
    ...(alpn ? { alpn } : {}),
  });

  switch (scheme) {
    case 'anytls': {
      const password = user || pass;
      if (!password) return null;
      return [{
        type: 'anytls', tag: name, server: host, server_port: port, password,
        tls: { enabled: true, server_name: isValidHostname(sni) ? sni : effectiveSni(sni), insecure: true },
      }];
    }
    case 'hysteria2':
    case 'hy2': {
      const password = pass ? `${user}:${pass}` : user;
      if (!password) return null;
      const mport = q.get('mport') || '';
      const range = /^(\d+)-(\d+)$/.exec(mport);
      return [{
        type: 'hysteria2', tag: name, server: host,
        ...(range ? { server_ports: [`${range[1]}:${range[2]}`], hop_interval: '30s' } : { server_port: port }),
        password,
        ...(q.get('obfs') === 'salamander' && q.get('obfs-password')
          ? { obfs: { type: 'salamander', password: q.get('obfs-password') } }
          : {}),
        tls: tls(['h3']),
      }];
    }
    case 'trojan': {
      const password = user || pass;
      if (!password) return null;
      const outbound: Record<string, unknown> = { type: 'trojan', tag: name, server: host, server_port: port, password, tls: tls() };
      const type = (q.get('type') || 'tcp').toLowerCase();
      if (type === 'ws') outbound.transport = { type: 'ws', path: q.get('path') || '/', headers: q.get('host') ? { Host: q.get('host') } : undefined };
      else if (type === 'grpc') outbound.transport = { type: 'grpc', service_name: q.get('serviceName') || q.get('service_name') || '' };
      else if (type === 'httpupgrade') outbound.transport = { type: 'httpupgrade', path: q.get('path') || '/', ...(q.get('host') ? { host: q.get('host') } : {}) };
      return [outbound];
    }
    case 'http': {
      if (!user || !pass) return null;
      return [{ type: 'http', tag: name, server: host, server_port: port, username: user, password: pass }];
    }
    case 'socks':
    case 'socks5': {
      if (!user || !pass) return null;
      return [{ type: 'socks', tag: name, server: host, server_port: port, version: '5', username: user, password: pass }];
    }
    case 'tuic': {
      if (!isValidUuid(user) || !pass) return null;
      return [{
        type: 'tuic', tag: name, server: host, server_port: port, uuid: user, password: pass,
        congestion_control: normalizeTuicCongestion(q.get('congestion_control') || q.get('congestion-controller')),
        udp_relay_mode: q.get('udp_relay_mode') || 'native',
        tls: tls(['h3']),
      }];
    }
    case 'ssh': {
      if (!user || !pass) return null;
      return [{ type: 'ssh', tag: name, server: host, server_port: port, user, password: pass }];
    }
    case 'vless': {
      if (!isValidUuid(user)) return null;
      const outbound: Record<string, unknown> = {
        type: 'vless', tag: name, server: host, server_port: port, uuid: user,
      };
      const security = (q.get('security') || '').toLowerCase();
      if (q.get('flow')) outbound.flow = q.get('flow');
      if (security === 'reality') {
        outbound.tls = {
          enabled: true,
          server_name: isValidHostname(sni) ? sni : DEFAULT_REALITY_SNI,
          utls: { enabled: true, fingerprint: q.get('fp') || 'chrome' },
          reality: { enabled: true, public_key: q.get('pbk') || '', short_id: q.get('sid') || '' },
        };
      } else if (security === 'tls') {
        outbound.tls = tls();
      }
      const type = (q.get('type') || 'tcp').toLowerCase();
      if (type === 'ws') {
        outbound.transport = { type: 'ws', path: q.get('path') || '/', headers: q.get('host') ? { Host: q.get('host') } : undefined };
      } else if (type === 'grpc') {
        outbound.transport = { type: 'grpc', service_name: q.get('serviceName') || q.get('service_name') || '' };
      } else if (type === 'httpupgrade') {
        outbound.transport = { type: 'httpupgrade', path: q.get('path') || '/', ...(q.get('host') ? { host: q.get('host') } : {}) };
      }
      return [outbound];
    }
    case 'ss': {
      // ss://base64(method:password)@host:port or ss://method:password@host:port
      let method = '';
      let password = '';
      if (pass) {
        method = user;
        password = pass;
      } else {
        try {
          const decoded = Buffer.from(user, 'base64url').toString('utf8');
          const idx = decoded.indexOf(':');
          if (idx < 1) return null;
          method = decoded.slice(0, idx);
          password = decoded.slice(idx + 1);
        } catch {
          return null;
        }
      }
      if (!method || !password) return null;
      return [{ type: 'shadowsocks', tag: name, server: host, server_port: port, method, password }];
    }
    case 'shadowtls': {
      const password = user || pass;
      const innerKey = q.get('inner_key') || '';
      if (!password || !innerKey) return null;
      const helperTag = `${name}-shadowtls`;
      return [
        {
          type: 'shadowsocks', tag: name, method: q.get('inner_method') || SS2022_METHOD,
          password: innerKey, network: 'tcp', detour: helperTag,
          __clashPlugin: { host: isValidHostname(sni) ? sni : DEFAULT_REALITY_SNI, password },
        },
        {
          type: 'shadowtls', tag: helperTag, server: host, server_port: port, version: 3, password,
          tls: { enabled: true, server_name: isValidHostname(sni) ? sni : DEFAULT_REALITY_SNI, utls: { enabled: true, fingerprint: 'chrome' } },
          __detourOnly: true,
        },
      ];
    }
    case 'wireguard': {
      const privateKey = user;
      const publicKey = q.get('publickey') || q.get('public_key') || '';
      const address = q.get('address') || '';
      if (!isValidWireGuardKey(privateKey) || !isValidWireGuardKey(publicKey)) return null;
      if (!/^\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2}$/.test(address) || !isValidIpv4(address.split('/')[0])) return null;
      const preshared = q.get('presharedkey') || q.get('pre_shared_key') || '';
      if (preshared && !isValidWireGuardKey(preshared)) return null;
      const mtu = Number(q.get('mtu') || WG_DEFAULT_MTU);
      return [{
        type: 'wireguard', tag: name,
        mtu: Number.isInteger(mtu) && mtu >= 576 && mtu <= 1500 ? mtu : WG_DEFAULT_MTU,
        address: [address], private_key: privateKey,
        peers: [{
          address: host, port, public_key: publicKey,
          ...(preshared ? { pre_shared_key: preshared } : {}),
          allowed_ips: [...WG_ALLOWED_IPS],
          persistent_keepalive_interval: WG_KEEPALIVE_SEC,
        }],
      }];
    }
    default:
      return null;
  }
}

const EXTERNAL_LINK_SCHEMES = ['anytls', 'hysteria2', 'hy2', 'vless', 'vmess', 'trojan', 'ss', 'tuic', 'ssh', 'shadowtls', 'wireguard', 'http', 'socks', 'socks5'];

/** Minimal Clash proxies YAML subset: flat fields + one nested level. */
export function parseClashProxies(text: string): Array<Record<string, unknown>> {
  const lines = text.split(/\r?\n/);
  const start = lines.findIndex((l) => /^proxies:\s*$/.test(l));
  if (start < 0) return [];
  const proxies: Array<Record<string, unknown>> = [];
  let current: Record<string, unknown> | null = null;
  let nested: Record<string, unknown> | null = null;
  const scalar = (v: string): unknown => {
    const t = v.trim().replace(/^['"]|['"]$/g, '');
    if (t === 'true') return true;
    if (t === 'false') return false;
    if (/^\d+$/.test(t)) return Number(t);
    if (/^\[.*\]$/.test(t)) return t.slice(1, -1).split(',').map((x) => x.trim().replace(/^['"]|['"]$/g, '')).filter(Boolean);
    return t;
  };
  for (let i = start + 1; i < lines.length; i++) {
    const line = lines[i];
    if (/^\S/.test(line) && line.trim()) break;
    const item = /^(\s*)-\s+(.*)$/.exec(line);
    if (item && item[1].length <= 2) {
      current = {};
      proxies.push(current);
      nested = null;
      const rest = item[2];
      const kv = /^([^:]+):\s*(.*)$/.exec(rest);
      if (kv) current[kv[1].trim()] = scalar(kv[2]);
      continue;
    }
    if (!current) continue;
    const kv = /^(\s+)([^:]+):\s*(.*)$/.exec(line);
    if (!kv) continue;
    const indent = kv[1].length;
    const key = kv[2].trim();
    const value = kv[3];
    if (indent >= 6 && nested) {
      nested[key] = scalar(value);
    } else if (value.trim() === '') {
      nested = {};
      current[key] = nested;
    } else {
      nested = null;
      current[key] = scalar(value);
    }
  }
  return proxies.slice(0, EXTERNAL_SUB_MAX_ENTRIES);
}

/** Clash proxy object -> sing-box outbound(s), or null when unsupported. */
export function outboundFromClashProxy(proxy: Record<string, unknown>): Array<Record<string, unknown>> | null {
  const type = String(proxy.type || '').toLowerCase();
  const host = String(proxy.server || '');
  const port = Number(proxy.port);
  if (!validServerPort(host, port)) return null;
  const name = extName(String(proxy.name || ''), `${type} ${host}`);
  const password = String(proxy.password || '');
  const sni = String(proxy.sni || proxy.servername || '');
  const insecure = proxy['skip-cert-verify'] === true;
  const tls = (alpn?: string[]) => ({
    enabled: true,
    ...(sni && isValidHostname(sni) ? { server_name: sni } : {}),
    insecure,
    ...(alpn ? { alpn } : {}),
  });
  switch (type) {
    case 'anytls':
      return password ? [{ type: 'anytls', tag: name, server: host, server_port: port, password, tls: { enabled: true, server_name: isValidHostname(sni) ? sni : effectiveSni(sni), insecure: true } }] : null;
    case 'hysteria2': {
      if (!password) return null;
      const ports = typeof proxy.ports === 'string' ? /^(\d+)-(\d+)$/.exec(proxy.ports) : null;
      return [{
        type: 'hysteria2', tag: name, server: host,
        ...(ports ? { server_ports: [`${ports[1]}:${ports[2]}`], hop_interval: `${Number(proxy['hop-interval']) || 30}s` } : { server_port: port }),
        password,
        ...(proxy.obfs === 'salamander' && proxy['obfs-password'] ? { obfs: { type: 'salamander', password: String(proxy['obfs-password']) } } : {}),
        tls: tls(['h3']),
      }];
    }
    case 'trojan':
      return password ? [{ type: 'trojan', tag: name, server: host, server_port: port, password, tls: tls() }] : null;
    case 'tuic':
      return isValidUuid(proxy.uuid) && password
        ? [{ type: 'tuic', tag: name, server: host, server_port: port, uuid: proxy.uuid, password, congestion_control: normalizeTuicCongestion(proxy['congestion-controller']), udp_relay_mode: String(proxy['udp-relay-mode'] || 'native'), tls: tls(['h3']) }]
        : null;
    case 'ssh':
      return proxy.username && password
        ? [{ type: 'ssh', tag: name, server: host, server_port: port, user: String(proxy.username), password }]
        : null;
    case 'vless': {
      if (!isValidUuid(proxy.uuid)) return null;
      const outbound: Record<string, unknown> = { type: 'vless', tag: name, server: host, server_port: port, uuid: proxy.uuid };
      if (proxy.flow) outbound.flow = String(proxy.flow);
      const reality = isPlainObject(proxy['reality-opts']) ? (proxy['reality-opts'] as Record<string, unknown>) : null;
      if (reality) {
        outbound.tls = {
          enabled: true, server_name: isValidHostname(sni) ? sni : DEFAULT_REALITY_SNI,
          utls: { enabled: true, fingerprint: String(proxy['client-fingerprint'] || 'chrome') },
          reality: { enabled: true, public_key: String(reality['public-key'] || ''), short_id: String(reality['short-id'] || '') },
        };
      } else if (proxy.tls === true) {
        outbound.tls = tls();
      }
      if (proxy.network === 'ws') {
        const ws = isPlainObject(proxy['ws-opts']) ? (proxy['ws-opts'] as Record<string, unknown>) : {};
        outbound.transport = { type: 'ws', path: String(ws.path || '/') };
      } else if (proxy.network === 'grpc') {
        const grpc = isPlainObject(proxy['grpc-opts']) ? (proxy['grpc-opts'] as Record<string, unknown>) : {};
        outbound.transport = { type: 'grpc', service_name: String(grpc['grpc-service-name'] || '') };
      }
      return [outbound];
    }
    case 'vmess':
      return isValidUuid(proxy.uuid)
        ? [{ type: 'vmess', tag: name, server: host, server_port: port, uuid: proxy.uuid, security: String(proxy.cipher || 'auto'), alter_id: Number(proxy.alterId) || 0, ...(proxy.tls === true ? { tls: tls() } : {}) }]
        : null;
    case 'ss': {
      const plugin = isPlainObject(proxy['plugin-opts']) ? (proxy['plugin-opts'] as Record<string, unknown>) : null;
      if (proxy.plugin === 'shadow-tls' && plugin && password) {
        const helperTag = `${name}-shadowtls`;
        const pluginHost = String(plugin.host || DEFAULT_REALITY_SNI);
        return [
          { type: 'shadowsocks', tag: name, method: String(proxy.cipher || SS2022_METHOD), password, network: 'tcp', detour: helperTag, __clashPlugin: { host: pluginHost, password: String(plugin.password || '') } },
          { type: 'shadowtls', tag: helperTag, server: host, server_port: port, version: 3, password: String(plugin.password || ''), tls: { enabled: true, server_name: isValidHostname(pluginHost) ? pluginHost : DEFAULT_REALITY_SNI, utls: { enabled: true, fingerprint: 'chrome' } }, __detourOnly: true },
        ];
      }
      return password && proxy.cipher
        ? [{ type: 'shadowsocks', tag: name, server: host, server_port: port, method: String(proxy.cipher), password }]
        : null;
    }
    default:
      return null;
  }
}

/**
 * Parses an external subscription body into direct links + sing-box
 * outbounds. Source name prefixes entry names so merged entries stay
 * recognizable next to our own configs.
 */
export function parseExternalSubscription(text: string, sourceName = ''): ExternalSubParseResult {
  const body = String(text || '').trim();
  const links: string[] = [];
  const outbounds: Array<Record<string, unknown>> = [];
  let skipped = 0;
  if (!body) return { links, outbounds, skipped };
  const prefix = sourceName.trim() ? `${sourceName.trim().slice(0, 32)} · ` : '';
  const pushOutbounds = (items: Array<Record<string, unknown>> | null) => {
    if (!items) { skipped++; return; }
    for (const item of items) {
      if (outbounds.length >= EXTERNAL_SUB_MAX_ENTRIES) { skipped++; continue; }
      const tag = typeof item.tag === 'string' ? item.tag : 'external';
      outbounds.push(prefix && !tag.startsWith(prefix) ? { ...item, tag: `${prefix}${tag}` } : item);
    }
  };

  // sing-box JSON config / outbound list.
  if (body.startsWith('{') || body.startsWith('[')) {
    try {
      const parsed = JSON.parse(body);
      const list = Array.isArray(parsed) ? parsed : Array.isArray(parsed?.outbounds) ? parsed.outbounds : null;
      if (list) {
        for (const item of list) {
          if (!isPlainObject(item) || typeof item.type !== 'string') { skipped++; continue; }
          if (['direct', 'block', 'selector', 'urltest', 'dns'].includes(item.type)) continue;
          const tag = extName(String(item.tag || ''), `${item.type} external`);
          pushOutbounds([{ ...item, tag }]);
        }
        return { links, outbounds, skipped };
      }
    } catch {
      // fall through to link parsing
    }
  }

  // Clash/Mihomo YAML.
  if (/^proxies:\s*$/m.test(body)) {
    for (const proxy of parseClashProxies(body)) pushOutbounds(outboundFromClashProxy(proxy));
    return { links, outbounds, skipped };
  }

  // Link list, possibly one base64 blob.
  let lines = body.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const looksLikeLinks = lines.some((l) => EXTERNAL_LINK_SCHEMES.some((s) => l.toLowerCase().startsWith(`${s}://`)));
  if (!looksLikeLinks && /^[A-Za-z0-9+/=_-]+$/.test(body.replace(/\s/g, ''))) {
    try {
      const decoded = Buffer.from(body.replace(/\s/g, ''), 'base64').toString('utf8');
      const decodedLines = decoded.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
      if (decodedLines.some((l) => l.includes('://'))) lines = decodedLines;
    } catch {}
  }
  for (const line of lines.slice(0, EXTERNAL_SUB_MAX_ENTRIES)) {
    const converted = outboundFromLink(line);
    if (!converted) { skipped++; continue; }
    links.push(line);
    pushOutbounds(converted);
  }
  if (lines.length > EXTERNAL_SUB_MAX_ENTRIES) skipped += lines.length - EXTERNAL_SUB_MAX_ENTRIES;
  return { links, outbounds, skipped };
}

/** sing-box outbound -> Mihomo proxy YAML lines, or null when unsupported. */
export function clashProxyLines(
  outbound: Record<string, unknown>,
  usedNames: string[],
): { name: string; lines: string[] } | null {
  if (!isPlainObject(outbound) || outbound.__detourOnly) return null;
  const type = String(outbound.type || '');
  const host = String(outbound.server || '');
  const port = Number(outbound.server_port);
  const ports = Array.isArray(outbound.server_ports) && typeof outbound.server_ports[0] === 'string'
    ? /^(\d+):(\d+)$/.exec(outbound.server_ports[0] as string)
    : null;
  if (!validServerPort(host, ports ? Number(ports[1]) : port)) return null;
  let name = extName(String(outbound.tag || ''), `${type} ${host}`);
  if (usedNames.includes(name)) name = `${name} · ext`;
  if (usedNames.includes(name)) return null;
  const tlsObj = isPlainObject(outbound.tls) ? (outbound.tls as Record<string, unknown>) : {};
  const sni = typeof tlsObj.server_name === 'string' ? tlsObj.server_name : '';
  const insecure = tlsObj.insecure === true;
  const head = [`  - name: ${yamlString(name)}`];
  const serverLines = [
    `    server: ${yamlString(host)}`,
    `    port: ${ports ? Number(ports[1]) : port}`,
  ];
  switch (type) {
    case 'anytls':
      return { name, lines: [...head, '    type: anytls', ...serverLines, `    password: ${yamlString(String(outbound.password || ''))}`, ...(sni ? [`    sni: ${yamlString(sni)}`] : []), '    skip-cert-verify: true', '    udp: true'] };
    case 'hysteria2': {
      const obfs = isPlainObject(outbound.obfs) ? (outbound.obfs as Record<string, unknown>) : null;
      return { name, lines: [...head, '    type: hysteria2', ...serverLines, `    password: ${yamlString(String(outbound.password || ''))}`, ...(sni ? [`    sni: ${yamlString(sni)}`] : []), `    skip-cert-verify: ${insecure ? 'true' : 'false'}`, '    alpn: [h3]', ...(ports ? [`    ports: ${yamlString(`${ports[1]}-${ports[2]}`)}`] : []), ...(obfs?.password ? ['    obfs: salamander', `    obfs-password: ${yamlString(String(obfs.password))}`] : []), '    udp: true'] };
    }
    case 'trojan':
      return { name, lines: [...head, '    type: trojan', ...serverLines, `    password: ${yamlString(String(outbound.password || ''))}`, ...(sni ? [`    sni: ${yamlString(sni)}`] : []), `    skip-cert-verify: ${insecure ? 'true' : 'false'}`, '    udp: true'] };
    case 'tuic':
      return { name, lines: [...head, '    type: tuic', ...serverLines, `    uuid: ${yamlString(String(outbound.uuid || ''))}`, `    password: ${yamlString(String(outbound.password || ''))}`, ...(sni ? [`    sni: ${yamlString(sni)}`] : []), '    alpn: [h3]', `    skip-cert-verify: ${insecure ? 'true' : 'false'}`, `    congestion-controller: ${normalizeTuicCongestion(outbound.congestion_control)}`, '    udp-relay-mode: native', '    udp: true'] };
    case 'ssh':
      return { name, lines: [...head, '    type: ssh', ...serverLines, `    username: ${yamlString(String(outbound.user || ''))}`, `    password: ${yamlString(String(outbound.password || ''))}`, '    udp: false'] };
    case 'vless': {
      const reality = isPlainObject(tlsObj.reality) ? (tlsObj.reality as Record<string, unknown>) : null;
      const transport = isPlainObject(outbound.transport) ? (outbound.transport as Record<string, unknown>) : null;
      return { name, lines: [...head, '    type: vless', ...serverLines, `    uuid: ${yamlString(String(outbound.uuid || ''))}`, `    network: ${transport?.type === 'ws' ? 'ws' : transport?.type === 'grpc' ? 'grpc' : 'tcp'}`, `    tls: ${tlsObj.enabled ? 'true' : 'false'}`, '    udp: true', ...(outbound.flow ? [`    flow: ${String(outbound.flow)}`] : []), ...(sni ? [`    servername: ${yamlString(sni)}`] : []), ...(reality ? ['    client-fingerprint: chrome', '    reality-opts:', `      public-key: ${yamlString(String(reality.public_key || ''))}`, `      short-id: ${yamlString(String(reality.short_id || ''))}`] : []), ...(transport?.type === 'ws' ? ['    ws-opts:', `      path: ${yamlString(String(transport.path || '/'))}`] : []), ...(transport?.type === 'grpc' ? ['    grpc-opts:', `      grpc-service-name: ${yamlString(String(transport.service_name || ''))}`] : [])] };
    }
    case 'vmess':
      return { name, lines: [...head, '    type: vmess', ...serverLines, `    uuid: ${yamlString(String(outbound.uuid || ''))}`, `    alterId: ${Number(outbound.alter_id) || 0}`, `    cipher: ${String(outbound.security || 'auto')}`, '    network: tcp', `    tls: ${tlsObj.enabled ? 'true' : 'false'}`, '    udp: true'] };
    case 'shadowsocks': {
      const plugin = isPlainObject(outbound.__clashPlugin) ? (outbound.__clashPlugin as Record<string, unknown>) : null;
      return { name, lines: [...head, '    type: ss', ...serverLines, `    cipher: ${String(outbound.method || SS2022_METHOD)}`, `    password: ${yamlString(String(outbound.password || ''))}`, '    udp: true', ...(plugin ? ['    plugin: shadow-tls', '    plugin-opts:', `      host: ${yamlString(String(plugin.host || DEFAULT_REALITY_SNI))}`, `      password: ${yamlString(String(plugin.password || ''))}`, '      version: 3'] : [])] };
    }
    default:
      return null;
  }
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
export function parseNftCountersByKey(input: unknown): Record<string, number> {
  const totals: Record<string, number> = {};
  const add = (name: unknown, bytes: unknown) => {
    if (typeof name !== 'string') return;
    const m = /^(anytls|hy2|ssh|vless|vws|vgrpc|vmess|trojan|ss2022|tuic|stls)_(?:in|out)_(\d{1,5})$/.exec(name.trim());
    if (!m) return;
    const proto = m[1] === 'hy2' ? 'hysteria2' : m[1] === 'vws' ? 'vless-ws' : m[1] === 'vgrpc' ? 'vless-grpc' : m[1] === 'stls' ? 'shadowtls' : m[1];
    const key = `${proto}:${Number(m[2])}`;
    const value = typeof bytes === 'number' ? bytes : Number(bytes);
    if (!Number.isFinite(value) || value < 0) return;
    totals[key] = (totals[key] || 0) + value;
  };
  let parsed: unknown = input;
  if (typeof input === 'string') {
    const trimmed = input.trim();
    if (trimmed.startsWith('{')) {
      try { parsed = JSON.parse(trimmed); } catch { parsed = input; }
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
    const re = /counter\s+((?:anytls|hy2|ssh|vless|vws|vgrpc|vmess|trojan|ss2022|tuic|stls)_(?:in|out)_\d{1,5})\s*\{[^}]*?bytes\s+(\d+)/g;
    let m: RegExpExecArray | null;
    while ((m = re.exec(input)) !== null) add(m[1], Number(m[2]));
  }
  return totals;
}

export function parseNftCounters(input: unknown): Record<number, number> {
  const totals: Record<number, number> = {};
  for (const [key, value] of Object.entries(parseNftCountersByKey(input))) {
    const [proto, port] = key.split(':');
    if (proto !== 'anytls') continue;
    totals[Number(port)] = value;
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

export interface NftCounterRule {
  handle: number;
  chain: 'input' | 'output';
  l4: 'tcp' | 'udp';
  port: number;
  counter: string;
  /** Rule already excludes loopback (iifname/oifname != "lo"). */
  excludesLoopback: boolean;
}

/**
 * 1.2.51: parse one line of `nft -a list chain inet anytls_panel
 * input|output` that is one of our per-config counter rules, so old
 * rules (which also counted the panel's own loopback health probe)
 * can be replaced with loopback-excluding ones. Anything else
 * (hop redirects, foreign rules) returns null and is never touched.
 */
export function parseNftCounterRuleLine(line: string, chain: 'input' | 'output'): NftCounterRule | null {
  const m = new RegExp(
    '\\b(tcp|udp)\\s+' + (chain === 'input' ? 'dport' : 'sport') +
    '\\s+(\\d{1,5})\\s+counter\\s+name\\s+"?((?:anytls|hy2|ssh|vless|vws|vgrpc|vmess|trojan|ss2022|tuic|stls)_' +
    (chain === 'input' ? 'in' : 'out') + '_\\d{1,5})"?\\s+# handle (\\d+)',
  ).exec(String(line ?? ''));
  if (!m) return null;
  const port = Number(m[2]);
  if (!port || port > 65535 || !m[3].endsWith(`_${port}`)) return null;
  return {
    handle: Number(m[4]),
    chain,
    l4: m[1] as 'tcp' | 'udp',
    port,
    counter: m[3],
    excludesLoopback: new RegExp((chain === 'input' ? 'iifname' : 'oifname') + '\\s*!=\\s*"?lo"?').test(line),
  };
}

/** nft argv (after the binary) for a loopback-excluding counter rule. */
export function nftCounterRuleArgs(
  chain: 'input' | 'output', l4: 'tcp' | 'udp', port: number, counter: string,
): string[] {
  return [
    'add', 'rule', 'inet', 'anytls_panel', chain,
    chain === 'input' ? 'iifname' : 'oifname', '!=', 'lo',
    l4, chain === 'input' ? 'dport' : 'sport', String(port),
    'counter', 'name', counter,
  ];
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
      protocol: raw.protocol,
      port: raw.port,
      password: raw.password,
      sni: raw.sni ?? '',
      sniList: Array.isArray(raw.sniList) ? raw.sniList : undefined,
      trafficLimitGB: raw.trafficLimitGB ?? 0,
      expireDays: raw.expireDays ?? 0,
      notes: raw.notes ?? '',
      tags: raw.tags ?? [],
      insecure: raw.insecure ?? true,
      obfsEnabled: raw.obfsPassword ? true : raw.obfsEnabled,
      obfsPassword: raw.obfsPassword,
      portHopping: raw.portRangeEnd ? true : raw.portHopping,
      portRangeEnd: raw.portRangeEnd,
      hopIntervalSec: raw.hopIntervalSec,
      tlsSource: raw.tlsSource,
      tuicUuid: raw.tuicUuid,
      tuicCongestion: raw.tuicCongestion,
      userGroup: raw.userGroup,
      expireOnFirstUse: raw.expireOnFirstUse,
      trafficResetDays: raw.trafficResetDays,
      extraHosts: raw.extraHosts,
      outboundId: raw.outboundId,
      deviceLimit: raw.deviceLimit,
      transport: raw.transport,
      transportPath: raw.transportPath,
      transportHost: raw.transportHost,
      mkcpHeaderType: raw.mkcpHeaderType,
      mkcpSeed: raw.mkcpSeed,
      xhttpMode: raw.xhttpMode,
      fallbacks: raw.fallbacks,
      dokodemoAddress: raw.dokodemoAddress,
      dokodemoPort: raw.dokodemoPort,
      dokodemoNetwork: raw.dokodemoNetwork,
      autoRenewDays: raw.autoRenewDays,
      autoRenewResetTraffic: raw.autoRenewResetTraffic,
      hwidLimit: raw.hwidLimit,
      wgAddress: raw.wgAddress,
      awgAddress: raw.awgAddress,
      externalSubs: Array.isArray(raw.externalSubs)
        ? raw.externalSubs.map((s: any) => ({ id: s?.id, name: s?.name, url: s?.url, enabled: s?.enabled }))
        : undefined,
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
      protocol: v.protocol,
      // Legacy AnyTLS rows without SNI get the clean default so links work;
      // Hysteria2 keeps its (possibly empty) TLS server_name as-is.
      sni: v.protocol === 'anytls' ? effectiveSni(v.sni) : v.sni,
      sniList:
        v.protocol === 'anytls'
          ? effectiveSniList({ sni: v.sni, sniList: v.sniList })
          : v.sni
            ? [v.sni]
            : [],
      certPinSha256:
        typeof raw.certPinSha256 === 'string' && /^[0-9a-fA-F:]{32,128}$/.test(raw.certPinSha256)
          ? raw.certPinSha256
          : undefined,
      tlsSource: isTlsSourceProtocol(v.protocol) ? v.tlsSource : undefined,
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
      obfsPassword: v.protocol === 'hysteria2' && v.obfsEnabled ? v.obfsPassword : undefined,
      portRangeEnd: v.protocol === 'hysteria2' && v.portHopping ? v.portRangeEnd : undefined,
      hopIntervalSec: v.protocol === 'hysteria2' ? v.hopIntervalSec : undefined,
      sshUsername: v.protocol === 'ssh' && typeof raw.sshUsername === 'string' && /^tip-[a-z0-9-]{1,24}$/.test(raw.sshUsername) ? raw.sshUsername : undefined,
      sshHostKey: v.protocol === 'ssh' && typeof raw.sshHostKey === 'string' && raw.sshHostKey.length < 2000 ? raw.sshHostKey : undefined,
      realityPrivateKey: v.protocol === 'vless' && typeof raw.realityPrivateKey === 'string' && /^[A-Za-z0-9_-]{40,50}$/.test(raw.realityPrivateKey) ? raw.realityPrivateKey : undefined,
      realityPublicKey: v.protocol === 'vless' && typeof raw.realityPublicKey === 'string' && /^[A-Za-z0-9_-]{40,50}$/.test(raw.realityPublicKey) ? raw.realityPublicKey : undefined,
      realityShortId: v.protocol === 'vless' && typeof raw.realityShortId === 'string' && /^[0-9a-fA-F]{2,16}$/.test(raw.realityShortId) ? raw.realityShortId : undefined,
      wsPath: v.protocol === 'vless-ws' && typeof raw.wsPath === 'string' && /^\/[A-Za-z0-9._~-]{1,64}$/.test(raw.wsPath) ? raw.wsPath : undefined,
      grpcServiceName: v.protocol === 'vless-grpc' && typeof raw.grpcServiceName === 'string' && /^[A-Za-z0-9._~-]{1,64}$/.test(raw.grpcServiceName) ? raw.grpcServiceName : undefined,
      tuicUuid: v.protocol === 'tuic' ? v.tuicUuid : undefined,
      tuicCongestion: v.protocol === 'tuic' ? v.tuicCongestion : undefined,
      shadowtlsInnerKey: v.protocol === 'shadowtls' && typeof raw.shadowtlsInnerKey === 'string' && isValidSs2022Key(raw.shadowtlsInnerKey) ? raw.shadowtlsInnerKey : undefined,
      shadowtlsInnerPort: v.protocol === 'shadowtls' && typeof raw.shadowtlsInnerPort === 'number' && Number.isInteger(raw.shadowtlsInnerPort) ? raw.shadowtlsInnerPort : undefined,
      userGroup: v.userGroup || undefined,
      expireOnFirstUse: v.expireOnFirstUse || undefined,
      firstUsedAt: typeof raw.firstUsedAt === 'string' && Number.isFinite(new Date(raw.firstUsedAt).getTime()) ? raw.firstUsedAt : null,
      trafficResetDays: v.trafficResetDays || undefined,
      lastTrafficResetAt: typeof raw.lastTrafficResetAt === 'string' && Number.isFinite(new Date(raw.lastTrafficResetAt).getTime()) ? raw.lastTrafficResetAt : null,
      lastTrafficAt: typeof raw.lastTrafficAt === 'string' && Number.isFinite(new Date(raw.lastTrafficAt).getTime()) ? raw.lastTrafficAt : null,
      groupId:
        typeof raw.groupId === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(raw.groupId)
          ? raw.groupId
          : undefined,
      inboundId:
        typeof raw.inboundId === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(raw.inboundId)
          ? raw.inboundId
          : undefined,
      inboundUsername:
        typeof raw.inboundUsername === 'string' && /^[A-Za-z0-9_-]{1,32}$/.test(raw.inboundUsername)
          ? raw.inboundUsername
          : undefined,
      sharedServerKey:
        v.protocol === 'ss2022' && typeof raw.sharedServerKey === 'string' && isValidSs2022Key(raw.sharedServerKey)
          ? raw.sharedServerKey
          : undefined,
      inboundTrafficUsedBytes:
        typeof raw.inboundTrafficUsedBytes === 'number' && Number.isFinite(raw.inboundTrafficUsedBytes) && raw.inboundTrafficUsedBytes >= 0
          ? raw.inboundTrafficUsedBytes
          : undefined,
      extraHosts: v.extraHosts.length ? v.extraHosts : undefined,
      outboundId: v.outboundId,
      locationTwin: raw.locationTwin === true ? true : undefined,
      inboundTemplateId:
        typeof raw.inboundTemplateId === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(raw.inboundTemplateId)
          ? raw.inboundTemplateId
          : undefined,
      ipLimit:
        typeof raw.ipLimit === 'number' && Number.isInteger(raw.ipLimit) && raw.ipLimit > 0 && raw.ipLimit <= 100
          ? raw.ipLimit
          : undefined,
      trustedIps: Array.isArray(raw.trustedIps)
        ? raw.trustedIps.filter((x: unknown) => typeof x === 'string' && x.length <= 45).slice(0, 32)
        : undefined,
      deviceLimit: v.deviceLimit || undefined,
      transport: v.transport !== 'tcp' ? v.transport : undefined,
      transportPath: v.transportPath,
      transportHost: v.transportHost,
      mkcpHeaderType: v.mkcpHeaderType,
      mkcpSeed: v.mkcpSeed,
      xhttpMode: v.xhttpMode,
      fallbacks: v.fallbacks.length ? v.fallbacks : undefined,
      dokodemoAddress: v.dokodemoAddress,
      dokodemoPort: v.dokodemoPort,
      dokodemoNetwork: v.dokodemoNetwork,
      autoRenewDays: v.autoRenewDays || undefined,
      autoRenewResetTraffic: v.autoRenewDays ? v.autoRenewResetTraffic : undefined,
      lastAutoRenewAt: typeof raw.lastAutoRenewAt === 'string' && Number.isFinite(new Date(raw.lastAutoRenewAt).getTime()) ? raw.lastAutoRenewAt : null,
      ipBlocked: raw.ipBlocked === true ? true : undefined,
      ipBlockedReason: typeof raw.ipBlockedReason === 'string' ? raw.ipBlockedReason.slice(0, 200) : undefined,
      hwidLimit: v.hwidLimit || undefined,
      seenHwids: Array.isArray(raw.seenHwids) ? raw.seenHwids.filter((x: unknown) => typeof x === 'string' && x.length <= 128).slice(0, 50) : undefined,
      seenIps: normalizeSeenIps(raw.seenIps).length ? normalizeSeenIps(raw.seenIps) : undefined,
      lastDeviceWarnAt: typeof raw.lastDeviceWarnAt === 'string' && Number.isFinite(new Date(raw.lastDeviceWarnAt).getTime()) ? raw.lastDeviceWarnAt : null,
      awgPrivateKey: v.protocol === 'amneziawg' && isValidWireGuardKey(raw.awgPrivateKey) ? (raw.awgPrivateKey as string).trim() : undefined,
      awgPublicKey: v.protocol === 'amneziawg' && isValidWireGuardKey(raw.awgPrivateKey)
        ? wireGuardPublicKeyFromPrivate(raw.awgPrivateKey) || undefined
        : undefined,
      awgPresharedKey: v.protocol === 'amneziawg' && isValidWireGuardKey(raw.awgPresharedKey) ? (raw.awgPresharedKey as string).trim() : undefined,
      awgAddress: v.protocol === 'amneziawg' ? v.awgAddress : undefined,
      awgLastRxBytes: v.protocol === 'amneziawg' && typeof raw.awgLastRxBytes === 'number' && Number.isFinite(raw.awgLastRxBytes) ? raw.awgLastRxBytes : undefined,
      awgLastTxBytes: v.protocol === 'amneziawg' && typeof raw.awgLastTxBytes === 'number' && Number.isFinite(raw.awgLastTxBytes) ? raw.awgLastTxBytes : undefined,
      awgLastHandshakeAt: v.protocol === 'amneziawg' && typeof raw.awgLastHandshakeAt === 'string' && Number.isFinite(new Date(raw.awgLastHandshakeAt).getTime()) ? raw.awgLastHandshakeAt : undefined,
      externalSubs: v.externalSubs.length
        ? v.externalSubs.map((s, i) => {
            const rawSub = Array.isArray(raw.externalSubs)
              ? raw.externalSubs.find((x: any) => x?.url === s.url) || raw.externalSubs[i]
              : null;
            return {
              id: s.id || `ext-${i + 1}`,
              name: s.name,
              url: s.url,
              enabled: s.enabled,
              lastFetchedAt:
                typeof rawSub?.lastFetchedAt === 'string' && Number.isFinite(new Date(rawSub.lastFetchedAt).getTime())
                  ? rawSub.lastFetchedAt
                  : null,
              lastError: typeof rawSub?.lastError === 'string' ? rawSub.lastError.slice(0, 300) : null,
              cachedLinks: Array.isArray(rawSub?.cachedLinks)
                ? rawSub.cachedLinks.filter((l: unknown) => typeof l === 'string' && l.length <= 4096).slice(0, EXTERNAL_SUB_MAX_ENTRIES)
                : undefined,
              cachedOutbounds: Array.isArray(rawSub?.cachedOutbounds)
                ? rawSub.cachedOutbounds.filter((o: unknown) => isPlainObject(o)).slice(0, EXTERNAL_SUB_MAX_ENTRIES)
                : undefined,
            };
          })
        : undefined,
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
  const backupAmneziaWg = normalizeAmneziaWgSettings((data as any).amneziawg);
  const configs: StoredConfig[] = [];
  const seenIds = new Set<string>();
  const seenPorts = new Set<string>();
  for (const rawCfg of (data as any).configs) {
    // 1.2.29: plain WireGuard removed; old backup rows are skipped,
    // never converted or resurrected.
    if (isPlainObject(rawCfg) && String((rawCfg as any).protocol || '') === 'wireguard') continue;
    const normalized = normalizeStoredConfig(rawCfg);
    if (!normalized.ok) return fail(normalized.error || 'Invalid config in backup', normalized.field);
    const cfg = normalized.value;
    if (normalizeProtocol(cfg.protocol) === 'amneziawg') {
      cfg.inboundId = AWG_INBOUND_ID;
      cfg.port = backupAmneziaWg.port;
      cfg.sni = '';
      cfg.sniList = [];
      if (cfg.awgAddress && !isValidWireGuardAddress(backupAmneziaWg, cfg.awgAddress)) {
        cfg.awgAddress = undefined;
      }
    }
    if (seenIds.has(cfg.id)) return fail(`Duplicate config id in backup: ${cfg.id}`);
    // Shared inbound members legitimately share protocol+port (1.2.4);
    // anything else on the same L4 port is still a hard conflict.
    const portKey = cfg.inboundId
      ? `shared:${cfg.inboundId}:${normalizeProtocol(cfg.protocol)}:${cfg.port}`
      : `${isUdpProtocol(cfg.protocol) ? 'udp' : 'tcp'}:${cfg.port}`;
    const l4Key = `${isUdpProtocol(cfg.protocol) ? 'udp' : 'tcp'}:${cfg.port}`;
    if (seenPorts.has(portKey) && !cfg.inboundId) return fail(`Duplicate config port in backup: ${cfg.port}`);
    if (cfg.inboundId) {
      const clash = configs.find(
        (c) => c.port === cfg.port && isUdpProtocol(c.protocol) === isUdpProtocol(cfg.protocol) && c.inboundId !== cfg.inboundId,
      );
      if (clash) return fail(`Duplicate config port in backup: ${cfg.port}`);
    } else if (seenPorts.has(l4Key) || configs.some((c) => c.inboundId && c.port === cfg.port && isUdpProtocol(c.protocol) === isUdpProtocol(cfg.protocol))) {
      return fail(`Duplicate config port in backup: ${cfg.port}`);
    }
    if (!isUdpProtocol(cfg.protocol) && cfg.port === panelPort) return fail(`Config port ${cfg.port} conflicts with the panel port`);
    if (normalizeProtocol(cfg.protocol) === 'amneziawg') {
      if (cfg.awgAddress && configs.some((c) => c.awgAddress === cfg.awgAddress)) {
        return fail(`Duplicate AmneziaWG tunnel address in backup: ${cfg.awgAddress}`);
      }
      if (cfg.awgPublicKey && configs.some((c) => c.awgPublicKey === cfg.awgPublicKey)) {
        return fail('Duplicate AmneziaWG peer key in backup');
      }
    }
    seenIds.add(cfg.id);
    seenPorts.add(portKey);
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
        totp: normalizeAdminTotp(admin.totp),
      },
      serverIp: typeof (data as any).serverIp === 'string' ? (data as any).serverIp : '127.0.0.1',
      panelPort,
      isStandalone: (data as any).isStandalone === true,
      publicHost,
      panelBasePath: normalizeBasePath((data as any).panelBasePath).value || '',
      panelBackendPort:
        typeof (data as any).panelBackendPort === 'number' &&
        Number.isInteger((data as any).panelBackendPort) &&
        (data as any).panelBackendPort >= 1 &&
        (data as any).panelBackendPort <= 65535
          ? (data as any).panelBackendPort
          : undefined,
      ssl: normalizeSslState((data as any).ssl),
      tlsCenter: normalizeTlsCenter((data as any).tlsCenter, configs),
      outboundSettings: normalizeOutboundSettings((data as any).outboundSettings),
      apiTokens: normalizeApiTokens((data as any).apiTokens),
      amneziawg: backupAmneziaWg,
      plans: normalizePlans((data as any).plans),
      inbounds: normalizeStoredInbounds((data as any).inbounds),
      sanaei: normalizeSanaeiSettings((data as any).sanaei),
      sales: normalizeSalesSettings((data as any).sales),
      loginGuard: normalizeLoginGuard((data as any).loginGuard),
      settings,
      configs,
      auditLog,
      migrations: Array.isArray((data as any).migrations)
        ? (data as any).migrations.filter((m: unknown) => typeof m === 'string').slice(0, 50)
        : undefined,
    },
  };
}


/**
 * Server-migration guard (1.2.19): a backup restored on a NEW server must
 * not keep claiming the old box's identity. The certificate and managed
 * proxy site do not travel inside the backup, so an "active" SSL state
 * becomes "pending" (re-point DNS, then Check status / re-issue), an IP
 * publicHost that is not this server's detected IP is cleared so links
 * use the new IP, and serverIp is replaced with the detected one. A
 * domain publicHost is kept: moving the same domain's DNS to the new
 * server is the normal migration path. Pure + unit-tested.
 */
export function sanitizeRestoredServerIdentity(
  data: AppData,
  detectedPublicIp: string,
  now: Date = new Date(),
): { sslDowngraded: boolean; publicHostCleared: boolean } {
  const detected = isValidIpv4(detectedPublicIp) ? detectedPublicIp : '';
  let sslDowngraded = false;
  let publicHostCleared = false;
  if (data.ssl?.domain && data.ssl.status === 'active') {
    data.ssl = {
      ...data.ssl,
      status: 'pending',
      lastError:
        'Restored from a backup: the certificate does not travel with it. Point the domain DNS to this server, then use Check status or re-issue SSL.',
      updatedAt: now.toISOString(),
    };
    sslDowngraded = true;
  }
  if (data.publicHost && isValidIpv4(data.publicHost) && detected && data.publicHost !== detected) {
    data.publicHost = '';
    publicHostCleared = true;
  }
  if (detected) data.serverIp = detected;
  return { sslDowngraded, publicHostCleared };
}

// ---------------------------------------------------------------------------
// Log redaction (live logs + diagnostic report must never leak secrets)
// ---------------------------------------------------------------------------

/**
 * Masks secrets in a log line before it is stored, shown, copied or shared.
 * - every known secret value (config passwords, subscription tokens,
 *   session tokens) is replaced, including its URL-encoded form
 * - anytls:// and hysteria2:// password links, Authorization/Bearer headers,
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

  out = out.replace(/(anytls|hysteria2|hy2|vless|vmess|trojan|ss|tuic|shadowtls):\/\/[^@\s/]+@/gi, '$1://******@');
  out = out.replace(/(ssh:\/\/[^:\s/@]+:)[^@\s/]+@/gi, '$1******@');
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
  out = out.replace(/(obfs[-_]?password\s*[:=]\s*)[^\s,;&"']+/gi, '$1******');
  out = out.replace(/((?:privateKey|private_key|secretKey|realityPrivateKey)"?\s*[:=]\s*"?)[A-Za-z0-9_+/=-]+/gi, '$1******');
  out = out.replace(/\/sub\/[A-Za-z0-9._~-]{8,}/g, '/sub/******');
  out = out.replace(/\btipui_[A-Za-z0-9_-]{16,}/g, 'tipui_******');
  out = out.replace(/\btskey-[A-Za-z0-9_-]+/g, 'tskey-******');
  out = out.replace(/otpauth:\/\/[^\s"']+/gi, 'otpauth://******');
  out = out.replace(/\b(totpSecret|totp_secret)(\s*[:=]\s*)[^\s,;&"']+/gi, '$1$2******');
  out = out.replace(/((?:authKey|auth_key|wgPrivateKey|wgPresharedKey|awgPrivateKey|awgPresharedKey|serverPrivateKey)"?\s*[:=]\s*"?)[A-Za-z0-9_+/=-]+/gi, '$1******');
  out = out.replace(/(wireguard:\/\/)[^@\s/]+@/gi, '$1******@');
  out = out.replace(/\b(PrivateKey|PresharedKey)(\s*=\s*)\S+/gi, '$1$2******');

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

/**
 * 1.2.50: the panel's own health probe TCP-connects to every config
 * port from 127.0.0.1 and immediately closes, so TLS/SSH cores log
 * EOF / connection-reset lines for it. That is probe noise, not a
 * user-facing error: it must never become the diagnostic report's
 * "last error" / stuck point or crowd recent errors. Real failures
 * that merely mention loopback (bind errors, listen failures) are
 * NOT filtered — only connection-teardown wording from loopback.
 * 1.2.51: sshd kex/banner pre-auth teardown has no peer address in
 * the line, so that exact wording is filtered without loopback too;
 * real external errors (Trojan TLS handshake from a public IP,
 * ShadowTLS auth failure, SSH Failed password) still show.
 */
export function isProbeNoiseLog(message: string): boolean {
  const m = String(message ?? '');
  // 1.2.51: sshd pre-auth teardown lines carry NO peer address at all
  // (Armin's 1.2.50 diagnostic: `kex_exchange_identification: read:
  // Connection reset by peer` for every SSH config at diagnostic time,
  // because the panel probe connects and drops before the banner).
  // These wordings only ever mean "peer hung up before auth" — a real
  // SSH failure says Failed password / Invalid user / maximum
  // authentication attempts, which stay visible.
  if (/kex_exchange_identification/i.test(m) &&
      /(reset|closed|eof|broken pipe|connection aborted)/i.test(m)) return true;
  if (/banner exchange/i.test(m) &&
      /(reset|closed|eof|broken pipe|connection aborted)/i.test(m)) return true;
  if (/did not receive identification string/i.test(m)) return true;
  if (/connection (closed|reset) by .*\[preauth\]/i.test(m) &&
      /(127\.0\.0\.1|\[::1\]|::1\b|localhost)/i.test(m)) return true;
  if (!/(127\.0\.0\.1|\[::1\]|::1\b|localhost)/i.test(m)) return false;
  return /(\beof\b|connection reset|reset by peer|broken pipe|connection closed|closed by peer|handshake (error|failure|failed|timeout)|tls.*(eof|reset|closed)|ssh.*(reset|closed|disconnect)|read tcp|write tcp|connection aborted|forcibly closed)/i.test(m);
}

/** Warn/error entries for diagnostics, probe noise removed. */
export function diagnosticErrorEntries(entries: LogEntry[], limit = 20): LogEntry[] {
  return entries
    .filter((e) => (e.level === 'warn' || e.level === 'error') && !isProbeNoiseLog(e.message))
    .slice(-limit);
}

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
  // Only an explicitly anytls-named version counts. A bare x.y.z in panel
  // or Hysteria2 logs (e.g. the panel's own v1.1.1) must never be reported
  // as the anytls-go core version; unknown stays honest.
  const named = /anytls(?:\/|[-_\s]server(?:\s+version)?[\s:]+)v?(\d+)\.(\d+)\.(\d+)/i.exec(t);
  if (named && !(named[1] === '0' && named[2] === '0' && named[3] === '0')) {
    return `v${named[1]}.${named[2]}.${named[3]}`;
  }
  return null;
}

/**
 * Real level of an anytls-go log line. The core writes logrus-style
 * `level=info|warning|error` to stderr too, so "came from stderr" must
 * not turn Listening/info lines into errors in diagnostics.
 */
/** Strip ANSI colour codes (Hysteria2 logs INFO in blue, etc.). */
export function stripAnsi(text: string): string {
  return String(text ?? '').replace(/\x1b\[[0-9;]*m/g, '');
}

/**
 * Real level of a core log line. anytls-go writes logrus-style
 * `level=info|warning|error` to stderr; Hysteria2 writes a bare
 * `INFO`/`WARN`/`ERROR` word (ANSI-coloured) to stderr too. "Came from
 * stderr" must never turn those info lines into errors in diagnostics
 * (1.1.0 bug: Hysteria2 "server up and running" showed as [error]).
 */
export function classifyLogLevel(message: string, fallback: LogLevel = 'info'): LogLevel {
  const text = stripAnsi(String(message ?? ''));
  const m = /\blevel=(trace|debug|info|warn|warning|error|fatal|panic)\b/i.exec(text);
  if (m) {
    const level = m[1].toLowerCase();
    if (level === 'error' || level === 'fatal' || level === 'panic') return 'error';
    if (level === 'warn' || level === 'warning') return 'warn';
    return 'info';
  }
  const bare = /(?:^|[\s\t])(TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL|PANIC)(?=[\s\t]|$)/.exec(text);
  if (bare) {
    const level = bare[1].toLowerCase();
    if (level === 'error' || level === 'fatal' || level === 'panic') return 'error';
    if (level === 'warn' || level === 'warning') return 'warn';
    return 'info';
  }
  return fallback;
}

// ---------------------------------------------------------------------------
// Diagnostic report (one-click, secret-free, shareable)
// ---------------------------------------------------------------------------

export interface DiagnosticProcess {
  remark: string;
  protocol?: string;
  port: number;
  status: string;
  pid: number | null;
  listening: boolean;
  error: string;
  /** Camouflage SNI emitted in links (never a secret). */
  sni: string;
  /** insecure=1 emitted in links; must be true for the self-signed cert. */
  insecure: boolean;
  /** Hysteria2 cert mode: 'domain' (panel SSL cert) or 'pinSHA256' (self-signed). */
  certMode?: string;
  /** Seconds since this process instance started; null when not running. */
  uptimeSeconds?: number | null;
  /** Starts after the first one since panel boot (fluctuation signal). */
  restartCount?: number;
  /** Traffic counted in the last hour from history; null when unknown. */
  trafficLastHourBytes?: number | null;
  /** Hysteria2 local UDP/ufw facts; never an external-open claim. */
  udpFirewall?: DiagnosticUdpFirewall;
  obfs?: string;
  portRangeEnd?: number;
  sshUsername?: string;
  /** TUIC congestion control (never the UUID/password). */
  tuicCongestion?: string;
  tlsSource?: string;
}

export interface DiagnosticUdpFirewall {
  /** Local UDP socket seen by ss/check; this does not prove external reachability. */
  localListening: boolean | null;
  ufwStatus: 'active' | 'inactive' | 'not-installed' | 'unknown';
  ufwRule: 'allowed' | 'not-found' | 'unknown';
  /** The VPS/provider firewall is outside the panel and must be checked there. */
  providerCheckRequired: true;
}

/** Parse `ss -lunp` output for one local UDP listener. */
export function parseSsUdpListening(output: string, port: number): boolean {
  const suffix = `:${port}`;
  return output.split('\n').some((line) => {
    const cols = line.trim().split(/\s+/);
    return cols.some((col) => col === suffix || col.endsWith(suffix));
  });
}

/** Parse `ufw status verbose` for status and an allow rule for one UDP port. */
export function parseUfwUdpRule(
  output: string,
  port: number,
): { ufwStatus: 'active' | 'inactive' | 'unknown'; ufwRule: 'allowed' | 'not-found' | 'unknown' } {
  const statusMatch = /Status:\s*(active|inactive)/i.exec(output);
  if (!statusMatch) return { ufwStatus: 'unknown', ufwRule: 'unknown' };
  const ufwStatus = statusMatch[1].toLowerCase() as 'active' | 'inactive';
  if (ufwStatus === 'inactive') return { ufwStatus, ufwRule: 'unknown' };
  const rule = new RegExp(`^\\s*${port}/udp(?:\\s|$)`, 'im');
  const anyRule = new RegExp(`^\\s*${port}(?:\\s|$)`, 'im');
  return { ufwStatus, ufwRule: rule.test(output) || anyRule.test(output) ? 'allowed' : 'not-found' };
}

export interface DiagnosticInput {
  generatedAt: string;
  panelVersion: string;
  coreVersion: string;
  coreInstalled: boolean;
  hysteriaVersion?: string;
  hysteriaInstalled?: boolean;
  xrayVersion?: string;
  singboxVersion?: string;
  singboxInstalled?: boolean;
  xrayInstalled?: boolean;
  standalone: boolean;
  osInfo: string;
  uptimeSeconds: number;
  publicHost: string;
  panelPort: number;
  panelListening: boolean;
  /** Actual bind of this panel process (1.2.49). With domain HTTPS the
   *  panel listens on the internal backend port on 127.0.0.1 and Caddy
   *  owns the public httpsPort, so settings panelPort is NOT the listen
   *  port; diagnostics must probe/report this one. */
  panelListenPort?: number;
  panelBindHost?: string;
  panelBackendPort?: number | null;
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
  /** Resource headroom + consolidated core counts (1.2.27). */
  resources?: {
    ramTotalMB: number;
    ramAvailableMB: number;
    swapUsedMB: number;
    panelRssMB: number;
    tunnelProcesses: number;
    processesByCore: Record<string, number>;
    failedConfigs: number;
    eagainFailures: number;
  } | null;
  /** Domain HTTPS state (1.0.6); domain is not a secret, path stays masked. */
  ssl?: {
    domain: string;
    status: string;
    provider: string;
    httpsPort: number | null;
    expiresAt: string | null;
    issuer?: string | null;
    issuedAt?: string | null;
    certDomains?: string[];
    lastError: string | null;
  } | null;
  /** Whether a secret panel path is set, and its masked form. */
  secretPathSet?: boolean;
  secretPathMasked?: string;
  /** Panel login address with the secret segment masked. */
  panelUrlMasked?: string;
  subscriptionUrl?: string;
  processes: DiagnosticProcess[];
  /** AmneziaWG interface summary (1.2.12); never carries keys. */
  amneziawg?: {
    installed: boolean;
    moduleLoaded: boolean;
    interfaceUp: boolean;
    syncOk?: boolean | null;
    syncError?: string | null;
    port: number;
    subnet: string;
    peerCount: number;
    activePeerCount: number;
    hasObfuscation: boolean;
    peers?: Array<{ remark: string; lastHandshakeAt?: string | null; rxBytes?: number | null; txBytes?: number | null }>;
  } | null;
  /** Tailscale outbound names only (auth keys never leave). */
  tailscaleOutbounds?: string[];
  /** Tor/Psiphon location outbounds: name/type/country/state only. */
  locationOutbounds?: string[];
  /** Security summary (1.2.14): counts/booleans only, never the TOTP
   *  secret or full blocked/customer IPs. */
  security?: {
    totpEnabled: boolean;
    blockedIpCount: number;
    planCount: number;
    deviceOverLimitCount: number;
  };
  /** Recent warn/error lines, already redacted by the caller. */
  recentErrors: string[];
  /** 1.2.40 «گزارش تشخیصی برای آنا» extras. All values are masked again
   *  by buildDiagnosticReport; callers must still never pass raw secrets. */
  ana?: {
    recentActions: Array<{ t: string; action: string; detail: string }>;
    stuckPoint: string;
    lastError: { code: string; text: string; at: string } | null;
    network: { pingMs: number | null; pingTarget: string; pingError: string | null };
    settingsMasked: Record<string, string | number | boolean>;
    selfTest: Array<{ name: string; ok: boolean | null; detail: string }>;
    counts: {
      inbounds: number;
      configs: number;
      users: number;
      activeUsers?: number;
      onlineUsers?: number;
      enabledConfigs: number;
      byProtocol: Record<string, number>;
    };
  };
}

/** Mask UUIDs on top of the standard log redaction (diagnostic-for-Ana). */
export function sanitizeDiagnosticText(text: string): string {
  return redactLogText(String(text ?? '')).replace(
    /\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b/g,
    '********-****-****-****-************',
  );
}

export const ANTI_LEAK_CHECKLIST_FA: string[] = [
  'اشتراک تازه را در TipPro اضافه/به‌روز کن و سرور خودت را انتخاب کن.',
  'Settings ← Inbound ← Service mode = VPN (نه Proxy و نه System proxy)؛ Strict route را دست نزن.',
  'Settings ← Routing ← Region = Other (سایر)؛ اگر Iran ماند، قانون Sites in Iran / سایت‌های ایران را خاموش کن تا مقصدهای ایرانی Direct نروند و IP ایران دیده نشود.',
  'همان‌جا App-based routing خاموش، Auto selection based on region خاموش، Android services خاموش، Ads and malware خاموش (روشنش تبلیغات را می‌بندد) و Bypass LAN روشن بماند.',
  'Resolve destination خاموش و IPv6 = Off (IPv4 only).',
  'Settings ← DNS: ‏Remote DNS روی tcp://8.8.8.8 (یا https://1.1.1.1/dns-query)، ‏Remote DNS domain strategy = IPv4 only، ‏Turn on fake DNS خاموش، Outbound server resolver روی 1.1.1.1 بماند. Private DNS اندروید هم خاموش/خودکار باشد.',
  'اگر تبلیغ یا ویدیو هنوز گیر کرد: Settings ← Routing ← افزودن قانون با Protocol = QUIC و Outbound if match = Block تا اپ سریع به HTTPS روی TCP برگردد.',
  'قطع و وصل کن، کش اپ تبلیغاتی را پاک کن و با تست نشت IP/DNS بررسی کن: فقط IP و DNS سرور خودت باید دیده شود.',
];

export const ANTI_LEAK_CHECKLIST_EN: string[] = [
  'Add/update the new subscription in TipPro and select your own server.',
  'Settings > Inbound > Service mode = VPN (not Proxy, not System proxy); leave Strict route untouched.',
  'Settings > Routing > Region = Other; if it stays Iran, turn off the Sites in Iran rule so Iranian destinations do not go Direct and expose your Iran IP.',
  'Same screen: App-based routing off, Auto selection based on region off, Android services off, Ads and malware off (it blocks ads), Bypass LAN on.',
  'Resolve destination off and IPv6 = Off (IPv4 only).',
  'Settings > DNS: Remote DNS tcp://8.8.8.8 (or https://1.1.1.1/dns-query), Remote DNS domain strategy = IPv4 only, Turn on fake DNS off, Outbound server resolver stays 1.1.1.1. Android Private DNS off/automatic too.',
  'If ads or video still stall: Settings > Routing > add a rule with Protocol = QUIC and Outbound if match = Block so apps fall back to HTTPS over TCP quickly.',
  'Reconnect, clear the ad app cache, and verify with an IP/DNS leak test: only your own server IP/DNS should appear.',
];

/** Kernel peer verdict (1.2.28): distinguishes UDP never reaching the
 *  server (no handshake) from handshake-without-traffic (NAT/DNS/MTU). */
export function kernelPeerVerdict(
  peer: { lastHandshakeAt?: string | null; rxBytes?: number | null; txBytes?: number | null },
  nowMs: number = Date.now(),
): 'no-handshake' | 'handshake-no-traffic' | 'traffic' | 'stale-handshake' {
  const hs = peer.lastHandshakeAt ? new Date(peer.lastHandshakeAt).getTime() : NaN;
  if (!Number.isFinite(hs) || hs <= 0) return 'no-handshake';
  const rx = peer.rxBytes || 0;
  const tx = peer.txBytes || 0;
  if (rx > 0 && tx > 0) return nowMs - hs > 10 * 60_000 ? 'stale-handshake' : 'traffic';
  return 'handshake-no-traffic';
}

export function buildDiagnosticReport(input: DiagnosticInput, lang: 'fa' | 'en' = 'fa'): string {
  const fa = lang === 'fa';
  const L = {
    title: fa ? 'گزارش تشخیصی TipUI (بدون رمز و توکن)' : 'TipUI diagnostic report (no passwords/tokens)',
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
    processes: fa ? 'پروسس‌های تونل (AnyTLS/VLESS/VMess/Hysteria2/TUIC/ShadowTLS/SSH)' : 'Tunnel processes (AnyTLS/VLESS/VMess/Hysteria2/TUIC/ShadowTLS/SSH)',
    noConfigs: fa ? 'کانفیگی وجود ندارد' : 'no configs',
    pid: 'PID',
    errors: fa ? 'خطاهای اخیر (پاک‌سازی‌شده)' : 'Recent errors (redacted)',
    noErrors: fa ? 'خطای اخیری ثبت نشده' : 'no recent errors',
    checklist: fa ? 'چک‌لیست ضدنشست سمت کلاینت (TipPro)' : 'Client anti-leak checklist (TipPro)',
    ssl: fa ? 'HTTPS دامنه (SSL)' : 'Domain HTTPS (SSL)',
    sslNone: fa ? 'فعال نیست' : 'not active',
    secretPath: fa ? 'مسیر مخفی پنل' : 'Secret panel path',
    secretPathSet: fa ? 'تنظیم شده (ماسک‌شده)' : 'set (masked)',
    secretPathNone: fa ? 'تنظیم نشده (ریشه)' : 'not set (root)',
    panelUrl: fa ? 'آدرس ورود پنل (ماسک‌شده)' : 'Panel login address (masked)',
    subscriptionUrl: fa ? 'آدرس اشتراک HTTPS' : 'HTTPS subscription address',
    udpFirewall: fa ? 'فایروال UDP محلی' : 'Local UDP firewall',
    providerFirewallWarning: fa
      ? 'هشدار: روشن بودن پروسس و باز بودن ufw محلی یعنی پورت از بیرون باز است نیست؛ UDP این پورت باید در فایروال ارائه‌دهنده/VPS هم جداگانه باز باشد.'
      : 'Warning: a running process and local ufw rule do not prove external reachability; this UDP port must also be opened separately in the VPS/provider firewall.',
    yes: fa ? 'بله' : 'yes',
    no: fa ? 'نه' : 'no',
  };

  const lines: string[] = [];
  lines.push(`=== ${L.title} ===`);
  lines.push(`${L.generated}: ${input.generatedAt}`);
  if (input.ana) {
    const a = input.ana;
    const clean = sanitizeDiagnosticText;
    lines.push('');
    lines.push(fa ? '-- گزارش تشخیصی برای آنا --' : '-- Diagnostic report for Ana --');
    lines.push(
      `${fa ? 'شمارش' : 'Counts'}: ${fa ? 'اینباند' : 'inbounds'}=${a.counts.inbounds} ` +
        `${fa ? 'کانفیگ' : 'configs'}=${a.counts.configs} ${fa ? 'فعال' : 'enabled'}=${a.counts.enabledConfigs} ` +
        `${fa ? 'کاربر/پروفایل' : 'users/profiles'}=${a.counts.users} ` +
        `${fa ? 'کاربر فعال' : 'active users'}=${a.counts.activeUsers ?? a.counts.users} ` +
        `${fa ? 'کاربر آنلاین' : 'online users'}=${a.counts.onlineUsers ?? 0}`,
    );
    const byProto = Object.entries(a.counts.byProtocol).sort().map(([k, v]) => `${k}=${v}`).join(' ');
    lines.push(`${fa ? 'کانفیگ به تفکیک پروتکل' : 'Configs by protocol'}: ${byProto || L.none}`);
    lines.push(
      `${fa ? 'شبکه و پینگ' : 'Network & ping'}: ping ${a.network.pingTarget} = ` +
        `${a.network.pingMs === null ? (fa ? 'ناموفق' : 'failed') : `${a.network.pingMs}ms`}` +
        `${a.network.pingError ? ` (${clean(a.network.pingError)})` : ''}` +
        ` | ${fa ? 'IP خروجی' : 'exit IP'}: ${input.egress.ipv4 || L.egressUnknown}`,
    );
    lines.push(`${fa ? 'نقطه گیر فعلی' : 'Current stuck point'}: ${clean(a.stuckPoint) || (fa ? 'موردی دیده نشد' : 'none detected')}`);
    lines.push(
      a.lastError
        ? `${fa ? 'آخرین خطا' : 'Last error'}: [${a.lastError.at}] code=${clean(a.lastError.code)} ${clean(a.lastError.text)}`
        : `${fa ? 'آخرین خطا' : 'Last error'}: ${fa ? 'خطایی ثبت نشده' : 'none recorded'}`,
    );
    lines.push(fa ? 'خودآزمایی:' : 'Self-test:');
    for (const item of a.selfTest) {
      lines.push(`  ${item.ok === null ? '?' : item.ok ? 'OK' : 'FAIL'} ${clean(item.name)}${item.detail ? ` — ${clean(item.detail)}` : ''}`);
    }
    lines.push(fa ? 'تنظیمات (راز پوشیده):' : 'Settings (secrets masked):');
    for (const [key, value] of Object.entries(a.settingsMasked)) {
      const secretKey = /pass|token|secret|key|uuid|credential|auth/i.test(key);
      lines.push(`  ${key}=${secretKey ? '******' : clean(String(value))}`);
    }
    lines.push(fa ? 'آخرین اقدام‌ها:' : 'Recent actions:');
    if (!a.recentActions.length) lines.push(`  ${fa ? 'اقدامی ثبت نشده' : 'none recorded'}`);
    for (const act of a.recentActions.slice(-15)) {
      lines.push(`  [${act.t}] ${clean(act.action)}${act.detail ? ` — ${clean(act.detail)}` : ''}`);
    }
    lines.push('');
  }
  lines.push(`${L.panel}: ${input.panelVersion}`);
  lines.push(`${L.core}: ${input.coreInstalled ? input.coreVersion : L.coreMissing}`);
  lines.push(
    `${fa ? 'نسخه هسته Hysteria2' : 'Hysteria2 core version'}: ${
      input.hysteriaInstalled ? input.hysteriaVersion || 'unknown' : L.coreMissing
    }`,
  );
  lines.push(
    `${fa ? 'نسخه هسته Xray' : 'Xray core version'}: ${
      input.xrayInstalled ? input.xrayVersion || 'unknown' : L.coreMissing
    }`,
  );
  lines.push(
    `${fa ? 'نسخه هسته sing-box' : 'sing-box core version'}: ${
      input.singboxInstalled ? input.singboxVersion || 'unknown' : L.coreMissing
    }`,
  );
  lines.push(`${L.standalone}: ${input.standalone ? L.yes : L.no}`);
  lines.push(`${L.os}: ${input.osInfo}`);
  lines.push(`${L.uptime}: ${input.uptimeSeconds}`);
  lines.push(`${L.publicHost}: ${input.publicHost || L.auto}`);
  const listenPort = input.panelListenPort ?? input.panelPort;
  const listenAddr = `${input.panelBindHost || '0.0.0.0'}:${listenPort}`;
  lines.push(
    (fa ? 'پورت گوش‌دادن پنل' : 'Panel listen port') +
      `: ${listenAddr} (${input.panelListening ? L.listening : L.notListening})` +
      (listenPort !== input.panelPort
        ? fa
          ? ` | پورت تنظیمات=${input.panelPort}` +
            (input.ssl?.httpsPort ? ` | HTTPS عمومی=${input.ssl.httpsPort} (Caddy پروکسی به بک‌اند داخلی)` : '')
          : ` | settings panelPort=${input.panelPort}` +
            (input.ssl?.httpsPort ? ` | public HTTPS=${input.ssl.httpsPort} (Caddy proxies to internal backend)` : '')
        : ''),
  );
  const ssl = input.ssl;
  if (ssl && ssl.domain) {
    lines.push(
      `${L.ssl}: ${ssl.status} domain=${ssl.domain} provider=${ssl.provider}` +
        ` httpsPort=${ssl.httpsPort ?? input.panelPort}` +
        `${ssl.expiresAt ? ` expires=${ssl.expiresAt}` : ''}` +
        `${ssl.lastError ? ` error: ${ssl.lastError}` : ''}`,
    );
    if (ssl.issuer || ssl.issuedAt || ssl.certDomains?.length) {
      lines.push(
        `${fa ? 'گواهی' : 'Certificate'}: issuer=${ssl.issuer || '?'} issued=${ssl.issuedAt || '?'} ` +
          `expires=${ssl.expiresAt || '?'} domains=${(ssl.certDomains || []).join(',') || ssl.domain}`,
      );
    }
  } else {
    lines.push(`${L.ssl}: ${L.sslNone}`);
  }
  // 1.2.49: derive from the masked form too, so the line can never say
  // "not set (root)" while the masked login URL shows /n***.
  const secretSet =
    input.secretPathSet ??
    Boolean(input.secretPathMasked && input.secretPathMasked !== '(none)');
  lines.push(
    `${L.secretPath}: ${secretSet ? `${L.secretPathSet} ${input.secretPathMasked || ''}`.trim() : L.secretPathNone}`,
  );
  if (input.panelUrlMasked) lines.push(`${L.panelUrl}: ${input.panelUrlMasked}`);
  if (input.subscriptionUrl) lines.push(`${L.subscriptionUrl}: ${input.subscriptionUrl}`);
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
  if (input.resources) {
    const r = input.resources;
    const byCore = Object.entries(r.processesByCore).map(([k, v]) => `${k}=${v}`).join(' ');
    lines.push(
      fa
        ? `منابع سرور: RAM کل=${r.ramTotalMB}MB در دسترس=${r.ramAvailableMB}MB swap مصرفی=${r.swapUsedMB}MB حافظه پنل=${r.panelRssMB}MB پروسس تونل=${r.tunnelProcesses} (${byCore}) کانفیگ خراب=${r.failedConfigs} خطای EAGAIN=${r.eagainFailures}`
        : `Server resources: RAM total=${r.ramTotalMB}MB available=${r.ramAvailableMB}MB swap used=${r.swapUsedMB}MB panel RSS=${r.panelRssMB}MB tunnel processes=${r.tunnelProcesses} (${byCore}) failed configs=${r.failedConfigs} EAGAIN failures=${r.eagainFailures}`,
    );
    if (r.ramAvailableMB < 128) {
      lines.push(fa
        ? 'هشدار منابع: حافظه در دسترس کم است؛ لوکیشن/پروفایل کمتر یا RAM بیشتر لازم است، وگرنه پروسس‌ها با EAGAIN بالا نمی‌آیند.'
        : 'Resource warning: available RAM is low; use fewer locations/profiles or more RAM, otherwise cores fail to spawn with EAGAIN.');
    }
  }
  const ta = input.trafficAccounting;
  lines.push(
    `${L.traffic}: ${ta.enabled ? L.trafficOn : L.trafficOff}, method=${ta.method}` +
      `${ta.lastSyncAt ? `, ${L.lastSync}: ${ta.lastSyncAt}` : ''}${ta.error ? `, error: ${ta.error}` : ''}`,
  );
  const peerLines = (label: string, port: number, peers?: Array<{ remark: string; lastHandshakeAt?: string | null; rxBytes?: number | null; txBytes?: number | null }>) => {
    for (const peer of peers || []) {
      const verdict = kernelPeerVerdict(peer, new Date(input.generatedAt).getTime());
      lines.push(
        `  ${label} peer ${peer.remark}: lastHandshake=${peer.lastHandshakeAt || 'never'} rx=${peer.rxBytes ?? 0}B tx=${peer.txBytes ?? 0}B verdict=${verdict}` +
          (verdict === 'no-handshake'
            ? fa
              ? ` — هیچ هندشیکی به سرور نرسیده؛ UDP پورت ${port} یا در فایروال ارائه‌دهنده بسته است یا روی مسیر ایران فیلتر می‌شود (پورت جایگزین 53/udp یا 8443/udp در تنظیمات ${label}؛ 443/udp دست Caddy است)`
              : ` — no handshake ever reached the server; UDP ${port} is blocked by the provider firewall or filtered on the path (try alternate port 53/udp or 8443/udp in ${label} settings; 443/udp is Caddy HTTP/3)`
            : verdict === 'handshake-no-traffic'
              ? fa ? ' — هندشیک هست ولی ترافیک رد نشده؛ NAT/DNS/MTU را بررسی کن' : ' — handshake present but no traffic passed; check NAT/DNS/MTU'
              : ''),
      );
    }
  };
  if (input.amneziawg) {
    lines.push(
      `AmneziaWG (${AWG_INTERFACE}): awg=${input.amneziawg.installed ? L.yes : L.no} module=${input.amneziawg.moduleLoaded ? L.yes : L.no} up=${input.amneziawg.interfaceUp ? L.yes : L.no} sync=${input.amneziawg.syncOk === true ? 'ok' : input.amneziawg.syncOk === false ? 'FAILED' : 'never'}${input.amneziawg.syncError ? ` syncError=${input.amneziawg.syncError}` : ''} port=${input.amneziawg.port}/udp subnet=${input.amneziawg.subnet} peers=${input.amneziawg.activePeerCount}/${input.amneziawg.peerCount} obfuscation=${input.amneziawg.hasObfuscation ? L.yes : L.no} counting=per-peer`,
    );
    if (!input.amneziawg.installed || !input.amneziawg.moduleLoaded) {
      lines.push(
        fa
          ? 'هشدار AmneziaWG: ابزار awg یا ماژول کرنلی amneziawg روی سرور نیست؛ آپدیت پنل (install.sh) را اجرا کن تا از PPA رسمی amnezia نصب شود. تا آن وقت کاربر AmneziaWG وصل نمی‌شود و پنل صادقانه خطا می‌دهد. پورت UDP هم باید در فایروال ارائه‌دهنده باز باشد و UDP ممکن است روی اینترنت ایران محدود باشد.'
          : 'AmneziaWG warning: the awg tool or the amneziawg kernel module is missing on the server; run the panel update (install.sh) to install them from the official amnezia PPA. Until then AmneziaWG users cannot connect and the panel reports that honestly. The UDP port must also be open in the provider firewall, and UDP may be restricted on Iranian networks.',
      );
    }
  }
  if (input.amneziawg) peerLines('AmneziaWG', input.amneziawg.port, input.amneziawg.peers);
  if (input.tailscaleOutbounds?.length) {
    lines.push(`Tailscale outbounds: ${input.tailscaleOutbounds.join(', ')} (auth key masked)`);
  }
  if (input.locationOutbounds?.length) {
    lines.push(`Location outbounds (Tor/Psiphon, TCP only): ${input.locationOutbounds.join(', ')}`);
  }
  if (input.security) {
    lines.push(
      fa
        ? `امنیت: احراز دومرحله‌ای=${input.security.totpEnabled ? L.yes : L.no}، IP مسدود ورود=${input.security.blockedIpCount}، پلن ذخیره‌شده=${input.security.planCount}، کاربر بالاتر از سقف دستگاه (فقط هشدار)=${input.security.deviceOverLimitCount}`
        : `Security: two-factor=${input.security.totpEnabled ? L.yes : L.no}, blocked login IPs=${input.security.blockedIpCount}, saved plans=${input.security.planCount}, users over device limit (warning only)=${input.security.deviceOverLimitCount}`,
    );
  }
  lines.push('');
  lines.push(`-- ${L.processes} --`);
  if (input.processes.length === 0) {
    lines.push(L.noConfigs);
  } else {
    for (const p of input.processes) {
      lines.push(
        `- ${p.remark} [${p.protocol || 'anytls'}] :${p.port}${p.protocol === 'hysteria2' || p.protocol === 'tuic' || p.protocol === 'amneziawg' ? '/udp' : '/tcp'} status=${p.status} ${L.pid}=${p.pid ?? '-'} ` +
          `${p.listening ? L.listening : L.notListening} ` +
          (p.protocol === 'hysteria2'
            ? `cert=${p.certMode || (p.insecure ? 'pinSHA256' : 'domain')} server_name=${p.sni || L.none} insecure=${p.insecure ? '1' : '0'} obfs=${p.obfs || 'off'}${p.portRangeEnd ? ` hop=${p.port}-${p.portRangeEnd}/udp` : ''}`
            : p.protocol === 'ssh'
              ? `ssh_user=${p.sshUsername || '-'} shell=disabled forwarding=local-only`
              : p.protocol === 'vless'
                ? `reality_dest=${p.sni || L.none} flow=${REALITY_FLOW}`
                : p.protocol === 'vless-ws'
                  ? `transport=ws security=none`
                  : p.protocol === 'vless-grpc'
                    ? `transport=grpc security=none`
                    : p.protocol === 'vmess'
                      ? `transport=tcp alterId=0`
                      : p.protocol === 'trojan'
                        ? `cert=${p.certMode || (p.insecure ? 'pinSHA256' : 'domain')} server_name=${p.sni || L.none}`
                        : p.protocol === 'tuic'
                          ? `transport=udp/quic alpn=h3 congestion=${p.tuicCongestion || 'bbr'} cert=${p.certMode || (p.insecure ? 'pinSHA256' : 'domain')} server_name=${p.sni || L.none}`
                          : p.protocol === 'ss2022'
                            ? `method=${SS2022_METHOD} network=tcp+udp`
                            : p.protocol === 'amneziawg'
                                ? `transport=udp interface=${AWG_INTERFACE} counting=per-peer`
                      : `sni=${p.sni || L.none} insecure=${p.insecure ? '1' : '0'}`) +
          ` uptime=${p.uptimeSeconds ?? '-'}s restarts=${p.restartCount ?? 0}` +
          ` traffic1h=${p.trafficLastHourBytes ?? '-'}B` +
          `${p.error ? ` error: ${p.error}` : ''}`,
      );
      if ((p.protocol === 'hysteria2' || p.protocol === 'tuic') && p.udpFirewall) {
        const fw = p.udpFirewall;
        lines.push(
          `  ${L.udpFirewall}: ${p.port}/udp local_ss=${fw.localListening === null ? 'unknown' : fw.localListening ? 'listening' : 'not-listening'} ` +
            `ufw=${fw.ufwStatus} ufw_rule=${fw.ufwRule} provider_firewall=check-required`,
        );
        lines.push(`  ${L.providerFirewallWarning}`);
      }
    }
  }
  lines.push('');
  lines.push(`-- ${L.errors} --`);
  if (input.recentErrors.length === 0) lines.push(L.noErrors);
  else for (const e of input.recentErrors.slice(-20)) lines.push(sanitizeDiagnosticText(e));
  lines.push('');
  lines.push(`-- ${L.checklist} --`);
  const checklist = fa ? ANTI_LEAK_CHECKLIST_FA : ANTI_LEAK_CHECKLIST_EN;
  checklist.forEach((item, i) => lines.push(`${i + 1}. ${item}`));
  return lines.join('\n') + '\n';
}

/** Port occupant classification (1.2.20). The 1.2.19 diagnostic showed
 *  AnyTLS failed on 20000/tcp with the port listening, but the panel
 *  could not say WHO held it, and the old reclaim only matched the
 *  exact `anytls-server -l 0.0.0.0:<port>` cmdline. A core is OURS
 *  when its binary is one of the panel's cores AND it points at this
 *  panel (config path under the data dir, or a listen arg naming the
 *  port). Anything else is foreign and is never killed — but now it
 *  is named in the error so the admin can act. */
export const PANEL_CORE_BINARIES = ['anytls-server', 'anytls', 'sing-box', 'xray', 'hysteria', 'hysteria2', 'tor', 'psiphon-tunnel-core', 'psiphon'];
export function classifyPortOccupant(opts: {
  cmdline: string; exePath?: string; port: number; dataDir: string;
}): { ours: boolean; name: string } {
  const cmdline = String(opts.cmdline || '').replace(/\0/g, ' ').trim();
  const argv0 = cmdline.split(/\s+/)[0] || '';
  const exeBase = (opts.exePath || argv0).split('/').filter(Boolean).pop() || 'unknown';
  const name = exeBase.replace(/\s*\(deleted\)$/, '');
  if (!PANEL_CORE_BINARIES.includes(name)) return { ours: false, name };
  const pointsAtPanel = cmdline.includes(opts.dataDir) ||
    cmdline.includes('/anytls-panel/tor/') || cmdline.includes('/anytls-panel/psiphon/');
  const listenArg = new RegExp(`(^|[\\s:=])[^\\s]*:${opts.port}(\\s|$)`).test(cmdline) ||
    cmdline.includes(`0.0.0.0:${opts.port}`) || cmdline.includes(`:${opts.port} `) ||
    cmdline.endsWith(`:${opts.port}`);
  return { ours: pointsAtPanel || listenArg, name };
}
