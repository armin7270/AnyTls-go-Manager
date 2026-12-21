// TipUI 1.2.36 — Sanaei (3x-ui) superset backend helpers.
// Pure, testable logic only: no filesystem, network or process access.
// server/core.ts re-exports the pieces the panel builders need and
// server.ts wires the HTTP routes. Secrets (bot tokens, node tokens,
// preset credentials) are write-only: every view/backup helper here
// strips or masks them, and nothing in this file logs.

import crypto from 'crypto';

// ---------------------------------------------------------------------------
// Transports (mKCP / HTTPUpgrade / XHTTP) for VLESS/VMess/Trojan (Xray).
// 'tcp' = the historical behaviour of each protocol (Reality for plain
// VLESS, TLS for Trojan, plain TCP for VMess).
// ---------------------------------------------------------------------------

export type TransportType = 'tcp' | 'mkcp' | 'httpupgrade' | 'xhttp';
export const TRANSPORT_TYPES: TransportType[] = ['tcp', 'mkcp', 'httpupgrade', 'xhttp'];

export function normalizeTransport(value: unknown): TransportType {
  return value === 'mkcp' || value === 'httpupgrade' || value === 'xhttp' ? value : 'tcp';
}
/** Protocols whose Xray streamSettings can carry the new transports. */
export function transportAppliesTo(protocol: unknown): boolean {
  return protocol === 'vless' || protocol === 'vmess' || protocol === 'trojan';
}

export interface TransportSettings {
  transport?: TransportType;
  /** Path for httpupgrade/xhttp (secret-ish, like wsPath). */
  transportPath?: string;
  /** Host header / xhttp host. */
  transportHost?: string;
  /** mKCP header camouflage: none/srtp/utp/wechat-video/dtls/wireguard. */
  mkcpHeaderType?: string;
  /** mKCP seed (shared secret string). */
  mkcpSeed?: string;
  /** XHTTP mode: auto/packet-up/stream-up/stream-one. */
  xhttpMode?: string;
}

export const MKCP_HEADER_TYPES = ['none', 'srtp', 'utp', 'wechat-video', 'dtls', 'wireguard'];
export const XHTTP_MODES = ['auto', 'packet-up', 'stream-up', 'stream-one'];

export function normalizeTransportSettings(raw: unknown): TransportSettings {
  if (!raw || typeof raw !== 'object') return {};
  const r = raw as Record<string, unknown>;
  const transport = normalizeTransport(r.transport);
  if (transport === 'tcp') return {};
  const path = typeof r.transportPath === 'string' && /^\/[A-Za-z0-9._~/-]{1,128}$/.test(r.transportPath)
    ? r.transportPath : undefined;
  const host = typeof r.transportHost === 'string' && /^[A-Za-z0-9.-]{1,253}$/.test(r.transportHost.trim())
    ? r.transportHost.trim().toLowerCase() : undefined;
  return {
    transport,
    ...(path ? { transportPath: path } : {}),
    ...(host ? { transportHost: host } : {}),
    ...(transport === 'mkcp' && MKCP_HEADER_TYPES.includes(String(r.mkcpHeaderType))
      ? { mkcpHeaderType: String(r.mkcpHeaderType) } : {}),
    ...(transport === 'mkcp' && typeof r.mkcpSeed === 'string' && r.mkcpSeed.length <= 128 && !/[\s\u0000-\u001f]/.test(r.mkcpSeed)
      ? { mkcpSeed: r.mkcpSeed } : {}),
    ...(transport === 'xhttp' && XHTTP_MODES.includes(String(r.xhttpMode))
      ? { xhttpMode: String(r.xhttpMode) } : {}),
  };
}

export function effectiveTransportPath(s: TransportSettings): string {
  return s.transportPath && /^\/[A-Za-z0-9._~/-]{1,128}$/.test(s.transportPath) ? s.transportPath : '/tip-x';
}

/** Xray streamSettings fragment for a non-TCP transport. */
export function xrayStreamSettingsForTransport(
  s: TransportSettings,
  security: 'none' | 'tls' = 'none',
  tlsServerName?: string,
): Record<string, unknown> {
  const t = normalizeTransport(s.transport);
  const base: Record<string, unknown> = { network: t, security };
  if (security === 'tls') {
    base.tlsSettings = { ...(tlsServerName ? { serverName: tlsServerName } : {}), alpn: ['h2', 'http/1.1'] };
  }
  if (t === 'mkcp') {
    base.kcpSettings = {
      mtu: 1350, tti: 50, uplinkCapacity: 12, downlinkCapacity: 100,
      congestion: false, readBufferSize: 2, writeBufferSize: 2,
      header: { type: MKCP_HEADER_TYPES.includes(s.mkcpHeaderType || '') ? s.mkcpHeaderType : 'none' },
      ...(s.mkcpSeed ? { seed: s.mkcpSeed } : {}),
    };
  } else if (t === 'httpupgrade') {
    base.httpupgradeSettings = {
      path: effectiveTransportPath(s),
      ...(s.transportHost ? { host: s.transportHost } : {}),
    };
  } else if (t === 'xhttp') {
    base.xhttpSettings = {
      path: effectiveTransportPath(s),
      ...(s.transportHost ? { host: s.transportHost } : {}),
      mode: XHTTP_MODES.includes(s.xhttpMode || '') ? s.xhttpMode : 'auto',
    };
  }
  return base;
}

/** Share-link query params for a transport (vless/trojan links). */
export function transportLinkParams(s: TransportSettings): Record<string, string> {
  const t = normalizeTransport(s.transport);
  if (t === 'tcp') return {};
  const out: Record<string, string> = { type: t };
  if (t === 'mkcp') {
    out.headerType = MKCP_HEADER_TYPES.includes(s.mkcpHeaderType || '') ? String(s.mkcpHeaderType) : 'none';
    if (s.mkcpSeed) out.seed = s.mkcpSeed;
  } else {
    out.path = effectiveTransportPath(s);
    if (s.transportHost) out.host = s.transportHost;
    if (t === 'xhttp') out.mode = XHTTP_MODES.includes(s.xhttpMode || '') ? String(s.xhttpMode) : 'auto';
  }
  return out;
}

// ---------------------------------------------------------------------------
// One-port fallback (Xray fallbacks on VLESS/Trojan inbounds).
// ---------------------------------------------------------------------------

export interface InboundFallback {
  /** Destination port on this server (the one-port multiplex target). */
  destPort: number;
  /** Optional destination host; empty = 127.0.0.1. */
  destHost?: string;
  /** ALPN match, e.g. h2 / http/1.1 (empty = any). */
  alpn?: string;
  /** HTTP path match (empty = any). */
  path?: string;
  /** PROXY protocol version to send (0 = off, 1 or 2). */
  xver?: number;
}

export const FALLBACKS_MAX = 8;

export function normalizeFallbacks(raw: unknown): InboundFallback[] {
  if (!Array.isArray(raw)) return [];
  const out: InboundFallback[] = [];
  for (const item of raw.slice(0, FALLBACKS_MAX)) {
    if (!item || typeof item !== 'object') continue;
    const r = item as Record<string, unknown>;
    const destPort = Number(r.destPort ?? r.port ?? r.dest);
    if (!Number.isInteger(destPort) || destPort < 1 || destPort > 65535) continue;
    const destHost = typeof r.destHost === 'string' && /^[A-Za-z0-9.:[\]-]{1,253}$/.test(r.destHost.trim())
      ? r.destHost.trim() : undefined;
    const alpn = typeof r.alpn === 'string' && /^[A-Za-z0-9./-]{1,32}$/.test(r.alpn.trim()) ? r.alpn.trim() : undefined;
    const path = typeof r.path === 'string' && /^\/[A-Za-z0-9._~/-]{0,128}$/.test(r.path) ? r.path : undefined;
    const xver = r.xver === 1 || r.xver === 2 ? r.xver : undefined;
    out.push({
      destPort,
      ...(destHost ? { destHost } : {}),
      ...(alpn ? { alpn } : {}),
      ...(path ? { path } : {}),
      ...(xver ? { xver } : {}),
    });
  }
  return out;
}

/** Xray `fallbacks` array for an inbound settings object. */
export function xrayFallbacks(fallbacks?: InboundFallback[]): Array<Record<string, unknown>> {
  return normalizeFallbacks(fallbacks).map((f) => ({
    dest: f.destHost ? `${f.destHost}:${f.destPort}` : f.destPort,
    ...(f.alpn ? { alpn: f.alpn } : {}),
    ...(f.path ? { path: f.path } : {}),
    ...(f.xver ? { xver: f.xver } : {}),
  }));
}

// ---------------------------------------------------------------------------
// Load balancer + fallback balancer (Xray balancers/observatory; sing-box
// gets a urltest group with the same members — honest equivalent).
// ---------------------------------------------------------------------------

export type BalancerStrategy = 'leastPing' | 'leastLoad' | 'random' | 'roundRobin';
export const BALANCER_STRATEGIES: BalancerStrategy[] = ['leastPing', 'leastLoad', 'random', 'roundRobin'];

export interface BalancerDef {
  id: string;
  name: string;
  enabled: boolean;
  strategy: BalancerStrategy;
  /** Outbound ids in the pool (order = preference for roundRobin). */
  outboundIds: string[];
  /** Fallback outbound id when every member is unhealthy (Xray fallbackTag). */
  fallbackOutboundId?: string;
  /** Health-check probe URL (observatory / urltest). */
  probeUrl?: string;
  /** Probe interval seconds. */
  probeIntervalSec?: number;
}

export const BALANCERS_MAX = 16;
export const DEFAULT_PROBE_URL = 'https://www.gstatic.com/generate_204';

export function normalizeBalancers(raw: unknown, knownOutboundIds?: Set<string>): BalancerDef[] {
  if (!Array.isArray(raw)) return [];
  const out: BalancerDef[] = [];
  const seen = new Set<string>();
  for (const item of raw.slice(0, BALANCERS_MAX)) {
    if (!item || typeof item !== 'object') continue;
    const r = item as Record<string, unknown>;
    const id = typeof r.id === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(r.id) ? r.id : '';
    if (!id || seen.has(id)) continue;
    seen.add(id);
    const name = typeof r.name === 'string' ? r.name.trim().slice(0, 48) : '';
    const outboundIds = Array.isArray(r.outboundIds)
      ? [...new Set(r.outboundIds.filter((x): x is string =>
          typeof x === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(x) &&
          (!knownOutboundIds || knownOutboundIds.has(x))))].slice(0, 24)
      : [];
    const fallbackOutboundId = typeof r.fallbackOutboundId === 'string' &&
      /^[A-Za-z0-9_-]{1,64}$/.test(r.fallbackOutboundId) &&
      (!knownOutboundIds || knownOutboundIds.has(r.fallbackOutboundId))
      ? r.fallbackOutboundId : undefined;
    let probeUrl: string | undefined;
    if (typeof r.probeUrl === 'string' && r.probeUrl.trim()) {
      try {
        const u = new URL(r.probeUrl.trim());
        if (u.protocol === 'https:' || u.protocol === 'http:') probeUrl = u.toString().slice(0, 256);
      } catch { /* keep default */ }
    }
    const probeIntervalSec = typeof r.probeIntervalSec === 'number' &&
      Number.isInteger(r.probeIntervalSec) && r.probeIntervalSec >= 10 && r.probeIntervalSec <= 3600
      ? r.probeIntervalSec : undefined;
    out.push({
      id,
      name: name && !/[\u0000-\u001f\u007f]/.test(name) ? name : id,
      enabled: r.enabled !== false,
      strategy: BALANCER_STRATEGIES.includes(r.strategy as BalancerStrategy)
        ? (r.strategy as BalancerStrategy) : 'leastPing',
      outboundIds,
      ...(fallbackOutboundId ? { fallbackOutboundId } : {}),
      ...(probeUrl ? { probeUrl } : {}),
      ...(probeIntervalSec ? { probeIntervalSec } : {}),
    });
  }
  return out;
}

/** Balancers that can actually run: enabled with at least one member. */
export function activeBalancers(balancers?: BalancerDef[] | null): BalancerDef[] {
  return normalizeBalancers(balancers).filter((b) => b.enabled && b.outboundIds.length > 0);
}

export function balancerTag(id: string): string {
  return `balancer-${id}`;
}

// ---------------------------------------------------------------------------
// New-protocol capability map (honest: what truly runs, on which core).
// ---------------------------------------------------------------------------

export interface ProtocolCapability {
  protocol: string;
  engine: 'xray' | 'sing-box' | 'none';
  /** True when the generated core config really serves traffic. */
  runnable: boolean;
  perUserAuth: boolean;
  note: string;
}

export const NEW_PROTOCOL_CAPABILITIES: Record<string, ProtocolCapability> = {
  mtproto: {
    protocol: 'mtproto', engine: 'xray', runnable: true, perUserAuth: true,
    note: 'Xray mtproto inbound; each user gets a 32-hex secret, tg://proxy link. Telegram-only traffic.',
  },
  http: {
    protocol: 'http', engine: 'sing-box', runnable: true, perUserAuth: true,
    note: 'sing-box http inbound with per-user username/password (mixed HTTP+SOCKS on the same port).',
  },
  socks: {
    protocol: 'socks', engine: 'sing-box', runnable: true, perUserAuth: true,
    note: 'sing-box mixed inbound (SOCKS5 + HTTP on one port) with per-user username/password.',
  },
  dokodemo: {
    protocol: 'dokodemo', engine: 'xray', runnable: true, perUserAuth: false,
    note: 'Xray dokodemo-door port forward to a fixed address:port. No client authentication exists in dokodemo-door; anyone who can reach the port is forwarded.',
  },
  tun: {
    protocol: 'tun', engine: 'sing-box', runnable: false, perUserAuth: false,
    note: 'Stored and validated, core JSON generated, but NOT started: a server-side TUN inbound captures the host routing table, needs root + /dev/net/tun and has no per-user auth. Starting it from the panel could cut the server off; use it client-side (TipPro) instead.',
  },
};

export function isValidMtprotoSecret(v: unknown): v is string {
  return typeof v === 'string' && /^[0-9a-fA-F]{32}$/.test(v.trim());
}
export function generateMtprotoSecret(): string {
  return crypto.randomBytes(16).toString('hex');
}

// ---------------------------------------------------------------------------
// Geosite / geoip category browser (curated static list).
// Honest source: category NAMES from the public v2fly domain-list-community
// and geoip lists that Xray ships as geosite.dat/geoip.dat. The panel does
// not download or parse the .dat files; routing rules already accept
// geosite:/geoip: entries through domain/IP rule fields in Xray configs.
// ---------------------------------------------------------------------------

export interface GeoCategory { kind: 'geosite' | 'geoip'; name: string; label: string }

const GEOSITE_NAMES = [
  'category-ads-all', 'category-ads', 'google', 'youtube', 'facebook', 'twitter',
  'instagram', 'telegram', 'whatsapp', 'netflix', 'spotify', 'apple', 'microsoft',
  'github', 'gitlab', 'cloudflare', 'amazon', 'twitch', 'discord', 'reddit',
  'wikipedia', 'openai', 'anthropic', 'steam', 'epicgames', 'zoom', 'dropbox',
  'category-dev', 'category-media', 'category-social-media', 'category-streaming',
  'category-games', 'category-entertainment', 'category-news', 'category-bank-ir',
  'category-ir', 'ir', 'cn', 'private', 'geolocation-!cn', 'geolocation-cn',
  'tld-ir', 'tld-cn', 'category-porn', 'category-gambling', 'category-cryptocurrency',
  'category-vpnservices', 'category-speedtest', 'category-scholar', 'category-forums',
];
const GEOIP_NAMES = [
  'private', 'ir', 'cn', 'us', 'de', 'nl', 'gb', 'fr', 'tr', 'ae', 'jp', 'hk',
  'sg', 'ca', 'au', 'ru', 'cloudflare', 'google', 'facebook', 'telegram',
  'netflix', 'twitter', 'fastly', 'amazon', 'microsoft', 'apple',
];

export const GEO_CATEGORIES: GeoCategory[] = [
  ...GEOSITE_NAMES.map((name) => ({ kind: 'geosite' as const, name, label: `geosite:${name}` })),
  ...GEOIP_NAMES.map((name) => ({ kind: 'geoip' as const, name, label: `geoip:${name}` })),
];

export function searchGeoCategories(q: unknown, kind?: unknown): GeoCategory[] {
  const needle = typeof q === 'string' ? q.trim().toLowerCase() : '';
  return GEO_CATEGORIES.filter((c) =>
    (kind !== 'geosite' && kind !== 'geoip' ? true : c.kind === kind) &&
    (!needle || c.name.includes(needle) || c.label.includes(needle)));
}

// ---------------------------------------------------------------------------
// NordVPN / PIA outbound presets. Placeholders only: the admin fills the
// real host/credentials in the panel; credentials are stored write-only
// in the outbound definition and never returned by any view.
// ---------------------------------------------------------------------------

export interface OutboundPreset {
  id: string;
  provider: 'nordvpn' | 'pia';
  name: string;
  type: 'socks';
  host: string;
  port: number;
  note: string;
}

export const OUTBOUND_PRESETS: OutboundPreset[] = [
  {
    id: 'nordvpn-socks', provider: 'nordvpn', name: 'NordVPN SOCKS5', type: 'socks',
    host: 'nl.socks.nordhold.net', port: 1080,
    note: 'NordVPN SOCKS5 (service credentials from the Nord account dashboard, not the login password). Change the country prefix (nl/de/us/...) to pick the exit. Placeholder host — verify in your Nord account.',
  },
  {
    id: 'pia-socks', provider: 'pia', name: 'PIA SOCKS5', type: 'socks',
    host: 'proxy-nl.privateinternetaccess.com', port: 1080,
    note: 'Private Internet Access SOCKS5 (proxy username/password from the PIA client area). Change the region in the hostname. Placeholder host — verify in your PIA account.',
  },
];

// ---------------------------------------------------------------------------
// Custom subscription page template. Whitelisted {{variables}}, every
// substituted value HTML-escaped; the template itself is admin-authored
// HTML (same trust level as the panel admin) but scripts/event handlers
// are stripped so a pasted template cannot run JS on the public page.
// ---------------------------------------------------------------------------

export const SUB_TEMPLATE_VARS = [
  'remark', 'status', 'usedGB', 'limitGB', 'remainingGB', 'percent',
  'daysRemaining', 'expireAt', 'host', 'protocols', 'links', 'subUrl',
] as const;

export interface SubTemplateSettings {
  enabled: boolean;
  /** Admin HTML with {{var}} placeholders. */
  html: string;
  updatedAt?: string;
}

export function normalizeSubTemplate(raw: unknown): SubTemplateSettings {
  if (!raw || typeof raw !== 'object') return { enabled: false, html: '' };
  const r = raw as Record<string, unknown>;
  return {
    enabled: r.enabled === true,
    html: typeof r.html === 'string' ? r.html.slice(0, 65536) : '',
    ...(typeof r.updatedAt === 'string' ? { updatedAt: r.updatedAt } : {}),
  };
}

export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

/** Strip scriptable content from an admin template before serving it. */
export function sanitizeSubTemplateHtml(html: string): string {
  return String(html || '')
    .replace(/<script[\s\S]*?(?:<\/script\s*>|$)/gi, '')
    .replace(/<iframe[\s\S]*?(?:<\/iframe\s*>|$)/gi, '')
    .replace(/\son\w+\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)/gi, '')
    .replace(/(href|src)\s*=\s*(["'])\s*javascript:[^"']*\2/gi, '$1="#"');
}

export function renderSubTemplate(
  template: string,
  vars: Partial<Record<(typeof SUB_TEMPLATE_VARS)[number], string>>,
): string {
  const clean = sanitizeSubTemplateHtml(template);
  return clean.replace(/\{\{\s*([A-Za-z]+)\s*\}\}/g, (match, name: string) => {
    if (!(SUB_TEMPLATE_VARS as readonly string[]).includes(name)) return match;
    const value = vars[name as (typeof SUB_TEMPLATE_VARS)[number]];
    return escapeHtml(value === undefined || value === null ? '' : String(value));
  });
}

// ---------------------------------------------------------------------------
// Panel bot settings (Telegram / Discord). Tokens write-only + masked,
// never in backup export or logs.
// ---------------------------------------------------------------------------

export interface PanelBotSettings {
  telegramEnabled: boolean;
  telegramToken?: string;
  telegramChatId?: string;
  discordEnabled: boolean;
  discordWebhookUrl?: string;
  /** Notify on: expiry soon, traffic exhausted, device-limit, node down. */
  notifyExpiry: boolean;
  notifyTraffic: boolean;
  notifyDeviceLimit: boolean;
}

export function defaultPanelBotSettings(): PanelBotSettings {
  return {
    telegramEnabled: false, discordEnabled: false,
    notifyExpiry: true, notifyTraffic: true, notifyDeviceLimit: true,
  };
}

export function normalizePanelBotSettings(
  raw: unknown,
  existing?: PanelBotSettings | null,
): PanelBotSettings {
  const base = existing ? { ...defaultPanelBotSettings(), ...existing } : defaultPanelBotSettings();
  if (!raw || typeof raw !== 'object') return base;
  const r = raw as Record<string, unknown>;
  const keepSecret = (value: unknown, prior?: string): string | undefined => {
    if (value === null) return undefined;
    if (typeof value === 'string' && value.trim()) return value.trim().slice(0, 512);
    return prior;
  };
  const chatId = typeof r.telegramChatId === 'string' && /^-?\d{1,32}$/.test(r.telegramChatId.trim())
    ? r.telegramChatId.trim() : base.telegramChatId;
  let webhook = keepSecret(r.discordWebhookUrl, base.discordWebhookUrl);
  if (webhook) {
    try {
      const u = new URL(webhook);
      if (u.protocol !== 'https:') webhook = base.discordWebhookUrl;
    } catch { webhook = base.discordWebhookUrl; }
  }
  return {
    telegramEnabled: r.telegramEnabled !== undefined ? r.telegramEnabled === true : base.telegramEnabled,
    telegramToken: keepSecret(r.telegramToken, base.telegramToken),
    telegramChatId: chatId,
    discordEnabled: r.discordEnabled !== undefined ? r.discordEnabled === true : base.discordEnabled,
    discordWebhookUrl: webhook,
    notifyExpiry: r.notifyExpiry !== undefined ? r.notifyExpiry === true : base.notifyExpiry,
    notifyTraffic: r.notifyTraffic !== undefined ? r.notifyTraffic === true : base.notifyTraffic,
    notifyDeviceLimit: r.notifyDeviceLimit !== undefined ? r.notifyDeviceLimit === true : base.notifyDeviceLimit,
  };
}

export function panelBotView(s?: PanelBotSettings | null): Record<string, unknown> {
  const v = normalizePanelBotSettings(s, s);
  const { telegramToken, discordWebhookUrl, ...rest } = v;
  return {
    ...rest,
    hasTelegramToken: Boolean(telegramToken),
    hasDiscordWebhook: Boolean(discordWebhookUrl),
  };
}

// ---------------------------------------------------------------------------
// Nodes (multi-server). Address + write-only API token; health via the
// remote panel API. Token never exported/logged/returned.
// ---------------------------------------------------------------------------

export interface NodeDef {
  id: string;
  name: string;
  /** Base URL of the remote TipUI panel, e.g. https://node.example.com:8443 */
  address: string;
  /** Write-only API token (read/write scope on the remote panel). */
  token?: string;
  enabled: boolean;
  createdAt: string;
  lastCheckAt?: string | null;
  lastStatus?: 'online' | 'offline' | 'unknown';
  lastError?: string | null;
  remoteVersion?: string | null;
  remoteConfigCount?: number | null;
}

export const NODES_MAX = 32;

export function normalizeNodeAddress(value: unknown): string | null {
  if (typeof value !== 'string' || !value.trim()) return null;
  try {
    const u = new URL(value.trim());
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
    if (u.username || u.password) return null;
    return u.toString().replace(/\/$/, '');
  } catch { return null; }
}

export function normalizeNodes(raw: unknown, existing?: NodeDef[] | null): NodeDef[] {
  if (!Array.isArray(raw)) return existing ? [...existing] : [];
  const priorById = new Map((existing || []).map((n) => [n.id, n]));
  const out: NodeDef[] = [];
  const seen = new Set<string>();
  for (const item of raw.slice(0, NODES_MAX)) {
    if (!item || typeof item !== 'object') continue;
    const r = item as Record<string, unknown>;
    const id = typeof r.id === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(r.id) ? r.id : '';
    if (!id || seen.has(id)) continue;
    const address = normalizeNodeAddress(r.address);
    if (!address) continue;
    seen.add(id);
    const prior = priorById.get(id);
    const name = typeof r.name === 'string' ? r.name.trim().slice(0, 64) : '';
    const token = r.token === null ? undefined
      : typeof r.token === 'string' && r.token.trim() ? r.token.trim().slice(0, 512)
      : prior?.token;
    out.push({
      id,
      name: name && !/[\u0000-\u001f\u007f]/.test(name) ? name : id,
      address,
      ...(token ? { token } : {}),
      enabled: r.enabled !== false,
      createdAt: typeof r.createdAt === 'string' ? r.createdAt : prior?.createdAt || new Date().toISOString(),
      lastCheckAt: prior?.lastCheckAt ?? null,
      lastStatus: prior?.lastStatus || 'unknown',
      lastError: prior?.lastError ?? null,
      remoteVersion: prior?.remoteVersion ?? null,
      remoteConfigCount: prior?.remoteConfigCount ?? null,
    });
  }
  return out;
}

export function nodeView(n: NodeDef): Record<string, unknown> {
  const { token, ...rest } = n;
  return { ...rest, hasToken: Boolean(token) };
}

// ---------------------------------------------------------------------------
// Sanaei settings bundle stored on AppData.sanaei.
// ---------------------------------------------------------------------------

export interface SanaeiSettings {
  subTemplate: SubTemplateSettings;
  bot: PanelBotSettings;
  nodes: NodeDef[];
  /** Hard IP/HWID enforcement opt-in (default off = warning-only). */
  ipEnforcement: boolean;
  /** PostgreSQL placeholder: honestly not implemented; JSON store stays. */
  postgres: { enabled: boolean; note: string };
}

export const POSTGRES_NOTE =
  'PostgreSQL is not implemented: the panel keeps its single-file JSON store ' +
  '(atomic writes + rotating backups). This placeholder only records intent; ' +
  'enabling it changes nothing until a real migration ships.';

export function defaultSanaeiSettings(): SanaeiSettings {
  return {
    subTemplate: { enabled: false, html: '' },
    bot: defaultPanelBotSettings(),
    nodes: [],
    ipEnforcement: false,
    postgres: { enabled: false, note: POSTGRES_NOTE },
  };
}

export function normalizeSanaeiSettings(
  raw: unknown,
  existing?: SanaeiSettings | null,
): SanaeiSettings {
  const base = existing || defaultSanaeiSettings();
  if (!raw || typeof raw !== 'object') {
    return {
      subTemplate: normalizeSubTemplate(base.subTemplate),
      bot: normalizePanelBotSettings(base.bot, base.bot),
      nodes: normalizeNodes(base.nodes, base.nodes),
      ipEnforcement: base.ipEnforcement === true,
      postgres: { enabled: base.postgres?.enabled === true, note: POSTGRES_NOTE },
    };
  }
  const r = raw as Record<string, unknown>;
  return {
    subTemplate: r.subTemplate !== undefined ? normalizeSubTemplate(r.subTemplate) : normalizeSubTemplate(base.subTemplate),
    bot: r.bot !== undefined ? normalizePanelBotSettings(r.bot, base.bot) : normalizePanelBotSettings(base.bot, base.bot),
    nodes: r.nodes !== undefined ? normalizeNodes(r.nodes, base.nodes) : normalizeNodes(base.nodes, base.nodes),
    ipEnforcement: r.ipEnforcement !== undefined ? r.ipEnforcement === true : base.ipEnforcement === true,
    postgres: {
      enabled: (r.postgres as Record<string, unknown> | undefined)?.enabled === true
        ? true
        : (r.postgres as Record<string, unknown> | undefined)?.enabled === false
          ? false
          : base.postgres?.enabled === true,
      note: POSTGRES_NOTE,
    },
  };
}

/** API view: every secret masked out. */
export function sanaeiSettingsView(s?: SanaeiSettings | null): Record<string, unknown> {
  const v = normalizeSanaeiSettings(s, s);
  return {
    subTemplate: v.subTemplate,
    bot: panelBotView(v.bot),
    nodes: v.nodes.map(nodeView),
    ipEnforcement: v.ipEnforcement,
    postgres: { ...v.postgres, implemented: false },
    capabilities: NEW_PROTOCOL_CAPABILITIES,
  };
}

/** Backup-safe copy: bot token, Discord webhook and node tokens removed. */
export function stripSanaeiSecrets(s?: SanaeiSettings | null): SanaeiSettings {
  const v = normalizeSanaeiSettings(s, s);
  return {
    ...v,
    bot: { ...v.bot, telegramToken: undefined, discordWebhookUrl: undefined },
    nodes: v.nodes.map((n) => ({ ...n, token: undefined })),
  };
}

// ---------------------------------------------------------------------------
// Hard IP / device-HWID enforcement decision (pure).
// Honest scope: the panel only sees subscription-fetch IPs and AmneziaWG
// peer endpoints; cores do not expose per-connection client IPs to the
// panel. Enforcement therefore blocks at the subscription/profile level
// (profile disabled + audit) when the admin opted in — it is not a
// per-connection firewall cut, and the UI must say so.
// ---------------------------------------------------------------------------

export interface IpEnforcementInput {
  enforcementOn: boolean;
  recentIpCount: number;
  ipLimit: number;
  deviceLimit: number;
  hwidCount?: number;
  hwidLimit?: number;
  trustedIpCount?: number;
}

export function ipEnforcementDecision(input: IpEnforcementInput): {
  overLimit: boolean; shouldBlock: boolean; reason: string;
} {
  const trusted = Math.max(0, input.trustedIpCount || 0);
  const effectiveIps = Math.max(0, input.recentIpCount - trusted);
  const limit = Math.max(input.ipLimit || 0, input.deviceLimit || 0);
  const ipOver = limit > 0 && effectiveIps > limit;
  const hwidOver = (input.hwidLimit || 0) > 0 && (input.hwidCount || 0) > (input.hwidLimit || 0);
  const overLimit = ipOver || hwidOver;
  return {
    overLimit,
    shouldBlock: Boolean(input.enforcementOn && overLimit),
    reason: hwidOver
      ? `${input.hwidCount} device HWIDs seen, limit ${input.hwidLimit}`
      : ipOver
        ? `${effectiveIps} IPs seen in window, limit ${limit}`
        : '',
  };
}

// ---------------------------------------------------------------------------
// Scheduled auto-renew (pure, idempotent).
// A profile with autoRenewDays>0 is extended by that many days (and its
// traffic counter reset) once its expiry is reached; lastAutoRenewAt is
// the idempotency anchor so a repeated job run never double-extends.
// ---------------------------------------------------------------------------

export interface AutoRenewConfig {
  status: string;
  expireAt: string | null;
  expireDays: number;
  trafficUsedBytes: number;
  trafficLimitGB: number;
  autoRenewDays?: number;
  autoRenewResetTraffic?: boolean;
  lastAutoRenewAt?: string | null;
  trafficHistory?: Array<{ t: string; usedBytes: number }>;
}

export function applyAutoRenewIfDue(cfg: AutoRenewConfig, now: Date = new Date()): boolean {
  const days = cfg.autoRenewDays || 0;
  if (!Number.isInteger(days) || days <= 0 || days > 3650) return false;
  if (cfg.status === 'disabled') return false;
  if (!cfg.expireAt) return false;
  const expireMs = new Date(cfg.expireAt).getTime();
  if (!Number.isFinite(expireMs) || expireMs > now.getTime()) return false;
  // Idempotency: one renewal per expiry instant.
  const anchor = cfg.lastAutoRenewAt ? new Date(cfg.lastAutoRenewAt).getTime() : 0;
  if (anchor >= expireMs) return false;
  const base = Math.max(expireMs, now.getTime());
  cfg.expireAt = new Date(base + days * 86400000).toISOString();
  cfg.expireDays += days;
  cfg.lastAutoRenewAt = now.toISOString();
  if (cfg.autoRenewResetTraffic !== false) {
    cfg.trafficUsedBytes = 0;
    cfg.trafficHistory = [...(cfg.trafficHistory || []), { t: now.toISOString(), usedBytes: 0 }].slice(-72);
  }
  if (cfg.status === 'expired') cfg.status = 'active';
  return true;
}

// ---------------------------------------------------------------------------
// Inbound / client search (pure matcher for ?q= list filtering).
// ---------------------------------------------------------------------------

export function matchesSearch(q: unknown, fields: Array<string | number | undefined | null>): boolean {
  const needle = typeof q === 'string' ? q.trim().toLowerCase() : '';
  if (!needle) return true;
  return fields.some((f) => f !== undefined && f !== null && String(f).toLowerCase().includes(needle));
}
