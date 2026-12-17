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

export function generateAnyTlsLink(config: AnyTlsConfig, host: string): string {
  const cleanHost = (host || '127.0.0.1').trim();
  const cleanSni = config.sni ? config.sni.trim() : '';
  const params: string[] = [];
  if (cleanSni) params.push(`sni=${encodeURIComponent(cleanSni)}`);
  if (config.insecure) params.push('insecure=1');
  const query = params.length ? `?${params.join('&')}` : '';
  // Standard AnyTLS URI: anytls://password@host:port?params#remark
  return `anytls://${encodeURIComponent(config.password)}@${cleanHost}:${config.port}${query}#${encodeURIComponent(config.remark)}`;
}

export function generateSingBoxJson(config: AnyTlsConfig, host: string): string {
  const cleanSni = config.sni ? config.sni.trim() : '';
  const tls: Record<string, unknown> = {
    enabled: true,
    insecure: config.insecure,
  };
  if (cleanSni) tls.server_name = cleanSni;
  const outbound = {
    type: 'anytls',
    tag: config.remark,
    server: (host || '127.0.0.1').trim(),
    server_port: config.port,
    password: config.password,
    tls,
    idle_session_check_interval: '30s',
    idle_session_timeout: '30s',
    min_idle_session: 1,
  };
  return JSON.stringify(outbound, null, 2);
}

/** Quote a YAML scalar safely (JSON string syntax is valid YAML double-quoted style). */
function yamlQuote(value: string): string {
  return JSON.stringify(value);
}

export function generateClashYaml(config: AnyTlsConfig, host: string): string {
  const cleanSni = config.sni ? config.sni.trim() : '';
  const lines = [
    `  - name: ${yamlQuote(config.remark)}`,
    '    type: anytls',
    `    server: ${yamlQuote((host || '127.0.0.1').trim())}`,
    `    port: ${config.port}`,
    `    password: ${yamlQuote(config.password)}`,
  ];
  if (cleanSni) lines.push(`    sni: ${yamlQuote(cleanSni)}`);
  lines.push(
    `    skip-cert-verify: ${config.insecure ? 'true' : 'false'}`,
    '    idle-session-timeout: 30',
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
