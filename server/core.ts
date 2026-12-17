// Pure, testable core logic for the TipsTopNetwork AnyTLS Panel.
// No filesystem, network or process access lives in this file.

import crypto from 'crypto';

export const PANEL_VERSION = '1.0.0';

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
  opts: { passwordRequired?: boolean } = {},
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

  // sni
  let sni = '';
  if (input.sni !== undefined && input.sni !== null) {
    if (typeof input.sni !== 'string') return fail('sni must be a string', 'sni');
    sni = input.sni.trim();
    if (sni !== '' && !isValidHostname(sni)) {
      return fail('sni must be empty or a valid hostname', 'sni');
    }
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

export function generateAnyTlsLink(params: LinkParams): string {
  const query = new URLSearchParams();
  if (params.sni) query.set('sni', params.sni);
  if (params.insecure) query.set('insecure', '1');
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
      server_name: params.sni || params.host,
      insecure: Boolean(params.insecure),
    },
  };
}

function yamlString(value: string): string {
  // JSON double-quoted strings are valid YAML double-quoted scalars.
  return JSON.stringify(value);
}

export function generateClash(params: LinkParams): string {
  const lines = [
    'proxies:',
    `  - name: ${yamlString(params.remark)}`,
    '    type: anytls',
    `    server: ${yamlString(params.host)}`,
    `    port: ${params.port}`,
    `    password: ${yamlString(params.password)}`,
  ];
  if (params.sni) lines.push(`    sni: ${yamlString(params.sni)}`);
  lines.push(`    skip-cert-verify: ${params.insecure ? 'true' : 'false'}`);
  lines.push('    udp: true');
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
    { passwordRequired: true },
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
      sni: v.sni,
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
    },
  };
}
