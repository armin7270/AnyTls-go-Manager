// TipsTopNetwork TipUI — backend server.
//
// Security notes:
// - Admin passwords are hashed with scrypt; legacy hashes (pbkdf2/sha256/
//   plaintext) are upgraded on first successful login.
// - The panel never kills processes it did not start. If a config port is
//   occupied by a foreign process, the config is marked failed with a clear
//   error instead of killing the occupant.
// - anytls-go takes the config password as a CLI argument (-p), so it is
//   visible in `ps` output to local users. This is an upstream limitation;
//   passwords are masked in panel logs. See README.

import express, { Request, Response, NextFunction } from 'express';
import path from 'path';
import fs from 'fs';
import os from 'os';
import net from 'net';
import dgram from 'dgram';
import crypto from 'crypto';
import dns from 'dns';
import tls from 'tls';
import https from 'https';
import http from 'http';
import { spawn, ChildProcess, execFile } from 'child_process';
import * as archiverModule from 'archiver';

import {
  PANEL_VERSION,
  adoptExternalCliState,
  cliManagedFingerprint,
  defaultInboundTemplates,
  isRailwayLite,
  railwayLitePort,
  railwayProxyAddress,
  isLiteAllowedProtocol,
  liteDefaultInboundTemplates,
  liteAutoUsersToCreate,
  litePsiphonOutboundSettings,
  liteOutboundSettings,
  litePsiphonEnabled,
  railwayLiteWsPort,
  isValidLiteWsPath,
  railwayRegion,
  xrayConfigFallbackLevels,
  applyLiteLinkAddress,
  AppData,
  StoredConfig,
  validateConfigInput,
  hashPasswordScrypt,
  verifyPassword,
  isExpired,
  daysRemaining,
  generateAnyTlsLink,
  generateDirectLink,
  generateHysteria2Link,
  generateHiddifySingBoxMulti,
  buildHysteria2ServerYaml,
  buildSshdConfig,
  buildXrayServerConfig,
  isXrayProtocol,
  isSingBoxProtocol,
  isUdpProtocol,
  normalizeTuicCongestion,
  buildSingBoxServerConfig,
  buildConsolidatedSingBoxServerConfig,
  buildConsolidatedXrayServerConfig,
  generateSs2022Key,
  allocateShadowTlsInnerPort,
  planPortCollisionRepair,
  isValidSs2022Key,
  SINGBOX_VERSION,
  isUuidProtocol,
  REALITY_SCAN_CANDIDATES,
  generateRealityKeyPair,
  generateRealityShortId,
  isValidUuid,
  DEFAULT_REALITY_SNI,
  XRAY_VERSION,
  normalizeProtocol,
  HYSTERIA_VERSION,
  type ConfigProtocol,
  generateSingBox,
  generateSingBoxFull,
  generateHiddifySingBox,
  generateClash,
  parseNftCounters,
  parseNftCountersByKey,
  counterDelta,
  validateBackup,
  sanitizeRestoredServerIdentity,
  isValidHost,
  redactLogText,
  filterLogEntries,
  diagnosticErrorEntries,
  buildDiagnosticReport,
  effectiveHysteriaServerName,
  normalizeTlsSource,
  isTlsSourceProtocol,
  normalizeTlsCenter,
  validateTlsCenterInput,
  buildTlsCenterView,
  resolveTlsLinkParams,
  defaultTlsCenter,
  parseSsUdpListening,
  parseUfwUdpRule,
  DEFAULT_SNI,
  effectiveSni,
  effectiveSniList,
  parseCoreVersion,
  classifyPortOccupant,
  classifyLogLevel,
  stripAnsi,
  subscriptionSummary,
  subscriptionGroupSummary,
  markTrafficUse,
  isRealTrafficDelta,
  parseNftCounterRuleLine,
  nftCounterRuleArgs,
  applyTrafficResetIfDue,
  isRecentlyOnline,
  protocolTrafficStats,
  groupMembers,
  configGroupKey,
  generateSingBoxFullMulti,
  generateClashMulti,
  generateSingBoxRouterMulti,
  generateClashRouterMulti,
  subscriptionRawLinks,
  encodeSubscriptionBase64,
  directLinksFor,
  SNI_SCAN_CANDIDATES,
  SNI_SCAN_MAX_CANDIDATES,
  isPrivateOrReservedIp,
  isValidHostname,
  type SniProbeResult,
  MAX_LOG_ENTRIES,
  MAX_LOG_MESSAGE_CHARS,
  type LogEntry,
  type LogLevel,
  validateSslDomain,
  normalizeBasePath,
  validateSecretPath,
  generateSecretPath,
  pickBackendPort,
  buildPanelHttpsUrl,
  basePathRedirectPath,
  maskSecretPath,
  maskPanelUrl,
  rateLimitExceeded,
  normalizeSslState,
  buildCaddyfile,
  buildNginxSite,
  sslDaysLeft,
  certCoversDomain,
  sslStateAfterLiveCheck,
  formatSslProbeError,
  compareVersions,
  summarizeUpdateCheck,
  parseUpdateState,
  isUpdateRunning,
  buildPanelUpdateScript,
  IDLE_UPDATE_STATE,
  type PanelUpdateState,
  UPDATE_COMMAND,
  EMPTY_SSL,
  parseManagedProxyDomain,
  findSslPortConflicts,
  sslPortConflictMessage,
  sslReservedPorts,
  type SslState,
  createSslJob,
  sslJobStep,
  sslJobLog,
  sslJobFinish,
  type SslJob,
  type SslJobStepId,
  inboundMembersOf,
  inboundPrimaryOf,
  isSharedInbound,
  isSharedInboundProtocol,
  inboundUsernameOf,
  effectiveClientPassword,
  expandLinkParamsHosts,
  parseExternalSubscription,
  normalizeOutboundSettings,
  validateOutboundSettingsInput,
  buildOutboundView,
  defaultOutboundSettings,
  outboundSecrets,
  outboundSummary,
  outboundEngineSupport,
  isOutboundRoutingActive,
  outboundSettingsForConfig,
  isLocationOutboundType,
  ALL_CONFIG_PROTOCOLS,
  DEVICE_LIMIT_MAX,
  supportsLocationEgress,
  isImpossibleLocationTwin,
  locationOutboundLabel,
  DIRECT_OUTBOUND_ID,
  validateExternalSubUrl,
  pickLatestPanelVersion,
  panelVersionCheckUrls,
  type ExternalSub,
  API_TOKENS_MAX,
  API_RATE_LIMIT_PER_MIN,
  API_AUTH_FAIL_LIMIT_PER_MIN,
  validateApiTokenInput,
  createApiToken,
  verifyApiToken,
  apiTokenHasScope,
  buildApiTokenView,
  normalizeApiTokens,
  buildPublicConfigView,
  buildPublicProfilesView,
  buildApiStats,
  type ApiTokenRecord,
  type ApiTokenScope,
  generateWireGuardKeyPair,
  generateWireGuardPresharedKey,
  wireGuardPublicKeyFromPrivate,
  isValidWireGuardKey,
  isValidWireGuardAddress,
  wireGuardServerAddress,
  parseWireGuardTransfer,
  parseWireGuardHandshakes,
  type WireGuardSettings,
  AWG_INTERFACE,
  AWG_INBOUND_ID,
  defaultAmneziaWgSettings,
  normalizeAmneziaWgSettings,
  validateAmneziaWgSettingsInput,
  buildAmneziaWgView,
  generateAmneziaObfuscation,
  allocateAmneziaWgAddress,
  buildAmneziaWgServerConfig,
  applyAmneziaWgTraffic,
  generateAmneziaWgClientConfig,
  isKernelProtocol,
  type AmneziaWgSettings,
  generateTotpSecret,
  formatTotpSecret,
  buildTotpUrl,
  buildTotpView,
  verifyTotpCode,
  normalizeAdminTotp,
  normalizeClientIp,
  maskIp,
  loginGuardStatus,
  registerLoginFailure,
  clearLoginFailures,
  unblockLoginIp,
  buildLoginGuardView,
  normalizeLoginGuard,
  recordSeenIp,
  deviceUsageForProfile,
  normalizeDeviceLimit,
  parseWireGuardEndpoints,
  validatePlanInput,
  normalizePlans,
  planApplyChanges,
  PLANS_MAX,
  type SavedPlan,
  buildUsersCsv,
  validateUsersCsv,
  SALES_LOCATION_CAP,
  normalizeSalesSettings,
  seedSalesPlans,
  validateSalesCreateInput,
  validateSalesRenewInput,
  buildSalesUserView,
  stripBackupSecrets,
  type StoredInbound,
  normalizeStoredInbounds,
  normalizeSniRotationList,
  nextRotatedSni,
  sniRotationDue,
  buildInboundTemplatesFromConfigs,
  inboundTemplateMembers,
  inboundTransportOf,
  protocolLabel,
  // 1.2.36 Sanaei superset
  normalizeSanaeiSettings,
  sanaeiSettingsView,
  normalizeTransport,
  isXrayConfig,
  generateMtprotoSecret,
  isValidMtprotoSecret,
  NEW_PROTOCOL_CAPABILITIES,
  OUTBOUND_PRESETS,
  searchGeoCategories,
  renderSubTemplate,
  matchesSearch,
  applyAutoRenewIfDue,
  ipEnforcementDecision,
  nodeView,
  normalizeNodeAddress,
  normalizeFallbacks,
  normalizeTransportSettings,
  transportAppliesTo,
} from './server/core';
import { LocationSidecars } from './server/sidecars';

function createZipArchive(options?: any) {
  const mod: any = archiverModule;
  if (typeof mod.ZipArchive === 'function') return new mod.ZipArchive(options);
  if (typeof mod.default === 'function') return mod.default('zip', options);
  if (typeof mod === 'function') return mod('zip', options);
  throw new Error('Unable to initialize zip archive');
}

const GITHUB_FORK = 'armin7270/AnyTls-go-Manager';
const appDataRef: { current: AppData | null } = { current: null };
/** Core version seen in a running process log line, e.g. anytls/0.0.13. */
let observedCoreVersion: string | null = null;
const SYSTEMD_UNIT = process.env.TIP_SYSTEMD_UNIT || '/etc/systemd/system/anytls-panel.service';
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const SUB_RATE_LIMIT = 60;
const SUB_RATE_WINDOW_MS = 60 * 1000;
const FAILED_RETRY_BACKOFF_MS = 5 * 60 * 1000;
const BACKUP_MIN_INTERVAL_MS = 60 * 60 * 1000;
const MAX_BACKUPS = 7;

const DATA_DIR = process.env.DATA_DIR
  ? path.resolve(process.env.DATA_DIR)
  : path.join(process.cwd(), 'data');
const DATA_FILE = path.join(DATA_DIR, 'config.json');
const LITE_RAILWAY = isRailwayLite();
const LITE_PORT = railwayLitePort();
const LITE_WS_PORT = railwayLiteWsPort();

/** 1.2.60 lite WS secret path: generated once, stored on the Volume
 *  (DATA_DIR) so subscription links survive restarts/redeploys. */
let liteWsPathCache: string | null = null;
function liteWsPath(): string {
  if (liteWsPathCache) return liteWsPathCache;
  const file = path.join(DATA_DIR, 'lite-ws-path.txt');
  try {
    const stored = fs.readFileSync(file, 'utf8').trim();
    if (isValidLiteWsPath(stored)) { liteWsPathCache = stored; return stored; }
  } catch { /* first boot */ }
  const generated = '/tip-' + crypto.randomBytes(12).toString('hex');
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
    fs.writeFileSync(file, generated + '\n', { mode: 0o600 });
    try { fs.chmodSync(file, 0o600); } catch {}
  } catch (err: any) {
    console.warn(`[Panel] Railway lite: could not persist WS path on ${DATA_DIR} (${err.message}); links will change on restart. Attach a Volume at /data.`);
  }
  liteWsPathCache = generated;
  return generated;
}
const BACKUP_DIR = path.join(DATA_DIR, 'backups');

// ---------------------------------------------------------------------------
// Data storage: atomic writes, 600/700 permissions, rotating backups
// ---------------------------------------------------------------------------

function ensureDataDirs(): void {
  fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(DATA_DIR, 0o700);
  } catch {}
  fs.mkdirSync(BACKUP_DIR, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(BACKUP_DIR, 0o700);
  } catch {}
}

let lastBackupAt = 0;

function pruneBackups(): void {
  try {
    const files = fs
      .readdirSync(BACKUP_DIR)
      .filter((f) => f.startsWith('config-') && f.endsWith('.json'))
      .sort();
    while (files.length > MAX_BACKUPS) {
      const oldest = files.shift() as string;
      try {
        fs.unlinkSync(path.join(BACKUP_DIR, oldest));
      } catch {}
    }
  } catch {}
}

/** Copies the current data file into backups/ (throttled unless forced). */
function rotateBackup(force = false): void {
  const now = Date.now();
  if (!force && now - lastBackupAt < BACKUP_MIN_INTERVAL_MS) return;
  try {
    ensureDataDirs();
    if (!fs.existsSync(DATA_FILE)) return;
    const stamp = new Date(now).toISOString().replace(/[:.]/g, '-');
    const dest = path.join(BACKUP_DIR, `config-${stamp}.json`);
    fs.copyFileSync(DATA_FILE, dest);
    try {
      fs.chmodSync(dest, 0o600);
    } catch {}
    lastBackupAt = now;
    pruneBackups();
  } catch (err: any) {
    console.error(`[Panel] Backup rotation failed: ${err.message}`);
  }
}

let mergingDiskSsl = false;
// 1.2.47: fingerprint of the tip-ui-managed fields as last loaded or
// written by this process; a different disk fingerprint means tip-ui
// edited data/config.json externally and must be adopted, not reverted.
let lastKnownCliFingerprint: string | null = null;
function refreshExternalCliState(): void {
  const current = appDataRef.current;
  if (!current) return;
  try {
    const disk = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
    const result = adoptExternalCliState(current, disk, lastKnownCliFingerprint);
    if (result.adopted) {
      lastKnownCliFingerprint = result.fingerprint;
      console.log('[Panel] Adopted external tip-ui changes from disk (admin/settings).');
      if (result.adminChanged) {
        // Credentials changed outside the panel: old sessions must not
        // survive a username/password reset done over SSH.
        try { sessions.clear(); } catch {}
      }
    }
  } catch {}
}
function saveData(data: AppData, opts: { forceBackup?: boolean } = {}): void {
  // 1.0.8 root fix: tip-ui writes SSL state straight to data/config.json.
  // The panel used to overwrite it with its stale in-memory copy on the
  // next unrelated save, losing an "active" state while the Caddy site
  // stayed on disk — the state then came back as recovered "pending"
  // forever. Merge the newer disk SSL identity before every write.
  if (!mergingDiskSsl && data === appDataRef.current) {
    mergingDiskSsl = true;
    try { refreshExternalCliState(); } catch {}
    try { refreshExternalSslState(); } catch {} finally { mergingDiskSsl = false; }
  }
  ensureDataDirs();
  rotateBackup(Boolean(opts.forceBackup));
  const tmpFile = path.join(DATA_DIR, `.config.json.tmp-${process.pid}-${crypto.randomBytes(4).toString('hex')}`);
  const payload = JSON.stringify(data); // 1.2.43 compact: less CPU/IO
  const fd = fs.openSync(tmpFile, 'w', 0o600);
  try {
    fs.writeSync(fd, payload, null, 'utf-8');
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmpFile, DATA_FILE);
  try {
    fs.chmodSync(DATA_FILE, 0o600);
  } catch {}
  if (data === appDataRef.current) {
    lastKnownCliFingerprint = cliManagedFingerprint(data);
  }
}

// 1.2.43: traffic counters change every sync; persisting the whole
// data file (stringify+fsync) each time burned CPU/IO on 1GB servers.
// Coalesce counter saves to at most once per 5 minutes; structural
// changes still save immediately via saveData, shutdown flushes.
let saveSoonTimer: ReturnType<typeof setTimeout> | null = null;
let saveSoonPending = false;
function saveDataSoon(): void {
  saveSoonPending = true;
  if (saveSoonTimer) return;
  saveSoonTimer = setTimeout(() => {
    saveSoonTimer = null;
    if (!saveSoonPending) return;
    saveSoonPending = false;
    try { if (appDataRef.current) saveData(appDataRef.current); } catch (err: any) {
      console.error(`[Panel] deferred save failed: ${err.message}`);
    }
  }, 300000);
  saveSoonTimer.unref?.();
}
function flushSaveSoon(): void {
  if (saveSoonTimer) { clearTimeout(saveSoonTimer); saveSoonTimer = null; }
  if (saveSoonPending) {
    saveSoonPending = false;
    try { if (appDataRef.current) saveData(appDataRef.current); } catch {}
  }
}

function addAudit(data: AppData, action: string, detail: string): void {
  // Audit details must never contain passwords or tokens.
  data.auditLog.push({ t: new Date().toISOString(), action, detail: detail.slice(0, 500) });
  if (data.auditLog.length > 200) data.auditLog = data.auditLog.slice(-200);
}

function randomPassword(length = 16): string {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789';
  const bytes = crypto.randomBytes(length);
  let out = '';
  for (let i = 0; i < length; i++) out += alphabet[bytes[i] % alphabet.length];
  return out;
}


/** 1.2.56 zero-input Railway: auto-create armin+maman once on shared lite inbound. */
function seedLiteAutoUsers(data: AppData): boolean {
  if (!LITE_RAILWAY) return false;
  const d: any = data as any;
  if (!Array.isArray(d.migrations)) d.migrations = [];
  const marker = '1.2.54-lite-auto-users';
  const toCreate = liteAutoUsersToCreate(
    (d.configs as StoredConfig[]).map((c) => c.remark),
    d.migrations.includes(marker),
  );
  if (d.migrations.includes(marker)) return false;
  d.migrations.push(marker);
  if (!toCreate.length) return true;
  const tpl = normalizeStoredInbounds(d.inbounds).find((i: any) => isLiteAllowedProtocol(i.protocol));
  let primary: StoredConfig | undefined = (d.configs as StoredConfig[]).find((c) => isLiteAllowedProtocol(c.protocol));
  for (const name of toCreate) {
    const validated = validateConfigInput({
      remark: name, protocol: 'vless', port: primary ? primary.port : LITE_PORT,
      password: crypto.randomUUID(), sni: primary?.sni || tpl?.sni || DEFAULT_REALITY_SNI,
      sniList: [primary?.sni || tpl?.sni || DEFAULT_REALITY_SNI],
      trafficLimitGB: 0, expireDays: 0, notes: '', tags: [], insecure: true,
      outboundId: DIRECT_OUTBOUND_ID,
    });
    if (!validated.ok) continue;
    const cfg = createStoredConfig(validated, 'grp-' + crypto.randomBytes(6).toString('hex'));
    if (tpl) cfg.inboundTemplateId = tpl.id;
    if (primary) {
      const joinId = primary.inboundId || primary.id;
      primary.inboundId = joinId;
      cfg.inboundId = joinId;
      cfg.inboundUsername = inboundUsernameOf(cfg);
      copyInboundServerSettings(primary, cfg);
    } else {
      primary = cfg;
    }
    d.configs.unshift(cfg);
  }
  addAudit(data, 'panel.lite-auto-users', `Railway lite auto users created: ${toCreate.join(', ')}`);
  console.log(`[Panel] Railway lite: auto users ready (${toCreate.join(', ')}) on shared VLESS Reality port ${LITE_PORT}.`);
  return true;
}

function freshData(): AppData {
  const username = (process.env.ADMIN_USERNAME || (LITE_RAILWAY ? 'armin' : 'admin')).trim() || (LITE_RAILWAY ? 'armin' : 'admin');
  const envPassword = process.env.ADMIN_PASSWORD;
  let password: string;
  if (envPassword) {
    password = envPassword;
    if (password.length < 10) {
      console.warn('[Panel] ADMIN_PASSWORD is shorter than 10 characters; you will be forced to change it on first login.');
    }
  } else {
    password = randomPassword(16);
    // Printed exactly once so the operator can sign in and change it.
    console.log('================================================================');
    console.log(`[Panel] First run: admin username "${username}"`);
    console.log(`[Panel] First run: generated admin password: ${password}`);
    console.log('[Panel] You must change this password on first login.');
    console.log('================================================================');
  }
  const hashed = hashPasswordScrypt(password);
  const envPort = Number(process.env.PORT);
  const data: AppData = {
    admin: {
      username,
      passwordHash: hashed.passwordHash,
      salt: hashed.salt,
      passwordAlgo: 'scrypt',
      mustChangePassword: true,
    },
    serverIp: '127.0.0.1',
    panelPort: Number.isInteger(envPort) && envPort >= 1 && envPort <= 65535 ? envPort : 3000,
    isStandalone: process.env.STANDALONE_PANEL === 'true',
    publicHost: '',
    // 1.2.60 lite: secret panel path from first boot (root = decoy).
    panelBasePath: LITE_RAILWAY ? generateSecretPath() : '',
    ssl: { ...EMPTY_SSL },
    settings: { firewallAuto: false, trafficAccounting: !LITE_RAILWAY },
    configs: [],
    tlsCenter: defaultTlsCenter(),
    outboundSettings: LITE_RAILWAY ? liteOutboundSettings() : defaultOutboundSettings(),
    apiTokens: [],
    amneziawg: defaultAmneziaWgSettings(),
    plans: seedSalesPlans([]),
    sales: normalizeSalesSettings(undefined),
    inbounds: LITE_RAILWAY ? liteDefaultInboundTemplates(() => 'inb-' + crypto.randomBytes(6).toString('hex'), LITE_PORT) : defaultInboundTemplates(() => 'inb-' + crypto.randomBytes(6).toString('hex')),
    loginGuard: [],
    auditLog: [{ t: new Date().toISOString(), action: 'panel.first-run', detail: 'Initial data created' }],
    migrations: ['1.0.2-sni-insecure', '1.2.0-tls-center', '1.2.5-outbounds', '1.2.6-api-tokens', '1.2.7-wireguard-tailscale', '1.2.12-amneziawg', '1.2.14-security-plans', '1.2.29-remove-wireguard', '1.2.30-sales-api', '1.2.35-inbounds', '1.2.36-sanaei', '1.2.47-default-inbounds'],
  };
  seedLiteAutoUsers(data);
  if (LITE_RAILWAY) {
    console.log(`[Panel] Railway lite: panel secret path: ${data.panelBasePath} (open the Railway domain + this path; the bare root is a decoy)`);
  }
  return data;
}

/** Fills defaults for data written by older versions. Returns true if changed. */
function normalizeData(data: AppData): boolean {
  let changed = false;
  const d: any = data as any;

  if (typeof d.publicHost !== 'string') {
    d.publicHost = '';
    changed = true;
  }
  const baseCheck = normalizeBasePath(d.panelBasePath);
  const normalizedBase = baseCheck.ok ? baseCheck.value : '';
  if (d.panelBasePath !== normalizedBase) {
    d.panelBasePath = normalizedBase;
    changed = true;
  }
  const normalizedSsl = normalizeSslState(d.ssl);
  if (JSON.stringify(d.ssl || null) !== JSON.stringify(normalizedSsl)) {
    d.ssl = normalizedSsl;
    changed = true;
  }
  if (!d.settings || typeof d.settings !== 'object') {
    d.settings = { firewallAuto: false, trafficAccounting: true };
    changed = true;
  } else {
    if (typeof d.settings.firewallAuto !== 'boolean') {
      d.settings.firewallAuto = false;
      changed = true;
    }
    if (typeof d.settings.trafficAccounting !== 'boolean') {
      d.settings.trafficAccounting = true;
      changed = true;
    }
  }
  if (!Array.isArray(d.auditLog)) {
    d.auditLog = [];
    changed = true;
  }
  if (!Array.isArray(d.configs)) {
    d.configs = [];
    changed = true;
  }
  if (typeof d.serverIp !== 'string' || !d.serverIp) {
    d.serverIp = '127.0.0.1';
    changed = true;
  }
  if (!Number.isInteger(d.panelPort) || d.panelPort < 1 || d.panelPort > 65535) {
    d.panelPort = 3000;
    changed = true;
  }
  if (
    d.panelBackendPort !== undefined &&
    (!Number.isInteger(d.panelBackendPort) || d.panelBackendPort < 1 || d.panelBackendPort > 65535)
  ) {
    delete d.panelBackendPort;
    changed = true;
  }

  // Admin migration. Legacy data (no passwordAlgo, e.g. old installs with
  // the former default password) is forced to change password on next login.
  if (typeof d.admin.mustChangePassword !== 'boolean') {
    d.admin.mustChangePassword = !d.admin.passwordAlgo;
    changed = true;
  }
  if (
    !d.admin.passwordAlgo &&
    typeof d.admin.passwordHash === 'string' &&
    /^[0-9a-f]{128}$/i.test(d.admin.passwordHash)
  ) {
    d.admin.passwordAlgo = 'pbkdf2-legacy';
    changed = true;
  }
  // Plaintext admin password from ancient installers: hash it immediately so
  // it never stays on disk, and force a change.
  if (typeof d.admin.password === 'string' && d.admin.password.length > 0) {
    const hashed = hashPasswordScrypt(d.admin.password);
    d.admin.passwordHash = hashed.passwordHash;
    d.admin.salt = hashed.salt;
    d.admin.passwordAlgo = 'scrypt';
    d.admin.mustChangePassword = true;
    delete d.admin.password;
    changed = true;
    console.warn('[Panel] Legacy plaintext admin password was upgraded to scrypt; change it on next login.');
  }

  for (const cfg of d.configs as StoredConfig[]) {
    // 1.1.0 migration: pre-multi-protocol rows are AnyTLS, untouched.
    const proto = normalizeProtocol((cfg as any).protocol);
    if ((cfg as any).protocol !== proto) {
      cfg.protocol = proto;
      changed = true;
    }
    if (!Array.isArray(cfg.tags)) {
      cfg.tags = [];
      changed = true;
    }
    if (typeof cfg.subToken !== 'string' || cfg.subToken.length < 16) {
      cfg.subToken = crypto.randomBytes(24).toString('base64url');
      changed = true;
    }
    if (typeof cfg.notes !== 'string') {
      cfg.notes = '';
      changed = true;
    }
    if (cfg.protocol === 'anytls' && (typeof cfg.sni !== 'string' || effectiveSni(cfg.sni) !== cfg.sni)) {
      // 1.0.2 migration: legacy configs without a clean SNI could never
      // connect in TipPro (self-signed cert). Give them the clean default;
      // password/port/subscription token stay untouched and the running
      // process needs no restart (SNI/insecure are client-side link data).
      const before = typeof cfg.sni === 'string' ? cfg.sni : '';
      cfg.sni = effectiveSni(cfg.sni);
      changed = true;
      console.warn(
        `[Panel] Migration 1.0.2: config "${cfg.remark}" SNI "${before || '(empty)'}" -> "${cfg.sni}" so its link can connect.`,
      );
      addAudit(data, 'config.sni-migrated', `${cfg.remark} port ${cfg.port} sni=${cfg.sni}`);
    }
    // 1.1.1 migration: a Hysteria2 config converted from AnyTLS kept the
    // camouflage SNI (e.g. www.amazon.com), which blocked the panel domain
    // certificate and forced a self-signed pin. If the SNI is not the SSL
    // domain and a rotation list survived, clear it so the domain cert is
    // used on next start; the link then carries the real server_name.
    if (
      cfg.protocol === 'hysteria2' &&
      normalizeTlsSource((cfg as any).tlsSource) !== 'self-signed' &&
      cfg.sni &&
      (d.ssl?.domain || '').trim() !== '' &&
      cfg.sni !== (d.ssl?.domain || '').trim().toLowerCase()
    ) {
      console.warn(
        `[Panel] Migration 1.1.1: Hysteria2 config "${cfg.remark}" leftover AnyTLS SNI "${cfg.sni}" cleared so the panel domain certificate can be used.`,
      );
      addAudit(data, 'config.hy2-sni-cleared', `${cfg.remark} port ${cfg.port}`);
      cfg.sni = (d.ssl?.domain || '').trim().toLowerCase();
      cfg.sniList = [cfg.sni];
      cfg.certPinSha256 = undefined;
      changed = true;
    }
    if (typeof cfg.insecure !== 'boolean') {
      cfg.insecure = true;
      changed = true;
    }
    // 1.1.4 migration: existing Hysteria2 configs get Salamander obfs once
    // (plain QUIC is fingerprinted/blocked on some Iran paths). The client
    // must refresh the same subscription profile to receive obfs-password.
    if (cfg.protocol === 'hysteria2' && !cfg.obfsPassword && !(d.migrations || []).includes('1.1.4-salamander')) {
      cfg.obfsPassword = crypto.randomBytes(18).toString('base64url');
      changed = true;
      console.warn(`[Panel] Migration 1.1.4: Salamander obfs enabled for Hysteria2 config "${cfg.remark}"; refresh the subscription in TipPro.`);
      addAudit(data, 'config.hy2-salamander-migrated', `${cfg.remark} port ${cfg.port} obfs=salamander`);
    }
    if (cfg.protocol === 'ssh') {
      if (!cfg.sshUsername) { cfg.sshUsername = 'tip-' + cfg.id.replace(/^cfg-/, '').slice(0, 12); changed = true; }
      if (cfg.sni) { cfg.sni = ''; cfg.sniList = []; changed = true; }
    }
    if (cfg.protocol === 'tuic') {
      if (!isValidUuid(cfg.tuicUuid)) { cfg.tuicUuid = crypto.randomUUID(); changed = true; }
      const cc = normalizeTuicCongestion(cfg.tuicCongestion);
      if (cfg.tuicCongestion !== cc) { cfg.tuicCongestion = cc; changed = true; }
    }
    if (cfg.protocol === 'shadowtls') {
      if (!isValidSs2022Key(cfg.shadowtlsInnerKey || '')) { cfg.shadowtlsInnerKey = generateSs2022Key(); changed = true; }
      if (!cfg.inboundId || cfg.inboundId === cfg.id) {
        const innerPort = allocateShadowTlsInnerPort(d.configs, cfg.shadowtlsInnerPort || 30000 + (cfg.port % 20000), cfg.id);
        if (cfg.shadowtlsInnerPort !== innerPort) { cfg.shadowtlsInnerPort = innerPort; changed = true; }
      }
      if (!cfg.sni) { cfg.sni = 'www.microsoft.com'; cfg.sniList=[cfg.sni]; changed=true; }
    }
    if (typeof cfg.trafficUsedBytes !== 'number' || !Number.isFinite(cfg.trafficUsedBytes)) {
      cfg.trafficUsedBytes = 0;
      changed = true;
    }
    if (!Array.isArray(cfg.trafficHistory)) {
      cfg.trafficHistory = [];
      changed = true;
    }
    if (cfg.lastCounterBytes === undefined) {
      cfg.lastCounterBytes = null;
      changed = true;
    }
  }

  // 1.1.1: same-remark configs are one multi-protocol user group. Stamp a
  // shared groupId so renames keep the group (and its single subscription).
  {
    const byRemark = new Map<string, StoredConfig[]>();
    for (const cfg of d.configs as StoredConfig[]) {
      const key = String(cfg.remark || '').trim().toLowerCase();
      if (!key) continue;
      byRemark.set(key, [...(byRemark.get(key) || []), cfg]);
    }
    for (const members of byRemark.values()) {
      if (members.length < 2) continue;
      const gid = members.find((m) => m.groupId)?.groupId || members[0].id;
      for (const m of members) {
        if (m.groupId !== gid) {
          m.groupId = gid;
          changed = true;
        }
      }
    }
  }

  // 1.2.28 migration: TUIC/Hysteria2 location twins can never work
  // through TCP-only Tor/Psiphon SOCKS exits (their UDP payload dies
  // at the SOCKS hop; live entries were dead). Remove only those
  // twins; direct entries, ports and credentials are untouched.
  if (!Array.isArray(d.migrations)) d.migrations = [];
  if (!d.migrations.includes('1.2.28-udp-location-twins')) {
    const before = (d.configs as StoredConfig[]).length;
    d.configs = (d.configs as StoredConfig[]).filter(
      (cfg) => !isImpossibleLocationTwin(cfg.protocol, cfg.locationTwin),
    );
    const removed = before - d.configs.length;
    if (removed > 0) {
      addAudit(data, 'config.udp-location-twins-removed', `${removed} TUIC/Hysteria2 location twin(s) removed (TCP-only exits cannot carry UDP)`);
      console.warn(`[Panel] Migration 1.2.28: removed ${removed} TUIC/Hysteria2 location twin(s); refresh subscriptions in TipPro.`);
    }
    d.migrations.push('1.2.28-udp-location-twins');
    changed = true;
  }

  // 1.2.33 migration: port numbers unique panel-wide regardless of
  // transport. Older allocators allowed e.g. AnyTLS 20000/tcp beside
  // Hysteria2 hop 20000-20099/udp and TUIC 20100/udp, which made
  // counting/firewall/diagnostic ambiguous. Move only later
  // colliders; credentials and subscription tokens are untouched,
  // clients pick the new port up on subscription refresh.
  if (!d.migrations.includes('1.2.33-unique-ports')) {
    const moves = planPortCollisionRepair(d.configs as StoredConfig[], [80, 443, d.panelPort].filter((n) => typeof n === 'number'));
    for (const move of moves) {
      const cfg = (d.configs as StoredConfig[]).find((c) => c.id === move.id);
      if (!cfg) continue;
      cfg.port = move.to;
      if (move.portRangeEnd) cfg.portRangeEnd = move.portRangeEnd;
      cfg.lastCounterBytes = null;
      for (const m of d.configs as StoredConfig[]) {
        if (m.inboundId === cfg.id && m.id !== cfg.id) { m.port = move.to; if (move.portRangeEnd) m.portRangeEnd = move.portRangeEnd; }
      }
      changed = true;
      console.warn(`[Panel] Migration 1.2.33: config "${cfg.remark}" (${cfg.protocol}) port ${move.from} -> ${move.to} (port numbers are now unique across TCP/UDP); refresh the subscription in TipPro.`);
      addAudit(data, 'config.port-collision-repaired', `${cfg.remark} ${cfg.protocol} port ${move.from} -> ${move.to}`);
    }
    // Inner ShadowTLS ports yield to public numbers too.
    for (const cfg of d.configs as StoredConfig[]) {
      if (cfg.protocol === 'shadowtls' && (!cfg.inboundId || cfg.inboundId === cfg.id)) {
        const inner = allocateShadowTlsInnerPort(d.configs as StoredConfig[], cfg.shadowtlsInnerPort, cfg.id);
        if (cfg.shadowtlsInnerPort !== inner) { cfg.shadowtlsInnerPort = inner; changed = true; }
      }
    }
    d.migrations.push('1.2.33-unique-ports');
    changed = true;
  }

  // One-time 1.0.2 migration: configs saved with insecure=false (the old UI
  // default) can never connect to the self-signed anytls certificate.
  // Flip them once and record it, so a deliberate later change is respected.
  if (!Array.isArray(d.migrations)) d.migrations = [];
  if (!d.migrations.includes('1.1.4-salamander')) d.migrations.push('1.1.4-salamander');
  if (!d.migrations.includes('1.0.2-sni-insecure')) {
    for (const cfg of d.configs as StoredConfig[]) {
      if (cfg.insecure !== true) {
        cfg.insecure = true;
        changed = true;
        console.warn(
          `[Panel] Migration 1.0.2: config "${cfg.remark}" insecure=false -> true (self-signed certificate).`,
        );
        addAudit(data, 'config.insecure-migrated', `${cfg.remark} port ${cfg.port} insecure=1`);
      }
    }
    d.migrations.push('1.0.2-sni-insecure');
    changed = true;
  }

  // 1.2.0 TLS center migration (safe, behaviour-preserving): seed the
  // central Reality/AnyTLS catalogs from presets + destinations/SNIs
  // already in use, and stamp the historical 'auto' certificate source
  // on Hysteria2/Trojan rows that predate the choice. SSL state, ports,
  // passwords, subscription tokens and processes are untouched.
  {
    const center = normalizeTlsCenter(d.tlsCenter, d.configs as StoredConfig[]);
    if (JSON.stringify(d.tlsCenter || null) !== JSON.stringify(center)) {
      d.tlsCenter = center;
      changed = true;
    }
    for (const cfg of d.configs as StoredConfig[]) {
      if (isTlsSourceProtocol(cfg.protocol)) {
        const source = normalizeTlsSource((cfg as any).tlsSource);
        if ((cfg as any).tlsSource !== source) {
          cfg.tlsSource = source;
          changed = true;
        }
      } else if ((cfg as any).tlsSource !== undefined) {
        delete (cfg as any).tlsSource;
        changed = true;
      }
    }
    if (!d.migrations.includes('1.2.0-tls-center')) {
      d.migrations.push('1.2.0-tls-center');
      changed = true;
      console.warn('[Panel] Migration 1.2.0: TLS center catalogs seeded; existing configs keep auto TLS source.');
      addAudit(data, 'panel.tls-center-migrated', 'TLS center seeded from presets and in-use SNI/destinations');
    }
  }
  // 1.2.5 outbound/routing migration (safe, behaviour-preserving): data
  // written before chained/WARP outbounds existed gets the direct-only
  // default, so every existing profile keeps egressing exactly as before.
  {
    const normalized = normalizeOutboundSettings(d.outboundSettings);
    if (JSON.stringify(d.outboundSettings || null) !== JSON.stringify(normalized)) {
      d.outboundSettings = normalized;
      changed = true;
    }
    if (!d.migrations.includes('1.2.5-outbounds')) {
      d.migrations.push('1.2.5-outbounds');
      changed = true;
      console.warn('[Panel] Migration 1.2.5: outbound settings seeded (direct default, no routing rules).');
      addAudit(data, 'panel.outbounds-migrated', 'Outbound settings seeded: direct default, no rules');
    }
  }
  // 1.2.6 token API migration (safe, behaviour-preserving): pre-1.2.6 data
  // has no API tokens, so the API starts closed until the admin creates
  // one in Settings. Malformed stored rows are dropped, never repaired
  // into a usable token.
  {
    const normalized = normalizeApiTokens(d.apiTokens);
    if (JSON.stringify(d.apiTokens || null) !== JSON.stringify(normalized)) {
      d.apiTokens = normalized;
      changed = true;
    }
    if (!d.migrations.includes('1.2.6-api-tokens')) {
      d.migrations.push('1.2.6-api-tokens');
      changed = true;
      console.warn('[Panel] Migration 1.2.6: token API ready (no tokens yet; create one in Settings).');
      addAudit(data, 'panel.api-tokens-migrated', 'Token API ready; no tokens exist until the admin creates one');
    }
  }
  // 1.2.29 migration: plain WireGuard is removed from the panel
  // (blocked on Iranian paths; AmneziaWG is the kernel protocol).
  // Stored plain-WireGuard configs and settings are deleted; the
  // tipwg0 interface/config cleanup runs once at startup. AmneziaWG
  // rows, ports and credentials are untouched. Raw protocol check:
  // normalizeProtocol no longer knows 'wireguard'.
  if (!d.migrations.includes('1.2.29-remove-wireguard')) {
    const before = (d.configs as StoredConfig[]).length;
    d.configs = (d.configs as StoredConfig[]).filter(
      (cfg) => String((cfg as any).protocol || '') !== 'wireguard',
    );
    const removed = before - d.configs.length;
    if (d.wireguard !== undefined) { delete d.wireguard; changed = true; }
    if (removed > 0) {
      addAudit(data, 'config.wireguard-removed', `${removed} plain WireGuard config(s) removed (protocol removed in 1.2.29; AmneziaWG kept)`);
      console.warn(`[Panel] Migration 1.2.29: removed ${removed} plain WireGuard config(s); refresh subscriptions in TipPro.`);
    }
    d.migrations.push('1.2.29-remove-wireguard');
    changed = true;
  }
  // 1.2.12 AmneziaWG migration (safe, behaviour-preserving): pre-1.2.12
  // data gets AmneziaWG defaults with NO server key, NO obfuscation
  // parameters and no interface — nothing changes on the server until
  // the admin creates the first AmneziaWG user. Existing profiles and
  // the WireGuard interface are untouched. AmneziaWG rows (from a
  // 1.2.12 backup) are healed to the shared interface identity.
  {
    const normalized = normalizeAmneziaWgSettings(d.amneziawg);
    if (JSON.stringify(d.amneziawg || null) !== JSON.stringify(normalized)) {
      d.amneziawg = normalized;
      changed = true;
    }
    for (const cfg of d.configs as StoredConfig[]) {
      if (normalizeProtocol(cfg.protocol) !== 'amneziawg') continue;
      if (cfg.inboundId !== AWG_INBOUND_ID) { cfg.inboundId = AWG_INBOUND_ID; changed = true; }
      if (cfg.port !== normalized.port) { cfg.port = normalized.port; changed = true; }
      if (cfg.sni) { cfg.sni = ''; cfg.sniList = []; changed = true; }
    }
    if (!d.migrations.includes('1.2.12-amneziawg')) {
      d.migrations.push('1.2.12-amneziawg');
      changed = true;
      console.warn('[Panel] Migration 1.2.12: AmneziaWG ready (no interface until first AmneziaWG user).');
      addAudit(data, 'panel.amneziawg-migrated', 'AmneziaWG ready; no server key, obfuscation or interface created yet');
    }
  }
  // 1.2.14 security/plans migration (safe, behaviour-preserving):
  // two-factor starts OFF, no plans, empty login guard, device limits
  // unset (unlimited). Existing logins/configs/processes untouched.
  {
    const totp = normalizeAdminTotp(d.admin.totp);
    if (JSON.stringify(d.admin.totp || null) !== JSON.stringify(totp || null)) {
      if (totp) d.admin.totp = totp;
      else delete d.admin.totp;
      changed = true;
    }
    const plans = normalizePlans(d.plans);
    if (JSON.stringify(d.plans || null) !== JSON.stringify(plans)) {
      d.plans = plans;
      changed = true;
    }
    const guard = normalizeLoginGuard(d.loginGuard);
    if (JSON.stringify(d.loginGuard || null) !== JSON.stringify(guard)) {
      d.loginGuard = guard;
      changed = true;
    }
    for (const cfg of d.configs as StoredConfig[]) {
      const limit = normalizeDeviceLimit((cfg as any).deviceLimit);
      if ((cfg as any).deviceLimit !== (limit || undefined)) {
        cfg.deviceLimit = limit || undefined;
        changed = true;
      }
    }
    if (!d.migrations.includes('1.2.14-security-plans')) {
      d.migrations.push('1.2.14-security-plans');
      changed = true;
      console.warn('[Panel] Migration 1.2.14: two-factor/login-guard/device-limit/plans/CSV ready (all off/unlimited until the admin opts in).');
      addAudit(data, 'panel.security-plans-migrated', 'Two-factor, login guard, device limit, saved plans and CSV ready; nothing enabled automatically');
    }
  }
  // 1.2.30 sales API migration: sales settings default direct-only,
  // ready 1/3/6/12-month plans seeded only when the admin has none.
  // No sales token exists until the admin creates one (sales scope).
  {
    const sales = normalizeSalesSettings(d.sales);
    if (JSON.stringify(d.sales || null) !== JSON.stringify(sales)) {
      d.sales = sales;
      changed = true;
    }
    if (!d.migrations.includes('1.2.30-sales-api')) {
      const before = normalizePlans(d.plans).length;
      d.plans = seedSalesPlans(normalizePlans(d.plans));
      d.migrations.push('1.2.30-sales-api');
      changed = true;
      addAudit(data, 'panel.sales-api-migrated', `Sales API ready (direct-only default${before === 0 ? ', ready 1/3/6/12-month plans seeded' : ''}; create a sales-scope token in Settings)`);
    }
  }
  // 1.2.35 inbounds migration: historical per-user twins become
  // visible template inbounds (protocol + egress location + SNI).
  // Only inboundTemplateId stamps are added; ports, credentials,
  // subscription tokens and traffic counters are untouched, so live
  // subscriptions keep working without a refresh.
  {
    const existing = normalizeStoredInbounds(d.inbounds);
    const outboundDefs = normalizeOutboundSettings(d.outboundSettings).outbounds;
    const locationName = (id: string) => {
      const def = outboundDefs.find((o) => o.id === id);
      return def ? locationOutboundLabel(def) : id;
    };
    const beforeIds = (d.configs as StoredConfig[]).map((c) => c.inboundTemplateId || '').join(',');
    const templates = buildInboundTemplatesFromConfigs(
      d.configs as StoredConfig[], locationName,
      () => 'inb-' + crypto.randomBytes(6).toString('hex'), existing,
    );
    if (JSON.stringify(d.inbounds || null) !== JSON.stringify(templates)) {
      d.inbounds = templates; changed = true;
    }
    if ((d.configs as StoredConfig[]).map((c) => c.inboundTemplateId || '').join(',') !== beforeIds) changed = true;
    if (!d.migrations.includes('1.2.35-inbounds')) {
      d.migrations.push('1.2.35-inbounds');
      changed = true;
      console.warn(`[Panel] Migration 1.2.35: ${templates.length} inbound template(s) built from existing configs; ports/credentials/tokens unchanged.`);
      addAudit(data, 'panel.inbounds-migrated', `${templates.length} inbound template(s) from existing configs (ports/credentials/tokens unchanged)`);
    }
  }
  // 1.2.47 default inbounds: a zero panel (fresh install, installer
  // minimal data, or an existing empty panel) gets one enabled Direct
  // template per All protocol so the user-create dropdown is populated
  // from the first login. Runs once (marker); panels with configs or
  // inbounds are untouched, and deleting them later does not resurrect.
  if (!d.migrations.includes('1.2.47-default-inbounds')) {
    d.migrations.push('1.2.47-default-inbounds');
    changed = true;
    if ((d.configs as StoredConfig[]).length === 0
      && normalizeStoredInbounds(d.inbounds).length === 0) {
      d.inbounds = defaultInboundTemplates(
        () => 'inb-' + crypto.randomBytes(6).toString('hex'),
      );
      console.warn(`[Panel] Migration 1.2.47: seeded ${d.inbounds.length} default inbound template(s) for the empty panel.`);
      addAudit(data, 'panel.default-inbounds-seeded', `${d.inbounds.length} default Direct inbound template(s) seeded (empty panel)`);
    }
  }
  if (LITE_RAILWAY) {
    // Railway: no nft/NET_ADMIN, no firewall; accounting honestly off.
    if (d.settings && (d.settings.trafficAccounting || d.settings.firewallAuto)) {
      d.settings = { ...d.settings, trafficAccounting: false, firewallAuto: false };
      changed = true;
    }
    if ((d.configs as StoredConfig[]).length === 0
      && normalizeStoredInbounds(d.inbounds).every((i: any) => !isLiteAllowedProtocol(i.protocol) || i.port !== LITE_PORT)) {
      d.inbounds = liteDefaultInboundTemplates(
        () => 'inb-' + crypto.randomBytes(6).toString('hex'), LITE_PORT);
      changed = true;
    }
    if (seedLiteAutoUsers(data)) changed = true;
    // 1.2.60: anti-abuse rules always; Psiphon AI routing only when
    // TIPUI_LITE_PSIPHON=1 (free-plan RAM). Lite only.
    const liteOut = liteOutboundSettings();
    if (JSON.stringify(d.outboundSettings || null) !== JSON.stringify(liteOut)) {
      d.outboundSettings = liteOut; changed = true;
    }
    // 1.2.60: lite panel never sits on the bare domain root. A secret
    // base path is generated once and stored in config.json (Volume);
    // the root serves a decoy page. Printed once when generated.
    if (!d.panelBasePath) {
      d.panelBasePath = generateSecretPath();
      changed = true;
      console.log(`[Panel] Railway lite: panel secret path generated: ${d.panelBasePath} (open the Railway domain + this path; the bare root is a decoy)`);
    }
  }
  // 1.2.36 Sanaei superset: settings default off/empty; existing
  // users, subscriptions, credentials, ports and counters untouched.
  {
    const sanaei = normalizeSanaeiSettings(d.sanaei);
    if (JSON.stringify(d.sanaei || null) !== JSON.stringify(sanaei)) {
      d.sanaei = sanaei; changed = true;
    }
    if (!d.migrations.includes('1.2.36-sanaei')) {
      d.migrations.push('1.2.36-sanaei');
      changed = true;
      console.warn('[Panel] Migration 1.2.36: MTProto/HTTP/SOCKS/Dokodemo/TUN, transports, fallback, balancers, sub template, panel bot and nodes ready (all opt-in).');
      addAudit(data, 'panel.sanaei-migrated', 'Sanaei superset ready; nothing enabled automatically, existing configs untouched');
    }
  }
  return changed;
}

function tryRestoreFromBackups(): AppData | null {
  try {
    const files = fs
      .readdirSync(BACKUP_DIR)
      .filter((f) => f.startsWith('config-') && f.endsWith('.json'))
      .sort()
      .reverse();
    for (const file of files) {
      try {
        const parsed = JSON.parse(fs.readFileSync(path.join(BACKUP_DIR, file), 'utf-8'));
        const validated = validateBackup(parsed);
        if (validated.ok) {
          console.error(`[Panel] Recovered data from backup ${file}`);
          return validated.value;
        }
      } catch {}
    }
  } catch {}
  return null;
}

function loadInitialData(): AppData {
  ensureDataDirs();
  if (!fs.existsSync(DATA_FILE)) {
    const data = freshData();
    saveData(data);
    return data;
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(DATA_FILE, 'utf-8'));
    const validated = validateBackup(parsed);
    if (!validated.ok) throw new Error(`Invalid data structure: ${validated.error}`);
    const data = validated.value;
    // validateBackup preserves isStandalone; keep the raw flag if present.
    if (parsed && typeof parsed.isStandalone === 'boolean') data.isStandalone = parsed.isStandalone;
    const changed = normalizeData(data);
    if (changed) saveData(data);
    return data;
  } catch (err: any) {
    console.error(`[Panel] ERROR: data file ${DATA_FILE} is corrupt or invalid: ${err.message}`);
    // Preserve the corrupt file for forensics, then try backups.
    try {
      const stamp = new Date().toISOString().replace(/[:.]/g, '-');
      fs.renameSync(DATA_FILE, path.join(DATA_DIR, `config.corrupt-${stamp}.json`));
    } catch {}
    const restored = tryRestoreFromBackups();
    if (restored) {
      normalizeData(restored);
      addAudit(restored, 'panel.data-recovered', 'Data restored from backup after corruption');
      saveData(restored);
      return restored;
    }
    console.error('[Panel] ERROR: no valid backup found. Starting with empty safe data (no demo configs).');
    const data = freshData();
    addAudit(data, 'panel.data-reset', 'Corrupt data with no valid backup; started empty');
    saveData(data);
    return data;
  }
}

let appData: AppData = loadInitialData();
appDataRef.current = appData;
lastKnownCliFingerprint = cliManagedFingerprint(appData);

// ---------------------------------------------------------------------------
// Live log buffer (panel + anytls processes), redacted at ingest.
// Admin-only via GET /api/logs; capped ring, never persisted to disk.
// ---------------------------------------------------------------------------

const liveLogs: LogEntry[] = [];
let nextLogId = 1;

function knownSecrets(): string[] {
  const secrets: string[] = [];
  for (const cfg of appData.configs) {
    if (cfg.password) secrets.push(cfg.password);
    if (cfg.subToken) secrets.push(cfg.subToken);
    if (cfg.obfsPassword) secrets.push(cfg.obfsPassword);
    if (cfg.tuicUuid) secrets.push(cfg.tuicUuid);
    if (cfg.shadowtlsInnerKey) secrets.push(cfg.shadowtlsInnerKey);
    if (cfg.realityPrivateKey) secrets.push(cfg.realityPrivateKey);
    if (cfg.sharedServerKey) secrets.push(cfg.sharedServerKey);
    if (cfg.awgPrivateKey) secrets.push(cfg.awgPrivateKey);
    if (cfg.awgPresharedKey) secrets.push(cfg.awgPresharedKey);
    for (const sub of cfg.externalSubs || []) if (sub.url) secrets.push(sub.url);
  }
  secrets.push(...outboundSecrets(appData.outboundSettings));
  if (appData.amneziawg?.serverPrivateKey) secrets.push(appData.amneziawg.serverPrivateKey);
  if (appData.panelBasePath) secrets.push(appData.panelBasePath);
  if (appData.admin.totp?.secret) secrets.push(appData.admin.totp.secret);
  if (appData.sanaei?.bot?.telegramToken) secrets.push(appData.sanaei.bot.telegramToken);
  if (appData.sanaei?.bot?.discordWebhookUrl) secrets.push(appData.sanaei.bot.discordWebhookUrl);
  for (const node of appData.sanaei?.nodes || []) if (node.token) secrets.push(node.token);
  try {
    for (const pending of pendingTotp.values()) secrets.push(pending.secret);
  } catch {
    // pendingTotp map not initialized yet during early startup
  }
  try {
    for (const token of sessions.keys()) secrets.push(token);
  } catch {
    // sessions map not initialized yet during early startup
  }
  return secrets;
}

function pushLog(level: LogLevel, source: string, sourceLabel: string, message: string): void {
  const clean = redactLogText(String(message), knownSecrets()).slice(0, MAX_LOG_MESSAGE_CHARS);
  if (!clean.trim()) return;
  liveLogs.push({
    id: nextLogId++,
    t: new Date().toISOString(),
    level,
    source,
    sourceLabel,
    message: clean,
  });
  if (liveLogs.length > MAX_LOG_ENTRIES + 100) liveLogs.splice(0, liveLogs.length - MAX_LOG_ENTRIES);
}

// Mirror panel console output into the live buffer so the admin sees the
// same lines journald gets. Process stdout/stderr already lands in the
// buffer per-config via addProcessLog, so its console echo is skipped here.
let mirroringConsole = false;
for (const level of ['log', 'warn', 'error'] as const) {
  const original = console[level].bind(console);
  console[level] = (...args: unknown[]) => {
    original(...args);
    if (mirroringConsole) return;
    const text = args.map((a) => (typeof a === 'string' ? a : String(a))).join(' ');
    if (/^\[AnyTLS \d+\]/.test(text)) return;
    mirroringConsole = true;
    try {
      pushLog(level === 'log' ? 'info' : level, 'panel', 'Panel', text);
    } catch {
      // logging must never crash the panel
    } finally {
      mirroringConsole = false;
    }
  };
}


function isStandalone(): boolean {
  return (
    appData.isStandalone === true ||
    process.env.STANDALONE_PANEL === 'true' ||
    process.env.VITE_STANDALONE === 'true' ||
    fs.existsSync(SYSTEMD_UNIT)
  );
}

// Detected public IP (cached; publicHost overrides it for links).
let cachedServerIp = appData.serverIp && appData.serverIp !== '127.0.0.1' ? appData.serverIp : '127.0.0.1';

async function detectServerIp(): Promise<void> {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 4000);
    const res = await fetch('https://api.ipify.org?format=json', { signal: controller.signal });
    clearTimeout(timer);
    const json: any = await res.json();
    if (json && typeof json.ip === 'string' && isValidHost(json.ip)) {
      cachedServerIp = json.ip;
    }
  } catch {
    try {
      const ifaces = os.networkInterfaces();
      outer: for (const name of Object.keys(ifaces)) {
        for (const iface of ifaces[name] || []) {
          if (!iface.internal && iface.family === 'IPv4') {
            cachedServerIp = iface.address;
            break outer;
          }
        }
      }
    } catch {}
  }
  if (cachedServerIp !== '127.0.0.1' && appData.serverIp !== cachedServerIp) {
    appData.serverIp = cachedServerIp;
    try {
      saveData(appData);
    } catch {}
  }
}

function effectiveHost(): string {
  if (LITE_RAILWAY) {
    const proxy = railwayProxyAddress();
    if (proxy) return proxy.host;
  }
  return appData.publicHost || cachedServerIp || appData.serverIp || '127.0.0.1';
}

// ---------------------------------------------------------------------------
// anytls-server process manager (never kills foreign processes)
// ---------------------------------------------------------------------------

type ProcessStatus = 'running' | 'stopped' | 'failed' | 'disabled';

interface ProcessInfo {
  configId: string;
  port: number;
  protocol?: ConfigProtocol;
  process?: ChildProcess;
  pid?: number;
  status: 'running' | 'stopped' | 'failed';
  error: string;
  startedAt?: string;
  logs: string[];
  lastAttemptAt: number;
  /** Eligible for watchdog keep-alive (was running, or freshly created/enabled). */
  keepAlive: boolean;
  intentionalStop: boolean;
  restartCount: number;
  /** Consolidated core profile key (1.2.27), for stop after delete. */
  coreProfileKey?: string;
  spawnRetries?: number;
}

const activeProcesses = new Map<string, ProcessInfo>();

function getAnyTlsBinaryPath(): string | null {
  const candidates = [
    process.env.ANYTLS_BINARY || '',
    '/usr/local/bin/anytls-server',
    '/usr/bin/anytls-server',
    '/opt/anytls-panel/anytls-server',
    '/opt/anytls-panel/bin/anytls-server',
    path.join(process.cwd(), 'anytls-server'),
    path.join(process.cwd(), 'bin', 'anytls-server'),
  ].filter(Boolean);
  for (const p of candidates) {
    try {
      if (fs.existsSync(p) && fs.statSync(p).isFile()) return p;
    } catch {}
  }
  // PATH lookup without a shell.
  for (const dir of (process.env.PATH || '').split(path.delimiter)) {
    if (!dir) continue;
    const p = path.join(dir, 'anytls-server');
    try {
      fs.accessSync(p, fs.constants.X_OK);
      return p;
    } catch {}
  }
  return null;
}

function getHysteriaBinaryPath(): string | null {
  const candidates = [
    process.env.HYSTERIA_BINARY || '',
    '/usr/local/bin/hysteria',
    '/usr/bin/hysteria',
    '/opt/anytls-panel/hysteria',
    '/opt/anytls-panel/bin/hysteria',
    path.join(process.cwd(), 'hysteria'),
    path.join(process.cwd(), 'bin', 'hysteria'),
  ].filter(Boolean);
  for (const p of candidates) {
    try {
      if (fs.existsSync(p) && fs.statSync(p).isFile()) return p;
    } catch {}
  }
  for (const dir of (process.env.PATH || '').split(path.delimiter)) {
    if (!dir) continue;
    const p = path.join(dir, 'hysteria');
    try {
      fs.accessSync(p, fs.constants.X_OK);
      return p;
    } catch {}
  }
  return null;
}

function getSshdBinaryPath(): string | null {
  const candidates = [process.env.SSHD_BINARY || '', '/usr/sbin/sshd', '/usr/bin/sshd'].filter(Boolean);
  for (const p of candidates) { try { if (fs.existsSync(p)) return p; } catch {} }
  return null;
}
function getXrayBinaryPath(): string | null {
  const candidates = [
    process.env.XRAY_BINARY || '', '/usr/local/bin/xray', '/usr/bin/xray',
    '/opt/anytls-panel/xray', '/opt/anytls-panel/bin/xray',
    path.join(process.cwd(), 'xray'), path.join(process.cwd(), 'bin', 'xray'),
  ].filter(Boolean);
  for (const p of candidates) { try { if (fs.existsSync(p) && fs.statSync(p).isFile()) return p; } catch {} }
  for (const dir of (process.env.PATH || '').split(path.delimiter)) {
    if (!dir) continue;
    const p = path.join(dir, 'xray');
    try { fs.accessSync(p, fs.constants.X_OK); return p; } catch {}
  }
  return null;
}
function getSingBoxBinaryPath(): string | null {
  const candidates = [
    process.env.SINGBOX_BINARY || '', '/usr/local/bin/sing-box', '/usr/bin/sing-box',
    path.join(process.cwd(), 'sing-box'), path.join(process.cwd(), 'bin', 'sing-box'),
  ].filter(Boolean);
  for (const p of candidates) { try { if (fs.existsSync(p) && fs.statSync(p).isFile()) return p; } catch {} }
  for (const dir of (process.env.PATH || '').split(path.delimiter)) {
    if (!dir) continue;
    const p = path.join(dir, 'sing-box');
    try { fs.accessSync(p, fs.constants.X_OK); return p; } catch {}
  }
  return null;
}

function getTorBinaryPath(): string | null {
  const candidates = [
    process.env.TIPUI_TOR_BINARY || process.env.TOR_BINARY || '',
    '/usr/bin/tor', '/usr/local/bin/tor',
  ].filter(Boolean);
  for (const p of candidates) {
    try { if (fs.existsSync(p) && fs.statSync(p).isFile()) return p; } catch {}
  }
  for (const dir of (process.env.PATH || '').split(path.delimiter)) {
    if (!dir) continue;
    const p = path.join(dir, 'tor');
    try { fs.accessSync(p, fs.constants.X_OK); return p; } catch {}
  }
  return null;
}
function getPsiphonBinaryPath(): string | null {
  const candidates = [
    process.env.TIPUI_PSIPHON_BINARY || process.env.PSIPHON_BINARY || '',
    '/usr/local/bin/psiphon-tunnel-core', '/usr/bin/psiphon-tunnel-core',
  ].filter(Boolean);
  for (const p of candidates) {
    try { if (fs.existsSync(p) && fs.statSync(p).isFile()) return p; } catch {}
  }
  for (const dir of (process.env.PATH || '').split(path.delimiter)) {
    if (!dir) continue;
    const p = path.join(dir, 'psiphon-tunnel-core');
    try { fs.accessSync(p, fs.constants.X_OK); return p; } catch {}
  }
  return null;
}

// Location sidecars (1.2.13): Tor/Psiphon local SOCKS5 processes.
const locationSidecars = new LocationSidecars({
  dataDir: DATA_DIR,
  torBinary: getTorBinaryPath,
  psiphonBinary: getPsiphonBinaryPath,
  log: (level, message) => pushLog(level, 'panel', 'Panel', message),
  mask: (text) => redactLogText(text, knownSecrets()),
  exitCheck: process.env.TIPUI_EXIT_CHECK_HOST
    ? {
        host: process.env.TIPUI_EXIT_CHECK_HOST,
        port: Number(process.env.TIPUI_EXIT_CHECK_PORT || 80),
        path: process.env.TIPUI_EXIT_CHECK_PATH || '/json/?fields=status,countryCode,query',
      }
    : undefined,
});

/** Reconcile Tor/Psiphon sidecars with settings + real usage. Only
 *  used instances run: global default, enabled rule targets, and
 *  outbound picks of active primaries on engines that apply egress. */
function reconcileLocationSidecars(): void {
  // 1.2.59: lite runs only its Psiphon US sidecar (AI routing).
  const settings = normalizeOutboundSettings(appData.outboundSettings);
  const primaries = new Map<string, StoredConfig>();
  for (const cfg of appData.configs) {
    const primary = inboundPrimary(cfg);
    primaries.set(primary.id, primary);
  }
  const configPicks: Array<string | undefined> = [];
  for (const primary of primaries.values()) {
    if (!primary.outboundId) continue;
    if (activeInboundMembers(primary).length === 0) continue;
    const support = outboundEngineSupport(primary.protocol, sharedInbound(primary));
    if (!support.directOnly) configPicks.push(primary.outboundId);
  }
  locationSidecars.reconcile(
    settings,
    LocationSidecars.usedOutboundIds(settings, configPicks),
  );
}
function outboundViewWithRuntime() {
  reconcileLocationSidecars();
  return buildOutboundView(appData.outboundSettings, {
    runtime: locationSidecars.runtime(),
    binaries: locationSidecars.binaries(),
  });
}

// --- Kernel interface: AmneziaWG (1.2.12; plain WireGuard removed
// in 1.2.29) ------------------------------------------------------------
// One shared interface (tipawg0), one peer per user. The panel owns
// ONLY this interface and its own nftables table (inet tipui_awg);
// foreign interfaces/rules are never touched. Peer changes go through
// `awg syncconf`, so existing sessions survive user create/disable.
// Isolated tests inject stub binaries via AWG_BINARY/IP_BINARY/
// NFT_BINARY + TIP_AMNEZIAWG_STUB=1 (skips root/sysctl/modprobe); the
// real tools are never run on a dev machine.

type KernelProtocol = 'amneziawg';

interface KernelSpec {
  protocol: KernelProtocol;
  label: string;
  iface: string;
  inboundId: string;
  nftTable: string;
  dataDir: string;
  binaryEnv: string;
  binaryName: string;
  binaryCandidates: string[];
  stubEnv: string;
  moduleName: string;
  /** StoredConfig field prefix: wg* / awg*. */
  prefix: 'wg' | 'awg';
}

const KERNEL_SPECS: Record<KernelProtocol, KernelSpec> = {
  amneziawg: {
    protocol: 'amneziawg',
    label: 'AmneziaWG',
    iface: AWG_INTERFACE,
    inboundId: AWG_INBOUND_ID,
    nftTable: 'tipui_awg',
    dataDir: 'amneziawg',
    binaryEnv: 'AWG_BINARY',
    binaryName: 'awg',
    binaryCandidates: ['/usr/bin/awg', '/usr/sbin/awg', '/bin/awg'],
    stubEnv: 'TIP_AMNEZIAWG_STUB',
    moduleName: 'amneziawg',
    prefix: 'awg',
  },
};

function kernelKindOf(protocol: unknown): KernelProtocol | null {
  const p = normalizeProtocol(protocol);
  return p === 'amneziawg' ? p : null;
}

function kernelStubbed(kind: KernelProtocol): boolean {
  return process.env[KERNEL_SPECS[kind].stubEnv] === '1';
}

/** Last peer-sync outcome for the kernel interface (1.2.25). An
 *  interface can exist while syncconf fails, so status/diagnostic
 *  must carry the sync result, not just interface existence. */
const kernelSyncState: Record<KernelProtocol, { ok: boolean | null; error: string; at: string | null }> = {
  amneziawg: { ok: null, error: '', at: null },
};

/** Syncconf file lives in the panel data dir (awg is not AppArmor-
 *  confined the way /usr/bin/wg was; plain WireGuard is gone). */
function kernelConfigPath(kind: KernelProtocol): string {
  const spec = KERNEL_SPECS[kind];
  return path.join(DATA_DIR, spec.dataDir, `${spec.iface}.conf`);
}
function getKernelBinaryPath(kind: KernelProtocol): string | null {
  const spec = KERNEL_SPECS[kind];
  const candidates = [process.env[spec.binaryEnv] || '', ...spec.binaryCandidates].filter(Boolean);
  for (const p of candidates) {
    try { if (fs.existsSync(p) && fs.statSync(p).isFile()) return p; } catch {}
  }
  for (const dir of (process.env.PATH || '').split(path.delimiter)) {
    if (!dir) continue;
    const p = path.join(dir, spec.binaryName);
    try { fs.accessSync(p, fs.constants.X_OK); return p; } catch {}
  }
  return null;
}
function getAmneziaWgBinaryPath(): string | null {
  return getKernelBinaryPath('amneziawg');
}
/** Honest module presence for diagnostics/status (never fabricated). */
function amneziaWgModuleLoaded(): boolean {
  if (kernelStubbed('amneziawg')) return true;
  try {
    return fs.existsSync('/sys/module/amneziawg');
  } catch {
    return false;
  }
}
function ipBinary(): string {
  return process.env.IP_BINARY || 'ip';
}

function amneziaWgSettings(): AmneziaWgSettings {
  const normalized = normalizeAmneziaWgSettings(appData.amneziawg);
  appData.amneziawg = normalized;
  return normalized;
}
function kernelSettings(kind: KernelProtocol): WireGuardSettings {
  return amneziaWgSettings();
}

/** Server key + obfuscation parameters are born together on first
 *  AmneziaWG use; a stored key without valid parameters (hand-edited
 *  or restored) gets fresh parameters so clients can handshake. */
function ensureAmneziaWgServerKey(): AmneziaWgSettings {
  const settings = amneziaWgSettings();
  let changed = false;
  if (!settings.serverPrivateKey || !settings.serverPublicKey) {
    const kp = generateWireGuardKeyPair();
    settings.serverPrivateKey = kp.privateKey;
    settings.serverPublicKey = kp.publicKey;
    changed = true;
  }
  if (!settings.obfuscation) {
    settings.obfuscation = generateAmneziaObfuscation();
    changed = true;
  }
  if (changed) {
    addAudit(appData, 'amneziawg.server-key-created', `AmneziaWG server key and obfuscation parameters created for ${AWG_INTERFACE} port ${settings.port}/udp`);
    saveData(appData);
  }
  return settings;
}

function ensureKernelServerKey(kind: KernelProtocol): WireGuardSettings {
  return ensureAmneziaWgServerKey();
}

/** Peer identity fields of a kernel config (wg* / awg* on StoredConfig). */
function peerGet(cfg: StoredConfig, kind: KernelProtocol, field: string): any {
  return (cfg as any)[`${KERNEL_SPECS[kind].prefix}${field}`];
}
function peerSet(cfg: StoredConfig, kind: KernelProtocol, field: string, value: any): void {
  (cfg as any)[`${KERNEL_SPECS[kind].prefix}${field}`] = value;
}

/**
 * Heal/assign a kernel config's peer identity: own keypair +
 * preshared key + dedicated tunnel address on the shared interface.
 * Returns an error string when a requested address is unusable.
 */
function prepareKernelConfig(
  kind: KernelProtocol,
  cfg: StoredConfig,
  requestedAddress?: string,
): string | null {
  const spec = KERNEL_SPECS[kind];
  const settings = kernelSettings(kind);
  cfg.inboundId = spec.inboundId;
  cfg.port = settings.port;
  cfg.sni = '';
  cfg.sniList = [];
  if (!isValidWireGuardKey(peerGet(cfg, kind, 'PrivateKey') || '')) {
    const kp = generateWireGuardKeyPair();
    peerSet(cfg, kind, 'PrivateKey', kp.privateKey);
    peerSet(cfg, kind, 'PublicKey', kp.publicKey);
    peerSet(cfg, kind, 'PresharedKey', generateWireGuardPresharedKey());
    peerSet(cfg, kind, 'LastRxBytes', 0);
    peerSet(cfg, kind, 'LastTxBytes', 0);
  } else {
    peerSet(
      cfg, kind, 'PublicKey',
      wireGuardPublicKeyFromPrivate(peerGet(cfg, kind, 'PrivateKey')) || peerGet(cfg, kind, 'PublicKey'),
    );
    if (!isValidWireGuardKey(peerGet(cfg, kind, 'PresharedKey') || '')) {
      peerSet(cfg, kind, 'PresharedKey', generateWireGuardPresharedKey());
    }
  }
  // The generic password field mirrors the peer public key (not a
  // secret) so existing list/backup machinery keeps working.
  const publicKey = peerGet(cfg, kind, 'PublicKey');
  if (publicKey) cfg.password = publicKey;
  const wanted = requestedAddress || peerGet(cfg, kind, 'Address');
  if (wanted) {
    if (!isValidWireGuardAddress(settings, wanted)) {
      return `${spec.label} address ${wanted} is outside the tunnel subnet ${settings.subnet} (or is the server/network/broadcast address)`;
    }
    const clash = appData.configs.find(
      (c) => c.id !== cfg.id && normalizeProtocol(c.protocol) === kind && peerGet(c, kind, 'Address') === wanted,
    );
    if (clash) return `${spec.label} address ${wanted} is already used by "${clash.remark}"`;
    peerSet(cfg, kind, 'Address', wanted);
  } else {
    const allocated = allocateAmneziaWgAddress(settings as AmneziaWgSettings, appData.configs, cfg.id);
    if (!allocated) {
      return `${spec.label} subnet ${settings.subnet} is full; enlarge it in ${spec.label} settings`;
    }
    peerSet(cfg, kind, 'Address', allocated);
  }
  return null;
}
function prepareAmneziaWgConfig(cfg: StoredConfig, requestedAddress?: string): string | null {
  return prepareKernelConfig('amneziawg', cfg, requestedAddress);
}

async function kernelInterfaceExists(kind: KernelProtocol): Promise<boolean> {
  // sysfs first (1.2.27): no spawn, so resource exhaustion (EAGAIN
  // under process/thread pressure) can never make our own live
  // interface look absent — that false negative turned the port
  // check below into a bogus "already in use by another process"
  // sync failure while tipawg0 was up and listening.
  try {
    if (fs.existsSync(`/sys/class/net/${KERNEL_SPECS[kind].iface}`)) return true;
  } catch { /* fall through to ip */ }
  try {
    await execFileAsync(ipBinary(), ['link', 'show', 'dev', KERNEL_SPECS[kind].iface], 5000);
    return true;
  } catch (err: any) {
    // A spawn failure is not proof of absence; only a clean
    // "does not exist" from ip is. When in doubt, assume present so
    // syncconf proceeds against our own interface.
    const text = `${err?.code || ''} ${err?.stderr || ''} ${err?.message || ''}`;
    if (/EAGAIN|ENOMEM|EMFILE|ENFILE|ETIMEDOUT/.test(text)) return true;
    return false;
  }
}
/** True only when the interface exists AND its link is UP. Existence
 *  alone lied in the 1.2.24 diagnostic (interface created, syncconf
 *  failed before link-up, summary still said up=yes). */
async function kernelInterfaceUp(kind: KernelProtocol): Promise<boolean> {
  try {
    const oper = fs.readFileSync(`/sys/class/net/${KERNEL_SPECS[kind].iface}/operstate`, 'utf8').trim();
    if (oper === 'up' || oper === 'unknown') {
      const flags = fs.readFileSync(`/sys/class/net/${KERNEL_SPECS[kind].iface}/flags`, 'utf8').trim();
      if (parseInt(flags, 16) & 0x1) return true;
    }
  } catch { /* fall through to ip */ }
  try {
    const out = (await execFileAsync(ipBinary(), ['-o', 'link', 'show', 'dev', KERNEL_SPECS[kind].iface], 5000)).stdout;
    const flags = out.match(/<([^>]*)>/)?.[1] || '';
    return flags.split(',').includes('UP');
  } catch {
    return false;
  }
}
async function amneziaWgInterfaceExists(): Promise<boolean> {
  return kernelInterfaceExists('amneziawg');
}

/** Idempotent NAT + forwarding for one kernel interface in its own table. */
async function ensureKernelNat(kind: KernelProtocol, settings: WireGuardSettings): Promise<void> {
  const spec = KERNEL_SPECS[kind];
  const nft = nftBinary();
  if (!nft) {
    throw new Error(`nft binary not found (install nftables) — ${spec.label} NAT/forwarding cannot be set up`);
  }
  const run = async (args: string[]) => {
    await execFileAsync(nft, args, 8000);
  };
  // Idempotent: when our table already matches the current subnet,
  // leave it (and every live NAT mapping) untouched — peer syncs must
  // not blip existing sessions. Recreate only on subnet/rule drift.
  const existing = await execFileAsync(nft, ['list', 'table', 'inet', spec.nftTable], 8000)
    .then((r) => r.stdout)
    .catch(() => '');
  if (
    existing.includes(settings.subnet) &&
    existing.includes('masquerade') &&
    existing.includes(spec.iface)
  ) {
    return;
  }
  await run(['delete', 'table', 'inet', spec.nftTable]).catch(() => {});
  await run(['add', 'table', 'inet', spec.nftTable]);
  await run(['add', 'chain', 'inet', spec.nftTable, 'input', '{ type filter hook input priority 0; policy accept; }']);
  await run(['add', 'chain', 'inet', spec.nftTable, 'forward', '{ type filter hook forward priority 0; policy accept; }']);
  await run(['add', 'chain', 'inet', spec.nftTable, 'postrouting', '{ type nat hook postrouting priority 100; policy accept; }']);
  // Peers must not reach the server itself (panel/SSH) through the tunnel.
  await run(['add', 'rule', 'inet', spec.nftTable, 'input', 'iifname', spec.iface, 'ct', 'state', 'established,related', 'accept']);
  await run(['add', 'rule', 'inet', spec.nftTable, 'input', 'iifname', spec.iface, 'drop']);
  // No peer-to-peer, no private/LAN destinations; public egress only.
  await run(['add', 'rule', 'inet', spec.nftTable, 'forward', 'iifname', spec.iface, 'oifname', spec.iface, 'drop']);
  await run([
    'add', 'rule', 'inet', spec.nftTable, 'forward', 'iifname', spec.iface,
    'ip', 'daddr', '{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10 }', 'drop',
  ]);
  await run(['add', 'rule', 'inet', spec.nftTable, 'forward', 'iifname', spec.iface, 'accept']);
  await run(['add', 'rule', 'inet', spec.nftTable, 'forward', 'oifname', spec.iface, 'ct', 'state', 'established,related', 'accept']);
  await run(['add', 'rule', 'inet', spec.nftTable, 'forward', 'oifname', spec.iface, 'drop']);
  await run([
    'add', 'rule', 'inet', spec.nftTable, 'postrouting',
    'ip', 'saddr', settings.subnet, 'oifname', '!=', spec.iface, 'masquerade',
  ]);
}

/**
 * Bring one kernel interface up with exactly the live peers. Throws
 * with an honest, actionable message (missing tools, no root, kernel
 * module unavailable, foreign UDP occupant) instead of pretending.
 */
async function syncKernelInterfaceInner(kind: KernelProtocol, liveMembers: StoredConfig[]): Promise<void> {
  const spec = KERNEL_SPECS[kind];
  if (os.platform() !== 'linux' && !kernelStubbed(kind)) {
    throw new Error(`${spec.label} engine needs Linux (kernel interface ${spec.iface})`);
  }
  const tool = getKernelBinaryPath(kind);
  if (!tool) {
    throw new Error('awg binary not found (amneziawg-tools is not installed). Run the panel update (install.sh) on the server to install it from the official amnezia PPA.');
  }
  if (!kernelStubbed(kind) && typeof process.getuid === 'function' && process.getuid() !== 0) {
    throw new Error(`${spec.label} engine needs the panel running as root (standalone install) to manage the kernel interface`);
  }
  const settings = ensureKernelServerKey(kind);
  for (const m of liveMembers) {
    const err = prepareKernelConfig(kind, m);
    if (err) throw new Error(err);
  }
  saveData(appData);

  const exists = await kernelInterfaceExists(kind);
  if (!exists && (await isUdpPortOccupied(settings.port))) {
    throw new Error(
      `UDP port ${settings.port} is already in use by another process. The panel will not kill it; change the ${spec.label} port in settings or free the port.`,
    );
  }
  if (!kernelStubbed(kind)) {
    await execFileAsync('modprobe', [spec.moduleName], 10000).catch(() => {});
    // IPv4 forwarding: runtime + persisted across reboot (idempotent).
    await execFileAsync('sysctl', ['-w', 'net.ipv4.ip_forward=1'], 8000).catch((err: any) => {
      throw new Error(`Could not enable IPv4 forwarding (net.ipv4.ip_forward): ${String(err.stderr || err.message).trim().split('\n')[0]}`);
    });
    try {
      fs.writeFileSync('/etc/sysctl.d/99-tipui-amneziawg.conf', 'net.ipv4.ip_forward=1\n', { mode: 0o644 });
    } catch {}
  }
  if (!exists) {
    await execFileAsync(ipBinary(), ['link', 'add', 'dev', spec.iface, 'type', spec.moduleName], 10000).catch((err: any) => {
      throw new Error(`Could not create ${spec.iface} (amneziawg kernel module unavailable — run the panel update (install.sh) to install it from the official amnezia PPA): ${String(err.stderr || err.message).trim().split('\n')[0]}`);
    });
  }
  const cfgPath = kernelConfigPath(kind);
  const dir = path.dirname(cfgPath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const peers = liveMembers.map((m) => ({
    publicKey: peerGet(m, kind, 'PublicKey') || '',
    presharedKey: peerGet(m, kind, 'PresharedKey'),
    address: peerGet(m, kind, 'Address') || '',
    remark: m.remark,
  }));
  // Atomic replace in the same directory: syncconf never reads a
  // half-written config, and the temp file is 0600 from birth.
  const tmpPath = path.join(dir, `.${spec.iface}.conf.tmp-${process.pid}`);
  fs.writeFileSync(
    tmpPath,
    buildAmneziaWgServerConfig(settings as AmneziaWgSettings, peers),
    { mode: 0o600 },
  );
  try { fs.chmodSync(tmpPath, 0o600); } catch {}
  fs.renameSync(tmpPath, cfgPath);
  try { fs.chmodSync(cfgPath, 0o600); } catch {}
  await execFileAsync(tool, ['syncconf', spec.iface, cfgPath], 10000);
  // 1.2.25 migration: drop the stale pre-AppArmor-fix copy (it holds
  // the server private key) once the new location syncs cleanly.
  const stalePath = path.join(DATA_DIR, spec.dataDir, `${spec.iface}.conf`);
  if (stalePath !== cfgPath) {
    try { fs.unlinkSync(stalePath); } catch {}
  }
  // Only touch the interface address when it drifted (subnet change /
  // first bring-up); flushing on every peer sync would blip sessions.
  const serverAddress = wireGuardServerAddress(settings);
  const addrOut = await execFileAsync(ipBinary(), ['-o', 'address', 'show', 'dev', spec.iface], 8000)
    .then((r) => r.stdout)
    .catch(() => '');
  const currentAddrs = [...addrOut.matchAll(/\binet\s+(\d+\.\d+\.\d+\.\d+\/\d+)/g)].map((m) => m[1]);
  if (!(currentAddrs.length === 1 && currentAddrs[0] === serverAddress)) {
    await execFileAsync(ipBinary(), ['address', 'flush', 'dev', spec.iface], 8000).catch(() => {});
    await execFileAsync(ipBinary(), ['address', 'add', serverAddress, 'dev', spec.iface], 8000);
  }
  await execFileAsync(ipBinary(), ['link', 'set', 'dev', spec.iface, 'mtu', String(settings.mtu), 'up'], 8000);
  await ensureKernelNat(kind, settings);
  // ufw (when active) needs the UDP port + routed forwarding allowed.
  await ufwAllow(settings.port, kind);
  if (os.platform() === 'linux' && commandExists('ufw')) {
    try {
      const st = await execFileAsync('ufw', ['status'], 5000).catch(() => null);
      if (st && /Status:\s*active/i.test(st.stdout)) {
        await execFileAsync('ufw', ['route', 'allow', 'in', 'on', spec.iface], 10000).catch(() => {});
      }
    } catch {}
  }
}
async function syncKernelInterface(kind: KernelProtocol, liveMembers: StoredConfig[]): Promise<void> {
  try {
    await syncKernelInterfaceInner(kind, liveMembers);
    kernelSyncState[kind] = { ok: true, error: '', at: new Date().toISOString() };
  } catch (err: any) {
    kernelSyncState[kind] = {
      ok: false,
      error: String(err?.stderr || err?.message || err).trim().split('\n')[0].slice(0, 300),
      at: new Date().toISOString(),
    };
    throw err;
  }
}
/** Remove one kernel interface + its NAT table (last peer gone). */
async function teardownKernelInterface(kind: KernelProtocol): Promise<void> {
  const spec = KERNEL_SPECS[kind];
  try {
    await execFileAsync(ipBinary(), ['link', 'del', 'dev', spec.iface], 8000);
  } catch {}
  const nft = nftBinary();
  if (nft) {
    await execFileAsync(nft, ['delete', 'table', 'inet', spec.nftTable], 8000).catch(() => {});
  }
}

/** 1.2.29: plain WireGuard removed — tear down the legacy tipwg0
 *  interface, its nftables table and its config files (they hold the
 *  old server private key). Best-effort and idempotent; foreign
 *  interfaces/tables are never touched. Stub/test mode never touches
 *  the host /etc/wireguard. */
async function cleanupLegacyWireGuard(): Promise<void> {
  try {
    await execFileAsync(ipBinary(), ['link', 'del', 'dev', 'tipwg0'], 8000);
  } catch {}
  const nft = nftBinary();
  if (nft) {
    await execFileAsync(nft, ['delete', 'table', 'inet', 'tipui_wg'], 8000).catch(() => {});
  }
  const stubbed = process.env.TIP_AMNEZIAWG_STUB === '1' || process.env.TIP_WIREGUARD_STUB === '1';
  const files = [path.join(DATA_DIR, 'wireguard', 'tipwg0.conf')];
  if (!stubbed) files.push('/etc/wireguard/tipwg0.conf');
  for (const f of files) {
    try { fs.unlinkSync(f); } catch {}
  }
  try { fs.rmdirSync(path.join(DATA_DIR, 'wireguard')); } catch {}
}

/**
 * Exact per-peer traffic from the kernel. Returns true when counters
 * were read. Handshake times refresh the online signal; traffic deltas
 * feed cap/first-use/history per user.
 */
async function syncKernelTraffic(kind: KernelProtocol): Promise<boolean> {
  const spec = KERNEL_SPECS[kind];
  const peers = appData.configs.filter((c) => normalizeProtocol(c.protocol) === kind);
  if (!peers.length) return false;
  const tool = getKernelBinaryPath(kind);
  if (!tool) return false;
  let transferOut: string;
  let handshakeOut = '';
  let endpointsOut = '';
  try {
    transferOut = (await execFileAsync(tool, ['show', spec.iface, 'transfer'], 8000)).stdout;
    handshakeOut = (await execFileAsync(tool, ['show', spec.iface, 'latest-handshakes'], 8000)).stdout;
    endpointsOut = (await execFileAsync(tool, ['show', spec.iface, 'endpoints'], 8000)).stdout;
  } catch {
    return false; // interface down: nothing honest to count
  }
  const transfer = parseWireGuardTransfer(transferOut);
  const handshakes = parseWireGuardHandshakes(handshakeOut);
  const endpoints = parseWireGuardEndpoints(endpointsOut);
  let changed = false;
  const now = new Date();
  for (const cfg of peers) {
    const publicKey = peerGet(cfg, kind, 'PublicKey');
    if (!publicKey) continue;
    const counters = transfer[publicKey];
    if (counters) {
      const before = cfg.trafficUsedBytes;
      applyAmneziaWgTraffic(cfg, counters.rxBytes, counters.txBytes, now);
      if (cfg.trafficUsedBytes !== before) changed = true;
    }
    const endpointIp = endpoints[publicKey];
    if (endpointIp) noteSeenIp(cfg, endpointIp, kind);
    const hs = handshakes[publicKey];
    if (hs) {
      const iso = new Date(hs * 1000).toISOString();
      if (peerGet(cfg, kind, 'LastHandshakeAt') !== iso) {
        peerSet(cfg, kind, 'LastHandshakeAt', iso);
        changed = true;
      }
    }
  }
  if (changed) {
    try { saveData(appData); } catch {}
  }
  return true;
}

function ensureRealityKeys(cfg: StoredConfig): void {
  let changed = false;
  if (!isValidUuid(cfg.password)) { cfg.password = crypto.randomUUID(); changed = true; }
  if (!cfg.realityPrivateKey || !cfg.realityPublicKey) {
    const kp = generateRealityKeyPair();
    cfg.realityPrivateKey = kp.privateKey; cfg.realityPublicKey = kp.publicKey; changed = true;
  }
  if (!cfg.realityShortId) { cfg.realityShortId = generateRealityShortId(); changed = true; }
  if (!cfg.sni) { cfg.sni = DEFAULT_REALITY_SNI; changed = true; }
  if (changed) saveData(appData);
}
function sshUsernameFor(cfg: StoredConfig): string {
  if (!cfg.sshUsername) cfg.sshUsername = 'tip-' + cfg.id.replace(/^cfg-/, '').slice(0, 12);
  return cfg.sshUsername;
}
async function execInput(file: string, args: string[], input: string): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    const child = spawn(file, args, { stdio: ['pipe', 'pipe', 'pipe'] });
    let err = '';
    child.stderr.on('data', (d) => { err += d.toString(); });
    child.on('error', reject);
    child.on('exit', (code) => code === 0 ? resolve() : reject(new Error(err.trim() || `${file} exited ${code}`)));
    child.stdin.end(input);
  });
}
/** Create/lock the no-shell tunnel account. Root standalone only. */
async function ensureSshAccount(cfg: StoredConfig, enable: boolean): Promise<void> {
  if (process.env.SSHD_BINARY) return; // isolated test stub: no system users
  if (os.platform() !== 'linux') throw new Error('SSH engine needs Linux with OpenSSH server.');
  if (typeof process.getuid === 'function' && process.getuid() !== 0) {
    throw new Error('SSH engine needs the panel running as root (standalone install) to manage tunnel accounts.');
  }
  const user = sshUsernameFor(cfg);
  if (!enable) {
    await execFileAsync('usermod', ['-L', user]).catch(() => {});
    await execFileAsync('pkill', ['-u', user]).catch(() => {});
    return;
  }
  const exists = await execFileAsync('id', ['-u', user]).then(() => true).catch(() => false);
  if (!exists) {
    await execFileAsync('useradd', ['-M', '-s', '/usr/sbin/nologin', '-c', 'TipsTopNetwork tunnel', user], 15000);
  } else {
    await execFileAsync('usermod', ['-s', '/usr/sbin/nologin', user]).catch(() => {});
  }
  await execInput('chpasswd', [], `${user}:${cfg.password}\n`);
  await execFileAsync('usermod', ['-U', user]).catch(() => {});
}
async function ensureSshHostKey(cfg: StoredConfig): Promise<{ keyFile: string; pub: string }> {
  const dir = path.join(DATA_DIR, 'ssh', cfg.id);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const keyFile = path.join(dir, 'host_key');
  if (!fs.existsSync(keyFile)) {
    await execFileAsync('ssh-keygen', ['-t', 'ed25519', '-f', keyFile, '-N', '', '-q'], 30000);
    try { fs.chmodSync(keyFile, 0o600); } catch {}
  }
  const pub = fs.readFileSync(`${keyFile}.pub`, 'utf8').trim();
  if (cfg.sshHostKey !== pub) { cfg.sshHostKey = pub; saveData(appData); }
  return { keyFile, pub };
}
function maskSecret(text: string, secret: string): string {
  if (!secret) return text;
  return text.split(secret).join('******');
}

function addProcessLog(configId: string, message: string, level: LogLevel = 'info'): void {
  const info = activeProcesses.get(configId);
  if (!info) return;
  const timestamp = new Date().toLocaleTimeString('en-GB');
  const clean = redactLogText(message, knownSecrets());
  info.logs.push(`[${timestamp}] ${clean}`);
  if (info.logs.length > 100) info.logs.splice(0, info.logs.length - 100);
  const cfg = appData.configs.find((c) => c.id === configId);
  pushLog(level, configId, cfg ? `${cfg.remark} :${cfg.port}` : `:${info.port}`, clean);
}

function setConfigProcessError(configId: string, error: string): void {
  const cfg = appData.configs.find((c) => c.id === configId);
  if (cfg && cfg.processError !== error) {
    cfg.processError = error || undefined;
    try {
      saveData(appData);
    } catch {}
  }
}

/** True when something already listens on the port (foreign or ours). */
function isPortOccupied(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.once('error', (err: any) => {
      resolve(err && err.code === 'EADDRINUSE');
    });
    server.once('listening', () => {
      server.close(() => resolve(false));
    });
    server.listen(port, '0.0.0.0');
  });
}

function isUdpPortOccupied(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const sock = dgram.createSocket('udp4');
    sock.once('error', (err: any) => {
      try { sock.close(); } catch {}
      resolve(Boolean(err && err.code === 'EADDRINUSE'));
    });
    sock.bind(port, '0.0.0.0', () => {
      sock.close(() => resolve(false));
    });
  });
}

function checkPortListening(
  port: number,
  protocol: ConfigProtocol = 'anytls',
): Promise<{ isListening: boolean; details: string }> {
  if (isUdpProtocol(protocol)) {
    // UDP has no connect handshake; the panel-owned process state is the
    // honest signal (checked by callers via processStatusFor).
    return isUdpPortOccupied(port).then((occupied) => ({
      isListening: occupied,
      details: occupied ? `UDP ${port} is bound` : `UDP ${port} is free`,
    }));
  }
  return new Promise((resolve) => {
    const client = new net.Socket();
    client.setTimeout(500);
    client.once('connect', () => {
      client.destroy();
      resolve({ isListening: true, details: `TCP probe connected to 127.0.0.1:${port}` });
    });
    client.once('timeout', () => {
      client.destroy();
      resolve({ isListening: false, details: 'Connection timed out' });
    });
    client.once('error', (e: any) => {
      client.destroy();
      resolve({ isListening: false, details: e.message });
    });
    client.connect(port, '127.0.0.1');
  });
}

function execFileAsync(
  file: string,
  args: string[],
  timeoutMs = 5000,
): Promise<{ stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    execFile(file, args, { timeout: timeoutMs, maxBuffer: 4 * 1024 * 1024 }, (err: any, stdout, stderr) => {
      if (err) {
        err.stdout = stdout;
        err.stderr = stderr;
        reject(err);
      } else {
        resolve({ stdout: String(stdout), stderr: String(stderr) });
      }
    });
  });
}

function commandExists(cmd: string): boolean {
  for (const dir of (process.env.PATH || '').split(path.delimiter)) {
    if (!dir) continue;
    try {
      fs.accessSync(path.join(dir, cmd), fs.constants.X_OK);
      return true;
    } catch {}
  }
  return false;
}

// 1.2.32: cache `ufw status` for 30s. Reconcile/delete paths call the
// ufw helpers once per config; on a 44-config profile that was dozens
// of identical status execs (and delete execs even with ufw inactive).
let ufwActiveCache: { at: number; active: boolean } | null = null;
async function ufwIsActive(): Promise<boolean> {
  if (os.platform() !== 'linux' || !commandExists('ufw')) return false;
  if (ufwActiveCache && Date.now() - ufwActiveCache.at < 30000) return ufwActiveCache.active;
  const st = await execFileAsync('ufw', ['status'], 5000).catch(() => null);
  const active = Boolean(st && /Status:\s*active/i.test(st.stdout));
  ufwActiveCache = { at: Date.now(), active };
  return active;
}

async function ufwAllow(port: number, protocol: ConfigProtocol = 'anytls', portRangeEnd?: number): Promise<void> {
  if (os.platform() !== 'linux' || !commandExists('ufw')) return;
  if (!appData.settings.firewallAuto && !isUdpProtocol(protocol) && protocol !== 'ss2022') return;
  const proto = isUdpProtocol(protocol) ? 'udp' : 'tcp';
  const spec = portRangeEnd && portRangeEnd > port ? `${port}:${portRangeEnd}/${proto}` : `${port}/${proto}`;
  try {
    if (!(await ufwIsActive())) return;
    await execFileAsync('ufw', ['allow', spec], 10000);
    if (protocol === 'ss2022') await execFileAsync('ufw', ['allow', `${port}/udp`], 10000);
  } catch (err: any) {
    console.warn(`[Panel] ufw allow ${spec} failed: ${err.message}`);
  }
}

async function ufwDelete(port: number, protocol: ConfigProtocol = 'anytls'): Promise<void> {
  if ((!appData.settings.firewallAuto && !isUdpProtocol(protocol)) || os.platform() !== 'linux' || !commandExists('ufw')) return;
  if (!(await ufwIsActive())) return;
  const proto = isUdpProtocol(protocol) ? 'udp' : 'tcp';
  try {
    await execFileAsync('ufw', ['delete', 'allow', `${port}/${proto}`], 10000);
  } catch (err: any) {
    console.warn(`[Panel] ufw delete allow ${port}/${proto} failed: ${err.message}`);
  }
}

function stopAnyTlsServer(configId: string): Promise<void> {
  const cfg = appData.configs.find((c) => c.id === configId);
  // cfg may already be deleted (last-peer delete): the process slot's
  // protocol still tells us the kernel interface must come down.
  const kernelKind =
    (cfg && kernelKindOf(cfg.protocol)) ||
    (!cfg && kernelKindOf(activeProcesses.get(configId)?.protocol));
  if (kernelKind) {
    // No child process: stopping the inbound removes the kernel
    // interface + NAT. Peer rebuilds never call this (syncconf only).
    const info = activeProcesses.get(configId);
    if (info) {
      info.status = 'stopped';
      info.pid = undefined;
      info.process = undefined;
    }
    return teardownKernelInterface(kernelKind);
  }
  // Consolidated families (1.2.27): stopping one inbound rebuilds its
  // profile core without it; the shared child is never killed here
  // unless the whole panel is shutting down.
  const family = coreFamilyOf(cfg?.protocol ?? activeProcesses.get(configId)?.protocol);
  if (family) {
    const info = activeProcesses.get(configId);
    const profileKey = cfg ? configGroupKey(cfg) : info?.coreProfileKey;
    coreExcluded.add(configId);
    if (info) {
      info.status = 'stopped';
      info.pid = undefined;
      info.process = undefined;
      info.intentionalStop = true;
    }
    if (panelShuttingDown) {
      const stops: Array<Promise<void>> = [];
      for (const group of coreGroups.values()) {
        if (group.child) stops.push(stopCoreGroupChild(group));
      }
      return Promise.all(stops).then(() => undefined);
    }
    if (!profileKey) return Promise.resolve();
    if (coreBatchDepth > 0) {
      coreBatchPending.add(`${family}:all`);
      return Promise.resolve();
    }
    return reconcileCoreProfile(family, profileKey).then(() => undefined).catch(() => undefined);
  }
  const info = activeProcesses.get(configId);
  if (!info || !info.process) {
    if (info) {
      info.status = 'stopped';
      info.pid = undefined;
      info.process = undefined;
    }
    return Promise.resolve();
  }
  const child = info.process;
  info.intentionalStop = true;
  addProcessLog(configId, `Stopping process (PID: ${info.pid})...`);
  return new Promise<void>((resolve) => {
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      resolve();
    };
    let exited = false;
    child.once('exit', () => { exited = true; finish(); });
    try {
      child.kill('SIGTERM');
    } catch {}
    setTimeout(() => {
      // child.killed turns true as soon as kill() is called, so it
      // cannot tell whether the process actually died.
      try {
        if (!exited) child.kill('SIGKILL');
      } catch {}
    }, 800);
    setTimeout(finish, 2500);
  }).then(() => {
    if (info.process === child) {
      info.process = undefined;
      info.pid = undefined;
      if (info.status === 'running') info.status = 'stopped';
    }
  });
}

async function waitPortFree(
  port: number,
  timeoutMs = 2500,
  protocol: ConfigProtocol = 'anytls',
): Promise<boolean> {
  const occupied = () => (isUdpProtocol(protocol) ? isUdpPortOccupied(port) : isPortOccupied(port));
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (!(await occupied())) return true;
    await new Promise((r) => setTimeout(r, 150));
  }
  return !(await occupied());
}


/** Domain certificate files if the panel SSL domain cert is on disk. */
function findDomainCert(): { cert: string; key: string; domain: string } | null {
  const domain = (appData.ssl?.domain || '').trim().toLowerCase();
  if (!domain || appData.ssl?.status !== 'active') return null;
  const candidates: Array<[string, string]> = [
    [`/etc/letsencrypt/live/${domain}/fullchain.pem`, `/etc/letsencrypt/live/${domain}/privkey.pem`],
  ];
  // Caddy storage: <data>/caddy/certificates/<issuer>/<domain>/<domain>.crt|.key
  const caddyRoots = [
    process.env.XDG_DATA_HOME ? path.join(process.env.XDG_DATA_HOME, 'caddy') : '',
    '/var/lib/caddy/.local/share/caddy',
    '/root/.local/share/caddy',
    path.join(os.homedir(), '.local/share/caddy'),
  ].filter(Boolean);
  for (const root of caddyRoots) {
    const base = path.join(root, 'certificates');
    try {
      for (const issuer of fs.readdirSync(base)) {
        candidates.push([
          path.join(base, issuer, domain, `${domain}.crt`),
          path.join(base, issuer, domain, `${domain}.key`),
        ]);
      }
    } catch {}
  }
  for (const [cert, key] of candidates) {
    try {
      if (fs.existsSync(cert) && fs.existsSync(key)) return { cert, key, domain };
    } catch {}
  }
  return null;
}

/**
 * Self-signed cert for a Hysteria2 config (no active domain cert).
 * Returns cert/key paths and the SHA-256 fingerprint for pinSHA256.
 */
async function ensureHysteria2SelfSigned(
  config: StoredConfig,
): Promise<{ cert: string; key: string; pin: string }> {
  const dir = path.join(DATA_DIR, 'hysteria2', config.id);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const cert = path.join(dir, 'cert.pem');
  const key = path.join(dir, 'key.pem');
  const serverName =
    config.sni && /^[a-z0-9.-]+$/i.test(config.sni) ? config.sni : normalizeProtocol(config.protocol) === 'tuic' ? 'tuic.local' : normalizeProtocol(config.protocol) === 'trojan' ? 'trojan.local' : 'hysteria2.local';
  // TLS center (1.2.0): if the user picked a different self-signed name,
  // the old certificate no longer matches it — regenerate so the pin and
  // server_name in the subscription describe the real certificate.
  let nameMatches = false;
  if (fs.existsSync(cert) && fs.existsSync(key)) {
    try {
      const existing = new crypto.X509Certificate(fs.readFileSync(cert));
      const san = String(existing.subjectAltName || '');
      nameMatches =
        san.split(',').map((x) => x.trim().toLowerCase()).includes(`dns:${serverName.toLowerCase()}`) ||
        existing.subject.toLowerCase().includes(`cn=${serverName.toLowerCase()}`);
    } catch {
      nameMatches = false;
    }
  }
  if (!fs.existsSync(cert) || !fs.existsSync(key) || !nameMatches) {
    await execFileAsync(
      'openssl',
      [
        'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
        '-keyout', key, '-out', cert, '-days', '3650',
        '-subj', `/CN=${serverName}`,
        '-addext', `subjectAltName=DNS:${serverName}`,
      ],
      30000,
    );
    try { fs.chmodSync(key, 0o600); fs.chmodSync(cert, 0o644); } catch {}
  }
  const x509 = new crypto.X509Certificate(fs.readFileSync(cert));
  const pin = x509.fingerprint256.replace(/:/g, '').toLowerCase();
  return { cert, key, pin };
}

// --- Shared multi-user inbound (1.2.4) -----------------------------------
// Members share one process/port; the primary owns server settings and
// the process slot. A member's own status/expiry only removes ITS
// credential from the rebuilt inbound, never the whole inbound.
function inboundMembers(cfg: StoredConfig): StoredConfig[] {
  return inboundMembersOf(appData.configs, cfg);
}
function inboundPrimary(cfg: StoredConfig): StoredConfig {
  return inboundPrimaryOf(appData.configs, cfg);
}
function sharedInbound(cfg: StoredConfig): boolean {
  return isSharedInbound(appData.configs, cfg);
}
function inboundTemplateOf(cfg: StoredConfig): StoredInbound | null {
  if (!cfg.inboundTemplateId) return null;
  return (appData.inbounds || []).find((t) => t.id === cfg.inboundTemplateId) || null;
}
function inboundTemplateEnabled(cfg: StoredConfig): boolean {
  const tpl = inboundTemplateOf(cfg);
  return !tpl || tpl.enabled;
}
function activeInboundMembers(cfg: StoredConfig): StoredConfig[] {
  return inboundMembers(cfg).filter(
    (m) => m.status === 'active' && !isExpired(m) && inboundTemplateEnabled(m),
  );
}
/** Copy shared server settings from old primary to a promoted member. */
function copyInboundServerSettings(from: StoredConfig, to: StoredConfig): void {
  to.sni = from.sni;
  to.sniList = from.sniList;
  to.certPinSha256 = from.certPinSha256;
  to.tlsSource = from.tlsSource;
  to.obfsPassword = from.obfsPassword;
  to.portRangeEnd = from.portRangeEnd;
  to.hopIntervalSec = from.hopIntervalSec;
  to.realityPrivateKey = from.realityPrivateKey;
  to.realityPublicKey = from.realityPublicKey;
  to.realityShortId = from.realityShortId;
  to.wsPath = from.wsPath;
  to.grpcServiceName = from.grpcServiceName;
  to.tuicCongestion = from.tuicCongestion;
  to.shadowtlsInnerKey = from.shadowtlsInnerKey;
  to.shadowtlsInnerPort = from.shadowtlsInnerPort;
  to.sharedServerKey = from.sharedServerKey;
  to.outboundId = from.outboundId;
  to.transport = from.transport; to.transportPath = from.transportPath;
  to.transportHost = from.transportHost; to.mkcpHeaderType = from.mkcpHeaderType;
  to.mkcpSeed = from.mkcpSeed; to.xhttpMode = from.xhttpMode;
  to.fallbacks = from.fallbacks;
  to.dokodemoAddress = from.dokodemoAddress; to.dokodemoPort = from.dokodemoPort;
  to.dokodemoNetwork = from.dokodemoNetwork;
  to.inboundTrafficUsedBytes = from.inboundTrafficUsedBytes;
  to.lastCounterBytes = from.lastCounterBytes;
  if (from.sshHostKey && !to.sshHostKey) to.sshHostKey = from.sshHostKey;
}


/** Pid file of the core process this panel spawned for a config. */
function configPidFile(configId: string): string {
  return path.join(DATA_DIR, 'processes', `${configId}.pid`);
}

/** Cmdline marker proving a process is THIS config's core (ours). */
function configProcessMarker(config: StoredConfig): string {
  const protocol = normalizeProtocol(config.protocol);
  if (protocol === 'anytls' && !sharedInbound(config)) return `0.0.0.0:${config.port}`;
  if (protocol === 'hysteria2') return path.join(DATA_DIR, 'hysteria2', `${config.id}.yaml`);
  if (protocol === 'ssh') return path.join(DATA_DIR, 'ssh', config.id, 'sshd_config');
  if (isXrayProtocol(protocol)) return path.join(DATA_DIR, 'xray', `${config.id}.json`);
  return path.join(DATA_DIR, 'sing-box', `${config.id}.json`);
}

/** Reclaim the port from OUR OWN orphaned core (previous panel run
 *  died before stopping it). Foreign occupants are never touched:
 *  the pid must come from our pid file AND its cmdline must carry
 *  this config's marker. Returns true when the port is free now. */
/** Who listens on this port? /proc/net/{tcp,udp} inode -> fd owner.
 *  Returns pid + name + whether it is one of our own cores (1.2.20). */
function findPortOccupant(port: number, udp: boolean): { pid: number; name: string; ours: boolean } | null {
  try {
    const inodes = new Set<string>();
    for (const file of udp ? ['/proc/net/udp', '/proc/net/udp6'] : ['/proc/net/tcp', '/proc/net/tcp6']) {
      let text = '';
      try { text = fs.readFileSync(file, 'utf8'); } catch { continue; }
      for (const line of text.split('\n').slice(1)) {
        const parts = line.trim().split(/\s+/);
        if (parts.length < 10) continue;
        const localPort = parseInt((parts[1] || '').split(':')[1] || '', 16);
        const state = parts[3];
        if (localPort !== port) continue;
        if (!udp && state !== '0A') continue; // TCP LISTEN only
        inodes.add(parts[9]);
      }
    }
    if (!inodes.size) return null;
    for (const entry of fs.readdirSync('/proc')) {
      if (!/^\d+$/.test(entry)) continue;
      const pid = Number(entry);
      if (pid === process.pid) continue;
      let fds: string[] = [];
      try { fds = fs.readdirSync(`/proc/${pid}/fd`); } catch { continue; }
      let hit = false;
      for (const fd of fds) {
        try {
          const target = fs.readlinkSync(`/proc/${pid}/fd/${fd}`);
          const m = /^socket:\[(\d+)\]$/.exec(target);
          if (m && inodes.has(m[1])) { hit = true; break; }
        } catch { /* fd vanished */ }
      }
      if (!hit) continue;
      let cmdline = '';
      let exePath = '';
      try { cmdline = fs.readFileSync(`/proc/${pid}/cmdline`, 'utf8'); } catch { /* gone */ }
      try { exePath = fs.readlinkSync(`/proc/${pid}/exe`); } catch { /* gone */ }
      const cls = classifyPortOccupant({ cmdline, exePath, port, dataDir: DATA_DIR });
      return { pid, name: cls.name, ours: cls.ours };
    }
  } catch { /* no /proc (tests) */ }
  return null;
}

async function reclaimOrphanedCore(config: StoredConfig): Promise<boolean> {
  const protocol = normalizeProtocol(config.protocol);
  const marker = configProcessMarker(config);
  const tracked = new Set([...activeProcesses.values()].map((i) => i.pid));
  const isOurs = (pid: number): boolean => {
    if (!Number.isInteger(pid) || pid <= 1 || pid === process.pid || tracked.has(pid)) return false;
    let cmdline = '';
    try {
      cmdline = fs.readFileSync(`/proc/${pid}/cmdline`, 'utf8').replace(/\0/g, ' ');
    } catch { return false; }
    if (!cmdline.includes(marker)) return false;
    // Single AnyTLS marker is just the listen address, so also
    // require the panel's own core binary name in the cmdline.
    if (normalizeProtocol(config.protocol) === 'anytls' && !sharedInbound(config)) {
      return /(^|\/)anytls-server(\s|$)/.test(cmdline);
    }
    return true; // other markers are config paths inside our data dir
  };
  let pid = 0;
  try {
    pid = Number(fs.readFileSync(configPidFile(config.id), 'utf8').trim());
  } catch { /* pre-1.2.16 orphans have no pid file */ }
  if (!isOurs(pid)) {
    // Fallback: scan /proc for our own orphaned core by cmdline.
    pid = 0;
    try {
      for (const entry of fs.readdirSync('/proc')) {
        if (!/^\d+$/.test(entry)) continue;
        if (isOurs(Number(entry))) { pid = Number(entry); break; }
      }
    } catch { /* no /proc */ }
  }
  if (!pid) {
    // 1.2.20: identify the actual listener. Our own core binary
    // pointing at this panel/port is reclaimable even when its
    // cmdline shape differs from the old exact marker (the 1.2.19
    // AnyTLS-on-20000 failure). Foreign occupants stay untouched.
    const occ = findPortOccupant(config.port, isUdpProtocol(protocol));
    if (occ?.ours && !tracked.has(occ.pid)) pid = occ.pid;
  }
  if (!pid) return false;
  addProcessLog(config.id, `Port ${config.port} is held by our own orphaned core (PID ${pid}) from a previous panel run; stopping it to recover`);
  try { process.kill(pid, 'SIGTERM'); } catch { return false; }
  if (await waitPortFree(config.port, 3000, protocol)) return true;
  try { process.kill(pid, 'SIGKILL'); } catch { /* gone */ }
  return waitPortFree(config.port, 3000, protocol);
}

// ---------------------------------------------------------------------------
// Consolidated core groups (1.2.27)
// One sing-box + one Xray process per user profile (sharded at 48
// inbounds) instead of one Go process per config instance. Two All
// profiles with locations previously spawned ~76 tunnel processes on
// a 956MB server and died with spawn EAGAIN. Hysteria2 (port hopping
// + QUIC tuning) and sshd stay per-instance; AmneziaWG is
// kernel interfaces. sing-box reloads on SIGHUP without dropping
// live connections; Xray restarts only its own profile group.
// ---------------------------------------------------------------------------

type CoreFamily = 'sing-box' | 'xray';

interface CoreGroup {
  id: string;
  family: CoreFamily;
  profileKey: string;
  child?: ChildProcess;
  pid?: number;
  configHash: string;
  memberIds: string[];
  intentionalStop: boolean;
  consecutiveFailures: number;
  restartTimer?: ReturnType<typeof setTimeout>;
}

const coreGroups = new Map<string, CoreGroup>();
const coreExcluded = new Set<string>();
let coreBatchDepth = 0;
const coreBatchPending = new Set<string>();
let panelShuttingDown = false;
const CORE_SHARD_SIZE = 128; // 1.2.43: one core per family for ALL profiles

function coreFamilyOf(protocol: unknown): CoreFamily | null {
  // Accepts a protocol string or a config (transport decides Trojan's core).
  const cfg = protocol && typeof protocol === 'object'
    ? (protocol as { protocol?: unknown; transport?: unknown }) : null;
  const p = normalizeProtocol(cfg ? cfg.protocol : protocol);
  if (cfg && isXrayConfig(cfg)) return 'xray';
  if (isXrayProtocol(p)) return 'xray';
  if (isSingBoxProtocol(p) || p === 'anytls') return 'sing-box';
  return null;
}

function memAvailableMB(): number {
  try {
    const text = fs.readFileSync('/proc/meminfo', 'utf8');
    const m = /^MemAvailable:\s+(\d+)\s+kB/m.exec(text);
    if (m) return Math.round(Number(m[1]) / 1024);
  } catch { /* non-Linux */ }
  return Math.round(os.freemem() / 1024 / 1024);
}

function tunnelResourceStats(): {
  ramTotalMB: number; ramAvailableMB: number; swapUsedMB: number;
  panelRssMB: number; tunnelProcesses: number;
  processesByCore: Record<string, number>;
  failedConfigs: number; eagainFailures: number;
} {
  const pidsByCore = new Map<string, Set<number>>();
  let failedConfigs = 0;
  let eagainFailures = 0;
  const handled = new Set<string>();
  for (const cfg of appData.configs) {
    const primary = inboundPrimary(cfg);
    if (handled.has(primary.id)) continue;
    handled.add(primary.id);
    const info = activeProcesses.get(primary.id);
    if (!info) continue;
    const family = coreFamilyOf(primary)
      || (normalizeProtocol(primary.protocol) === 'hysteria2' ? 'hysteria2'
        : normalizeProtocol(primary.protocol) === 'ssh' ? 'sshd' : 'kernel');
    if (info.pid && info.status === 'running') {
      if (!pidsByCore.has(family)) pidsByCore.set(family, new Set());
      pidsByCore.get(family)!.add(info.pid);
    }
    if (info.status === 'failed') {
      failedConfigs++;
      if (/EAGAIN/.test(info.error || '')) eagainFailures++;
    }
  }
  const processesByCore: Record<string, number> = {};
  let tunnelProcesses = 0;
  for (const [k, v] of pidsByCore) { processesByCore[k] = v.size; tunnelProcesses += v.size; }
  return {
    ramTotalMB: Math.round(os.totalmem() / 1024 / 1024),
    ramAvailableMB: memAvailableMB(),
    swapUsedMB: swapUsedMB(),
    panelRssMB: Math.round(process.memoryUsage().rss / 1024 / 1024),
    tunnelProcesses,
    processesByCore,
    failedConfigs,
    eagainFailures,
  };
}

function swapUsedMB(): number {
  try {
    const text = fs.readFileSync('/proc/meminfo', 'utf8');
    const total = /^SwapTotal:\s+(\d+)\s+kB/m.exec(text);
    const free = /^SwapFree:\s+(\d+)\s+kB/m.exec(text);
    if (total && free) return Math.round((Number(total[1]) - Number(free[1])) / 1024);
  } catch { /* non-Linux */ }
  return 0;
}

/** Bounded-concurrency spawn gate: no thundering herd on restart. */
let spawnActive = 0;
const spawnWaiters: Array<() => void> = [];
async function acquireSpawnSlot(): Promise<void> {
  if (spawnActive < 4) {
    spawnActive++;
    return;
  }
  await new Promise<void>((resolve) => spawnWaiters.push(resolve));
  spawnActive++;
}
function releaseSpawnSlot(): void {
  spawnActive = Math.max(0, spawnActive - 1);
  const next = spawnWaiters.shift();
  if (next) next();
}

function coreGroupFile(groupId: string): string {
  const hash = crypto.createHash('sha256').update(groupId).digest('hex').slice(0, 16);
  return path.join(DATA_DIR, 'core-groups', `${hash}.json`);
}

function groupLog(group: CoreGroup, message: string, level: LogLevel = 'info'): void {
  const clean = redactLogText(message, knownSecrets());
  const timestamp = new Date().toLocaleTimeString('en-GB');
  for (const id of group.memberIds) {
    const info = activeProcesses.get(id);
    if (!info) continue;
    info.logs.push(`[${timestamp}] ${clean}`);
    if (info.logs.length > 100) info.logs.splice(0, info.logs.length - 100);
  }
  pushLog(level, group.memberIds[0] || '', `core ${group.family}`, clean);
}

function ensureProcessInfo(config: StoredConfig): ProcessInfo {
  let info = activeProcesses.get(config.id);
  if (!info) {
    info = {
      configId: config.id,
      port: config.port,
      protocol: normalizeProtocol(config.protocol),
      status: 'stopped',
      error: '',
      logs: [],
      lastAttemptAt: Date.now(),
      keepAlive: true,
      intentionalStop: false,
      restartCount: 0,
    };
    activeProcesses.set(config.id, info);
  }
  info.port = config.port;
  info.protocol = normalizeProtocol(config.protocol);
  info.coreProfileKey = configGroupKey(config);
  return info;
}

/** Per-config preparation identical to the old per-instance start:
 *  certs, key healing, secret paths. Returns builder entry or throws. */
async function prepareConsolidatedEntry(
  config: StoredConfig,
  family: CoreFamily,
): Promise<Record<string, unknown>> {
  const protocol = normalizeProtocol(config.protocol);
  const members = inboundMembers(config);
  const shared = members.length > 1;
  const liveMembers = activeInboundMembers(config);
  const outboundSettings = outboundSettingsForConfig(appData.outboundSettings, config.outboundId);
  const key = `in-${config.id}`;
  if (family === 'xray') {
    if (protocol === 'vless' && normalizeTransport(config.transport) === 'tcp') ensureRealityKeys(config);
    if (protocol === 'vless-ws' && !config.wsPath) { config.wsPath = '/tip-' + crypto.randomBytes(6).toString('hex'); saveData(appData); }
    if (protocol === 'vless-grpc' && !config.grpcServiceName) { config.grpcServiceName = 'tip-' + crypto.randomBytes(6).toString('hex'); saveData(appData); }
    if (protocol === 'mtproto') {
      for (const m of liveMembers) if (!isValidMtprotoSecret(m.password)) m.password = generateMtprotoSecret();
      saveData(appData);
    }
    return {
      key, protocol, port: config.port, uuid: config.password,
      uuids: liveMembers.map((m) => m.password), sni: config.sni,
      privateKey: config.realityPrivateKey, shortId: config.realityShortId,
      wsPath: config.wsPath, grpcServiceName: config.grpcServiceName,
      outboundSettings,
      transport: config.transport, transportPath: config.transportPath,
      transportHost: config.transportHost, mkcpHeaderType: config.mkcpHeaderType,
      mkcpSeed: config.mkcpSeed, xhttpMode: config.xhttpMode,
      fallbacks: config.fallbacks,
      users: liveMembers.map((m) => ({ name: inboundUsernameOf(m), password: m.password })),
      dokodemoAddress: config.dokodemoAddress, dokodemoPort: config.dokodemoPort,
      dokodemoNetwork: config.dokodemoNetwork,
    };
  }
  if (protocol === 'tun') {
    // Honest capability: never start a host-routing TUN inbound.
    throw new Error(NEW_PROTOCOL_CAPABILITIES.tun.note);
  }
  let certFile = ''; let keyFile = ''; let serverName = '';
  if (protocol === 'anytls' || protocol === 'trojan' || protocol === 'tuic') {
    const tlsSource = protocol === 'anytls' ? 'self-signed' : normalizeTlsSource(config.tlsSource);
    const domainCert = tlsSource === 'self-signed' ? null : findDomainCert();
    if (tlsSource === 'panel' && !domainCert) {
      throw new Error(
        'TLS source is set to the panel certificate, but domain SSL is not active (or its certificate files were not found). Enable domain SSL in Settings, or switch this config to Auto / Self-signed in the TLS center.',
      );
    }
    if (domainCert) {
      certFile = domainCert.cert; keyFile = domainCert.key; serverName = domainCert.domain;
      if (config.sni !== domainCert.domain || config.certPinSha256) {
        config.sni = domainCert.domain; config.sniList = [domainCert.domain]; config.certPinSha256 = undefined; saveData(appData);
      }
    } else {
      if (!config.sni || config.sni === (appData.ssl?.domain || '').trim().toLowerCase()) {
        config.sni = protocol === 'tuic' ? 'tuic.local' : protocol === 'trojan' ? 'trojan.local' : DEFAULT_SNI;
        config.sniList = [config.sni];
      }
      const selfSigned = await ensureHysteria2SelfSigned(config);
      certFile = selfSigned.cert; keyFile = selfSigned.key; serverName = config.sni;
      if (protocol !== 'anytls' && config.certPinSha256 !== selfSigned.pin) {
        config.certPinSha256 = selfSigned.pin; saveData(appData);
      }
    }
  }
  if (protocol === 'ss2022') {
    for (const m of liveMembers) {
      if (!isValidSs2022Key(m.password)) m.password = generateSs2022Key();
    }
    if (shared && !isValidSs2022Key(config.sharedServerKey || '')) {
      config.sharedServerKey = generateSs2022Key();
    }
    saveData(appData);
  }
  if (protocol === 'tuic') {
    for (const m of liveMembers) {
      if (!isValidUuid(m.tuicUuid)) m.tuicUuid = crypto.randomUUID();
    }
    saveData(appData);
  }
  if (protocol === 'shadowtls') {
    if (!isValidSs2022Key(config.shadowtlsInnerKey || '')) config.shadowtlsInnerKey = generateSs2022Key();
    config.shadowtlsInnerPort = allocateShadowTlsInnerPort(appData.configs, config.shadowtlsInnerPort || 30000 + (config.port % 20000), config.id);
    if (!config.sni) config.sni = 'www.microsoft.com';
    saveData(appData);
  }
  return {
    key, protocol, port: config.port, password: config.password, certFile, keyFile, serverName,
    users: liveMembers.map((m) => ({
      name: protocol === 'http' || protocol === 'socks' ? inboundUsernameOf(m) : m.id,
      password: m.password, uuid: m.tuicUuid,
    })),
    serverKey: shared && protocol === 'ss2022' ? config.sharedServerKey : undefined,
    uuid: config.tuicUuid, congestionControl: normalizeTuicCongestion(config.tuicCongestion),
    shadowtlsInnerKey: config.shadowtlsInnerKey, shadowtlsInnerPort: config.shadowtlsInnerPort,
    handshakeServer: config.sni,
    outboundSettings,
    tailscaleStateRoot: path.join(DATA_DIR, 'tailscale', 'core-group'),
  };
}

function markGroupMembers(
  group: CoreGroup,
  status: 'running' | 'stopped' | 'failed',
  error = '',
): void {
  for (const id of group.memberIds) {
    const info = activeProcesses.get(id);
    if (!info) continue;
    const wasRunningSameCore = info.status === 'running' && info.pid === group.pid && Boolean(info.startedAt);
    info.status = status;
    info.error = error;
    info.pid = status === 'running' ? group.pid : undefined;
    info.process = status === 'running' ? group.child : undefined;
    info.lastAttemptAt = Date.now();
    // 1.2.33: reconcile re-marks members running; resetting
    // startedAt there made diagnostic uptime lie (every profile
    // looked freshly restarted). Keep the real core start time.
    if (status === 'running' && !wasRunningSameCore) {
      info.startedAt = new Date().toISOString();
    }
    setConfigProcessError(id, error);
  }
}

async function stopCoreGroupChild(group: CoreGroup): Promise<void> {
  const child = group.child;
  if (!child) return;
  group.intentionalStop = true;
  group.child = undefined;
  group.pid = undefined;
  await new Promise<void>((resolve) => {
    let exited = false;
    const finish = () => resolve();
    child.once('exit', () => { exited = true; finish(); });
    try { child.kill('SIGTERM'); } catch { finish(); }
    setTimeout(() => { if (!exited) { try { child.kill('SIGKILL'); } catch {} } }, 800);
    setTimeout(finish, 2500);
  });
}

async function spawnCoreGroup(
  group: CoreGroup,
  binaryPath: string,
  cfgPath: string,
): Promise<boolean> {
  const args = group.family === 'xray' ? ['run', '-c', cfgPath] : ['run', '-c', cfgPath];
  const assetDir = fs.existsSync('/usr/local/share/xray/geoip.dat') ? '/usr/local/share/xray' : path.dirname(binaryPath);
  let lastError = '';
  for (let attempt = 0; attempt < 4; attempt++) {
    if (attempt > 0) {
      const backoff = 1000 * 2 ** (attempt - 1);
      groupLog(group, `Spawn retry ${attempt}/3 after ${lastError}; backing off ${backoff}ms`, 'warn');
      await new Promise((r) => setTimeout(r, backoff));
    }
    await acquireSpawnSlot();
    try {
      const child = spawn(binaryPath, args, {
        stdio: ['ignore', 'pipe', 'pipe'],
        detached: false,
        env: {
          ...process.env,
          // Soft Go heap cap: consolidated cores stay lean on 1GB RAM.
          GOMEMLIMIT: '128MiB',
          GOGC: '50',
          ...(group.family === 'xray' ? { XRAY_LOCATION_ASSET: assetDir } : {}),
        },
      });
      const spawnError = await new Promise<string>((resolve) => {
        let settled = false;
        child.once('error', (err: Error) => {
          if (!settled) { settled = true; resolve(err.message); }
        });
        setTimeout(() => { if (!settled) { settled = true; resolve(''); } }, 250);
      });
      if (spawnError) {
        lastError = spawnError;
        if (!/EAGAIN|ENOMEM|EMFILE|ENFILE/.test(spawnError)) break;
        continue;
      }
      group.child = child;
      group.pid = child.pid;
      group.intentionalStop = false;
      try {
        fs.mkdirSync(path.join(DATA_DIR, 'processes'), { recursive: true, mode: 0o700 });
        const hash = crypto.createHash('sha256').update(group.id).digest('hex').slice(0, 16);
        if (child.pid) fs.writeFileSync(path.join(DATA_DIR, 'processes', `group-${hash}.pid`), String(child.pid), { mode: 0o600 });
      } catch { /* orphan reclaim is best effort */ }
      const ingest = (data: Buffer, fallback: LogLevel) => {
        for (const rawLine of data.toString().split(/\r?\n/)) {
          const msg = stripAnsi(rawLine).trim();
          if (!msg) continue;
          groupLog(group, msg, classifyLogLevel(msg, fallback));
        }
      };
      child.stdout?.on('data', (d: Buffer) => ingest(d, 'info'));
      child.stderr?.on('data', (d: Buffer) => ingest(d, 'error'));
      child.on('exit', (code: number | null, signal: string | null) => {
        if (group.child !== child) return;
        group.child = undefined;
        group.pid = undefined;
        group.configHash = '';
        if (group.intentionalStop || panelShuttingDown) return;
        const error = `Consolidated ${group.family} core exited unexpectedly (code ${code ?? 'null'}, signal ${signal ?? 'none'})`;
        groupLog(group, error, 'error');
        markGroupMembers(group, 'failed', error);
        group.consecutiveFailures++;
        if (group.consecutiveFailures <= 5) {
          const delay = Math.min(30000, 3000 * 2 ** (group.consecutiveFailures - 1));
          group.restartTimer = setTimeout(() => {
            reconcileCoreProfile(group.family, group.profileKey).catch(() => {});
          }, delay);
        }
      });
      // Give the core a moment to bind or die on a bad config.
      await new Promise((r) => setTimeout(r, 600));
      if (group.child === child && child.exitCode === null) {
        group.consecutiveFailures = 0;
        return true;
      }
      lastError = `core exited during startup (code ${child.exitCode ?? 'null'})`;
      group.child = undefined;
      group.pid = undefined;
    } finally {
      releaseSpawnSlot();
    }
  }
  markGroupMembers(group, 'failed', `Failed to launch consolidated ${group.family} core: ${lastError}`);
  return false;
}

/**
 * Rebuild every shard of one profile+family from current appData.
 * Desired members are derived, so disable/expiry/delete/limit paths
 * only need to trigger this; excluded ids are explicit stops.
 */
async function reconcileCoreProfile(family: CoreFamily, _requestedProfileKey: string): Promise<boolean> {
  // 1.2.43 RAM fix: sing-box/Xray are global (all profiles in one
  // process per family, sharded only at 128 inbounds) instead of one
  // Go core per profile. 5 profiles meant 5 Xray + 4 sing-box
  // processes; now 1 + 1. Ports/credentials/subscriptions unchanged;
  // sing-box hot-reloads, Xray restarts on config change (batched).
  const profileKey = 'all';
  reconcileLocationSidecars();
  // Stale-group sweep: a config whose profile key changed since its
  // group spawned (All create assigns groupId after the first
  // protocol starts) must not leave an orphan core holding its port.
  for (const [id, group] of [...coreGroups.entries()]) {
    if (group.family !== family || group.profileKey === profileKey) continue;
    const moved = group.profileKey !== 'all'; // pre-1.2.43 per-profile group
    if (moved) {
      if (group.child) await stopCoreGroupChild(group);
      coreGroups.delete(id);
    }
  }
  const primaries: StoredConfig[] = [];
  const handled = new Set<string>();
  for (const cfg of appData.configs) {
    const primary = inboundPrimary(cfg);
    if (handled.has(primary.id)) continue;
    handled.add(primary.id);
    if (coreFamilyOf(primary) !== family) continue;
    if (coreExcluded.has(primary.id)) continue;
    if (activeInboundMembers(primary).length === 0) continue;
    primaries.push(primary);
  }
  primaries.sort((a, b) => a.port - b.port || a.id.localeCompare(b.id));
  const shards: StoredConfig[][] = [];
  for (let i = 0; i < primaries.length; i += CORE_SHARD_SIZE) {
    shards.push(primaries.slice(i, i + CORE_SHARD_SIZE));
  }
  if (shards.length === 0) shards.push([]);
  let allOk = true;
  for (let shardIdx = 0; shardIdx < shards.length; shardIdx++) {
    const members = shards[shardIdx];
    const groupId = `${family}:${profileKey}:${shardIdx}`;
    let group = coreGroups.get(groupId);
    if (!group) {
      group = {
        id: groupId, family, profileKey, configHash: '',
        memberIds: [], intentionalStop: false, consecutiveFailures: 0,
      };
      coreGroups.set(groupId, group);
    }
    group.memberIds = members.map((m) => m.id);
    for (const m of members) ensureProcessInfo(m);
    if (members.length === 0) {
      if (group.child) await stopCoreGroupChild(group);
      group.configHash = '';
      continue;
    }
    const binaryPath = family === 'xray' ? getXrayBinaryPath() : getSingBoxBinaryPath();
    if (!binaryPath) {
      markGroupMembers(group, 'failed', `${family} binary not found. Run the panel update (install.sh) on the server.`);
      allOk = false;
      continue;
    }
    // Prepare entries; a config that cannot prepare fails alone and
    // never takes its profile siblings down with it.
    const entries: Array<Record<string, unknown>> = [];
    const entryMembers: StoredConfig[] = [];
    for (const m of members) {
      try {
        entries.push(await prepareConsolidatedEntry(m, family));
        entryMembers.push(m);
      } catch (err: any) {
        const info = ensureProcessInfo(m);
        info.status = 'failed';
        info.error = String(err?.message || err);
        info.lastAttemptAt = Date.now();
        setConfigProcessError(m.id, info.error);
        allOk = false;
      }
    }
    group.memberIds = entryMembers.map((m) => m.id);
    if (entries.length === 0) {
      if (group.child) await stopCoreGroupChild(group);
      group.configHash = '';
      continue;
    }
    // Foreign port occupants: exclude that inbound, keep the rest.
    // Our own orphans (pre-1.2.27 per-instance cores, previous panel
    // run) are reclaimed first. Ports our live group child holds are
    // expected and skipped.
    const usableEntries: Array<Record<string, unknown>> = [];
    const usableMembers: StoredConfig[] = [];
    for (const [i, m] of entryMembers.entries()) {
      const protocol = normalizeProtocol(m.protocol);
      let occupied = isUdpProtocol(protocol)
        ? await isUdpPortOccupied(m.port)
        : await isPortOccupied(m.port);
      if (occupied && group.child) {
        const occ = findPortOccupant(m.port, isUdpProtocol(protocol));
        if (occ && occ.pid === group.pid) occupied = false;
      }
      if (occupied && (await reclaimOrphanedCore(m))) occupied = false;
      if (occupied) {
        const occ = findPortOccupant(m.port, isUdpProtocol(protocol));
        const who = occ ? ` Held by ${occ.name} (PID ${occ.pid}), which is not a panel core.` : '';
        const info = ensureProcessInfo(m);
        info.status = 'failed';
        info.error = `Port ${m.port}/${isUdpProtocol(protocol) ? 'udp' : 'tcp'} is already in use by another process.${who} The panel will not kill it; free the port or choose a different one.`;
        info.lastAttemptAt = Date.now();
        setConfigProcessError(m.id, info.error);
        allOk = false;
        continue;
      }
      await ufwAllow(m.port, protocol, m.portRangeEnd);
      usableEntries.push(entries[i]);
      usableMembers.push(m);
    }
    group.memberIds = usableMembers.map((m) => m.id);
    if (usableEntries.length === 0) {
      if (group.child) await stopCoreGroupChild(group);
      group.configHash = '';
      continue;
    }
    // 1.2.60 lite second inbound: VLESS-WS on loopback behind the
    // panel HTTPS domain (secret path, same user UUIDs, same
    // outbound settings). No extra public port; REALITY via the TCP
    // proxy stays the second option. Skipped when the internal port
    // is held by a foreign process (never killed).
    if (LITE_RAILWAY && family === 'xray') {
      const wsUuids = [...new Set(usableMembers.flatMap(
        (m) => activeInboundMembers(m).map((x) => x.password),
      ))];
      let wsOccupied = await isPortOccupied(LITE_WS_PORT);
      if (wsOccupied && group.child) {
        const occ = findPortOccupant(LITE_WS_PORT, false);
        if (occ && occ.pid === group.pid) wsOccupied = false;
      }
      if (wsUuids.length && !wsOccupied) {
        usableEntries.push({
          key: 'lite-ws-in', protocol: 'vless-ws', port: LITE_WS_PORT,
          listen: '127.0.0.1', uuid: wsUuids[0], uuids: wsUuids,
          wsPath: liteWsPath(),
          outboundSettings: outboundSettingsForConfig(appData.outboundSettings, undefined),
        } as never);
      } else if (wsOccupied) {
        groupLog(group, `Railway lite WS inbound skipped: internal port ${LITE_WS_PORT} is held by another process`, 'warn');
      }
    }
    const built = family === 'xray'
      ? buildConsolidatedXrayServerConfig(usableEntries as never)
      : buildConsolidatedSingBoxServerConfig(usableEntries as never);
    let json = JSON.stringify(built, null, 2);
    const hash = crypto.createHash('sha256').update(json).digest('hex');
    const cfgPath = coreGroupFile(groupId);
    if (group.child && group.configHash === hash) {
      markGroupMembers(group, 'running');
      continue;
    }
    fs.mkdirSync(path.dirname(cfgPath), { recursive: true, mode: 0o700 });
    // 1.2.60 cascading fallback: test the built config with the real
    // Xray binary; on failure drop optional parts level by level
    // (WS inbound, then Psiphon outbound, then Reality-only) instead
    // of sleeping the whole core on one unknown piece.
    if (family === 'xray') {
      const levels = xrayConfigFallbackLevels(built as Record<string, unknown>);
      if (levels.length > 1) {
        let chosen: string | null = null;
        for (const [i, level] of levels.entries()) {
          const candidate = JSON.stringify(level, null, 2);
          const tmpPath = `${cfgPath}.test`;
          try {
            fs.writeFileSync(tmpPath, candidate, { mode: 0o600 });
            await execFileAsync(binaryPath, ['run', '-test', '-c', tmpPath], 15000);
            chosen = candidate;
            if (i > 0) groupLog(group, `Xray config fallback level ${i + 1}/${levels.length} validated; optional parts dropped`, 'warn');
            break;
          } catch { /* try the next level */ }
          finally { try { fs.unlinkSync(tmpPath); } catch {} }
        }
        if (chosen) json = chosen;
        else groupLog(group, 'Xray config test failed at every fallback level; spawning the full config so the real error stays visible', 'warn');
      }
    }
    fs.writeFileSync(cfgPath, json, { mode: 0o600 });
    try { fs.chmodSync(cfgPath, 0o600); } catch {}
    const avail = memAvailableMB();
    if (avail < 64) {
      groupLog(group, `Low memory warning: ${avail}MB available before starting consolidated ${family} core (${usableMembers.length} inbounds). Consider fewer locations/profiles or more RAM.`, 'warn');
    }
    if (group.child && family === 'sing-box') {
      // Hot reload: live connections survive a config change.
      try {
        group.child.kill('SIGHUP');
        await new Promise((r) => setTimeout(r, 700));
        if (group.child && group.child.exitCode === null) {
          group.configHash = hash;
          markGroupMembers(group, 'running');
          groupLog(group, `Consolidated sing-box core reloaded (PID ${group.pid}, ${usableMembers.length} inbounds, no disconnect)`);
          continue;
        }
      } catch { /* fall through to respawn */ }
      group.child = undefined;
      group.pid = undefined;
    } else if (group.child) {
      groupLog(group, `Restarting consolidated ${family} core for config change (${usableMembers.length} inbounds); live connections on this profile reconnect`);
      await stopCoreGroupChild(group);
      // Wait for member ports to free before respawn.
      for (const m of usableMembers.slice(0, 4)) {
        await waitPortFree(m.port, 2000, normalizeProtocol(m.protocol));
      }
    }
    group.configHash = hash;
    let ok = await spawnCoreGroup(group, binaryPath, cfgPath);
    if (!ok && family === 'xray') {
      // 1.2.60: fall back to the last config that really ran.
      const goodPath = `${cfgPath}.good`;
      try {
        const good = fs.readFileSync(goodPath, 'utf8');
        if (good && good !== json) {
          groupLog(group, 'Xray failed with the new config; restoring the last known-good config', 'warn');
          fs.writeFileSync(cfgPath, good, { mode: 0o600 });
          try { fs.chmodSync(cfgPath, 0o600); } catch {}
          ok = await spawnCoreGroup(group, binaryPath, cfgPath);
          if (ok) group.configHash = crypto.createHash('sha256').update(good).digest('hex');
        }
      } catch { /* no last-good yet */ }
    }
    if (ok) {
      try {
        fs.copyFileSync(cfgPath, `${cfgPath}.good`);
        fs.chmodSync(`${cfgPath}.good`, 0o600);
      } catch {}
      markGroupMembers(group, 'running');
      groupLog(group, `Consolidated ${family} core running (PID ${group.pid}, ${usableMembers.length} inbounds in one process)`);
    } else {
      group.configHash = '';
      allOk = false;
    }
  }
  // Drop stale shards beyond the current shard count.
  for (const [id, group] of [...coreGroups.entries()]) {
    if (group.family !== family || group.profileKey !== profileKey) continue;
    const idx = Number(id.split(':').pop());
    if (Number.isInteger(idx) && idx >= shards.length) {
      if (group.child) await stopCoreGroupChild(group);
      coreGroups.delete(id);
    }
  }
  return allOk;
}

function beginCoreBatch(): void {
  coreBatchDepth++;
}
async function endCoreBatch(): Promise<void> {
  coreBatchDepth = Math.max(0, coreBatchDepth - 1);
  if (coreBatchDepth > 0) return;
  const pending = [...coreBatchPending];
  coreBatchPending.clear();
  // 1.2.32: profiles/families are independent cores; reconcile them in
  // parallel (spawn-slot cap still bounds process starts) instead of
  // paying each core's reload/restart wait serially.
  await Promise.all(pending.map((item) => {
    const [family, ...rest] = item.split(':');
    return reconcileCoreProfile(family as CoreFamily, rest.join(':')).catch(() => {});
  }));
}

async function startAnyTlsServer(configIn: StoredConfig, reason = ''): Promise<boolean> {
  // Any member start request rebuilds the whole shared inbound.
  const config = inboundPrimary(configIn);
  const members = inboundMembers(config);
  const shared = members.length > 1;
  const liveMembers = shared ? activeInboundMembers(config) : [config];
  // Consolidated families (1.2.27): one core process per profile.
  const family = coreFamilyOf(config);
  if (family) {
    const info = ensureProcessInfo(config);
    info.keepAlive = true;
    info.intentionalStop = false;
    info.lastAttemptAt = Date.now();
    if (activeInboundMembers(config).length === 0) {
      coreExcluded.add(config.id);
      info.status = 'stopped';
      if (coreBatchDepth > 0) coreBatchPending.add(`${family}:all`);
      else await reconcileCoreProfile(family, configGroupKey(config)).catch(() => {});
      return false;
    }
    coreExcluded.delete(config.id);
    if (coreBatchDepth > 0) {
      coreBatchPending.add(`${family}:all`);
      return true;
    }
    await reconcileCoreProfile(family, configGroupKey(config));
    return activeProcesses.get(config.id)?.status === 'running';
  }
  const existing = activeProcesses.get(config.id);
  // 1.2.33: a no-reason start of an already-running per-instance
  // core (Hysteria2/sshd/AWG) used to stop+respawn it and bump the
  // restart counter, so creating/activating one profile could cut
  // another profile's live sessions. Explicit reasons still restart.
  if (!reason && existing?.status === 'running' && existing.process &&
      existing.port === config.port &&
      normalizeProtocol(existing.protocol) === normalizeProtocol(config.protocol) &&
      activeInboundMembers(config).length > 0) {
    return true;
  }
  const keepAlive = existing?.keepAlive ?? true;
  const previousLogs = existing?.logs ?? [];
  const restartCount = existing ? (existing.restartCount ?? 0) + 1 : 0;

  // Stop our own process for this config first, then wait for the port.
  if (existing?.process) {
    await stopAnyTlsServer(config.id);
    await waitPortFree(existing.port, 2500, normalizeProtocol(existing.protocol));
  }

  const info: ProcessInfo = {
    configId: config.id,
    port: config.port,
    protocol: normalizeProtocol(config.protocol),
    status: 'stopped',
    error: '',
    logs: previousLogs,
    lastAttemptAt: Date.now(),
    keepAlive,
    intentionalStop: false,
    restartCount,
  };
  activeProcesses.set(config.id, info);
  if (existing && restartCount > 0) {
    addProcessLog(
      config.id,
      `Restart #${restartCount}${reason ? ` (${reason})` : ''}: ${normalizeProtocol(config.protocol)} on ${config.port}/${isUdpProtocol(config.protocol) ? 'udp' : 'tcp'}`,
    );
  }

  if (shared ? liveMembers.length === 0 : config.status !== 'active') {
    return false;
  }
  // Tor/Psiphon sidecars for this inbound's egress must be up (or
  // honestly down) before the core points at their local SOCKS.
  reconcileLocationSidecars();

  const protocol = normalizeProtocol(config.protocol);
  const kernelKind = kernelKindOf(protocol);
  if (kernelKind) {
    // Kernel interface, no child process: sync peers + NAT, report
    // honestly when tools/root/module are missing.
    const spec = KERNEL_SPECS[kernelKind];
    try {
      await syncKernelInterface(kernelKind, liveMembers);
      info.status = 'running';
      info.error = '';
      info.startedAt = new Date().toISOString();
      info.keepAlive = true;
      addProcessLog(
        config.id,
        `${spec.label} ${spec.iface} up on UDP ${kernelSettings(kernelKind).port}, ${liveMembers.length} peer(s), subnet ${kernelSettings(kernelKind).subnet}, per-peer traffic counting, NAT egress direct (outbound routing does not apply to kernel ${spec.label})`,
      );
      setConfigProcessError(config.id, '');
      return true;
    } catch (err: any) {
      info.status = 'failed';
      info.error = `${spec.label} failed: ${err.message}`;
      info.lastAttemptAt = Date.now();
      addProcessLog(config.id, info.error, 'error');
      setConfigProcessError(config.id, info.error);
      console.warn(`[${spec.label}] ${info.error}`);
      return false;
    }
  }
  // Shared AnyTLS runs on sing-box (users[]); anytls-go is single-password.
  const binaryPath = protocol === 'hysteria2' ? getHysteriaBinaryPath() : protocol === 'ssh' ? getSshdBinaryPath() : isXrayProtocol(protocol) ? getXrayBinaryPath() : isSingBoxProtocol(protocol) || (protocol === 'anytls' && shared) ? getSingBoxBinaryPath() : getAnyTlsBinaryPath();
  if (!binaryPath) {
    info.status = 'failed';
    info.error =
      protocol === 'hysteria2'
        ? 'hysteria binary not found. Run the panel update (install.sh) on the server to install Hysteria2.'
        : protocol === 'ssh'
          ? 'sshd not found. Run the panel update (install.sh) on the server to install OpenSSH server.'
          : isXrayProtocol(protocol)
            ? 'xray binary not found. Run the panel update (install.sh) on the server to install Xray core.'
            : isSingBoxProtocol(protocol) || (protocol === 'anytls' && shared)
              ? 'sing-box binary not found. Run the panel update (install.sh) on the server to install sing-box core.'
          : 'anytls-server binary not found. Run install.sh on the server to install anytls-go.';
    addProcessLog(config.id, info.error, 'error');
    setConfigProcessError(config.id, info.error);
    console.warn(`[AnyTLS] ${info.error} (Config: ${config.remark}, Port: ${config.port})`);
    return false;
  }

  // Never kill a foreign occupant: report and back off instead.
  let occupied =
    isUdpProtocol(protocol) ? await isUdpPortOccupied(config.port) : await isPortOccupied(config.port);
  if (occupied && (await reclaimOrphanedCore(config))) occupied = false;
  if (occupied) {
    info.status = 'failed';
    info.error =
      config.port === 443 && (appData.ssl?.domain || detectManagedProxyDomain())
        ? 'Port 443 is reserved by the domain-HTTPS reverse proxy (Caddy/nginx) for the subscription page, so this AnyTLS config cannot also use 443. Edit the config to a free port such as 8443, then update the subscription in TipPro. The panel did not kill any process.'
        : (() => {
            const occ = findPortOccupant(config.port, isUdpProtocol(protocol));
            const who = occ ? ` Held by ${occ.name} (PID ${occ.pid}), which is not a panel core.` : '';
            return `Port ${config.port}/${isUdpProtocol(protocol) ? 'udp' : 'tcp'} is already in use by another process.${who} The panel will not kill it; free the port or choose a different one.`;
          })();
    addProcessLog(config.id, info.error, 'error');
    setConfigProcessError(config.id, info.error);
    console.warn(`[AnyTLS] ${info.error} (Config: ${config.remark})`);
    return false;
  }

  try {
    await ufwAllow(config.port, protocol, config.portRangeEnd);
    let child: ReturnType<typeof spawn>;
    if (protocol === 'hysteria2') {
      // Certificate (TLS center 1.2.0): 'auto' keeps the historical rule
      // (active panel domain cert wins, else self-signed + pin); 'panel'
      // requires the panel certificate and fails honestly without it;
      // 'self-signed' always uses the per-config cert + pin.
      const tlsSource = normalizeTlsSource(config.tlsSource);
      const domainCert = tlsSource === 'self-signed' ? null : findDomainCert();
      if (tlsSource === 'panel' && !domainCert) {
        throw new Error(
          'TLS source is set to the panel certificate, but domain SSL is not active (or its certificate files were not found). Enable domain SSL in Settings, or switch this config to Auto / Self-signed in the TLS center.',
        );
      }
      let certFile: string;
      let keyFile: string;
      if (domainCert) {
        // Active panel domain cert always wins (1.1.1): a leftover AnyTLS
        // camouflage SNI must not force a self-signed pin.
        certFile = domainCert.cert;
        keyFile = domainCert.key;
        if (config.sni !== domainCert.domain) {
          if (config.sni) {
            addProcessLog(
              config.id,
              `Server name "${config.sni}" replaced by panel domain ${domainCert.domain} (domain certificate)`,
            );
          }
          config.sni = domainCert.domain;
          config.sniList = [domainCert.domain];
          saveData(appData);
        }
        if (config.certPinSha256) {
          config.certPinSha256 = undefined;
          saveData(appData);
        }
        addProcessLog(config.id, `Using panel domain certificate for ${domainCert.domain}`);
      } else {
        // A leftover panel-domain name is not a self-signed identity.
        if (!config.sni || config.sni === (appData.ssl?.domain || '').trim().toLowerCase()) {
          config.sni = 'hysteria2.local';
          config.sniList = [config.sni];
        }
        const selfSigned = await ensureHysteria2SelfSigned(config);
        certFile = selfSigned.cert;
        keyFile = selfSigned.key;
        if (config.certPinSha256 !== selfSigned.pin) {
          config.certPinSha256 = selfSigned.pin;
          saveData(appData);
        }
        addProcessLog(config.id, `Using self-signed certificate for ${config.sni} (clients pin it via pinSHA256)`);
      }
      const yamlPath = path.join(DATA_DIR, 'hysteria2', `${config.id}.yaml`);
      fs.mkdirSync(path.dirname(yamlPath), { recursive: true, mode: 0o700 });
      fs.writeFileSync(
        yamlPath,
        buildHysteria2ServerYaml({
          port: config.port, password: config.password, certFile, keyFile, obfsPassword: config.obfsPassword,
          outboundSettings: outboundSettingsForConfig(appData.outboundSettings, config.outboundId),
          users: shared ? liveMembers.map((m) => ({ username: inboundUsernameOf(m), password: m.password })) : undefined,
        }),
        { mode: 0o600 },
      );
      try { fs.chmodSync(yamlPath, 0o600); } catch {}
      addProcessLog(config.id, `Starting: ${binaryPath} server -c ${yamlPath} (UDP ${config.port})`);
      console.log(`[Hysteria2] Spawning ${binaryPath} server for "${config.remark}" on UDP ${config.port}`);
      child = spawn(binaryPath, ['--disable-update-check', 'server', '-c', yamlPath], {
        stdio: ['ignore', 'pipe', 'pipe'],
        detached: false,
        env: { ...process.env, GOMEMLIMIT: '64MiB', GOGC: '50' },
      });
    } else if (protocol === 'ssh') {
      // Shared inbound: one sshd, every live member's no-shell account;
      // inactive members are locked so expiry/disable really cuts them.
      for (const m of members) {
        if (liveMembers.includes(m)) await ensureSshAccount(m, true);
        else if (shared) await ensureSshAccount(m, false).catch(() => {});
      }
      const { keyFile } = await ensureSshHostKey(config);
      const dir = path.join(DATA_DIR, 'ssh', config.id);
      const cfgPath = path.join(dir, 'sshd_config');
      fs.writeFileSync(cfgPath, buildSshdConfig({ port: config.port, username: sshUsernameFor(config), usernames: liveMembers.map((m) => sshUsernameFor(m)), hostKeyFile: keyFile, pidFile: path.join(dir, 'sshd.pid') }), { mode: 0o600 });
      try { fs.chmodSync(cfgPath, 0o600); } catch {}
      addProcessLog(config.id, `Starting sshd tunnel on TCP ${config.port} for ${liveMembers.map((m) => sshUsernameFor(m)).join(', ')} (no shell, local forwarding only)`);
      child = spawn(binaryPath, ['-D', '-e', '-f', cfgPath], { stdio: ['ignore', 'pipe', 'pipe'], detached: false });
    } else if (isXrayProtocol(protocol)) {
      if (protocol === 'vless') ensureRealityKeys(config);
      if (protocol === 'vless-ws' && !config.wsPath) { config.wsPath = '/tip-' + crypto.randomBytes(6).toString('hex'); saveData(appData); }
      if (protocol === 'vless-grpc' && !config.grpcServiceName) { config.grpcServiceName = 'tip-' + crypto.randomBytes(6).toString('hex'); saveData(appData); }
      const dir = path.join(DATA_DIR, 'xray');
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      const cfgPath = path.join(dir, `${config.id}.json`);
      fs.writeFileSync(cfgPath, JSON.stringify(buildXrayServerConfig({
        protocol, port: config.port, uuid: config.password,
        uuids: liveMembers.map((m) => m.password), sni: config.sni,
        privateKey: config.realityPrivateKey, shortId: config.realityShortId,
        wsPath: config.wsPath, grpcServiceName: config.grpcServiceName,
        outboundSettings: outboundSettingsForConfig(appData.outboundSettings, config.outboundId),
      }), null, 2), { mode: 0o600 });
      try { fs.chmodSync(cfgPath, 0o600); } catch {}
      addProcessLog(config.id, `Starting Xray ${protocol} on TCP ${config.port}${protocol === 'vless' ? ` dest=${config.sni}:443` : ''}`);
      const assetDir = fs.existsSync('/usr/local/share/xray/geoip.dat') ? '/usr/local/share/xray' : path.dirname(binaryPath);
      child = spawn(binaryPath, ['run', '-c', cfgPath], { stdio: ['ignore', 'pipe', 'pipe'], detached: false, env: { ...process.env, XRAY_LOCATION_ASSET: assetDir } });
    } else if (isSingBoxProtocol(protocol) || (protocol === 'anytls' && shared)) {
      let certFile = ''; let keyFile = ''; let serverName = '';
      if (protocol === 'anytls') {
        // Shared AnyTLS on sing-box: self-signed cert for the primary
        // SNI; clients already connect with insecure=1 + that SNI.
        if (!config.sni) config.sni = DEFAULT_SNI;
        const selfSigned = await ensureHysteria2SelfSigned(config);
        certFile = selfSigned.cert; keyFile = selfSigned.key; serverName = config.sni;
        addProcessLog(config.id, `Shared AnyTLS inbound on sing-box core, ${liveMembers.length} user(s), sni=${serverName}`);
      }
      if (protocol === 'trojan' || protocol === 'tuic') {
        // TLS center (1.2.0) source choice, same rules as Hysteria2.
        const tlsSource = normalizeTlsSource(config.tlsSource);
        const domainCert = tlsSource === 'self-signed' ? null : findDomainCert();
        if (tlsSource === 'panel' && !domainCert) {
          throw new Error(
            'TLS source is set to the panel certificate, but domain SSL is not active (or its certificate files were not found). Enable domain SSL in Settings, or switch this config to Auto / Self-signed in the TLS center.',
          );
        }
        if (domainCert) {
          certFile = domainCert.cert; keyFile = domainCert.key; serverName = domainCert.domain;
          if (config.sni !== domainCert.domain || config.certPinSha256) {
            config.sni = domainCert.domain; config.sniList = [domainCert.domain]; config.certPinSha256 = undefined; saveData(appData);
          }
          addProcessLog(config.id, `Using panel domain certificate for ${domainCert.domain}`);
        } else {
          if (!config.sni || config.sni === (appData.ssl?.domain || '').trim().toLowerCase()) {
            config.sni = protocol === 'tuic' ? 'tuic.local' : 'trojan.local'; config.sniList = [config.sni];
          }
          const selfSigned = await ensureHysteria2SelfSigned(config);
          certFile = selfSigned.cert; keyFile = selfSigned.key; serverName = config.sni;
          if (config.certPinSha256 !== selfSigned.pin) { config.certPinSha256 = selfSigned.pin; saveData(appData); }
          addProcessLog(config.id, `Using self-signed certificate for ${config.sni} (clients pin it via pinSHA256)`);
        }
      }
      if (protocol === 'ss2022') {
        for (const m of liveMembers) {
          if (!isValidSs2022Key(m.password)) m.password = generateSs2022Key();
        }
        if (shared && !isValidSs2022Key(config.sharedServerKey || '')) {
          config.sharedServerKey = generateSs2022Key();
        }
        saveData(appData);
      }
      if (protocol === 'tuic') {
        for (const m of liveMembers) {
          if (!isValidUuid(m.tuicUuid)) m.tuicUuid = crypto.randomUUID();
        }
        saveData(appData);
      }
      if (protocol === 'shadowtls') {
        if (!isValidSs2022Key(config.shadowtlsInnerKey || '')) config.shadowtlsInnerKey = generateSs2022Key();
        config.shadowtlsInnerPort = allocateShadowTlsInnerPort(appData.configs, config.shadowtlsInnerPort || 30000 + (config.port % 20000), config.id);
        if (!config.sni) config.sni = 'www.microsoft.com';
        saveData(appData);
      }
      const dir = path.join(DATA_DIR, 'sing-box');
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      // Tailscale endpoint state (node identity) per inbound+outbound.
      for (const o of normalizeOutboundSettings(appData.outboundSettings).outbounds) {
        if (o.type === 'tailscale' && o.enabled) {
          fs.mkdirSync(path.join(DATA_DIR, 'tailscale', config.id, o.id), { recursive: true, mode: 0o700 });
        }
      }
      const cfgPath = path.join(dir, `${config.id}.json`);
      fs.writeFileSync(cfgPath, JSON.stringify(buildSingBoxServerConfig({
        protocol, port: config.port, password: config.password, certFile, keyFile, serverName,
        users: liveMembers.map((m) => ({ name: m.id, password: m.password, uuid: m.tuicUuid })),
        serverKey: shared && protocol === 'ss2022' ? config.sharedServerKey : undefined,
        uuid: config.tuicUuid, congestionControl: normalizeTuicCongestion(config.tuicCongestion), shadowtlsInnerKey: config.shadowtlsInnerKey, shadowtlsInnerPort: config.shadowtlsInnerPort, handshakeServer: config.sni,
        outboundSettings: outboundSettingsForConfig(appData.outboundSettings, config.outboundId),
        tailscaleStateRoot: path.join(DATA_DIR, 'tailscale', config.id),
      }), null, 2), { mode: 0o600 });
      try { fs.chmodSync(cfgPath, 0o600); } catch {}
      addProcessLog(config.id, `Starting sing-box ${protocol} on ${config.port}${protocol === 'trojan' ? ` sni=${serverName}` : protocol === 'tuic' ? `/udp sni=${serverName} alpn=h3 congestion=${normalizeTuicCongestion(config.tuicCongestion)}` : protocol === 'shadowtls' ? ` handshake=${config.sni} version=3` : ' tcp+udp'}`);
      child = spawn(binaryPath, ['run', '-c', cfgPath], { stdio: ['ignore', 'pipe', 'pipe'], detached: false });
    } else {
      addProcessLog(config.id, `Starting: ${binaryPath} -l 0.0.0.0:${config.port} -p ******`);
      console.log(`[AnyTLS] Spawning ${binaryPath} -l 0.0.0.0:${config.port} for "${config.remark}"`);
      child = spawn(binaryPath, ['-l', `0.0.0.0:${config.port}`, '-p', config.password], {
        stdio: ['ignore', 'pipe', 'pipe'],
        detached: false,
      });
    }

    info.process = child;
    info.pid = child.pid;
    try {
      fs.mkdirSync(path.dirname(configPidFile(config.id)), { recursive: true, mode: 0o700 });
      if (child.pid) fs.writeFileSync(configPidFile(config.id), String(child.pid), { mode: 0o600 });
    } catch { /* orphan reclaim is best effort */ }
    info.status = 'running';
    info.error = '';
    info.startedAt = new Date().toISOString();
    info.keepAlive = true;
    addProcessLog(config.id, `Process started (PID: ${child.pid}) listening on ${isUdpProtocol(protocol) ? 'UDP' : '0.0.0.0'}:${config.port}`);
    setConfigProcessError(config.id, '');

    if (isOutboundRoutingActive(outboundSettingsForConfig(appData.outboundSettings, config.outboundId))) {
      const support = outboundEngineSupport(protocol, shared);
      addProcessLog(
        config.id,
        support.directOnly
          ? `Outbound routing is configured (${outboundSummary(outboundSettingsForConfig(appData.outboundSettings, config.outboundId))}), but ${protocol} on ${support.engine} has no outbound support and stays direct`
          : `Outbound routing applied on ${support.engine}: ${outboundSummary(outboundSettingsForConfig(appData.outboundSettings, config.outboundId))}${support.warp ? '' : ' (WARP/protocol rules do not apply on this engine)'}${config.outboundId ? ` (config outbound ${config.outboundId})` : ''}`,
      );
    }

    setTimeout(async () => {
      const check = await checkPortListening(config.port, protocol);
      if (check.isListening) {
        addProcessLog(config.id, `Port ${config.port} confirmed listening: ${check.details}`);
      } else if (info.status === 'running') {
        addProcessLog(config.id, `Process PID ${child.pid} alive, waiting for port binding...`);
      }
    }, 600);

    // anytls-go writes logrus lines (level=info|warning|error) to stderr
    // as well; classify by the real level= field, line by line, so
    // "Listening" info lines never show up as errors in diagnostics.
    const ingestCoreOutput = (data: Buffer, fallback: LogLevel) => {
      for (const rawLine of data.toString().split(/\r?\n/)) {
        let msg = stripAnsi(rawLine).trim();
        for (const secret of [config.password, config.obfsPassword || '', config.realityPrivateKey || '', config.tuicUuid || '', config.shadowtlsInnerKey || '', config.sharedServerKey || '', ...outboundSecrets(appData.outboundSettings), ...members.flatMap((m) => [m.password, m.tuicUuid || ''])]) {
          msg = maskSecret(msg, secret);
        }
        if (!msg) continue;
        if (protocol === 'anytls') {
          const seenVersion = parseCoreVersion(msg);
          if (seenVersion) observedCoreVersion = seenVersion;
        }
        const level = classifyLogLevel(msg, fallback);
        addProcessLog(config.id, msg, level);
        if (level === 'error') console.error(`[AnyTLS ${config.port}] ${msg}`);
        else console.log(`[AnyTLS ${config.port}] ${msg}`);
      }
    };
    child.stdout?.on('data', (data: Buffer) => ingestCoreOutput(data, 'info'));
    child.stderr?.on('data', (data: Buffer) => ingestCoreOutput(data, 'error'));
    child.on('error', (err: Error) => {
      info.status = 'failed';
      info.error = `Process error: ${err.message}`;
      info.lastAttemptAt = Date.now();
      addProcessLog(config.id, info.error, 'error');
      setConfigProcessError(config.id, info.error);
      console.error(`[AnyTLS ${config.port}] Process error: ${err.message}`);
      // Resource exhaustion (EAGAIN/ENOMEM) is transient on small
      // servers: retry with backoff instead of waiting for watchdog.
      if (/EAGAIN|ENOMEM|EMFILE|ENFILE/.test(err.message) && !panelShuttingDown) {
        const attempt = (info.spawnRetries || 0) + 1;
        info.spawnRetries = attempt;
        if (attempt <= 3) {
          const delay = 2000 * 2 ** (attempt - 1);
          addProcessLog(config.id, `Spawn resource error; retry ${attempt}/3 in ${delay}ms`, 'warn');
          setTimeout(() => { startAnyTlsServer(config, 'spawn retry').catch(() => {}); }, delay);
        }
      }
    });
    child.on('exit', (code: number | null, signal: string | null) => {
      const wasIntentional = info.intentionalStop;
      info.pid = undefined;
      info.process = undefined;
      addProcessLog(config.id, `Process exited with code ${code ?? 'null'} signal ${signal ?? 'none'}`);
      console.log(`[AnyTLS ${config.port}] Process exited with code ${code}`);
      if (wasIntentional) {
        info.status = 'stopped';
        info.error = '';
      } else {
        info.status = 'failed';
        info.error = `Process exited unexpectedly (code ${code ?? 'null'}, signal ${signal ?? 'none'})`;
        info.lastAttemptAt = Date.now();
        setConfigProcessError(config.id, info.error);
      }
    });

    return true;
  } catch (err: any) {
    info.status = 'failed';
    info.error = `Failed to launch process: ${err.message}`;
    addProcessLog(config.id, info.error, 'error');
    setConfigProcessError(config.id, info.error);
    console.error(`[AnyTLS ${config.port}] Failed to launch: ${err.message}`);
    return false;
  }
}

function processStatusFor(cfg: StoredConfig): ProcessStatus {
  if (cfg.status !== 'active') return 'disabled';
  const proc = activeProcesses.get(inboundPrimary(cfg).id);
  if (!proc) return 'stopped';
  return proc.status;
}

function toAdminConfig(cfg: StoredConfig) {
  const primary = inboundPrimary(cfg);
  const members = inboundMembers(cfg);
  const shared = members.length > 1;
  const proc = activeProcesses.get(primary.id);
  const {
    realityPrivateKey: _realityPrivateKey, sharedServerKey: _sharedServerKey,
    awgPrivateKey: _awgPrivateKey, awgPresharedKey: _awgPresharedKey,
    seenIps: _seenIps, lastDeviceWarnAt: _lastDeviceWarnAt,
    ...safeCfg
  } = cfg;
  // Device usage (1.2.14): union over the whole user profile, masked.
  const deviceUsage = deviceUsageForProfile(groupMembers(appData.configs, cfg));
  // Shared members display the primary's server settings (that is what
  // clients actually receive); own credential/limits stay their own.
  const serverView = shared
    ? {
        sni: primary.sni,
        sniList: primary.sniList,
        certPinSha256: primary.certPinSha256,
        tlsSource: primary.tlsSource,
        obfsPassword: primary.obfsPassword,
        portRangeEnd: primary.portRangeEnd,
        hopIntervalSec: primary.hopIntervalSec,
        outboundId: primary.outboundId,
        realityPublicKey: primary.realityPublicKey,
        realityShortId: primary.realityShortId,
        wsPath: primary.wsPath,
        grpcServiceName: primary.grpcServiceName,
        tuicCongestion: primary.tuicCongestion,
        sshHostKey: primary.sshHostKey,
      }
    : {};
  const viewCfg = { ...cfg, ...serverView };
  const tlsResolved = isTlsSourceProtocol(cfg.protocol)
    ? resolveTlsLinkParams(viewCfg, appData.ssl, effectiveHost())
    : null;
  return {
    ...safeCfg,
    ...serverView,
    tlsSource: tlsResolved ? tlsResolved.tlsSource : serverView.tlsSource,
    sni: tlsResolved ? tlsResolved.serverName : viewCfg.sni,
    clientPassword: effectiveClientPassword(cfg, primary, shared),
    sharedInbound: shared
      ? {
          id: cfg.inboundId,
          primaryId: primary.id,
          isPrimary: primary.id === cfg.id,
          memberCount: members.length,
          activeMemberCount: activeInboundMembers(cfg).length,
          totalUsedBytes:
            isKernelProtocol(cfg.protocol)
              ? members.reduce((a, m) => a + Math.max(0, m.trafficUsedBytes || 0), 0)
              : primary.inboundTrafficUsedBytes || 0,
          counting: (isKernelProtocol(cfg.protocol) ? 'per-peer' : 'shared') as 'per-peer' | 'shared',
        }
      : null,
    externalSubs: (cfg.externalSubs || []).map((s) => ({
      id: s.id,
      name: s.name,
      url: s.url,
      enabled: s.enabled,
      lastFetchedAt: s.lastFetchedAt || null,
      lastError: s.lastError || null,
      entryCount: (s.cachedOutbounds || []).filter((o) => !o.__detourOnly).length,
    })),
    processRunning: proc?.status === 'running',
    processPid: proc?.pid ?? null,
    processStatus: processStatusFor(cfg),
    processError: proc?.status === 'running' ? '' : proc?.error || primary.processError || cfg.processError || '',
    online:
      isRecentlyOnline(cfg) ||
      Boolean(
        cfg.awgLastHandshakeAt &&
          Date.now() -
            new Date(cfg.awgLastHandshakeAt as string).getTime() <
            3 * 60 * 1000,
      ),
    subUrlPath: `/sub/${cfg.subToken}`,
    deviceLimit: deviceUsage.deviceLimit,
    recentIpCount: deviceUsage.recentIpCount,
    recentIpsMasked: deviceUsage.recentIpsMasked,
    deviceWindowHours: deviceUsage.windowHours,
    overDeviceLimit: deviceUsage.overLimit,
    ipLimit: cfg.ipLimit || 0,
    trustedIps: cfg.trustedIps || [],
    overIpLimit: Boolean(cfg.ipLimit && deviceUsage.recentIpCount > cfg.ipLimit),
  };
}

/**
 * Records a seen IP for a user profile and audits once per day when
 * the profile crosses its device limit. Warning-only by design: no
 * config is disabled or cut here, ever (1.2.14 honest scope).
 */
function noteSeenIp(
  cfg: StoredConfig,
  ip: string,
  source: 'subscription' | 'amneziawg',
): void {
  const members = groupMembers(appData.configs, cfg);
  const before = deviceUsageForProfile(members);
  let changed = false;
  for (const member of members) {
    if (recordSeenIp(member, ip, source)) changed = true;
  }
  if (!changed) return;
  const after = deviceUsageForProfile(members);
  if (after.overLimit && !before.overLimit) {
    const now = Date.now();
    const lastWarn = Math.max(
      ...members.map((m) => (m.lastDeviceWarnAt ? Date.parse(m.lastDeviceWarnAt) : 0)),
    );
    if (now - lastWarn >= 24 * 60 * 60 * 1000) {
      for (const member of members) member.lastDeviceWarnAt = new Date(now).toISOString();
      addAudit(
        appData,
        'device.limit-exceeded',
        `${cfg.remark}: ${after.recentIpCount} IPs seen in ${after.windowHours}h, device limit ${after.deviceLimit} (warning only, no cutoff)`,
      );
      console.warn(
        `[Panel] Device limit warning: "${cfg.remark}" ${after.recentIpCount} IPs/${after.windowHours}h > limit ${after.deviceLimit} (warning only)`,
      );
    }
  }
  // 1.2.36 hard enforcement (opt-in only): block the whole profile when
  // seen IPs/HWIDs exceed the limit. Honest scope: based on seen IPs
  // (subscription + AmneziaWG), not per-connection core IPs.
  const sanaei = normalizeSanaeiSettings(appData.sanaei);
  const decision = ipEnforcementDecision({
    enforcementOn: sanaei.ipEnforcement,
    recentIpCount: after.recentIpCount,
    ipLimit: Math.max(...members.map((m) => m.ipLimit || 0)),
    deviceLimit: after.deviceLimit,
    hwidCount: new Set(members.flatMap((m) => m.seenHwids || [])).size,
    hwidLimit: Math.max(...members.map((m) => m.hwidLimit || 0)),
    trustedIpCount: new Set(members.flatMap((m) => m.trustedIps || [])).size,
  });
  if (decision.shouldBlock && members.some((m) => m.status === 'active')) {
    for (const member of members) {
      member.ipBlocked = true;
      member.ipBlockedReason = decision.reason;
      if (member.status === 'active') member.status = 'disabled';
    }
    addAudit(appData, 'device.ip-enforcement-block',
      `${cfg.remark}: profile blocked (${decision.reason}); admin can re-enable after raising the limit`);
    console.warn(`[Panel] IP enforcement blocked "${cfg.remark}": ${decision.reason}`);
    const primaries = [...new Map(members.map((m) => [inboundPrimary(m).id, inboundPrimary(m)])).values()];
    void (async () => {
      for (const primary of primaries) await stopAnyTlsServer(primary.id).catch(() => {});
    })();
  }
  try {
    saveData(appData);
  } catch {}
}

async function syncAllAnyTlsProcesses(): Promise<void> {
  // Batch consolidated cores: register every inbound first, spawn
  // each profile core once at the end (no restart-per-config herd).
  beginCoreBatch();
  try {
    await syncAllAnyTlsProcessesInner();
  } finally {
    await endCoreBatch();
  }
}

async function syncAllAnyTlsProcessesInner(): Promise<void> {
  const activeIds = new Set<string>();
  const handledInbounds = new Set<string>();
  for (const cfg of appData.configs) {
    const primary = inboundPrimary(cfg);
    if (handledInbounds.has(primary.id)) continue;
    handledInbounds.add(primary.id);
    const live = activeInboundMembers(cfg);
    if (live.length > 0) {
      activeIds.add(primary.id);
      const existing = activeProcesses.get(primary.id);
      if (!existing || existing.status !== 'running' || existing.port !== cfg.port || normalizeProtocol(existing.protocol) !== normalizeProtocol(cfg.protocol)) {
        await startAnyTlsServer(primary);
      }
    } else {
      await stopAnyTlsServer(primary.id);
    }
  }
  for (const id of Array.from(activeProcesses.keys())) {
    if (!activeIds.has(id) && !appData.configs.some((c) => c.id === id)) {
      await stopAnyTlsServer(id);
      activeProcesses.delete(id);
    }
  }
}

// ---------------------------------------------------------------------------
// Traffic accounting via nftables counters
// ---------------------------------------------------------------------------

interface TrafficAccountingState {
  method: 'nftables' | 'unavailable';
  lastSyncAt: string | null;
  error: string | null;
  ready: boolean;
  loggedError: string;
}

const trafficState: TrafficAccountingState = {
  method: 'unavailable',
  lastSyncAt: null,
  error: null,
  ready: false,
  loggedError: '',
};

function nftBinary(): string | null {
  if (process.env.NFT_BINARY) {
    try { fs.accessSync(process.env.NFT_BINARY, fs.constants.X_OK); return process.env.NFT_BINARY; } catch { return null; }
  }
  for (const p of ['/usr/sbin/nft', '/sbin/nft', '/usr/bin/nft']) {
    try {
      fs.accessSync(p, fs.constants.X_OK);
      return p;
    } catch {}
  }
  return commandExists('nft') ? 'nft' : null;
}

function setTrafficError(message: string): void {
  trafficState.method = 'unavailable';
  trafficState.ready = false;
  trafficState.error = message;
  if (trafficState.loggedError !== message) {
    trafficState.loggedError = message;
    console.warn(`[Traffic] Accounting unavailable: ${message}`);
  }
}

async function nftExec(args: string[]): Promise<string> {
  const nft = nftBinary();
  if (!nft) throw new Error('nft binary not found (install nftables)');
  const { stdout } = await execFileAsync(nft, args, 8000);
  return stdout;
}

// 1.2.32: nft setup/counter-key caches (30s). nftAddConfigRules ran
// ensureNftSetup (4 nft execs) + a counter list for EVERY config, and
// syncTrafficCounters calls it for every active config — deleting a
// 44-config profile meant ~14k nft execs. Caches are invalidated on
// teardown, on counter-read failure, and updated on add/remove.
let nftSetupCacheAt = 0;
let nftLoopbackRepairDone = false;
let nftCounterKeysCache: { at: number; keys: Set<string> } | null = null;
const nftHopCache = new Set<number>(); // 1.2.43: no chain list per sync
function invalidateNftCaches(): void {
  nftSetupCacheAt = 0;
  nftCounterKeysCache = null;
  nftHopCache.clear();
}

/**
 * 1.2.51: old per-config counter rules matched every packet on the
 * port, including the panel's loopback health probe, so probe bytes
 * were counted as user traffic on all configs. Swap each such rule
 * for an iifname/oifname != "lo" version; the named counter (and its
 * accumulated bytes) is preserved, only the rule is replaced.
 */
async function repairNftCounterRulesExcludeLoopback(): Promise<void> {
  for (const chain of ['input', 'output'] as const) {
    const out = await nftExec(['-a', 'list', 'chain', 'inet', 'anytls_panel', chain]).catch(() => '');
    if (!out) continue;
    for (const line of out.split('\n')) {
      const rule = parseNftCounterRuleLine(line, chain);
      if (!rule || rule.excludesLoopback) continue;
      await nftExec(['delete', 'rule', 'inet', 'anytls_panel', chain, 'handle', String(rule.handle)])
        .then(() => nftExec(nftCounterRuleArgs(chain, rule.l4, rule.port, rule.counter)))
        .catch(() => {});
    }
  }
}

async function ensureNftSetup(): Promise<boolean> {
  if (appData.settings.trafficAccounting && nftSetupCacheAt && Date.now() - nftSetupCacheAt < 600000) {
    return true;
  }
  if (!appData.settings.trafficAccounting) {
    trafficState.method = 'unavailable';
    trafficState.ready = false;
    trafficState.error = null;
    return false;
  }
  if (os.platform() !== 'linux') {
    setTrafficError('nftables accounting requires Linux');
    return false;
  }
  if (!nftBinary()) {
    setTrafficError('nft binary not found (install nftables)');
    return false;
  }
  try {
    await nftExec(['add', 'table', 'inet', 'anytls_panel']);
    await nftExec([
      'add', 'chain', 'inet', 'anytls_panel', 'input',
      '{ type filter hook input priority 0; policy accept; }',
    ]);
    await nftExec([
      'add', 'chain', 'inet', 'anytls_panel', 'output',
      '{ type filter hook output priority 0; policy accept; }',
    ]);
    // Port-hopping redirect (1.1.4): UDP range -> base Hysteria2 port.
    // Input counters then see the rewritten base port, so accounting and
    // the traffic cap keep working on the whole range unchanged.
    await nftExec([
      'add', 'chain', 'inet', 'anytls_panel', 'prerouting',
      '{ type nat hook prerouting priority -100; policy accept; }',
    ]).catch(() => {});
    trafficState.method = 'nftables';
    trafficState.ready = true;
    trafficState.error = null;
    trafficState.loggedError = '';
    nftSetupCacheAt = Date.now();
    // 1.2.51: replace pre-existing counter rules that also counted
    // the panel's own loopback health probe. Best effort and once
    // per process; the sync delta threshold protects online/usage
    // even if this repair cannot run.
    if (!nftLoopbackRepairDone) {
      nftLoopbackRepairDone = true;
      await repairNftCounterRulesExcludeLoopback().catch(() => {});
    }
    return true;
  } catch (err: any) {
    const detail = String(err.stderr || err.message || 'unknown error').trim().split('\n')[0];
    setTrafficError(`nft setup failed (root/CAP_NET_ADMIN required): ${detail}`);
    return false;
  }
}

async function nftExistingCounterKeys(): Promise<Set<string>> {
  if (nftCounterKeysCache && Date.now() - nftCounterKeysCache.at < 600000) {
    return nftCounterKeysCache.keys;
  }
  const keys = new Set<string>();
  try {
    const out = await nftExec(['-j', 'list', 'counters', 'table', 'inet', 'anytls_panel']);
    for (const key of Object.keys(parseNftCountersByKey(out))) keys.add(key);
    nftCounterKeysCache = { at: Date.now(), keys };
  } catch {}
  return keys;
}
const nftCounterPrefix = (protocol: ConfigProtocol) => (protocol === 'hysteria2' ? 'hy2' : protocol === 'vless-ws' ? 'vws' : protocol === 'vless-grpc' ? 'vgrpc' : protocol === 'shadowtls' ? 'stls' : protocol);

async function nftAddConfigRules(port: number, protocol: ConfigProtocol = 'anytls', portRangeEnd?: number): Promise<void> {
  if (LITE_RAILWAY) return;
  if (isKernelProtocol(protocol)) return; // per-peer kernel counting instead
  const hopping = protocol === 'hysteria2' && portRangeEnd && portRangeEnd > port;
  if (!appData.settings.trafficAccounting && !hopping) return;
  if (hopping && !appData.settings.trafficAccounting) {
    // Redirect must exist even when accounting is off.
    const prev = appData.settings.trafficAccounting;
    appData.settings.trafficAccounting = true;
    const okSetup = await ensureNftSetup();
    appData.settings.trafficAccounting = prev;
    if (!okSetup) return;
  } else if (!(await ensureNftSetup())) return;
  if (hopping && !nftHopCache.has(port)) {
    try {
      const chain = await nftExec(['list', 'chain', 'inet', 'anytls_panel', 'prerouting']).catch(() => '');
      if (chain.includes(`hy2hop_${port}`)) nftHopCache.add(port);
      else {
        await nftExec([
          'add', 'rule', 'inet', 'anytls_panel', 'prerouting',
          'udp', 'dport', `${port}-${portRangeEnd}`, 'redirect', 'to', `:${port}`,
          'comment', `"hy2hop_${port}"`,
        ]);
        nftHopCache.add(port);
      }
    } catch (err: any) {
      const detail = String(err.stderr || err.message || 'unknown error').trim().split('\n')[0];
      console.warn(`[Panel] nft port-hopping redirect ${port}-${portRangeEnd}/udp failed: ${detail}`);
    }
  }
  if (!appData.settings.trafficAccounting) return;
  const existing = await nftExistingCounterKeys();
  const prefix = nftCounterPrefix(protocol);
  const l4 = isUdpProtocol(protocol) ? 'udp' : 'tcp';
  try {
    if (!existing.has(`${protocol}:${port}`)) {
      await nftExec(['add', 'counter', 'inet', 'anytls_panel', `${prefix}_in_${port}`]);
      await nftExec(['add', 'counter', 'inet', 'anytls_panel', `${prefix}_out_${port}`]);
      // 1.2.51: exclude loopback so the panel's own health probe
      // never counts as user traffic.
      await nftExec(nftCounterRuleArgs('input', l4 as 'tcp' | 'udp', port, `${prefix}_in_${port}`));
      await nftExec(nftCounterRuleArgs('output', l4 as 'tcp' | 'udp', port, `${prefix}_out_${port}`));
      if (protocol === 'ss2022') {
        await nftExec(nftCounterRuleArgs('input', 'udp', port, `${prefix}_in_${port}`));
        await nftExec(nftCounterRuleArgs('output', 'udp', port, `${prefix}_out_${port}`));
      }
      existing.add(`${protocol}:${port}`);
    }
  } catch (err: any) {
    const detail = String(err.stderr || err.message || 'unknown error').trim().split('\n')[0];
    setTrafficError(`nft rule creation failed for port ${port}/${l4}: ${detail}`);
  }
}

async function nftRemoveConfigRules(port: number, protocol: ConfigProtocol = 'anytls'): Promise<void> {
  if (isKernelProtocol(protocol)) return;
  const prefix = nftCounterPrefix(protocol);
  if (os.platform() !== 'linux' || !nftBinary()) return;
  try {
    // Remove any port-hopping redirect for this base port first.
    try {
      const pre = await nftExec(['-a', 'list', 'chain', 'inet', 'anytls_panel', 'prerouting']);
      for (const line of pre.split('\n')) {
        if (line.includes(`hy2hop_${port}`)) {
          const m = /# handle (\d+)/.exec(line);
          if (m) await nftExec(['delete', 'rule', 'inet', 'anytls_panel', 'prerouting', 'handle', m[1]]);
        }
      }
    } catch {}
    for (const chain of ['input', 'output'] as const) {
      const out = await nftExec(['-a', 'list', 'chain', 'inet', 'anytls_panel', chain]);
      for (const line of out.split('\n')) {
        if (line.includes(`${prefix}_${chain === 'input' ? 'in' : 'out'}_${port}`)) {
          const m = /# handle (\d+)/.exec(line);
          if (m) {
            await nftExec(['delete', 'rule', 'inet', 'anytls_panel', chain, 'handle', m[1]]);
          }
        }
      }
    }
    await nftExec(['delete', 'counter', 'inet', 'anytls_panel', `${prefix}_in_${port}`]).catch(() => {});
    await nftExec(['delete', 'counter', 'inet', 'anytls_panel', `${prefix}_out_${port}`]).catch(() => {});
    nftCounterKeysCache?.keys.delete(`${protocol}:${port}`);
  } catch {
    // Table may not exist (accounting was never enabled); nothing to remove.
  }
}

async function nftTeardown(): Promise<void> {
  invalidateNftCaches();
  if (os.platform() !== 'linux' || !nftBinary()) return;
  try {
    await nftExec(['delete', 'table', 'inet', 'anytls_panel']);
  } catch {}
  trafficState.ready = false;
  trafficState.method = 'unavailable';
}

async function syncTrafficCounters(): Promise<void> {
  if (LITE_RAILWAY) { await expireOverdueConfigs().catch(() => {}); return; }
  // AmneziaWG counts exactly per peer from the kernel,
  // independent of the nftables accounting toggle/availability;
  // cap/expiry then applies per user even when nft is switched off.
  const wgCounted =
    (await syncKernelTraffic('amneziawg').catch(() => false));
  if (!appData.settings.trafficAccounting) {
    if (wgCounted) await expireOverdueConfigs();
    return;
  }
  if (!(await ensureNftSetup())) {
    if (wgCounted) await expireOverdueConfigs();
    return;
  }

  // 1.2.43: rules are created at start; per sync only repair missing
  // counters (one cached key list) instead of 180 nftAdd calls.
  {
    const known = await nftExistingCounterKeys();
    for (const cfg of appData.configs) {
      if (cfg.status !== 'active' || isKernelProtocol(cfg.protocol)) continue;
      const p = normalizeProtocol(cfg.protocol);
      if (!known.has(`${p}:${cfg.port}`)) {
        await nftAddConfigRules(cfg.port, p, cfg.portRangeEnd);
      }
    }
  }

  let counters: Record<string, number>;
  try {
    const out = await nftExec(['-j', 'list', 'counters', 'table', 'inet', 'anytls_panel']);
    counters = parseNftCountersByKey(out);
  } catch {
    try {
      const out = await nftExec(['list', 'counters', 'table', 'inet', 'anytls_panel']);
      counters = parseNftCountersByKey(out);
    } catch (err: any) {
      const detail = String(err.stderr || err.message || 'unknown error').trim().split('\n')[0];
      invalidateNftCaches();
      setTrafficError(`nft counter read failed: ${detail}`);
      return;
    }
  }

  let changed = false;
  const nowIso = new Date().toISOString();
  const countedInbounds = new Set<string>();
  for (const cfg of appData.configs) {
    if (isKernelProtocol(cfg.protocol)) continue;
    const primary = inboundPrimary(cfg);
    if (countedInbounds.has(primary.id)) continue;
    countedInbounds.add(primary.id);
    const current = counters[`${normalizeProtocol(primary.protocol)}:${primary.port}`];
    if (current === undefined) continue;
    const delta = counterDelta(current, primary.lastCounterBytes);
    // 1.2.51: probe/scan-sized deltas advance the baseline below
    // but are not user traffic: no usage, no history (traffic1h),
    // no online/first-use mark.
    if (isRealTrafficDelta(delta)) {
      if (sharedInbound(primary)) {
        // Honest shared counting (1.2.4): nftables sees the shared
        // port only. The delta lands on the inbound total; per-user
        // attribution is NOT fabricated. First-use/online signals are
        // shared too and the UI/subscription say so.
        primary.inboundTrafficUsedBytes = (primary.inboundTrafficUsedBytes || 0) + delta;
        for (const m of activeInboundMembers(primary)) markTrafficUse(m, delta, new Date(nowIso));
        primary.trafficHistory = [...(primary.trafficHistory || []), { t: nowIso, usedBytes: primary.inboundTrafficUsedBytes }].slice(-72);
      } else {
        primary.trafficUsedBytes += delta;
        markTrafficUse(primary, delta, new Date(nowIso));
        primary.trafficHistory = [...(primary.trafficHistory || []), { t: nowIso, usedBytes: primary.trafficUsedBytes }].slice(-72);
      }
      changed = true;
    }
    if (primary.lastCounterBytes !== current) {
      primary.lastCounterBytes = current;
      changed = true;
    }
  }
  trafficState.lastSyncAt = nowIso;
  trafficState.method = 'nftables';
  trafficState.error = null;
  if (changed) saveDataSoon();
  await expireOverdueConfigs();
}

async function expireOverdueConfigs(): Promise<void> {
  let changed = false;
  const rebuildInbounds = new Set<string>();
  for (const cfg of appData.configs) {
    if (applyAutoRenewIfDue(cfg)) {
      changed = true;
      addAudit(appData, 'config.auto-renew', `${cfg.remark} port ${cfg.port} +${cfg.autoRenewDays}d until ${cfg.expireAt}`);
      rebuildInbounds.add(inboundPrimary(cfg).id);
    }
    if (applyTrafficResetIfDue(cfg)) {
      changed = true;
      addAudit(appData, 'config.traffic-auto-reset', `${cfg.remark} port ${cfg.port} period=${cfg.trafficResetDays}d`);
      if (cfg.status === 'active') rebuildInbounds.add(inboundPrimary(cfg).id);
    }
  }
  for (const cfg of appData.configs) {
    if (cfg.status === 'active' && isExpired(cfg)) {
      console.log(`[Watchdog] Config "${cfg.remark}" expired. Removing its credential.`);
      cfg.status = 'expired';
      changed = true;
      if (normalizeProtocol(cfg.protocol) === 'ssh') await ensureSshAccount(cfg, false).catch(() => {});
      rebuildInbounds.add(inboundPrimary(cfg).id);
    }
  }
  // Shared inbound: rebuild without expired members; only when nobody
  // live remains does the process/counter actually go away.
  beginCoreBatch();
  try {
    for (const primaryId of rebuildInbounds) {
      const primary = appData.configs.find((c) => c.id === primaryId);
      if (!primary) continue;
      if (activeInboundMembers(primary).length > 0) {
        await nftAddConfigRules(primary.port, normalizeProtocol(primary.protocol), primary.portRangeEnd);
        await startAnyTlsServer(primary, 'member expiry/reset');
      } else {
        await stopAnyTlsServer(primary.id);
        await nftRemoveConfigRules(primary.port, normalizeProtocol(primary.protocol));
      }
    }
  } finally {
    await endCoreBatch();
  }
  if (changed) saveData(appData);
}


/**
 * Rotating SNI apply (1.2.38): move a template inbound to the next
 * ticked SNI (or a chosen ticked one), propagate dest/SNI to every
 * member and restart affected primaries once. Ports, credentials,
 * subscription tokens and counters are deliberately untouched, so
 * the subscription simply carries the new dest after refresh.
 */
async function rotateInboundSni(
  tpl: StoredInbound,
  opts: { to?: string; reason: string },
): Promise<string | null> {
  const list = normalizeSniRotationList(tpl.sniList);
  const wanted = opts.to?.trim().toLowerCase();
  const next = wanted && list.includes(wanted) ? wanted : nextRotatedSni(list, tpl.sni);
  if (!next || next === tpl.sni) return null;
  const members = inboundTemplateMembers(appData.configs, tpl.id);
  tpl.sni = next;
  tpl.sniList = list;
  tpl.sniRotatedAt = new Date().toISOString();
  tpl.updatedAt = tpl.sniRotatedAt;
  for (const m of members) {
    m.sni = next;
    m.sniList = list;
  }
  saveData(appData);
  const primaries = new Map<string, StoredConfig>();
  for (const m of members) primaries.set(inboundPrimary(m).id, inboundPrimary(m));
  beginCoreBatch();
  try {
    for (const primary of primaries.values()) {
      if (tpl.enabled && activeInboundMembers(primary).length > 0) {
        await nftAddConfigRules(primary.port, normalizeProtocol(primary.protocol), primary.portRangeEnd);
        await startAnyTlsServer(primary, `sni rotation (${opts.reason})`);
      }
    }
  } finally {
    await endCoreBatch();
  }
  addAudit(appData, 'inbound.sni-rotate', `${tpl.name} -> ${next} (${opts.reason}) clients=${members.length}`);
  saveData(appData);
  return next;
}

function startWatchdog(): void {
  setInterval(async () => {
    try {
      // Auto-apply rotating SNI (1.2.38): ticked list only, per inbound.
      for (const tpl of appData.inbounds || []) {
        if (sniRotationDue(tpl, Date.now())) {
          await rotateInboundSni(tpl, { reason: 'auto' }).catch((err: any) =>
            console.error(`[SNI rotation] ${tpl.name}: ${err?.message || err}`));
        }
      }
      await expireOverdueConfigs();
      const now = Date.now();
      const handledInbounds = new Set<string>();
      for (const cfg of appData.configs) {
        const primary = inboundPrimary(cfg);
        if (handledInbounds.has(primary.id)) continue;
        handledInbounds.add(primary.id);
        if (activeInboundMembers(cfg).length === 0) continue;
        const proc = activeProcesses.get(primary.id);
        if (proc && proc.status === 'running') {
          const kind = kernelKindOf(primary.protocol);
          if (kind && !(await kernelInterfaceExists(kind))) {
            console.log(`[Watchdog] ${KERNEL_SPECS[kind].label} interface ${KERNEL_SPECS[kind].iface} is down. Resyncing peers...`);
            await startAnyTlsServer(cfg, 'interface down');
          }
          continue;
        }
        // Keep-alive only for configs that were running or freshly
        // created/enabled, and never retry a failed start more than
        // once per backoff window (missing binary / occupied port).
        if (proc && !proc.keepAlive) continue;
        if (proc && proc.status === 'failed' && now - proc.lastAttemptAt < FAILED_RETRY_BACKOFF_MS) continue;
        if (proc && proc.status === 'stopped' && !proc.keepAlive) continue;
        console.log(`[Watchdog] Active config "${cfg.remark}" (Port: ${cfg.port}) not running. Restarting...`);
        await startAnyTlsServer(cfg);
      }
    } catch (err: any) {
      console.error(`[Watchdog] Error during supervisor cycle: ${err.message}`);
    }
  }, 45000);

  setInterval(() => {
    syncTrafficCounters().catch((err: any) =>
      console.error(`[Traffic] Sync failed: ${err.message}`),
    );
  }, 60000);

  // 1.2.60 lite core guardian (30s): the single Xray process carries
  // Reality + WS; if it died or its ports stopped listening and no
  // restart is already pending, reconcile it back. The 45s watchdog
  // above remains the general supervisor for every mode.
  if (LITE_RAILWAY) {
    setInterval(async () => {
      try {
        const group = coreGroups.get('xray:all:0');
        if (!group || group.restartTimer || panelShuttingDown) return;
        const hasActive = appData.configs.some(
          (c) => isLiteAllowedProtocol(c.protocol) && activeInboundMembers(c).length > 0,
        );
        if (!hasActive) return;
        const alive = Boolean(group.child && group.child.exitCode === null);
        const listening = alive && await isPortOccupied(LITE_PORT);
        if (!alive || !listening) {
          console.log('[Watchdog] Railway lite Xray core not listening; reconciling...');
          await reconcileCoreProfile('xray', 'all').catch(() => {});
        }
      } catch (err: any) {
        console.error(`[Watchdog] lite guardian error: ${err.message}`);
      }
    }, 30000);
  }
}

process.on('SIGTERM', async () => {
  panelShuttingDown = true;
  flushSaveSoon();
  locationSidecars.stopAll();
  for (const id of Array.from(activeProcesses.keys())) await stopAnyTlsServer(id);
  process.exit(0);
});
process.on('SIGINT', async () => {
  panelShuttingDown = true;
  flushSaveSoon();
  locationSidecars.stopAll();
  for (const id of Array.from(activeProcesses.keys())) await stopAnyTlsServer(id);
  process.exit(0);
});

// ---------------------------------------------------------------------------
// Sessions + rate limiting
// ---------------------------------------------------------------------------

interface Session {
  username: string;
  expiresAt: number;
}
const sessions = new Map<string, Session>();
/** Pending TOTP activation secrets, keyed by session token (1.2.14).
 *  Memory-only: an unconfirmed secret is never written to disk and
 *  dies with the session / after 10 minutes. */
const pendingTotp = new Map<string, { secret: string; expiresAt: number }>();
const subHits = new Map<string, number[]>();

function clientIp(req: Request): string {
  return req.ip || req.socket.remoteAddress || 'unknown';
}

function getSession(req: Request): { token: string; session: Session } | null {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) return null;
  const token = header.slice('Bearer '.length).trim();
  const session = sessions.get(token);
  if (!session) return null;
  if (session.expiresAt <= Date.now()) {
    sessions.delete(token);
    return null;
  }
  return { token, session };
}

function requireAuth(req: Request, res: Response, next: NextFunction): void {
  if (!getSession(req)) {
    res.status(401).json({ error: 'Please sign in first' });
    return;
  }
  next();
}

function invalidateOtherSessions(keepToken: string): void {
  for (const token of Array.from(sessions.keys())) {
    if (token !== keepToken) sessions.delete(token);
  }
}

/** Verifies the admin password, upgrading legacy hashes to scrypt on success. */
function verifyAdminPassword(password: string): boolean {
  const result = verifyPassword(password, appData.admin);
  if (result.ok && result.needsUpgrade) {
    const hashed = hashPasswordScrypt(password);
    appData.admin.passwordHash = hashed.passwordHash;
    appData.admin.salt = hashed.salt;
    appData.admin.passwordAlgo = 'scrypt';
    delete appData.admin.password;
    saveData(appData);
    console.log('[Panel] Admin password hash upgraded to scrypt.');
  }
  return result.ok;
}

function setAdminPassword(newPassword: string): void {
  const hashed = hashPasswordScrypt(newPassword);
  appData.admin.passwordHash = hashed.passwordHash;
  appData.admin.salt = hashed.salt;
  appData.admin.passwordAlgo = 'scrypt';
  appData.admin.mustChangePassword = false;
  delete appData.admin.password;
}

function validateNewAdminPassword(password: unknown): string | null {
  if (typeof password !== 'string') return 'New password is required';
  if (password.length < 10) return 'New password must be at least 10 characters';
  if (password.length > 256) return 'New password must be at most 256 characters';
  return null;
}

// ---------------------------------------------------------------------------
// Config helpers
// ---------------------------------------------------------------------------

function portConflict(
  port: number,
  excludeId?: string,
  protocol: ConfigProtocol = 'anytls',
  portRangeEnd?: number,
  sharedInboundId?: string,
): string | null {
  const end = protocol === 'hysteria2' && portRangeEnd && portRangeEnd > port ? portRangeEnd : port;
  const l4 = isUdpProtocol(protocol) ? 'udp' : 'tcp';
  // SS2022 listens on TCP+UDP, so it clashes with both families.
  const usesUdp = (p: ConfigProtocol) => isUdpProtocol(p) || p === 'ss2022';
  const usesTcp = (p: ConfigProtocol) => !isUdpProtocol(p);
  if (port >= 19000 && end <= 19999 || (port <= 19999 && end >= 19000)) {
    return `Port ${port}/${l4} is reserved for Tor/Psiphon location sidecars (19000-19999); choose a different port.`;
  }
  if (port === appData.panelPort) {
    return `Port ${port} is the panel port; choose a different port for the tunnel config.`;
  }
  // Domain HTTPS owns 80/443 (and its panel HTTPS port). Caddy also serves
  // HTTP/3 on UDP 443, so Hysteria2 cannot take 443 while SSL is active.
  const sslActive = appData.ssl?.status === 'active' || appData.ssl?.status === 'pending';
  if (sslActive) {
    const reserved = [...new Set([443, ...sslReservedPorts(appData.ssl?.httpsPort)])];
    if (reserved.some((r) => r >= port && r <= end)) {
      return `Port ${port}/${l4} is reserved by the domain-HTTPS reverse proxy (Caddy/nginx) for the subscription page. Choose a free port such as 8443.`;
    }
  }
  {
    const innerClash = appData.configs.find(
      (c) => c.id !== excludeId && normalizeProtocol(c.protocol) === 'shadowtls' &&
        (!c.inboundId || c.inboundId === c.id) &&
        typeof c.shadowtlsInnerPort === 'number' &&
        c.shadowtlsInnerPort >= port && c.shadowtlsInnerPort <= end,
    );
    if (innerClash) {
      return `Port ${innerClash.shadowtlsInnerPort}/tcp is the loopback inner port of ShadowTLS config "${innerClash.remark}"; choose a different port.`;
    }
  }
  const other = appData.configs.find((c) => {
    if (c.id === excludeId) return false;
    // 1.2.33: a port number belongs to one config panel-wide,
    // regardless of TCP/UDP (hop ranges included).
    const overlap = true;
    if (!overlap) return false;
    // Members of the same shared inbound share protocol+port by design.
    if (sharedInboundId && (c.inboundId === sharedInboundId || c.id === sharedInboundId) && normalizeProtocol(c.protocol) === protocol && c.port === port) return false;
    if (excludeId) {
      const self = appData.configs.find((x) => x.id === excludeId);
      if (self?.inboundId && c.inboundId === self.inboundId && normalizeProtocol(c.protocol) === protocol && c.port === port) return false;
    }
    const cEnd = normalizeProtocol(c.protocol) === 'hysteria2' && c.portRangeEnd ? c.portRangeEnd : c.port;
    return port <= cEnd && c.port <= end;
  });
  if (other) {
    return end > port
      ? `UDP port range ${port}-${end} overlaps config "${other.remark}" (${other.port}${other.portRangeEnd ? `-${other.portRangeEnd}` : ''}). Choose a free range.`
      : `Port ${port}/${l4} is already used by config "${other.remark}".`;
  }
  return null;
}

function createStoredConfig(
  value: ReturnType<typeof validateConfigInput>,
  groupId?: string,
): StoredConfig {
  const v = value.value;
  const now = new Date();
  const newId = 'cfg-' + crypto.randomBytes(6).toString('hex');
  return {
    id: newId,
    sshUsername: v.protocol === 'ssh' ? 'tip-' + newId.replace(/^cfg-/, '').slice(0, 12) : undefined,
    remark: v.remark,
    protocol: v.protocol,
    port: v.port,
    password: v.password || (isUuidProtocol(v.protocol) ? crypto.randomUUID() : v.protocol === 'ss2022' ? generateSs2022Key() : v.protocol === 'mtproto' ? generateMtprotoSecret() : crypto.randomBytes(16).toString('base64url')),
    sni: v.sni,
    sniList: v.sniList,
    trafficLimitGB: v.trafficLimitGB,
    trafficUsedBytes: 0,
    expireDays: v.expireDays,
    expireAt: v.expireDays > 0 && !v.expireOnFirstUse ? new Date(now.getTime() + v.expireDays * 86400000).toISOString() : null,
    userGroup: v.userGroup || undefined,
    expireOnFirstUse: v.expireOnFirstUse || undefined,
    firstUsedAt: null,
    trafficResetDays: v.trafficResetDays || undefined,
    deviceLimit: v.deviceLimit || undefined,
    lastTrafficResetAt: null,
    lastTrafficAt: null,
    createdAt: now.toISOString(),
    status: 'active',
    insecure: v.insecure,
    notes: v.notes,
    tags: v.tags,
    subToken: crypto.randomBytes(24).toString('base64url'),
    groupId,
    obfsPassword:
      v.protocol === 'hysteria2' && v.obfsEnabled
        ? v.obfsPassword || crypto.randomBytes(18).toString('base64url')
        : undefined,
    portRangeEnd: v.protocol === 'hysteria2' && v.portHopping ? v.portRangeEnd : undefined,
    hopIntervalSec: v.protocol === 'hysteria2' ? v.hopIntervalSec : undefined,
    tlsSource: isTlsSourceProtocol(v.protocol) ? v.tlsSource : undefined,
    ...(v.protocol === 'vless' && v.transport === 'tcp' ? (() => { const kp = generateRealityKeyPair(); return { realityPrivateKey: kp.privateKey, realityPublicKey: kp.publicKey, realityShortId: generateRealityShortId() }; })() : {}),
    tuicUuid: v.protocol === 'tuic' ? v.tuicUuid || crypto.randomUUID() : undefined,
    tuicCongestion: v.protocol === 'tuic' ? v.tuicCongestion : undefined,
    shadowtlsInnerKey: v.protocol === 'shadowtls' ? generateSs2022Key() : undefined,
    shadowtlsInnerPort: v.protocol === 'shadowtls' ? allocateShadowTlsInnerPort([...appData.configs, { id: newId, protocol: v.protocol, port: v.port }], 30000 + (v.port % 20000), newId) : undefined,
    ...(v.protocol === 'amneziawg'
      ? (() => {
          const kp = generateWireGuardKeyPair();
          return {
            awgPrivateKey: kp.privateKey, awgPublicKey: kp.publicKey,
            awgPresharedKey: generateWireGuardPresharedKey(),
            awgAddress: v.awgAddress, awgLastRxBytes: 0, awgLastTxBytes: 0,
            inboundId: AWG_INBOUND_ID,
          };
        })()
      : {}),
    wsPath: v.protocol === 'vless-ws' ? '/tip-' + crypto.randomBytes(6).toString('hex') : undefined,
    grpcServiceName: v.protocol === 'vless-grpc' ? 'tip-' + crypto.randomBytes(6).toString('hex') : undefined,
    transport: v.transport !== 'tcp' ? v.transport : undefined,
    transportPath: v.transport === 'httpupgrade' || v.transport === 'xhttp'
      ? v.transportPath || '/tip-' + crypto.randomBytes(6).toString('hex') : v.transportPath,
    transportHost: v.transportHost,
    mkcpHeaderType: v.mkcpHeaderType,
    mkcpSeed: v.transport === 'mkcp' ? v.mkcpSeed || crypto.randomBytes(12).toString('base64url') : v.mkcpSeed,
    xhttpMode: v.xhttpMode,
    fallbacks: v.fallbacks.length ? v.fallbacks : undefined,
    dokodemoAddress: v.dokodemoAddress,
    dokodemoPort: v.dokodemoPort,
    dokodemoNetwork: v.dokodemoNetwork,
    autoRenewDays: v.autoRenewDays || undefined,
    autoRenewResetTraffic: v.autoRenewDays ? v.autoRenewResetTraffic : undefined,
    hwidLimit: v.hwidLimit || undefined,
    inboundUsername: v.protocol === 'http' || v.protocol === 'socks' || v.protocol === 'mtproto'
      ? 'u-' + newId.replace(/^cfg-/, '').replace(/[^A-Za-z0-9]/g, '').slice(0, 12) : undefined,
    extraHosts: v.extraHosts.length ? v.extraHosts : undefined,
    outboundId: v.outboundId,
    externalSubs: v.externalSubs.length
      ? v.externalSubs.map((s) => ({
          id: s.id || 'ext-' + crypto.randomBytes(6).toString('hex'),
          name: s.name,
          url: s.url,
          enabled: s.enabled,
          lastFetchedAt: null,
          lastError: null,
        }))
      : undefined,
    lastCounterBytes: null,
    trafficHistory: [],
  };
}

interface RenewOptions {
  addDays: number;
  addTrafficGB: number;
  resetTraffic: boolean;
}

function parseRenewOptions(body: any): { ok: boolean; value: RenewOptions; error?: string } {
  const addDays = body?.addDays === undefined ? 30 : body.addDays;
  const addTrafficGB = body?.addTrafficGB === undefined ? 0 : body.addTrafficGB;
  const resetTraffic = body?.resetTraffic === undefined ? false : body.resetTraffic;
  if (typeof addDays !== 'number' || !Number.isInteger(addDays) || addDays < 0 || addDays > 3650) {
    return { ok: false, value: { addDays: 0, addTrafficGB: 0, resetTraffic: false }, error: 'addDays must be an integer between 0 and 3650' };
  }
  if (typeof addTrafficGB !== 'number' || !Number.isFinite(addTrafficGB) || addTrafficGB < 0 || addTrafficGB > 100000) {
    return { ok: false, value: { addDays: 0, addTrafficGB: 0, resetTraffic: false }, error: 'addTrafficGB must be a number between 0 and 100000' };
  }
  if (typeof resetTraffic !== 'boolean') {
    return { ok: false, value: { addDays: 0, addTrafficGB: 0, resetTraffic: false }, error: 'resetTraffic must be a boolean' };
  }
  return { ok: true, value: { addDays, addTrafficGB, resetTraffic } };
}

function applyRenew(cfg: StoredConfig, opts: RenewOptions): void {
  if (opts.addDays > 0) {
    const base =
      cfg.expireAt && new Date(cfg.expireAt).getTime() > Date.now()
        ? new Date(cfg.expireAt).getTime()
        : Date.now();
    cfg.expireAt = new Date(base + opts.addDays * 86400000).toISOString();
    cfg.expireDays += opts.addDays;
  }
  // Adding traffic only makes sense with a finite limit; 0 means unlimited.
  if (opts.addTrafficGB > 0 && cfg.trafficLimitGB > 0) {
    cfg.trafficLimitGB += opts.addTrafficGB;
  }
  if (opts.resetTraffic) {
    cfg.trafficUsedBytes = 0;
    cfg.trafficHistory = [
      ...(cfg.trafficHistory || []),
      { t: new Date().toISOString(), usedBytes: 0 },
    ].slice(-72);
  }
  if (!isExpired(cfg)) cfg.status = 'active';
}

async function activateConfig(cfg: StoredConfig): Promise<void> {
  cfg.status = 'active';
  const primary = inboundPrimary(cfg);
  const proc = activeProcesses.get(primary.id);
  if (proc) proc.keepAlive = true;
  await nftAddConfigRules(primary.port, normalizeProtocol(primary.protocol), primary.portRangeEnd);
  await startAnyTlsServer(primary);
}

// 1.2.32: bulk profile delete/disable passes these so the whole
// profile pays ONE traffic sync and ONE core reconcile per family,
// and nft/ufw rule removal runs as a parallel cleanup batch instead
// of serially inside every member delete.
interface ConfigTeardownOpts {
  skipTrafficSync?: boolean;
  cleanup?: Array<() => Promise<void>>;
}
function deferOrRun(opts: ConfigTeardownOpts | undefined, fn: () => Promise<void>): Promise<void> {
  if (opts?.cleanup) {
    opts.cleanup.push(fn);
    return Promise.resolve();
  }
  return fn();
}
async function runCleanupBatch(cleanup: Array<() => Promise<void>>): Promise<void> {
  const queue = [...cleanup];
  const workers = Array.from({ length: Math.min(8, queue.length) }, async () => {
    for (let fn = queue.shift(); fn; fn = queue.shift()) {
      await fn().catch(() => {});
    }
  });
  await Promise.all(workers);
}

async function deactivateConfig(cfg: StoredConfig, status: 'disabled' | 'expired', opts?: ConfigTeardownOpts): Promise<void> {
  cfg.status = status;
  if (normalizeProtocol(cfg.protocol) === 'ssh') await ensureSshAccount(cfg, false).catch(() => {});
  const primary = inboundPrimary(cfg);
  if (!opts?.skipTrafficSync) await syncTrafficCounters().catch(() => {});
  if (activeInboundMembers(cfg).length > 0) {
    // Shared inbound keeps running for the others, minus this user.
    await startAnyTlsServer(primary, 'member disabled');
  } else {
    const proc = activeProcesses.get(primary.id);
    if (proc) proc.keepAlive = false;
    await stopAnyTlsServer(primary.id);
    await deferOrRun(opts, () => nftRemoveConfigRules(primary.port, normalizeProtocol(primary.protocol)));
  }
}

async function deleteConfig(cfg: StoredConfig, opts?: ConfigTeardownOpts): Promise<void> {
  if (normalizeProtocol(cfg.protocol) === 'ssh') await ensureSshAccount(cfg, false).catch(() => {});
  if (!opts?.skipTrafficSync) await syncTrafficCounters().catch(() => {});
  const members = inboundMembers(cfg);
  const primary = inboundPrimary(cfg);
  const remaining = members.filter((m) => m.id !== cfg.id);
  appData.configs = appData.configs.filter((c) => c.id !== cfg.id);
  if (remaining.length === 0) {
    await stopAnyTlsServer(primary.id);
    activeProcesses.delete(primary.id);
    await deferOrRun(opts, () => nftRemoveConfigRules(cfg.port, normalizeProtocol(cfg.protocol)));
    await deferOrRun(opts, () => ufwDelete(cfg.port, normalizeProtocol(cfg.protocol)));
    return;
  }
  if (primary.id === cfg.id) {
    // Promote the next member: server settings + shared total move
    // over, the process slot is re-keyed, nobody else is cut off.
    // Kernel protocols: syncconf removes only the deleted peer; the
    // interface (and every other session/counter) stays up.
    const next = remaining[0];
    copyInboundServerSettings(cfg, next);
    const kind = kernelKindOf(cfg.protocol);
    if (!kind) {
      await stopAnyTlsServer(cfg.id);
    }
    activeProcesses.delete(cfg.id);
    if (!opts) saveData(appData);
    if (activeInboundMembers(next).length > 0) {
      await startAnyTlsServer(next, 'primary promoted');
    } else if (kind) {
      // Nobody live remains: the interface must not keep stale peers.
      await teardownKernelInterface(kind);
    }
  } else if (activeInboundMembers(remaining[0]).length > 0) {
    await startAnyTlsServer(primary, 'member deleted');
  } else {
    await stopAnyTlsServer(primary.id);
    await deferOrRun(opts, () => nftRemoveConfigRules(primary.port, normalizeProtocol(primary.protocol)));
  }
}

// ---------------------------------------------------------------------------
// Server status sampling (real deltas, no fabricated numbers)
// ---------------------------------------------------------------------------

let lastCpuSample: { idle: number; total: number } | null = null;
let lastNetSample: { rx: number; tx: number; at: number } | null = null;

function sampleCpuUsage(): { cpuUsage: number | null; cpuReady: boolean } {
  let idle = 0;
  let total = 0;
  for (const cpu of os.cpus()) {
    const t = cpu.times;
    idle += t.idle;
    total += t.user + t.nice + t.sys + t.idle + t.irq;
  }
  const previous = lastCpuSample;
  lastCpuSample = { idle, total };
  if (!previous || total <= previous.total) return { cpuUsage: null, cpuReady: false };
  const idleDelta = idle - previous.idle;
  const totalDelta = total - previous.total;
  const usage = Math.max(0, Math.min(100, (1 - idleDelta / totalDelta) * 100));
  return { cpuUsage: Math.round(usage * 10) / 10, cpuReady: true };
}

function sampleNetRates(): { netRxBps: number | null; netTxBps: number | null } {
  let content: string;
  try {
    content = fs.readFileSync('/proc/net/dev', 'utf-8');
  } catch {
    return { netRxBps: null, netTxBps: null };
  }
  let rx = 0;
  let tx = 0;
  for (const line of content.split('\n')) {
    const colon = line.indexOf(':');
    if (colon === -1) continue;
    const iface = line.slice(0, colon).trim();
    if (!iface || iface === 'lo') continue;
    const fields = line.slice(colon + 1).trim().split(/\s+/).map(Number);
    if (fields.length >= 16 && Number.isFinite(fields[0]) && Number.isFinite(fields[8])) {
      rx += fields[0];
      tx += fields[8];
    }
  }
  const now = Date.now();
  const previous = lastNetSample;
  lastNetSample = { rx, tx, at: now };
  if (!previous || now <= previous.at) return { netRxBps: null, netTxBps: null };
  const seconds = (now - previous.at) / 1000;
  return {
    netRxBps: Math.max(0, Math.round((rx - previous.rx) / seconds)),
    netTxBps: Math.max(0, Math.round((tx - previous.tx) / seconds)),
  };
}

let cachedAnytlsVersion: string | null = null;
let anytlsVersionPromise: Promise<string> | null = null;

function getAnytlsVersion(): Promise<string> {
  // A running process already told us its version (anytls/0.0.13 in its
  // log); that beats probing the binary, whose -h output starts with the
  // default listen address 0.0.0.0 and used to parse as bogus "v0.0.0".
  if (observedCoreVersion) return Promise.resolve(observedCoreVersion);
  if (cachedAnytlsVersion && cachedAnytlsVersion !== 'unknown') {
    return Promise.resolve(cachedAnytlsVersion);
  }
  if (anytlsVersionPromise) return anytlsVersionPromise;
  anytlsVersionPromise = (async () => {
    try {
      const binaryPath = getAnyTlsBinaryPath();
      if (!binaryPath) return observedCoreVersion || 'unknown';
      // anytls-go has no -version flag; install.sh records the pinned
      // version next to the binary (1.2.20) so diagnostics stop
      // reporting "unknown" whenever the process is not running.
      try {
        const marker = fs.readFileSync(`${binaryPath}.version`, 'utf8').trim();
        if (/^v?\d+\.\d+\.\d+$/.test(marker)) {
          cachedAnytlsVersion = marker.startsWith('v') ? marker : `v${marker}`;
          return cachedAnytlsVersion;
        }
      } catch { /* pre-1.2.20 install */ }
      for (const flag of ['-version', '--version', '-h', '--help']) {
        try {
          const { stdout, stderr } = await execFileAsync(binaryPath, [flag], 3000);
          const v = parseCoreVersion(`${stdout}\n${stderr}`);
          if (v) {
            cachedAnytlsVersion = v;
            return v;
          }
        } catch (err: any) {
          const v = parseCoreVersion(`${err.stdout || ''}\n${err.stderr || ''}`);
          if (v) {
            cachedAnytlsVersion = v;
            return v;
          }
        }
      }
      // Fall back to any version already seen in the live log buffer.
      for (let i = liveLogs.length - 1; i >= 0; i--) {
        const v = parseCoreVersion(liveLogs[i].message);
        if (v) {
          cachedAnytlsVersion = v;
          return v;
        }
      }
      return observedCoreVersion || 'unknown';
    } finally {
      // Never cache 'unknown' forever: a process may start later and
      // announce its real version in the log.
      anytlsVersionPromise = null;
    }
  })();
  return anytlsVersionPromise;
}

let cachedHysteriaVersion: string | null = null;
async function getHysteriaVersion(): Promise<string> {
  if (cachedHysteriaVersion) return cachedHysteriaVersion;
  const binaryPath = getHysteriaBinaryPath();
  if (!binaryPath) return 'unknown';
  try {
    const { stdout, stderr } = await execFileAsync(binaryPath, ['version'], 3000);
    const m = /v\d+\.\d+\.\d+/.exec(`${stdout}\n${stderr}`);
    if (m) {
      cachedHysteriaVersion = m[0];
      return m[0];
    }
  } catch (err: any) {
    const m = /v\d+\.\d+\.\d+/.exec(`${err.stdout || ''}\n${err.stderr || ''}`);
    if (m) {
      cachedHysteriaVersion = m[0];
      return m[0];
    }
  }
  return 'unknown';
}

let cachedSingboxVersion: string | null = null;
async function getSingboxVersion(): Promise<string> {
  if (cachedSingboxVersion) return cachedSingboxVersion;
  const binaryPath = getSingBoxBinaryPath();
  if (!binaryPath) return 'unknown';
  try {
    const { stdout, stderr } = await execFileAsync(binaryPath, ['version'], 3000);
    const m = /sing-box version\s+(\d+\.\d+\.\d+)/.exec(`${stdout}\n${stderr}`) || /v(\d+\.\d+\.\d+)/.exec(`${stdout}\n${stderr}`);
    if (m) { cachedSingboxVersion = 'v' + m[1]; return cachedSingboxVersion; }
  } catch {}
  return 'unknown';
}

let cachedXrayVersion: string | null = null;
async function getXrayVersion(): Promise<string> {
  if (cachedXrayVersion) return cachedXrayVersion;
  const binaryPath = getXrayBinaryPath();
  if (!binaryPath) return 'unknown';
  try {
    const { stdout, stderr } = await execFileAsync(binaryPath, ['version'], 3000);
    const m = /Xray\s+(\d+\.\d+\.\d+)/.exec(`${stdout}\n${stderr}`);
    if (m) { cachedXrayVersion = 'v' + m[1]; return cachedXrayVersion; }
  } catch {}
  return 'unknown';
}

// ---------------------------------------------------------------------------
// External subscription fetch (1.2.4, SSRF-hardened)
// ---------------------------------------------------------------------------
//
// The panel fetches an admin-supplied URL, so it must never be usable
// to reach internal services: scheme/host validated in core, DNS is
// resolved first and EVERY address must be public, the TCP connection
// is pinned to a validated address (no DNS-rebinding window; TLS SNI
// and Host keep the real hostname), redirects are re-validated the
// same way (max 3), and size/time are capped.

const EXTERNAL_SUB_MAX_BYTES = 2 * 1024 * 1024;
const EXTERNAL_SUB_TIMEOUT_MS = 8000;
const EXTERNAL_SUB_TTL_MS = 6 * 60 * 60 * 1000;

async function resolvePublicAddresses(hostname: string): Promise<Array<{ address: string; family: number }>> {
  const host = hostname.replace(/^\[|\]$/g, '');
  if (isValidHost(host) && (host.includes(':') || /^\d+\.\d+\.\d+\.\d+$/.test(host))) {
    if (isPrivateOrReservedIp(host)) throw new Error('external subscription host resolves to a private/reserved address (blocked)');
    return [{ address: host, family: host.includes(':') ? 6 : 4 }];
  }
  const addresses = await dns.promises.lookup(host, { all: true, verbatim: true });
  if (!addresses.length) throw new Error('external subscription host has no DNS address');
  if (addresses.some((a) => isPrivateOrReservedIp(a.address))) {
    throw new Error('external subscription host resolves to a private/reserved address (blocked)');
  }
  return addresses;
}

function fetchExternalOnce(url: URL, pinned: { address: string; family: number }): Promise<{ status: number; headers: http.IncomingHttpHeaders; body: string }> {
  return new Promise((resolve, reject) => {
    const isHttps = url.protocol === 'https:';
    const lib = isHttps ? https : http;
    const req = lib.request(
      {
        protocol: url.protocol,
        hostname: url.hostname,
        port: url.port ? Number(url.port) : isHttps ? 443 : 80,
        path: `${url.pathname}${url.search}`,
        method: 'GET',
        headers: {
          Accept: 'text/plain, application/json, text/yaml, */*',
          'User-Agent': `TipsTopNetwork-TipUI/${PANEL_VERSION}`,
          'Cache-Control': 'no-cache',
        },
        // Pin to the validated address; hostname stays for Host/SNI.
        lookup: (_hostname: string, _opts: unknown, cb: (err: Error | null, address: string, family: number) => void) =>
          cb(null, pinned.address, pinned.family),
        servername: isHttps && !/^\d+\.\d+\.\d+\.\d+$/.test(url.hostname) ? url.hostname : undefined,
        timeout: EXTERNAL_SUB_TIMEOUT_MS,
      } as http.RequestOptions,
      (res) => {
        const chunks: Buffer[] = [];
        let total = 0;
        res.on('data', (chunk: Buffer) => {
          total += chunk.length;
          if (total > EXTERNAL_SUB_MAX_BYTES) {
            req.destroy(new Error('external subscription is larger than 2 MB (blocked)'));
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => resolve({ status: res.statusCode || 0, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }));
      },
    );
    req.on('timeout', () => req.destroy(new Error('external subscription fetch timed out')));
    req.on('error', reject);
    req.end();
  });
}

async function fetchExternalSubscriptionText(rawUrl: string): Promise<string> {
  const checked = validateExternalSubUrl(rawUrl);
  if (!checked.ok) throw new Error(checked.error || 'invalid external subscription url');
  let url = new URL(checked.value);
  for (let hop = 0; hop <= 3; hop++) {
    const addresses = await resolvePublicAddresses(url.hostname);
    const res = await fetchExternalOnce(url, addresses[0]);
    if ([301, 302, 303, 307, 308].includes(res.status)) {
      const location = res.headers.location;
      if (!location || hop === 3) throw new Error('external subscription redirect limit reached');
      const next = new URL(location, url);
      const nextChecked = validateExternalSubUrl(next.toString());
      if (!nextChecked.ok) throw new Error(nextChecked.error || 'external subscription redirect blocked');
      url = new URL(nextChecked.value);
      continue;
    }
    if (res.status < 200 || res.status >= 300) {
      throw new Error(`external subscription server responded ${res.status}`);
    }
    return res.body;
  }
  throw new Error('external subscription redirect limit reached');
}

/** Refresh one external sub cache; failures keep the old cache. */
async function refreshExternalSub(cfg: StoredConfig, sub: ExternalSub): Promise<boolean> {
  try {
    const text = await fetchExternalSubscriptionText(sub.url);
    const parsed = parseExternalSubscription(text, sub.name);
    if (parsed.outbounds.length === 0) {
      throw new Error('no usable entries found in external subscription');
    }
    sub.cachedLinks = parsed.links;
    sub.cachedOutbounds = parsed.outbounds;
    sub.lastFetchedAt = new Date().toISOString();
    sub.lastError = parsed.skipped > 0 ? `${parsed.skipped} entr${parsed.skipped === 1 ? 'y' : 'ies'} skipped (unsupported/invalid)` : null;
    return true;
  } catch (err: any) {
    sub.lastError = String(err?.message || 'fetch failed').slice(0, 300);
    console.warn(`[ExternalSub] ${cfg.remark}/${sub.name}: ${sub.lastError}`);
    return false;
  }
}

/** Refresh stale enabled external subs of these configs (bounded). */
async function refreshStaleExternalSubs(configs: StoredConfig[], force = false): Promise<void> {
  const jobs: Array<Promise<boolean>> = [];
  for (const cfg of configs) {
    for (const sub of cfg.externalSubs || []) {
      if (!sub.enabled) continue;
      const age = sub.lastFetchedAt ? Date.now() - new Date(sub.lastFetchedAt).getTime() : Infinity;
      if (force || age > EXTERNAL_SUB_TTL_MS || !sub.cachedOutbounds?.length) {
        jobs.push(refreshExternalSub(cfg, sub));
      }
    }
  }
  if (jobs.length) {
    await Promise.all(jobs.slice(0, 16));
    saveData(appData);
  }
}

// ---------------------------------------------------------------------------
// HTTP API
// ---------------------------------------------------------------------------


const MANAGED_CADDY_SITE = process.env.TIP_CADDY_SITE || '/etc/caddy/conf.d/anytls-panel.caddy';
const MANAGED_NGINX_SITE = process.env.TIP_NGINX_SITE || '/etc/nginx/sites-available/anytls-panel';

function detectManagedProxyDomain(): string {
  for (const file of [MANAGED_CADDY_SITE, MANAGED_NGINX_SITE]) {
    try {
      const domain = parseManagedProxyDomain(fs.readFileSync(file, 'utf8'));
      if (domain) return domain;
    } catch {}
  }
  return '';
}

/**
 * tip-ui and the panel both write data/config.json. Refresh SSL identity
 * fields from disk / the managed proxy site so a state written by tip-ui
 * (or lost by an older panel save) is reflected in menu URLs/diagnostics
 * instead of falling back to IP:port while Caddy already owns 443.
 */
function refreshExternalSslState(): void {
  try {
    const disk = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
    const diskSsl = normalizeSslState(disk.ssl);
    const diskTime = Date.parse(diskSsl.updatedAt || '') || 0;
    const memTime = Date.parse(appData.ssl?.updatedAt || '') || 0;
    if (diskSsl.domain && diskTime >= memTime) {
      appData.ssl = diskSsl;
      if (typeof disk.publicHost === 'string' && disk.publicHost) appData.publicHost = disk.publicHost;
      if (Number.isInteger(disk.panelBackendPort)) appData.panelBackendPort = disk.panelBackendPort;
    }
  } catch {}
  const detected = detectManagedProxyDomain();
  if (detected && (!appData.ssl?.domain || appData.ssl.status === 'none' || appData.ssl.status === 'error')) {
    appData.ssl = {
      ...(appData.ssl || EMPTY_SSL),
      domain: detected,
      status: 'pending',
      httpsPort: appData.ssl?.httpsPort || appData.panelPort,
      lastError:
        appData.ssl?.lastError ||
        'Managed HTTPS proxy site detected on disk; SSL state was recovered. Use Check status to verify the certificate.',
      updatedAt: new Date().toISOString(),
    };
    if (!appData.publicHost) appData.publicHost = detected;
    try { saveData(appData); } catch {}
    scheduleSslAutoVerify();
  }
}

let sslAutoVerifyScheduled = false;
/** After a recovered "pending" state, verify the certificate over
 *  loopback in the background and settle to active/error by itself —
 *  the admin no longer has to find "Check status" first (1.0.8). */
function scheduleSslAutoVerify(): void {
  if (sslAutoVerifyScheduled) return;
  sslAutoVerifyScheduled = true;
  setTimeout(async () => {
    sslAutoVerifyScheduled = false;
    try {
      const ssl = appData.ssl;
      if (!ssl?.domain || (ssl.status === 'active' && !ssl.lastError)) return;
      const probe = await probeHttpsLoopbackRef.current?.(ssl.domain, 443, '/api/system-info');
      if (!probe) return;
      const settled = sslStateAfterLiveCheck(appData.ssl, probe);
      appData.ssl = { ...settled, updatedAt: new Date().toISOString() };
      if (settled.status === 'active') appData.publicHost = settled.domain;
      saveData(appData);
      console.log(`[Panel] SSL auto-verify for ${ssl.domain}: ${settled.status}${settled.lastError ? ` (${settled.lastError})` : ''}`);
    } catch {}
  }, 3000).unref?.();
}
const probeHttpsLoopbackRef: { current: ((d: string, p: number, path: string) => Promise<any>) | null } = { current: null };

async function startServer() {
  const app = express();
  const api = express.Router();
  // Secret base path is dynamic since 1.0.5: changing it in Settings takes
  // effect immediately (old path 404s at once), no panel restart needed.
  let currentBasePath = normalizeBasePath(appData.panelBasePath).value || '';
  const basePath = () => currentBasePath;
  app.set('trust proxy', 'loopback');
  app.disable('x-powered-by');
  app.use(express.json({ limit: '5mb' }));

  const envPort = Number(process.env.PORT);
  const sslLayoutActive = Boolean(
    appData.ssl?.domain && (appData.ssl.status === 'active' || appData.ssl.status === 'pending'),
  );
  const PORT =
    Number.isInteger(envPort) && envPort >= 1 && envPort <= 65535
      ? envPort
      : isStandalone()
        ? sslLayoutActive && appData.panelBackendPort
          ? appData.panelBackendPort
          : appData.panelPort
        : 3000;

  const BIND_HOST = ['127.0.0.1', '0.0.0.0', '::'].includes(process.env.PANEL_BIND || '')
    ? (process.env.PANEL_BIND as string)
    : sslLayoutActive && appData.panelBackendPort && PORT === appData.panelBackendPort
      ? '127.0.0.1'
      : '0.0.0.0';

  detectServerIp().catch(() => {});

  /** x-ui style public panel address (https domain:port/secret when SSL). */
  function panelPublicUrl(): string {
    refreshExternalSslState();
    const ssl = appData.ssl;
    if (ssl?.domain && ssl.status !== 'none') {
      return buildPanelHttpsUrl(ssl.domain, ssl.httpsPort || appData.panelPort, basePath());
    }
    const host = appData.publicHost || cachedServerIp || appData.serverIp || '127.0.0.1';
    return `http://${host}:${appData.panelPort}${basePath()}`;
  }

  /**
   * Ensures the x-ui SSL layout fields exist: a secret path (generated
   * when empty, so the panel never sits on the bare domain), the public
   * TLS port (= panel port) and an internal backend port for the proxy.
   * Returns what was created so callers can show it to the admin.
   */
  function ensureSslLayoutFields(): { generatedPath: string | null; httpsPort: number; backendPort: number } {
    let generatedPath: string | null = null;
    if (!basePath()) {
      generatedPath = generateSecretPath();
      currentBasePath = generatedPath;
      appData.panelBasePath = generatedPath;
    }
    const httpsPort = appData.ssl?.httpsPort || appData.panelPort;
    if (!appData.panelBackendPort || appData.panelBackendPort === httpsPort) {
      appData.panelBackendPort = pickBackendPort(
        httpsPort,
        appData.configs.map((c) => c.port),
      );
    }
    return { generatedPath, httpsPort, backendPort: appData.panelBackendPort };
  }

  /** Rewrites the systemd unit listen env (PORT + optional PANEL_BIND). */
  function updateUnitListen(port: number, bind: string | null): boolean {
    if (!fs.existsSync(SYSTEMD_UNIT)) return false;
    try {
      let content = fs.readFileSync(SYSTEMD_UNIT, 'utf8');
      if (content.includes('Environment=PORT=')) {
        content = content.replace(/Environment=PORT=\d+/, `Environment=PORT=${port}`);
      } else {
        content = content.replace(/\[Service\]/, `[Service]\nEnvironment=PORT=${port}`);
      }
      content = content.replace(/^Environment=PANEL_BIND=.*\n?/m, '');
      if (bind) {
        content = content.replace(/\[Service\]/, `[Service]\nEnvironment=PANEL_BIND=${bind}`);
      }
      fs.writeFileSync(SYSTEMD_UNIT, content, 'utf8');
      execFile('systemctl', ['daemon-reload'], () => {});
      return true;
    } catch (err: any) {
      console.error(`[Panel] Error updating systemd unit listen env: ${err.message}`);
      return false;
    }
  }

  const CADDY_SITE = process.env.TIP_CADDY_SITE || '/etc/caddy/conf.d/anytls-panel.caddy';
  const CADDY_MAIN = process.env.TIP_CADDY_MAIN || '/etc/caddy/Caddyfile';
  const NGINX_SITE = process.env.TIP_NGINX_SITE || '/etc/nginx/sites-available/anytls-panel';

  function certPathsFor(domain: string, provider: SslState['provider']): { cert: string; key: string } | undefined {
    if (provider === 'cloudflare' || provider === 'certbot') {
      return {
        cert: `/etc/letsencrypt/live/${domain}/fullchain.pem`,
        key: `/etc/letsencrypt/live/${domain}/privkey.pem`,
      };
    }
    if (provider === 'acme-ip') {
      return { cert: '/etc/anytls-panel/ip-cert/fullchain.pem', key: '/etc/anytls-panel/ip-cert/key.pem' };
    }
    return undefined;
  }

  function ensureCaddyImport(): void {
    fs.mkdirSync(path.dirname(CADDY_SITE), { recursive: true });
    let main = '';
    try {
      main = fs.readFileSync(CADDY_MAIN, 'utf8');
    } catch {}
    if (!main.includes('conf.d/*.caddy')) {
      if (main.trim()) {
        try {
          fs.copyFileSync(CADDY_MAIN, `${CADDY_MAIN}.bak-tip`);
        } catch {}
      }
      fs.mkdirSync(path.dirname(CADDY_MAIN), { recursive: true });
      fs.writeFileSync(CADDY_MAIN, `${main.trimEnd()}\n\nimport ${path.dirname(CADDY_SITE)}/*.caddy\n`, 'utf8');
    }
  }

  async function reloadCaddy(): Promise<void> {
    await execFileAsync('systemctl', ['enable', 'caddy'], 30000).catch(() => {});
    try {
      await execFileAsync('systemctl', ['reload', 'caddy'], 60000);
    } catch {
      await execFileAsync('systemctl', ['restart', 'caddy'], 60000);
    }
  }

  /**
   * Writes the managed reverse-proxy site for the x-ui SSL layout and
   * reloads it. `subOnly` writes the interim site used while the panel
   * still occupies the public port (443 subscription surface only).
   */
  async function writeProxySite(
    domain: string,
    provider: SslState['provider'],
    backendPort: number,
    httpsPort: number,
    options: { subOnly?: boolean } = {},
  ): Promise<void> {
    const certPaths = certPathsFor(domain, provider);
    // Switching ACME method must not leave the other proxy owning
    // 443/2053 or resurrecting a stale detected domain (1.0.8).
    if (provider === 'certbot') {
      try { fs.unlinkSync(CADDY_SITE); } catch {}
      if (commandExists('caddy')) await reloadCaddy().catch(() => {});
    } else {
      for (const file of [NGINX_SITE, '/etc/nginx/sites-enabled/anytls-panel']) {
        try { fs.unlinkSync(file); } catch {}
      }
      if (commandExists('nginx')) await execFileAsync('systemctl', ['reload', 'nginx'], 60000).catch(() => {});
    }
    if (provider === 'certbot') {
      fs.mkdirSync(path.dirname(NGINX_SITE), { recursive: true });
      fs.writeFileSync(
        NGINX_SITE,
        buildNginxSite(domain, backendPort, {
          httpsPort: options.subOnly ? 443 : httpsPort,
          ...(certPaths || {}),
        }),
        'utf8',
      );
      const enabled = '/etc/nginx/sites-enabled/anytls-panel';
      try {
        fs.unlinkSync(enabled);
      } catch {}
      try {
        fs.symlinkSync(NGINX_SITE, enabled);
      } catch {}
      await execFileAsync('nginx', ['-t'], 30000);
      await execFileAsync('systemctl', ['reload', 'nginx'], 60000).catch(async () => {
        await execFileAsync('systemctl', ['restart', 'nginx'], 60000);
      });
      return;
    }
    ensureCaddyImport();
    fs.writeFileSync(
      CADDY_SITE,
      buildCaddyfile(domain, backendPort, {
        httpsPort: options.subOnly ? 443 : httpsPort,
        ...(certPaths || {}),
      }),
      'utf8',
    );
    await reloadCaddy();
  }

  function canManageSystem(): boolean {
    return (
      isStandalone() &&
      os.platform() === 'linux' &&
      fs.existsSync(SYSTEMD_UNIT) &&
      (typeof process.getuid !== 'function' || process.getuid() === 0)
    );
  }

  // -------------------------------------------------- Auth
  api.post('/auth/login', (req: Request, res: Response) => {
    // 1.2.47: a username/password reset via tip-ui (SSH) must take
    // effect on the running panel, not be reverted by the next save.
    refreshExternalCliState();
    const ip = normalizeClientIp(clientIp(req));
    const now = new Date();
    appData.loginGuard = appData.loginGuard || [];
    const guard = loginGuardStatus(appData.loginGuard, ip, now);
    if (guard.blocked) {
      res.setHeader('Retry-After', String(guard.retryAfterSec));
      res.status(429).json({
        error: 'Too many failed login attempts. Try again later.',
        retryAfterSec: guard.retryAfterSec,
        blockedUntil: guard.blockedUntil,
      });
      return;
    }

    const { username, password, totpCode } = req.body || {};
    if (typeof username !== 'string' || typeof password !== 'string' || !username || !password) {
      res.status(400).json({ error: 'Username and password are required' });
      return;
    }

    const failLogin = (reason: 'credentials' | 'totp') => {
      const result = registerLoginFailure(appData.loginGuard || [], ip, now);
      appData.loginGuard = result.records;
      console.warn(
        `[Panel] Failed login (${reason}) for user "${String(username).replace(/[^A-Za-z0-9_.-]/g, '?').slice(0, 64)}" from ${maskIp(ip)}`,
      );
      addAudit(appData, 'auth.login-failed', `Failed login (${reason}) from ${maskIp(ip)}`);
      if (result.justBlocked) {
        addAudit(
          appData,
          'auth.ip-blocked',
          `Login blocked for ${maskIp(ip)} until ${result.status.blockedUntil} (block #${result.status.blockCount})`,
        );
        console.warn(`[Panel] Login guard blocked ${maskIp(ip)} until ${result.status.blockedUntil}`);
      }
      saveData(appData);
      if (result.status.blocked) {
        res.setHeader('Retry-After', String(result.status.retryAfterSec));
        res.status(429).json({
          error: 'Too many failed login attempts. Try again later.',
          retryAfterSec: result.status.retryAfterSec,
          blockedUntil: result.status.blockedUntil,
        });
        return;
      }
      res.status(401).json({
        error: reason === 'totp' ? 'Invalid two-factor code' : 'Invalid username or password',
        ...(reason === 'totp' ? { totpRequired: true, totpInvalid: true } : {}),
      });
    };

    const usernameOk = username === appData.admin.username;
    // Always run verification to keep timing uniform-ish.
    const passwordOk = verifyAdminPassword(password);
    if (!usernameOk || !passwordOk) {
      failLogin('credentials');
      return;
    }

    // Two-factor (1.2.14): only asked after the password is correct, so
    // its existence is never revealed to a password guesser. A missing
    // code is not a failure; a wrong/replayed code is.
    const totp = normalizeAdminTotp(appData.admin.totp);
    if (totp) {
      if (totpCode === undefined || totpCode === null || totpCode === '') {
        res.status(401).json({ error: 'Two-factor code required', totpRequired: true });
        return;
      }
      const matchedStep = verifyTotpCode(totp.secret, totpCode, now, {
        lastUsedStep: totp.lastUsedStep,
      });
      if (matchedStep === null) {
        failLogin('totp');
        return;
      }
      totp.lastUsedStep = matchedStep;
      appData.admin.totp = totp;
    }

    appData.loginGuard = clearLoginFailures(appData.loginGuard, ip);
    saveData(appData);
    const token = crypto.randomBytes(32).toString('hex');
    const expiresAt = now.getTime() + SESSION_TTL_MS;
    sessions.set(token, { username: appData.admin.username, expiresAt });
    res.json({
      success: true,
      token,
      username: appData.admin.username,
      mustChangePassword: appData.admin.mustChangePassword,
      expiresAt: new Date(expiresAt).toISOString(),
    });
  });

  api.get('/auth/me', (req: Request, res: Response) => {
    const auth = getSession(req);
    if (!auth) {
      res.status(401).json({ isLoggedIn: false });
      return;
    }
    res.json({
      isLoggedIn: true,
      username: appData.admin.username,
      panelPort: appData.panelPort,
      mustChangePassword: appData.admin.mustChangePassword,
    });
  });

  api.post('/auth/logout', (req: Request, res: Response) => {
    const auth = getSession(req);
    if (auth) sessions.delete(auth.token);
    res.json({ success: true });
  });

  api.post('/auth/change-password', requireAuth, (req: Request, res: Response) => {
    const { currentPassword, newPassword } = req.body || {};
    if (typeof currentPassword !== 'string' || !currentPassword) {
      res.status(400).json({ error: 'Current password is required' });
      return;
    }
    const passwordError = validateNewAdminPassword(newPassword);
    if (passwordError) {
      res.status(400).json({ error: passwordError });
      return;
    }
    if (!verifyAdminPassword(currentPassword)) {
      res.status(400).json({ error: 'Incorrect current password' });
      return;
    }
    setAdminPassword(newPassword);
    addAudit(appData, 'admin.password-change', 'Admin password changed');
    saveData(appData);
    const auth = getSession(req);
    if (auth) invalidateOtherSessions(auth.token);
    res.json({ success: true, message: 'Password changed successfully', mustChangePassword: false });
  });

  // -------------------------------------------------- Security (1.2.14)
  // Two-factor TOTP + login guard. The TOTP secret is returned exactly
  // once during setup (authenticated + current password) and never
  // again; every other view carries only enabled/enabledAt. Recovery
  // without the authenticator is server-side: `tip-ui totp-remove`.
  const securityView = () => ({
    totp: buildTotpView(normalizeAdminTotp(appData.admin.totp)),
    loginGuard: buildLoginGuardView(appData.loginGuard),
  });

  api.get('/settings/security', requireAuth, (_req: Request, res: Response) => {
    res.json(securityView());
  });

  api.post('/settings/security/totp/setup', requireAuth, (req: Request, res: Response) => {
    const body = req.body || {};
    if (typeof body.currentPassword !== 'string' || !body.currentPassword) {
      res.status(400).json({ error: 'Current password is required to set up two-factor' });
      return;
    }
    if (!verifyAdminPassword(body.currentPassword)) {
      res.status(400).json({ error: 'Incorrect current password' });
      return;
    }
    if (normalizeAdminTotp(appData.admin.totp)) {
      res.status(409).json({ error: 'Two-factor is already enabled; disable it first to re-enroll' });
      return;
    }
    const auth = getSession(req);
    if (!auth) {
      res.status(401).json({ error: 'Please sign in first' });
      return;
    }
    const secret = generateTotpSecret();
    pendingTotp.set(auth.token, { secret, expiresAt: Date.now() + 10 * 60 * 1000 });
    addAudit(appData, 'admin.totp-setup-started', 'Two-factor setup started (not yet enabled)');
    saveData(appData);
    // The one and only time the secret leaves the server.
    res.json({
      success: true,
      secret,
      secretFormatted: formatTotpSecret(secret),
      otpauthUrl: buildTotpUrl(secret, appData.admin.username),
      expiresInSec: 600,
    });
  });

  api.post('/settings/security/totp/confirm', requireAuth, (req: Request, res: Response) => {
    const body = req.body || {};
    const auth = getSession(req);
    if (!auth) {
      res.status(401).json({ error: 'Please sign in first' });
      return;
    }
    const pending = pendingTotp.get(auth.token);
    if (!pending || pending.expiresAt <= Date.now()) {
      pendingTotp.delete(auth.token);
      res.status(400).json({ error: 'Two-factor setup expired; start again', code: 'totp-setup-expired' });
      return;
    }
    const matchedStep = verifyTotpCode(pending.secret, body.code, new Date());
    if (matchedStep === null) {
      res.status(400).json({ error: 'Invalid two-factor code; check the authenticator app and server time' });
      return;
    }
    appData.admin.totp = {
      secret: pending.secret,
      enabledAt: new Date().toISOString(),
      // The setup code itself is not a login: allow the same code once
      // for the first real sign-in, then replay protection takes over.
      lastUsedStep: matchedStep - 1,
    };
    pendingTotp.delete(auth.token);
    addAudit(appData, 'admin.totp-enabled', 'Two-factor authentication enabled');
    saveData(appData);
    // Other sessions were opened with password only: close them.
    invalidateOtherSessions(auth.token);
    res.json({ success: true, ...securityView() });
  });

  api.post('/settings/security/totp/disable', requireAuth, (req: Request, res: Response) => {
    const body = req.body || {};
    if (typeof body.currentPassword !== 'string' || !body.currentPassword) {
      res.status(400).json({ error: 'Current password is required to disable two-factor' });
      return;
    }
    if (!verifyAdminPassword(body.currentPassword)) {
      res.status(400).json({ error: 'Incorrect current password' });
      return;
    }
    const totp = normalizeAdminTotp(appData.admin.totp);
    if (!totp) {
      res.status(409).json({ error: 'Two-factor is not enabled' });
      return;
    }
    const matchedStep = verifyTotpCode(totp.secret, body.code, new Date(), {
      lastUsedStep: totp.lastUsedStep,
    });
    if (matchedStep === null) {
      res.status(400).json({ error: 'Invalid two-factor code' });
      return;
    }
    delete appData.admin.totp;
    addAudit(appData, 'admin.totp-disabled', 'Two-factor authentication disabled');
    saveData(appData);
    res.json({ success: true, ...securityView() });
  });

  api.post('/settings/security/unblock', requireAuth, (req: Request, res: Response) => {
    const body = req.body || {};
    if (typeof body.currentPassword !== 'string' || !body.currentPassword) {
      res.status(400).json({ error: 'Current password is required to unblock an IP' });
      return;
    }
    if (!verifyAdminPassword(body.currentPassword)) {
      res.status(400).json({ error: 'Incorrect current password' });
      return;
    }
    if (typeof body.ip !== 'string' || !body.ip.trim()) {
      res.status(400).json({ error: 'ip is required', field: 'ip' });
      return;
    }
    const result = unblockLoginIp(appData.loginGuard, body.ip);
    if (!result.removed) {
      res.status(404).json({ error: 'That IP is not in the login guard list' });
      return;
    }
    appData.loginGuard = result.records;
    addAudit(appData, 'auth.ip-unblocked', `Login guard cleared for ${maskIp(body.ip)} from Settings`);
    saveData(appData);
    res.json({ success: true, ...securityView() });
  });

  // -------------------------------------------------- Settings
  api.get('/settings', requireAuth, (_req: Request, res: Response) => {
    res.json({
      username: appData.admin.username,
      panelPort: appData.panelPort,
      publicHost: appData.publicHost,
      settings: appData.settings,
      mustChangePassword: appData.admin.mustChangePassword,
      isStandalone: isStandalone(),
      panelVersion: PANEL_VERSION,
      panelBasePath: basePath(),
      panelUrl: panelPublicUrl(),
      ssl: appData.ssl || { ...EMPTY_SSL },
      tlsCenter: normalizeTlsCenter(appData.tlsCenter, appData.configs),
      totp: buildTotpView(normalizeAdminTotp(appData.admin.totp)),
      updateCommand: UPDATE_COMMAND,
    });
  });

  api.post('/settings/update', requireAuth, async (req: Request, res: Response) => {
    const body = req.body || {};
    const { currentPassword, newPassword, newPort, publicHost, firewallAuto, trafficAccounting } = body;

    if (typeof currentPassword !== 'string' || !currentPassword) {
      res.status(400).json({ error: 'Current password is required to save changes' });
      return;
    }
    if (!verifyAdminPassword(currentPassword)) {
      res.status(400).json({ error: 'Incorrect current password' });
      return;
    }

    let passwordChanged = false;
    if (newPassword !== undefined && newPassword !== null && newPassword !== '') {
      const passwordError = validateNewAdminPassword(newPassword);
      if (passwordError) {
        res.status(400).json({ error: passwordError });
        return;
      }
      passwordChanged = true;
    }

    let portChanged = false;
    let targetPort = appData.panelPort;
    if (newPort !== undefined && newPort !== null && newPort !== '') {
      const parsedPort = typeof newPort === 'number' ? newPort : Number(newPort);
      if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
        res.status(400).json({ error: 'Panel port must be an integer between 1 and 65535' });
        return;
      }
      const collision = appData.configs.find((c) => c.port === parsedPort);
      if (collision) {
        res.status(409).json({ error: `Port ${parsedPort} is already assigned to AnyTLS tunnel "${collision.remark}"` });
        return;
      }
      if (parsedPort !== appData.panelPort) {
        targetPort = parsedPort;
        portChanged = true;
      }
    }

    let publicHostChanged = false;
    if (publicHost !== undefined && publicHost !== null) {
      if (typeof publicHost !== 'string') {
        res.status(400).json({ error: 'publicHost must be a string' });
        return;
      }
      const trimmed = publicHost.trim();
      if (trimmed !== '' && !isValidHost(trimmed)) {
        res.status(400).json({ error: 'publicHost must be empty or a valid hostname/IP (no scheme, path or port)' });
        return;
      }
      if (trimmed !== appData.publicHost) {
        appData.publicHost = trimmed;
        publicHostChanged = true;
      }
    }

    if (firewallAuto !== undefined && typeof firewallAuto !== 'boolean') {
      res.status(400).json({ error: 'firewallAuto must be a boolean' });
      return;
    }
    if (trafficAccounting !== undefined && typeof trafficAccounting !== 'boolean') {
      res.status(400).json({ error: 'trafficAccounting must be a boolean' });
      return;
    }

    const previousAccounting = appData.settings.trafficAccounting;
    if (typeof firewallAuto === 'boolean') appData.settings.firewallAuto = firewallAuto;
    if (typeof trafficAccounting === 'boolean') appData.settings.trafficAccounting = trafficAccounting;
    if (portChanged) appData.panelPort = targetPort;
    if (passwordChanged) setAdminPassword(newPassword);

    addAudit(
      appData,
      'settings.update',
      [
        passwordChanged ? 'password changed' : '',
        portChanged ? `panel port -> ${targetPort}` : '',
        publicHostChanged ? `publicHost -> ${appData.publicHost || '(auto)'}` : '',
        `firewallAuto=${appData.settings.firewallAuto}`,
        `trafficAccounting=${appData.settings.trafficAccounting}`,
      ]
        .filter(Boolean)
        .join(', '),
    );
    saveData(appData);

    if (passwordChanged) {
      const auth = getSession(req);
      if (auth) invalidateOtherSessions(auth.token);
    }

    if (previousAccounting !== appData.settings.trafficAccounting) {
      if (appData.settings.trafficAccounting) {
        syncTrafficCounters().catch(() => {});
      } else {
        await nftTeardown();
      }
    }

    // Port change only restarts the panel on a real standalone systemd
    // install. In local/dev/test runs the process is never exited here.
    // With domain HTTPS active the panel port is the public TLS port
    // (x-ui style): the backend stays put and only the proxy site moves.
    let restartScheduled = false;
    const sslActiveForPort = Boolean(
      appData.ssl?.domain && appData.ssl.status === 'active' && appData.panelBackendPort,
    );
    if (portChanged && sslActiveForPort && appData.ssl) {
      appData.ssl = { ...appData.ssl, httpsPort: targetPort, updatedAt: new Date().toISOString() };
      saveData(appData);
      if (canManageSystem()) {
        try {
          await writeProxySite(appData.ssl.domain, appData.ssl.provider, appData.panelBackendPort!, targetPort);
          if (commandExists('ufw')) {
            execFile('ufw', ['allow', `${targetPort}/tcp`], () => {});
          }
        } catch (err: any) {
          console.error(`[Panel] Error moving HTTPS panel port: ${err.message}`);
        }
      }
    } else if (portChanged && isStandalone() && os.platform() === 'linux' && fs.existsSync(SYSTEMD_UNIT)) {
      if (updateUnitListen(targetPort, null)) {
        if (appData.settings.firewallAuto && commandExists('ufw')) {
          execFile('ufw', ['allow', `${targetPort}/tcp`], () => {});
        }
        restartScheduled = true;
        setTimeout(() => process.exit(0), 1200);
      }
    }

    res.json({
      success: true,
      passwordChanged,
      portChanged,
      newPort: targetPort,
      publicHost: appData.publicHost,
      settings: appData.settings,
      restartScheduled,
      panelUrl: panelPublicUrl(),
      message: portChanged
        ? sslActiveForPort
          ? `Settings saved. Panel HTTPS address is now ${panelPublicUrl()}.`
          : restartScheduled
            ? `Settings saved. Panel is restarting on port ${targetPort}.`
            : `Settings saved. New panel port ${targetPort} takes effect after a panel restart.`
        : 'Settings saved successfully.',
    });
  });

  // Secret panel path (x-ui style custom name). Takes effect immediately:
  // the old path 404s at once and the subscription surface never moves.
  api.post('/settings/base-path', requireAuth, (req: Request, res: Response) => {
    const { currentPassword, newBasePath, confirm } = req.body || {};
    if (confirm !== true) {
      res.status(400).json({ error: 'Changing the secret path requires { confirm: true }' });
      return;
    }
    if (typeof currentPassword !== 'string' || !currentPassword) {
      res.status(400).json({ error: 'Current password is required to change the secret path' });
      return;
    }
    if (!verifyAdminPassword(currentPassword)) {
      res.status(400).json({ error: 'Incorrect current password' });
      return;
    }
    const sslActive = Boolean(
      appData.ssl?.domain && (appData.ssl.status === 'active' || appData.ssl.status === 'pending'),
    );
    const check = validateSecretPath(newBasePath, { required: sslActive });
    if (!check.ok) {
      res.status(400).json({ error: check.error, field: check.field || 'panelBasePath' });
      return;
    }
    currentBasePath = check.value;
    appData.panelBasePath = check.value;
    addAudit(appData, 'settings.base-path', 'Secret panel path changed');
    saveData(appData);
    res.json({
      success: true,
      panelBasePath: currentBasePath,
      panelUrl: panelPublicUrl(),
      // Same-origin redirect target (1.0.6): the UI navigates on the
      // origin the admin already uses, so the session survives and a
      // stored public host/IP can never send them to a dead address.
      redirectPath: basePathRedirectPath(currentBasePath),
      message: `Secret path updated. Open the panel at ${panelPublicUrl()} — the old address no longer works.`,
    });
  });

  // Panel restart (x-ui style, 1.0.6). Only the panel service restarts:
  // the process exits and systemd (Restart=always) brings it back on the
  // same address. AnyTLS child processes are in the same systemd cgroup,
  // so tunnels drop for a few seconds and respawn on startup — the UI
  // warns about this honestly before confirming.
  const restartHits = new Map<string, number[]>();
  api.post('/settings/restart', requireAuth, (req: Request, res: Response) => {
    if (!req.body || req.body.confirm !== true) {
      res.status(400).json({ error: 'Restarting the panel requires { confirm: true }' });
      return;
    }
    if (!isStandalone() || !fs.existsSync(SYSTEMD_UNIT)) {
      res.status(400).json({
        error:
          'Panel restart from Settings needs a standalone systemd install. On the server you can always run: tip-ui restart',
      });
      return;
    }
    const ip = clientIp(req);
    const now = Date.now();
    const gate = rateLimitExceeded(restartHits.get(ip) || [], now, 3, 10 * 60 * 1000);
    restartHits.set(ip, gate.kept);
    if (gate.limited) {
      res.setHeader('Retry-After', String(gate.retryAfterSec));
      res.status(429).json({
        error: 'Panel restart rate limit: at most 3 restarts per 10 minutes.',
        retryAfterSec: gate.retryAfterSec,
      });
      return;
    }
    restartHits.set(ip, [...gate.kept, now]);
    addAudit(appData, 'settings.restart', 'Panel restart requested from Settings');
    saveData(appData);
    const simulated = process.env.TIP_RESTART_SIMULATE === '1';
    res.json({
      success: true,
      restartScheduled: true,
      simulated,
      panelUrl: panelPublicUrl(),
      redirectPath: basePathRedirectPath(basePath()),
      message: 'Panel is restarting. You will be taken back to the same address when it is up.',
    });
    if (!simulated) {
      // Let the response flush, then exit; systemd restarts the service.
      setTimeout(() => process.exit(0), 900);
    }
  });

  // -------------------------------------------------- Domain & HTTPS (SSL)
  // Caddy reverse proxy with automatic Let's Encrypt (auto-renewal), or a
  // certbot+nginx fallback when Caddy cannot be installed, or Cloudflare
  // DNS-01 via certbot when the user picks it. System operations only run
  // on a standalone Linux install as root, only with explicit confirm,
  // rate-limited, and secrets (Cloudflare token) are never logged.
  const sslHits = new Map<string, number[]>();
  let sslJobRunning = false;
  // Live issuance steps (1.0.9): driven by real runSslSetup events only.
  let sslJob: SslJob | null = null;
  const jobStep = (id: SslJobStepId, status: 'running' | 'done' | 'error' | 'skipped', detail?: string | null) => {
    if (sslJob) sslJobStep(sslJob, id, status, detail);
  };
  const jobLog = (line: string, secrets: string[] = []) => {
    if (sslJob) sslJobLog(sslJob, redactLogText(line, [...knownSecrets(), ...secrets.filter(Boolean)]));
  };

  function sslGate(req: Request, res: Response): boolean {
    if (!req.body || req.body.confirm !== true) {
      res.status(400).json({ error: 'SSL changes require { confirm: true }' });
      return false;
    }
    if (!isStandalone() || os.platform() !== 'linux') {
      res.status(400).json({
        error:
          'Domain HTTPS setup is only available on a standalone Linux install. Use the tip-ui menu on the server, or install the panel standalone first.',
      });
      return false;
    }
    if (typeof process.getuid === 'function' && process.getuid() !== 0) {
      res.status(400).json({ error: 'Panel is not running as root, so it cannot install/configure Caddy. Run: sudo tip-ui (SSL menu) on the server.' });
      return false;
    }
    const ip = clientIp(req);
    const now = Date.now();
    const hits = (sslHits.get(ip) || []).filter((t) => now - t < 60 * 60 * 1000);
    if (hits.length >= 5) {
      res.setHeader('Retry-After', '3600');
      res.status(429).json({ error: 'SSL rate limit: at most 5 attempts per hour. Wait and retry.' });
      return false;
    }
    hits.push(now);
    sslHits.set(ip, hits);
    return true;
  }

  function setSsl(patch: Partial<SslState>): void {
    appData.ssl = { ...(appData.ssl || EMPTY_SSL), ...patch, updatedAt: new Date().toISOString() };
    saveData(appData);
  }

  async function aptInstall(packages: string[]): Promise<void> {
    await execFileAsync('apt-get', ['update', '-y', '-q'], 300000);
    await execFileAsync('apt-get', ['install', '-y', '-q', ...packages], 600000);
  }


  /**
   * Loopback HTTPS probe (1.0.8 root fix). The old self-check fetched
   * https://<own-domain>/... from the server itself; on VPS networks
   * without NAT hairpin that never answers even though the site is
   * perfectly reachable from outside, so SSL stayed "pending" forever
   * and the TipPro share link fell back to the panel origin. Probe
   * 127.0.0.1 with SNI + Host instead and validate the presented
   * certificate ourselves (SAN covers the domain, not expired).
   */
  function probeHttpsLoopback(
    domain: string,
    port: number,
    pathName: string,
  ): Promise<{
    reachable: boolean;
    certValid: boolean;
    expiresAt: string | null;
    error: string | null;
    issuer: string | null;
    issuedAt: string | null;
    certDomains: string[];
  }> {
    return new Promise((resolve) => {
      const req = https.request(
        {
          host: '127.0.0.1',
          port,
          path: pathName,
          method: 'GET',
          servername: domain,
          rejectUnauthorized: false,
          // 1.2.9: never reuse a pooled socket for the probe — a
          // kept-alive connection negotiated for another SNI presents
          // that site's certificate and the SAN check fails spuriously.
          agent: false,
          timeout: 8000,
          headers: { Host: port === 443 ? domain : `${domain}:${port}` },
        },
        (res) => {
          const cert: any = (res.socket as tls.TLSSocket).getPeerCertificate?.(true) || {};
          const expires = cert.valid_to ? new Date(cert.valid_to) : null;
          const expiresAt = expires && !Number.isNaN(expires.getTime()) ? expires.toISOString() : null;
          const certValid = Boolean(
            expiresAt && expires!.getTime() > Date.now() && certCoversDomain(cert.subjectaltname, domain),
          );
          const issued = cert.valid_from ? new Date(cert.valid_from) : null;
          const issuer =
            String(cert.issuer?.O || cert.issuer?.CN || '').trim().slice(0, 120) || null;
          const certDomains = String(cert.subjectaltname || '')
            .split(',')
            .map((part: string) => part.trim().replace(/^DNS:/i, '').toLowerCase())
            .filter((d: string) => d && !d.startsWith('ip address:'));
          res.resume();
          res.on('end', () =>
            resolve({
              reachable: (res.statusCode || 0) < 500,
              certValid,
              expiresAt,
              issuer,
              issuedAt: issued && !Number.isNaN(issued.getTime()) ? issued.toISOString() : null,
              certDomains,
              error: certValid
                ? null
                : formatSslProbeError(port, domain, certDomains, expiresAt),
            }),
          );
        },
      );
      req.on('timeout', () => {
        req.destroy();
        resolve({ reachable: false, certValid: false, expiresAt: null, issuer: null, issuedAt: null, certDomains: [], error: `HTTPS on port ${port} did not answer on this server (timeout).` });
      });
      req.on('error', (err: any) =>
        resolve({
          reachable: false,
          certValid: false,
          expiresAt: null,
          issuer: null,
          issuedAt: null,
          certDomains: [],
          error: `HTTPS on port ${port} did not answer on this server (${String(err?.code || err?.message || err).slice(0, 80)}).`,
        }),
      );
      req.end();
    });
  }

  async function verifyHttpsUrl(
    url: string,
    attempts = 18,
    onAttempt?: (attempt: number, attempts: number, error: string | null) => void,
  ): Promise<boolean> {
    let parsed: URL;
    try { parsed = new URL(url); } catch { return false; }
    const port = parsed.port ? Number(parsed.port) : 443;
    for (let i = 0; i < attempts; i++) {
      const probe = await probeHttpsLoopback(parsed.hostname, port, parsed.pathname || '/');
      if (probe.reachable && probe.certValid) return true;
      onAttempt?.(i + 1, attempts, probe.error);
      if (i < attempts - 1) await new Promise((r) => setTimeout(r, 5000));
    }
    return false;
  }

  probeHttpsLoopbackRef.current = probeHttpsLoopbackRetry;

  /**
   * Live-check probe with retries (1.2.9): right after an update Caddy
   * reloads and can briefly present a fallback certificate; a single
   * probe then stuck a stale "not valid" error onto an active SSL
   * state. Retry a reachable-but-invalid result before settling.
   */
  async function probeHttpsLoopbackRetry(domain: string, port: number, pathName: string) {
    let probe = await probeHttpsLoopback(domain, port, pathName);
    for (let i = 0; i < 2 && probe.reachable && !probe.certValid; i++) {
      await new Promise((r) => setTimeout(r, 2000));
      probe = await probeHttpsLoopback(domain, port, pathName);
    }
    return probe;
  }

  async function certExpiry(domain: string): Promise<string | null> {
    const probe = await probeHttpsLoopback(domain, 443, '/api/system-info');
    return probe.expiresAt;
  }

  async function certInfo(domain: string) {
    const probe = await probeHttpsLoopback(domain, 443, '/api/system-info');
    return {
      expiresAt: probe.expiresAt,
      issuer: probe.issuer,
      issuedAt: probe.issuedAt,
      certDomains: probe.certDomains,
      certValid: probe.certValid,
    };
  }

  /**
   * Startup reconciliation for the x-ui SSL layout (also migrates 1.0.4
   * installs where the panel sat on the bare domain): ensure secret path +
   * backend port, move the panel process to the internal backend when it
   * still occupies the public port (systemd restart), then write the full
   * proxy site and verify both the subscription surface and the panel URL.
   */
  async function reconcileSslLayout(): Promise<void> {
    refreshExternalSslState();
    const ssl = appData.ssl;
    if (!ssl?.domain || (ssl.status !== 'active' && ssl.status !== 'pending')) return;
    if (!canManageSystem()) return;
    const { generatedPath, httpsPort, backendPort } = ensureSslLayoutFields();
    if (generatedPath) {
      console.log(`[Panel] Secret panel path generated for domain HTTPS: ${generatedPath}`);
    }
    appData.ssl = { ...ssl, httpsPort };
    saveData(appData);
    if (PORT !== backendPort) {
      // Panel still occupies the public port; move to the internal backend
      // and let systemd restart us, then the next start finishes the layout.
      if (updateUnitListen(backendPort, '127.0.0.1')) {
        console.log(
          `[Panel] Moving panel to internal backend 127.0.0.1:${backendPort} so HTTPS can own port ${httpsPort}; restarting.`,
        );
        setTimeout(() => process.exit(0), 800);
      }
      return;
    }
    try {
      await writeProxySite(ssl.domain, ssl.provider, backendPort, httpsPort);
      if (commandExists('ufw')) {
        for (const p of ['80/tcp', '443/tcp', `${httpsPort}/tcp`]) {
          await execFileAsync('ufw', ['allow', p], 15000).catch(() => {});
        }
      }
      const subOk = await verifyHttpsUrl(`https://${ssl.domain}/api/system-info`, 6);
      const panelOk = await verifyHttpsUrl(`${panelPublicUrl()}`, 6);
      const expiresAt = await certExpiry(ssl.domain);
      if (subOk && panelOk) {
        appData.publicHost = ssl.domain;
        setSsl({ status: 'active', httpsPort, expiresAt: expiresAt || ssl.expiresAt, lastError: null });
        console.log(`[Panel] HTTPS layout active: panel ${panelPublicUrl()}, subscription https://${ssl.domain}/sub/...`);
      } else {
        setSsl({
          httpsPort,
          expiresAt: expiresAt || ssl.expiresAt,
          lastError:
            `HTTPS layout written but verification failed (subscription ${subOk ? 'ok' : 'no answer'}, ` +
            `panel ${panelOk ? 'ok' : 'no answer'}). Check DNS A record, ports 80/443/${httpsPort} ` +
            'in the server firewall AND the provider panel, then use "Check status" or sudo tip-ui (SSL menu).',
        });
      }
    } catch (err: any) {
      console.error(`[Panel] SSL layout reconciliation failed: ${err.message}`);
      setSsl({ httpsPort, lastError: `SSL layout failed: ${String(err.message || err).slice(0, 300)}` });
    }
  }

  async function runSslSetup(
    domain: string,
    provider: 'caddy' | 'cloudflare' | 'certbot',
    cloudflareToken: string,
    confirmDnsMismatch: boolean,
  ): Promise<void> {
    sslJob = createSslJob(domain, provider);
    jobLog(`SSL setup started for ${domain} via ${provider} (ACME request is real; steps below are live)`);
    const fail = (message: string) => {
      jobLog(`FAILED: ${message}`, [cloudflareToken]);
      if (sslJob) sslJobFinish(sslJob, false);
      console.error(`[Panel] SSL setup for ${domain} failed: ${message}`);
      setSsl({ domain, provider, status: 'error', lastError: message.slice(0, 500) });
      addAudit(appData, 'ssl.setup-failed', `${domain}: ${message.slice(0, 200)}`);
      saveData(appData);
    };
    try {
      if (appData.panelPort === 80) {
        fail(
          'Panel port 80 cannot be the HTTPS panel port (port 80 is needed for certificate issuance). Change the panel port in Settings first, then enable HTTPS.',
        );
        return;
      }
      const { generatedPath, httpsPort, backendPort } = ensureSslLayoutFields();
      if (generatedPath) {
        addAudit(appData, 'ssl.secret-path-generated', 'Secret panel path generated for domain HTTPS');
      }
      setSsl({ domain, provider, status: 'pending', httpsPort, lastError: null });
      jobStep('dns', 'running', `Resolving ${domain}`);
      jobLog(`DNS check: resolving ${domain} (server IP ${cachedServerIp})`);
      // DNS pre-check: honest error instead of a cryptic ACME failure.
      let addresses: string[] = [];
      try {
        addresses = (await dns.promises.lookup(domain, { all: true })).map((a) => a.address);
      } catch (err: any) {
        fail(`DNS lookup failed for ${domain} (${err?.code || 'no record'}). Create an A record pointing to this server (${cachedServerIp}), wait for DNS, then retry.`);
        return;
      }
      if (addresses.length === 0) {
        fail(`DNS for ${domain} returned no address. Create an A record pointing to ${cachedServerIp} first.`);
        return;
      }
      if (
        provider === 'caddy' &&
        cachedServerIp !== '127.0.0.1' &&
        !addresses.includes(cachedServerIp) &&
        !confirmDnsMismatch
      ) {
        fail(
          `DNS for ${domain} points to ${addresses.join(', ')}, not this server (${cachedServerIp}). Fix the A record, or retry with DNS-mismatch confirmation if this server has another public IP.`,
        );
        return;
      }
      jobStep('dns', 'done', `${domain} -> ${addresses.join(', ')}`);
      jobLog(`DNS OK: ${domain} -> ${addresses.join(', ')}`);
      if (commandExists('ufw')) {
        for (const p of ['80/tcp', '443/tcp', `${httpsPort}/tcp`]) {
          await execFileAsync('ufw', ['allow', p], 15000).catch(() => {});
        }
        jobLog(`Firewall: opened 80/tcp, 443/tcp, ${httpsPort}/tcp in ufw`);
      }
      jobStep('proxy', 'running', 'Writing managed proxy site');
      jobLog('Proxy site: writing managed Caddy/nginx site (443 = subscription, panel port = panel)');

      // Interim proxy target: while this process still occupies the public
      // panel port, the proxy can only own 443 (subscription surface) and
      // must proxy to the current panel port. After verification the panel
      // restarts on the internal backend and reconciliation writes the
      // full x-ui layout (domain:httpsPort/secret-path).
      const interimBackend = PORT;
      let effectiveProvider: SslState['provider'] = provider;
      if (provider === 'cloudflare') {
        if (!commandExists('caddy')) await aptInstall(['caddy']);
        if (!commandExists('certbot')) await aptInstall(['certbot', 'python3-certbot-dns-cloudflare']);
        const credDir = '/etc/anytls-panel';
        fs.mkdirSync(credDir, { recursive: true, mode: 0o700 });
        const credFile = path.join(credDir, 'cloudflare.ini');
        fs.writeFileSync(credFile, `dns_cloudflare_api_token=${cloudflareToken}\n`, { mode: 0o600 });
        try {
          fs.chmodSync(credFile, 0o600);
        } catch {}
        jobStep('proxy', 'done', 'Caddy ready for the issued certificate');
        jobStep('acme', 'running', 'ACME DNS-01 via Cloudflare (certbot)');
        jobLog('ACME request sent: certbot DNS-01 challenge via Cloudflare API (token never logged)');
        await execFileAsync(
          'certbot',
          [
            'certonly', '--dns-cloudflare', '--dns-cloudflare-credentials', credFile,
            '--dns-cloudflare-propagation-seconds', '30',
            '-d', domain, '--non-interactive', '--agree-tos',
            '--register-unsafely-without-email', '--keep-until-expiring',
          ],
          600000,
        );
        const hookDir = '/etc/letsencrypt/renewal-hooks/deploy';
        fs.mkdirSync(hookDir, { recursive: true });
        fs.writeFileSync(path.join(hookDir, 'anytls-caddy-reload.sh'), '#!/bin/sh\nsystemctl reload caddy || systemctl restart caddy\n', { mode: 0o755 });
        jobStep('acme', 'done', 'Certificate issued by ACME (DNS-01)');
        jobLog('ACME: certificate issued; installing it on the proxy site');
        await writeProxySite(domain, 'cloudflare', interimBackend, httpsPort, { subOnly: true });
      } else {
        // Explicit certbot choice = HTTP-01 via certbot+nginx (ACME
        // fallback when Caddy's automatic HTTP-01/TLS-ALPN-01 is stuck).
        let caddyOk = provider === 'certbot' ? false : commandExists('caddy');
        if (!caddyOk) {
          try {
            await aptInstall(['caddy']);
            caddyOk = commandExists('caddy');
          } catch (err: any) {
            console.warn(`[Panel] Caddy install failed (${err.message}); falling back to certbot+nginx.`);
          }
        }
        if (caddyOk) {
          await writeProxySite(domain, 'caddy', interimBackend, httpsPort, { subOnly: true });
          jobStep('proxy', 'done', 'Managed Caddy site written and reloaded');
          jobStep('acme', 'running', 'ACME HTTP-01 + TLS-ALPN-01 via Caddy');
          jobLog('ACME request sent: Caddy asks Let\'s Encrypt (HTTP-01 on :80, TLS-ALPN-01 on :443)');
        } else {
          effectiveProvider = 'certbot';
          await aptInstall(['nginx', 'certbot', 'python3-certbot-nginx']);
          fs.mkdirSync(path.dirname(NGINX_SITE), { recursive: true });
          fs.writeFileSync(NGINX_SITE, buildNginxSite(domain, interimBackend), 'utf8');
          const siteEnabled = '/etc/nginx/sites-enabled/anytls-panel';
          try {
            fs.unlinkSync(siteEnabled);
          } catch {}
          fs.symlinkSync(NGINX_SITE, siteEnabled);
          await execFileAsync('nginx', ['-t'], 30000);
          await execFileAsync('systemctl', ['reload', 'nginx'], 60000).catch(async () => {
            await execFileAsync('systemctl', ['restart', 'nginx'], 60000);
          });
          jobStep('proxy', 'done', 'Managed nginx site written and reloaded');
          jobStep('acme', 'running', 'ACME HTTP-01 via certbot+nginx');
          jobLog('ACME request sent: certbot HTTP-01 challenge on port 80');
          await execFileAsync(
            'certbot',
            ['--nginx', '-d', domain, '--non-interactive', '--agree-tos', '--register-unsafely-without-email', '--redirect'],
            600000,
          );
          jobStep('acme', 'done', 'Certificate issued by ACME (HTTP-01)');
          jobLog('ACME: certificate issued; installing it on the proxy site');
          await writeProxySite(domain, 'certbot', interimBackend, httpsPort, { subOnly: true });
        }
      }

      jobStep('wait', 'running', `Waiting for https://${domain} to answer with a valid certificate`);
      jobLog(`Waiting for issuance: probing https://${domain} on this server every 5s (timer is real)`);
      const ok = await verifyHttpsUrl(`https://${domain}/api/system-info`, 18, (attempt, attempts, error) => {
        jobLog(`Issuance check ${attempt}/${attempts}: not ready yet${error ? ` (${error})` : ''}`);
      });
      if (!ok) {
        fail(
          `Certificate/proxy configured for ${domain} but https://${domain} did not answer yet. Check: DNS A record -> ${cachedServerIp}, ports 80, 443 and ${httpsPort} open in the server firewall AND the provider panel, then use "Check status" or run: sudo tip-ui (SSL menu). Caddy keeps retrying issuance automatically.`,
        );
        return;
      }
      jobStep('wait', 'done', 'HTTPS answers with a valid certificate');
      if (sslJob?.steps.find((x) => x.id === 'acme')?.status === 'running') {
        jobStep('acme', 'done', 'Certificate issued by ACME');
      }
      jobStep('install', 'running', 'Installing certificate on panel + subscription');
      const info = await certInfo(domain);
      const expiresAt = info.expiresAt;
      appData.publicHost = domain;
      setSsl({
        domain,
        provider: effectiveProvider,
        status: 'active',
        httpsPort,
        expiresAt,
        issuer: info.issuer,
        issuedAt: info.issuedAt,
        certDomains: info.certDomains,
        lastError: null,
      });
      jobStep('install', 'done', `Panel https://${domain}:${httpsPort}/secret-path, subscription https://${domain}/sub/...`);
      jobStep('verify', 'running', 'Final SAN/expiry verification');
      jobLog(
        `Certificate verified: issuer=${info.issuer || '?'} issued=${info.issuedAt || '?'} expires=${expiresAt || '?'} domains=${info.certDomains.join(',') || domain}`,
      );
      jobStep('verify', info.certValid ? 'done' : 'error', info.certValid ? 'SAN covers the domain, certificate in date' : 'Certificate check failed');
      if (sslJob) sslJobFinish(sslJob, info.certValid);
      addAudit(
        appData,
        'ssl.setup',
        `${domain} via ${effectiveProvider}, panel ${buildPanelHttpsUrl(domain, httpsPort, basePath())}, expires ${expiresAt || 'unknown'}`,
      );
      saveData(appData);
      console.log(`[Panel] HTTPS active for ${domain} via ${effectiveProvider}; panel ${panelPublicUrl()}.`);
      // Move this process to the internal backend so the proxy can own the
      // public HTTPS port; startup reconciliation finishes the layout.
      if (PORT !== backendPort && canManageSystem() && updateUnitListen(backendPort, '127.0.0.1')) {
        console.log('[Panel] Restarting on internal backend to finish the HTTPS layout.');
        setTimeout(() => process.exit(0), 1500);
      }
    } catch (err: any) {
      const detail = redactLogText(String(err?.stderr || err?.message || err), [cloudflareToken]).slice(0, 400);
      fail(`SSL setup error: ${detail}`);
    } finally {
      sslJobRunning = false;
    }
  }

  api.get('/ssl/status', requireAuth, async (req: Request, res: Response) => {
    refreshExternalSslState();
    const ssl = appData.ssl || { ...EMPTY_SSL };
    let live: { reachable: boolean; certValid: boolean; expiresAt: string | null; error: string | null } | null = null;
    if (req.query.live === '1' && ssl.domain) {
      // Loopback probe with SNI (no NAT-hairpin dependency); a valid
      // certificate settles pending -> active unconditionally (1.0.8).
      live = await probeHttpsLoopbackRetry(ssl.domain, 443, '/api/system-info');
      const settled = sslStateAfterLiveCheck(appData.ssl || ssl, live);
      if (JSON.stringify(settled) !== JSON.stringify(appData.ssl)) {
        appData.ssl = { ...settled, updatedAt: new Date().toISOString() };
        if (settled.status === 'active') appData.publicHost = settled.domain;
        saveData(appData);
      }
    }
    res.json({
      ssl: appData.ssl || ssl,
      daysLeft: sslDaysLeft((appData.ssl || ssl).expiresAt),
      publicHost: appData.publicHost,
      serverIp: cachedServerIp,
      panelPort: appData.panelPort,
      panelBasePath: basePath(),
      panelUrl: panelPublicUrl(),
      isStandalone: isStandalone(),
      jobRunning: sslJobRunning,
      job: sslJob,
      live,
    });
  });

  api.post('/ssl/setup', requireAuth, (req: Request, res: Response) => {
    const domainCheck = validateSslDomain(req.body?.domain);
    if (!domainCheck.ok) {
      res.status(400).json({ error: domainCheck.error, field: 'domain' });
      return;
    }
    const provider = req.body?.provider === 'cloudflare' ? 'cloudflare' : req.body?.provider === 'certbot' ? 'certbot' : 'caddy';
    const cloudflareToken = typeof req.body?.cloudflareToken === 'string' ? req.body.cloudflareToken.trim() : '';
    if (provider === 'cloudflare' && cloudflareToken.length < 20) {
      res.status(400).json({ error: 'Cloudflare API token (Zone:DNS:Edit) is required for the Cloudflare method', field: 'cloudflareToken' });
      return;
    }
    if (appData.panelPort === 80) {
      res.status(400).json({
        error:
          'Panel port 80 cannot be the HTTPS panel port (port 80 is needed for certificate issuance). Change the panel port in Settings first.',
        field: 'panelPort',
      });
      return;
    }
    const conflicts = findSslPortConflicts(appData.configs, appData.ssl?.httpsPort || appData.panelPort);
    if (conflicts.length) {
      res.status(409).json({ error: sslPortConflictMessage(conflicts), field: 'port', conflicts });
      return;
    }
    if (!sslGate(req, res)) return;
    if (sslJobRunning) {
      res.status(409).json({ error: 'An SSL setup is already running. Wait for it to finish.' });
      return;
    }
    const layout = ensureSslLayoutFields();
    saveData(appData);
    sslJobRunning = true;
    addAudit(appData, 'ssl.setup-started', `${domainCheck.value} via ${provider}`);
    saveData(appData);
    runSslSetup(domainCheck.value, provider, cloudflareToken, req.body?.confirmDnsMismatch === true).catch(() => {});
    res.status(202).json({
      success: true,
      started: true,
      domain: domainCheck.value,
      panelBasePath: basePath(),
      generatedSecretPath: layout.generatedPath,
      panelUrl: buildPanelHttpsUrl(domainCheck.value, layout.httpsPort, basePath()),
      message:
        `SSL setup started. When it finishes the panel opens at ` +
        `${buildPanelHttpsUrl(domainCheck.value, layout.httpsPort, basePath())} ` +
        `(subscription stays at https://${domainCheck.value}/sub/...). The panel restarts once during setup.`,
    });
  });

  api.post('/ssl/renew', requireAuth, async (req: Request, res: Response) => {
    if (!sslGate(req, res)) return;
    const ssl = appData.ssl || EMPTY_SSL;
    if (!ssl.domain) {
      res.status(400).json({ error: 'No SSL domain is configured yet' });
      return;
    }
    try {
      if (ssl.provider === 'cloudflare' || ssl.provider === 'certbot') {
        await execFileAsync('certbot', ['renew', '--cert-name', ssl.domain], 600000);
      }
      if (appData.panelBackendPort) {
        await writeProxySite(ssl.domain, ssl.provider, appData.panelBackendPort, ssl.httpsPort || appData.panelPort);
      } else if (commandExists('caddy')) {
        await reloadCaddy();
      }
      const info = await certInfo(ssl.domain);
      setSsl({
        expiresAt: info.expiresAt || ssl.expiresAt,
        issuer: info.issuer || ssl.issuer || null,
        issuedAt: info.issuedAt || ssl.issuedAt || null,
        certDomains: info.certDomains.length ? info.certDomains : ssl.certDomains || [],
        lastError: null,
      });
      addAudit(appData, 'ssl.renew', ssl.domain);
      saveData(appData);
      res.json({ success: true, ssl: appData.ssl, panelUrl: panelPublicUrl(), message: 'Renewal check done. Caddy/certbot renew automatically before expiry.' });
    } catch (err: any) {
      res.status(500).json({ error: `Renew failed: ${String(err?.stderr || err?.message || err).slice(0, 300)}` });
    }
  });

  api.post('/ssl/remove', requireAuth, async (req: Request, res: Response) => {
    if (!sslGate(req, res)) return;
    const ssl = appData.ssl || EMPTY_SSL;
    try {
      // Remove every managed proxy site, whichever provider created it:
      // a leftover nginx/Caddy site used to resurrect a recovered
      // "pending" SSL state right after removal (1.0.8).
      for (const file of [CADDY_SITE, NGINX_SITE, '/etc/nginx/sites-enabled/anytls-panel']) {
        try { fs.unlinkSync(file); } catch {}
      }
      if (commandExists('caddy')) await reloadCaddy().catch(() => {});
      if (commandExists('nginx')) await execFileAsync('systemctl', ['reload', 'nginx'], 60000).catch(() => {});
      if (appData.publicHost === ssl.domain || appData.publicHost === detectManagedProxyDomain()) appData.publicHost = '';
      const hadBackend = Boolean(appData.panelBackendPort);
      delete appData.panelBackendPort;
      setSsl({ ...EMPTY_SSL });
      addAudit(appData, 'ssl.remove', ssl.domain || '(none)');
      saveData(appData);
      // Secret path is kept; the panel returns to IP:panelPort/secret-path.
      let restartScheduled = false;
      if (hadBackend && canManageSystem() && updateUnitListen(appData.panelPort, null)) {
        restartScheduled = true;
        setTimeout(() => process.exit(0), 1500);
      }
      res.json({
        success: true,
        restartScheduled,
        panelBasePath: basePath(),
        panelUrl: panelPublicUrl(),
        message: `Domain HTTPS removed. Panel stays at ${panelPublicUrl()} (secret path kept).`,
      });
    } catch (err: any) {
      res.status(500).json({ error: `Remove failed: ${String(err?.message || err).slice(0, 300)}` });
    }
  });

  // 1.1.1 group resolution: an explicit groupId from "add second protocol",
  // else a same-remark config joins that user's group (one subscription
  // with every protocol side by side). Creating never replaces a config.
  const resolveGroupId = (remark: string, requested: unknown): string | undefined => {
    if (typeof requested === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(requested)) {
      const member = appData.configs.find((c) => configGroupKey(c) === `g:${requested}` || c.id === requested);
      if (member) return member.groupId || member.id;
    }
    const sameName = appData.configs.find(
      (c) => c.remark.trim().toLowerCase() === remark.trim().toLowerCase(),
    );
    return sameName ? sameName.groupId || sameName.id : undefined;
  };

  // -------------------------------------------------- Configs CRUD
  // TLS center (1.2.0): panel certificate + Reality destinations + AnyTLS
  // SNIs + every config's current TLS/SNI selection, in one place.
  api.get('/tls-center', requireAuth, (_req: Request, res: Response) => {
    res.json(
      buildTlsCenterView({
        ssl: appData.ssl,
        tlsCenter: appData.tlsCenter,
        configs: appData.configs,
      }),
    );
  });

  api.put('/tls-center', requireAuth, (req: Request, res: Response) => {
    const validated = validateTlsCenterInput(req.body || {});
    if (!validated.ok) {
      res.status(400).json({ error: validated.error, field: validated.field });
      return;
    }
    // Catalog only: existing configs keep their stored SNI/dest even if
    // an entry is removed here; nothing running is restarted or broken.
    appData.tlsCenter = validated.value;
    addAudit(
      appData,
      'tls-center.update',
      `realityDests=${validated.value.realityDests.length} anytlsSnis=${validated.value.anytlsSnis.length}`,
    );
    saveData(appData);
    res.json(
      buildTlsCenterView({
        ssl: appData.ssl,
        tlsCenter: appData.tlsCenter,
        configs: appData.configs,
      }),
    );
  });

  // Outbounds + routing (1.2.5): chained SOCKS/HTTP, WARP/WireGuard and
  // domain/IP/protocol rules. Secrets are write-only (masked view out,
  // empty secret keeps the stored value). Saving restarts only the
  // engines that actually apply outbound settings.
  api.get('/outbounds', requireAuth, (_req: Request, res: Response) => {
    res.json(outboundViewWithRuntime());
  });

  // Test one Tor/Psiphon outbound: real exit probe through its local
  // SOCKS (starts transiently when unused, stops again afterwards).
  api.post('/outbounds/:id/test', requireAuth, async (req: Request, res: Response) => {
    const settings = normalizeOutboundSettings(appData.outboundSettings);
    const def = settings.outbounds.find((o) => o.id === req.params.id);
    if (!def || !isLocationOutboundType(def.type)) {
      res.status(404).json({ error: 'Tor/Psiphon outbound not found' });
      return;
    }
    reconcileLocationSidecars();
    const runtime = await locationSidecars.test(def.id);
    addAudit(appData, 'outbounds.test', `${def.name} (${def.type} ${def.country}) -> ${runtime?.state || 'unknown'}${runtime?.exitCountry ? ` exit=${runtime.exitCountry}` : ''}`);
    saveData(appData);
    res.json({ ...outboundViewWithRuntime(), tested: def.id, runtime: runtime || null });
  });

  api.put('/outbounds', requireAuth, async (req: Request, res: Response) => {
    const validated = validateOutboundSettingsInput(req.body || {}, appData.outboundSettings);
    if (!validated.ok) {
      res.status(400).json({ error: validated.error, field: validated.field });
      return;
    }
    const before = JSON.stringify(normalizeOutboundSettings(appData.outboundSettings));
    const after = JSON.stringify(validated.value);
    appData.outboundSettings = validated.value;
    addAudit(
      appData,
      'outbounds.update',
      `${outboundSummary(validated.value)} outbounds=${validated.value.outbounds.length}`,
    );
    saveData(appData);
    reconcileLocationSidecars();
    let restarted = 0;
    if (before !== after) {
      const primaries = new Map<string, StoredConfig>();
      for (const cfg of appData.configs) {
        const primary = inboundPrimary(cfg);
        primaries.set(primary.id, primary);
      }
      beginCoreBatch();
      try {
        for (const primary of primaries.values()) {
          const support = outboundEngineSupport(primary.protocol, sharedInbound(primary));
          if (support.directOnly) continue;
          if (!activeProcesses.has(primary.id)) continue;
          if (await startAnyTlsServer(primary, 'outbound settings changed')) restarted++;
        }
      } finally {
        await endCoreBatch();
      }
    }
    reconcileLocationSidecars();
    res.json({ ...outboundViewWithRuntime(), restarted });
  });

  // Kernel server settings (AmneziaWG): one
  // kernel interface per protocol, per-peer counting. Server private
  // key is never returned; rotating it needs the admin password and
  // every client must refresh its config (AmneziaWG rotation also
  // regenerates the obfuscation parameters).
  const kernelStatusPayload = async (kind: KernelProtocol) => {
    // Read-only: merely opening the section must not create a server
    // key/interface. The key is created on first user, settings save,
    // rotate or subscription heal.
    const spec = KERNEL_SPECS[kind];
    const view = buildAmneziaWgView(appData.amneziawg, appData.configs);
    return {
      ...view,
      installed: Boolean(getKernelBinaryPath(kind)),
      moduleLoaded: amneziaWgModuleLoaded(),
      interfaceUp: await kernelInterfaceUp(kind),
      syncOk: kernelSyncState[kind].ok,
      syncError: kernelSyncState[kind].error || null,
      lastSyncAt: kernelSyncState[kind].at,
      countingNote:
        `Traffic is counted exactly per peer from the kernel (${spec.binaryName} show transfer); personal cap, expiry and disable apply per user. Egress is NAT direct; outbound routing does not apply to kernel ${spec.label}.` +
        ' AmneziaWG is UDP: it may be restricted on Iranian networks, and the UDP port must be open in the provider firewall.',
    };
  };

  const registerKernelSettingsRoutes = (kind: KernelProtocol) => {
    const spec = KERNEL_SPECS[kind];
    const base = '/amneziawg';
    api.get(base, requireAuth, async (_req: Request, res: Response) => {
      res.json(await kernelStatusPayload(kind));
    });

    api.put(base, requireAuth, async (req: Request, res: Response) => {
      const validated = validateAmneziaWgSettingsInput(req.body || {});
      if (!validated.ok) {
        res.status(400).json({ error: validated.error, field: validated.field });
        return;
      }
      const next = validated.value;
      const sslActive = appData.ssl?.status === 'active' || appData.ssl?.status === 'pending';
      if (sslActive && next.port === 443) {
        res.status(409).json({ error: `UDP 443 is reserved by the domain-HTTPS reverse proxy (Caddy HTTP/3); choose another ${spec.label} port`, field: 'port' });
        return;
      }
      const clash = appData.configs.find(
        (c) => normalizeProtocol(c.protocol) !== kind &&
          (isUdpProtocol(c.protocol) || normalizeProtocol(c.protocol) === 'ss2022') &&
          next.port >= c.port && next.port <= (c.portRangeEnd || c.port),
      );
      if (clash) {
        res.status(409).json({ error: `UDP port ${next.port} is already used by config "${clash.remark}"`, field: 'port' });
        return;
      }
      const before = kernelSettings(kind);
      // Capacity pre-check BEFORE mutating anything: shrinking the
      // subnet must fail cleanly, never half-readdress peers in memory.
      {
        const probe: WireGuardSettings = { ...before, subnet: next.subnet };
        const all = appData.configs.filter((c) => normalizeProtocol(c.protocol) === kind);
        const kept = new Set(
          all.map((c) => peerGet(c, kind, 'Address') || '').filter((a) => isValidWireGuardAddress(probe, a)),
        );
        const needing = all.length - all.filter((c) => peerGet(c, kind, 'Address') && kept.has(peerGet(c, kind, 'Address'))).length;
        const prefix = Number(next.subnet.split('/')[1]);
        const capacity = 2 ** (32 - prefix) - 3; // hosts .2 .. broadcast-1
        if (kept.size + needing > capacity) {
          res.status(409).json({
            error: `${spec.label} subnet ${next.subnet} holds ${capacity} peers but ${all.length} ${spec.label} users exist; choose a larger subnet`,
            field: 'subnet',
          });
          return;
        }
      }
      const settings = ensureKernelServerKey(kind);
      settings.port = next.port;
      settings.subnet = next.subnet;
      settings.dns = next.dns;
      settings.mtu = next.mtu;
      let obfuscationChanged = false;
      {
        const awgSettings = settings as AmneziaWgSettings;
        const wanted = (next as { obfuscation?: unknown }).obfuscation;
        if (wanted && JSON.stringify(wanted) !== JSON.stringify(awgSettings.obfuscation)) {
          awgSettings.obfuscation = wanted as AmneziaWgSettings['obfuscation'];
          obfuscationChanged = true;
        }
        appData.amneziawg = awgSettings;
      }
      // Peers keep their address when it still fits; otherwise they are
      // re-addressed lowest-first and clients must refresh the profile.
      let readdressed = 0;
      const kernelConfigs = appData.configs
        .filter((c) => normalizeProtocol(c.protocol) === kind)
        .sort((a, b) => String(a.createdAt).localeCompare(String(b.createdAt)));
      for (const cfg of kernelConfigs) {
        cfg.port = next.port;
        if (!isValidWireGuardAddress(settings, peerGet(cfg, kind, 'Address') || '')) {
          peerSet(cfg, kind, 'Address', undefined);
          const err = prepareKernelConfig(kind, cfg);
          if (err) {
            res.status(409).json({ error: err, field: 'subnet' });
            return;
          }
          readdressed++;
        }
      }
      addAudit(
        appData, `${kind}.settings`,
        `port ${next.port}/udp subnet ${next.subnet} dns ${next.dns.join(',')} mtu ${next.mtu}${readdressed ? ` readdressed=${readdressed}` : ''}${obfuscationChanged ? ' obfuscation=custom' : ''}`,
      );
      saveData(appData);
      if (before.port !== next.port) await ufwDelete(before.port, kind).catch(() => {});
      const live = kernelConfigs.filter((c) => c.status === 'active' && !isExpired(c));
      let restarted = false;
      if (live.length) restarted = await startAnyTlsServer(live[0], `${kind} settings changed`);
      res.json({ ...(await kernelStatusPayload(kind)), restarted, readdressed });
    });

    api.post(`${base}/rotate-key`, requireAuth, async (req: Request, res: Response) => {
      const body = req.body || {};
      if (typeof body.currentPassword !== 'string' || !body.currentPassword) {
        res.status(400).json({ error: `Current password is required to rotate the ${spec.label} server key` });
        return;
      }
      if (!verifyAdminPassword(body.currentPassword)) {
        res.status(400).json({ error: 'Incorrect current password' });
        return;
      }
      const settings = kernelSettings(kind);
      const kp = generateWireGuardKeyPair();
      settings.serverPrivateKey = kp.privateKey;
      settings.serverPublicKey = kp.publicKey;
      // Fresh obfuscation parameters with the fresh key: clients
      // must refresh either way, and stale parameters never linger.
      (settings as AmneziaWgSettings).obfuscation = generateAmneziaObfuscation();
      appData.amneziawg = settings as AmneziaWgSettings;
      addAudit(appData, `${kind}.rotate-key`, `${spec.label} server key rotated with fresh obfuscation parameters; clients must refresh their config`);
      saveData(appData);
      const live = appData.configs.filter(
        (c) => normalizeProtocol(c.protocol) === kind && c.status === 'active' && !isExpired(c),
      );
      let restarted = false;
      if (live.length) restarted = await startAnyTlsServer(live[0], `${kind} server key rotated`);
      res.json({ ...(await kernelStatusPayload(kind)), restarted });
    });
  };
  registerKernelSettingsRoutes('amneziawg');

  api.get('/configs', requireAuth, async (req: Request, res: Response) => {
    await expireOverdueConfigs();
    const q = typeof req.query.q === 'string' ? req.query.q : '';
    res.json({
      configs: appData.configs
        .filter((c) => matchesSearch(q, [c.remark, c.protocol, c.port, c.userGroup, c.externalRef, ...(c.tags || [])]))
        .map(toAdminConfig),
      serverIp: cachedServerIp,
      publicHost: appData.publicHost,
      panelPort: appData.panelPort,
      settings: appData.settings,
      panelBasePath: basePath(),
      panelUrl: panelPublicUrl(),
      ssl: appData.ssl || { ...EMPTY_SSL },
      tlsCenter: normalizeTlsCenter(appData.tlsCenter, appData.configs),
      binaryInstalled: Boolean(getAnyTlsBinaryPath()),
      hysteriaInstalled: Boolean(getHysteriaBinaryPath()),
      sshInstalled: Boolean(getSshdBinaryPath()),
      xrayInstalled: Boolean(getXrayBinaryPath()),
      singboxInstalled: Boolean(getSingBoxBinaryPath()),
      amneziawgInstalled: Boolean(getAmneziaWgBinaryPath()),
      amneziawg: buildAmneziaWgView(appData.amneziawg, appData.configs),
      onlineCount: new Set(appData.configs.filter((c) => isRecentlyOnline(c)).map((c) => configGroupKey(c))).size,
      activeUsersCount: new Set(appData.configs.filter((c) => c.status === 'active' && !isExpired(c)).map((c) => configGroupKey(c))).size,
      totalUsersCount: new Set(appData.configs.map((c) => configGroupKey(c))).size,
      protocolStats: protocolTrafficStats(appData.configs),
      inbounds: ensureInboundTemplates().map((t) => inboundView(t)),
    });
  });

  const findFreeTcpPort = (from: number): number => {
    let port = from;
    while (port < 65535 && portConflict(port, undefined, 'vless')) port++;
    return port;
  };
  // Reality rotation (1.1.8): one dest per Reality inbound, so extra dests
  // become sibling sub-configs (own port/keys) under the same profile;
  // the subscription collapses them into one urltest group.
  const createRealitySiblings = async (
    base: StoredConfig,
    dests: string[],
  ): Promise<StoredConfig[]> => {
    const created: StoredConfig[] = [];
    const groupId = base.groupId || base.id;
    base.groupId = groupId;
    for (const dest of dests) {
      const port = findFreeTcpPort(20000 + created.length * 100);
      const validated = validateConfigInput({
        remark: base.remark, protocol: 'vless', port,
        sni: dest, sniList: [dest],
        trafficLimitGB: base.trafficLimitGB, expireDays: base.expireDays,
        notes: base.notes, tags: base.tags, insecure: true,
      userGroup: base.userGroup, expireOnFirstUse: base.expireOnFirstUse, trafficResetDays: base.trafficResetDays, outboundId: base.outboundId, deviceLimit: base.deviceLimit,
      });
      if (!validated.ok) continue;
      const sibling = createStoredConfig(validated, groupId);
      sibling.subToken = base.subToken;
      sibling.expireAt = base.expireAt;
      appData.configs.unshift(sibling);
      created.push(sibling);
    }
    if (created.length) {
      saveData(appData);
      for (const sibling of created) {
        await nftAddConfigRules(sibling.port, 'vless');
        await startAnyTlsServer(sibling, 'reality rotation dest');
      }
    }
    return created;
  };


  // Location rotation + All protocols (1.2.22): beside the direct entry
  // of every supported protocol, a twin inbound egresses via one chosen
  // Tor/Psiphon location, so the subscription carries Direct + location
  // side by side and the user picks/rotates in the client. Engines that
  // cannot egress via a location (single AnyTLS, SSH, kernel WG/AWG)
  // honestly stay direct-only.
  const locationOutbounds = () =>
    normalizeOutboundSettings(appData.outboundSettings).outbounds
      .filter((o) => o.enabled && isLocationOutboundType(o.type));
  // Multi-location rotation (1.2.23): EVERY Tor/Psiphon location the
  // admin added can twin every supported protocol at once (4 Tor +
  // 4 Psiphon = 8 location entries beside Direct), not just one.
  const resolveLocationRotationIds = (body: any): { ids: string[]; error?: string } => {
    const all = locationOutbounds();
    let wanted: string[] = [];
    if (Array.isArray(body?.locationRotationOutboundIds)) {
      wanted = body.locationRotationOutboundIds.filter((x: unknown) => typeof x === 'string' && x);
    } else if (typeof body?.locationRotationOutboundId === 'string' && body.locationRotationOutboundId) {
      wanted = [body.locationRotationOutboundId];
    } else if (body?.locationRotation === true) {
      wanted = all.map((o) => o.id);
    }
    wanted = [...new Set(wanted)];
    for (const id of wanted) {
      if (!all.some((o) => o.id === id)) {
        return { ids: [], error: 'Chosen location outbound does not exist, is disabled, or is not Tor/Psiphon' };
      }
    }
    return { ids: wanted };
  };
  const createLocationTwins = async (base: StoredConfig, outboundIds: string[]): Promise<StoredConfig[]> => {
    const twins: StoredConfig[] = [];
    for (const id of outboundIds) {
      const twin = await createLocationTwin(base, id);
      if (twin) twins.push(twin);
    }
    return twins;
  };
  const freePortForProtocol = (protocol: ConfigProtocol): number => {
    let port = 20000;
    while (port < 65436 && portConflict(port, undefined, protocol, protocol === 'hysteria2' ? port + 99 : undefined)) port += 100;
    return port;
  };
  const defaultSniFor = (protocol: ConfigProtocol): string =>
    protocol === 'anytls'
      ? normalizeTlsCenter(appData.tlsCenter, appData.configs).anytlsSnis[0] || DEFAULT_SNI
      : protocol === 'vless' || protocol === 'shadowtls'
        ? normalizeTlsCenter(appData.tlsCenter, appData.configs).realityDests[0] || DEFAULT_REALITY_SNI
        : '';
  const createLocationTwin = async (base: StoredConfig, outboundId: string): Promise<StoredConfig | null> => {
    const protocol = normalizeProtocol(base.protocol);
    if (!supportsLocationEgress(protocol) || base.locationTwin) return null;
    const members = groupMembers(appData.configs, base);
    if (members.some((m) => normalizeProtocol(m.protocol) === protocol && m.locationTwin && m.outboundId === outboundId)) return null;
    const port = freePortForProtocol(protocol);
    const validated = validateConfigInput({
      remark: base.remark, protocol, port,
      password: base.password,
      sni: base.sni || defaultSniFor(protocol),
      sniList: base.sni ? [base.sni] : [],
      tlsSource: base.tlsSource,
      trafficLimitGB: base.trafficLimitGB, expireDays: base.expireDays,
      notes: base.notes, tags: base.tags, insecure: base.insecure,
      userGroup: base.userGroup, expireOnFirstUse: base.expireOnFirstUse,
      trafficResetDays: base.trafficResetDays, deviceLimit: base.deviceLimit,
      outboundId,
      obfsEnabled: protocol === 'hysteria2' ? Boolean(base.obfsPassword) : undefined,
      obfsPassword: protocol === 'hysteria2' ? base.obfsPassword : undefined,
      portHopping: protocol === 'hysteria2' ? Boolean(base.portRangeEnd) : undefined,
      portRangeEnd: protocol === 'hysteria2' && base.portRangeEnd ? port + 99 : undefined,
      hopIntervalSec: base.hopIntervalSec,
      tuicCongestion: base.tuicCongestion,
    });
    if (!validated.ok) return null;
    if (portConflict(validated.value.port, undefined, protocol, validated.value.portRangeEnd)) return null;
    const groupId = base.groupId || base.id;
    base.groupId = groupId;
    const twin = createStoredConfig(validated, groupId);
    twin.locationTwin = true;
    twin.subToken = base.subToken;
    twin.expireAt = base.expireAt;
    appData.configs.unshift(twin);
    addAudit(appData, 'config.location-twin', `${twin.remark} +${protocol} location twin port ${twin.port} via ${outboundId}`);
    saveData(appData);
    await nftAddConfigRules(twin.port, protocol, twin.portRangeEnd);
    await startAnyTlsServer(twin, 'location rotation twin');
    return twin;
  };

  // --- Inbounds section (1.2.35) -------------------------------------
  // Template inbounds created/edited in their own section; a user's
  // membership is their StoredConfig stamped inboundTemplateId.
  function ensureInboundTemplates(): StoredInbound[] {
    const outboundDefs = normalizeOutboundSettings(appData.outboundSettings).outbounds;
    const before = appData.configs.map((c) => c.inboundTemplateId || '').join(',');
    const templates = buildInboundTemplatesFromConfigs(
      appData.configs,
      (id) => {
        const def = outboundDefs.find((o) => o.id === id);
        return def ? locationOutboundLabel(def) : id;
      },
      () => 'inb-' + crypto.randomBytes(6).toString('hex'),
      normalizeStoredInbounds(appData.inbounds),
    );
    const changed =
      JSON.stringify(appData.inbounds || null) !== JSON.stringify(templates) ||
      appData.configs.map((c) => c.inboundTemplateId || '').join(',') !== before;
    appData.inbounds = templates;
    if (changed) saveData(appData);
    return templates;
  }
  function inboundClientView(m: StoredConfig) {
    const admin = toAdminConfig(m);
    return {
      configId: m.id,
      remark: m.remark,
      groupId: m.groupId || m.id,
      port: m.port,
      status: m.status,
      online: admin.online,
      trafficUsedBytes: m.trafficUsedBytes || 0,
      trafficLimitGB: m.trafficLimitGB,
      expireAt: m.expireAt,
      expireDays: m.expireDays,
      deviceLimit: m.deviceLimit || 0,
      ipLimit: m.ipLimit || 0,
      overIpLimit: admin.overIpLimit,
      recentIpCount: admin.recentIpCount,
      processStatus: admin.processStatus,
      subUrlPath: admin.subUrlPath,
    };
  }
  function inboundView(tpl: StoredInbound, withClients = false) {
    const members = inboundTemplateMembers(appData.configs, tpl.id);
    const outboundDef = normalizeOutboundSettings(appData.outboundSettings).outbounds
      .find((o) => o.id === tpl.outboundId);
    const ports = [...new Set(members.map((m) => m.port))].sort((a, b) => a - b);
    return {
      ...tpl,
      obfsPassword: undefined,
      hasObfsPassword: Boolean(tpl.obfsPassword),
      transport: tpl.transport && tpl.transport !== 'tcp'
        ? tpl.transport : inboundTransportOf(tpl.protocol),
      capability: NEW_PROTOCOL_CAPABILITIES[tpl.protocol] || null,
      protocolLabel: protocolLabel(tpl.protocol),
      outboundName: outboundDef ? outboundDef.name : tpl.outboundId,
      outboundType: outboundDef ? outboundDef.type : 'direct',
      userCount: new Set(members.map((m) => configGroupKey(m))).size,
      clientCount: members.length,
      onlineCount: new Set(members.filter((m) => inboundClientView(m).online).map((m) => configGroupKey(m))).size,
      trafficUsedBytes: members.reduce((a, m) => a + Math.max(0, m.trafficUsedBytes || 0), 0),
      ports,
      status: !tpl.enabled ? 'disabled' : members.length === 0 ? 'no-users'
        : members.some((m) => processStatusFor(m) === 'running') ? 'running' : 'stopped',
      ...(withClients ? { clients: members.map(inboundClientView) } : {}),
    };
  }
  function validateInboundBody(
    body: any,
    existing?: StoredInbound,
  ): { ok: true; value: StoredInbound } | { ok: false; status: number; error: string; field: string } {
    const bad = (error: string, field: string, status = 400): { ok: false; status: number; error: string; field: string } => ({ ok: false, status, error, field });
    const protocol = body.protocol !== undefined ? body.protocol : existing?.protocol;
    if (![...ALL_CONFIG_PROTOCOLS, 'mtproto', 'http', 'socks', 'dokodemo', 'tun'].includes(protocol)) return bad('protocol must be a known protocol', 'protocol');
    if (body.transport !== undefined && body.transport !== 'tcp' && !transportAppliesTo(protocol)) {
      return bad('mKCP/HTTPUpgrade/XHTTP transports apply to VLESS, VMess and Trojan only', 'transport');
    }
    const members = existing ? inboundTemplateMembers(appData.configs, existing.id) : [];
    if (existing && protocol !== existing.protocol && members.length > 0) {
      return bad('Protocol cannot change while users are attached to this inbound; detach them first', 'protocol', 409);
    }
    const name = body.name !== undefined ? String(body.name).trim() : existing?.name || '';
    if (!name || name.length > 64 || /[\u0000-\u001f\u007f]/.test(name)) return bad('name must be 1-64 characters', 'name');
    const port = body.port !== undefined ? body.port : existing?.port ?? 0;
    if (typeof port !== 'number' || !Number.isInteger(port) || port < 0 || port > 65535) {
      return bad('port must be 0 (auto) or 1-65535', 'port');
    }
    const outboundId = body.outboundId !== undefined ? String(body.outboundId || DIRECT_OUTBOUND_ID) : existing?.outboundId || DIRECT_OUTBOUND_ID;
    const outboundDef = normalizeOutboundSettings(appData.outboundSettings).outbounds.find((o) => o.id === outboundId);
    if (!outboundDef || !outboundDef.enabled) return bad('Chosen outbound/location does not exist or is disabled', 'outboundId');
    if (isLocationOutboundType(outboundDef.type) && !supportsLocationEgress(protocol)) {
      return bad(`${protocolLabel(protocol)} cannot egress via a Tor/Psiphon location (TCP-only exit)`, 'outboundId');
    }
    const portHopping = protocol === 'hysteria2'
      ? (body.portHopping !== undefined ? body.portHopping === true : Boolean(existing?.portHopping))
      : undefined;
    if (port > 0 && protocol !== 'amneziawg') {
      const memberOnPort = members.some((m) => m.port === port);
      if (!memberOnPort) {
        const conflict = portConflict(port, undefined, protocol, portHopping ? port + 99 : undefined);
        if (conflict) return bad(conflict, 'port', 409);
      }
      const tplClash = (appData.inbounds || []).find(
        (t) => t.id !== existing?.id && t.port === port,
      );
      if (tplClash) return bad(`Port ${port} is already the fixed port of inbound "${tplClash.name}"`, 'port', 409);
    }
    const sni = body.sni !== undefined ? String(body.sni).trim().toLowerCase() : existing?.sni ?? defaultSniFor(protocol);
    if (sni.length > 253 || /[\s\u0000-\u001f]/.test(sni)) return bad('sni is invalid', 'sni');
    // Ticked rotating-SNI list (1.2.38): rotation uses only these.
    const sniList = body.sniList !== undefined
      ? normalizeSniRotationList(body.sniList)
      : normalizeSniRotationList(existing?.sniList);
    if (body.sniList !== undefined && Array.isArray(body.sniList)
      && body.sniList.some((x: unknown) => typeof x !== 'string' || !isValidHostname(String(x).trim().toLowerCase()))) {
      return bad('sniList must contain valid hostnames only', 'sniList');
    }
    const sniRotationEnabled = body.sniRotationEnabled !== undefined
      ? body.sniRotationEnabled === true
      : Boolean(existing?.sniRotationEnabled);
    if (sniRotationEnabled && sniList.length < 2) {
      return bad('Tick at least two scanned SNIs to enable rotating SNI', 'sniList');
    }
    const sniRotationIntervalMin = body.sniRotationIntervalMin !== undefined
      ? Number(body.sniRotationIntervalMin)
      : existing?.sniRotationIntervalMin ?? 60;
    if (!Number.isFinite(sniRotationIntervalMin) || sniRotationIntervalMin < 5 || sniRotationIntervalMin > 1440) {
      return bad('sniRotationIntervalMin must be 5..1440', 'sniRotationIntervalMin');
    }
    const now = new Date().toISOString();
    return {
      ok: true,
      value: {
        id: existing?.id || 'inb-' + crypto.randomBytes(6).toString('hex'),
        name,
        protocol,
        port: protocol === 'amneziawg' ? 0 : port,
        enabled: body.enabled !== undefined ? body.enabled === true : existing?.enabled ?? true,
        outboundId,
        sni,
        sniList: sniList.length ? sniList : sni ? [sni] : [],
        sniRotationEnabled: sniRotationEnabled ? true : undefined,
        sniRotationIntervalMin: Math.round(sniRotationIntervalMin),
        sniRotatedAt: existing?.sniRotatedAt || (sniRotationEnabled ? now : undefined),
        insecure: body.insecure !== undefined ? body.insecure === true : existing?.insecure ?? true,
        tlsSource: isTlsSourceProtocol(protocol)
          ? normalizeTlsSource(body.tlsSource !== undefined ? body.tlsSource : existing?.tlsSource)
          : undefined,
        wsPath: protocol === 'vless-ws'
          ? (typeof body.wsPath === 'string' && /^\/[A-Za-z0-9._~-]{1,64}$/.test(body.wsPath) ? body.wsPath : existing?.wsPath)
          : undefined,
        grpcServiceName: protocol === 'vless-grpc'
          ? (typeof body.grpcServiceName === 'string' && /^[A-Za-z0-9._~-]{1,64}$/.test(body.grpcServiceName) ? body.grpcServiceName : existing?.grpcServiceName)
          : undefined,
        obfsEnabled: protocol === 'hysteria2'
          ? (body.obfsEnabled !== undefined ? body.obfsEnabled === true : existing?.obfsEnabled ?? true)
          : undefined,
        obfsPassword: protocol === 'hysteria2'
          ? (typeof body.obfsPassword === 'string' && body.obfsPassword ? body.obfsPassword : existing?.obfsPassword)
          : undefined,
        portHopping,
        hopIntervalSec: protocol === 'hysteria2'
          ? (typeof body.hopIntervalSec === 'number' && body.hopIntervalSec >= 5 && body.hopIntervalSec <= 120 ? body.hopIntervalSec : existing?.hopIntervalSec)
          : undefined,
        tuicCongestion: protocol === 'tuic'
          ? normalizeTuicCongestion(body.tuicCongestion !== undefined ? body.tuicCongestion : existing?.tuicCongestion)
          : undefined,
        ...(transportAppliesTo(protocol)
          ? normalizeTransportSettings({ ...existing, ...body })
          : {}),
        fallbacks: body.fallbacks !== undefined
          ? (normalizeFallbacks(body.fallbacks).length ? normalizeFallbacks(body.fallbacks) : undefined)
          : existing?.fallbacks,
        dokodemoAddress: protocol === 'dokodemo'
          ? (typeof body.dokodemoAddress === 'string' && body.dokodemoAddress.trim() ? body.dokodemoAddress.trim() : existing?.dokodemoAddress || '127.0.0.1')
          : undefined,
        dokodemoPort: protocol === 'dokodemo'
          ? (typeof body.dokodemoPort === 'number' && body.dokodemoPort >= 1 && body.dokodemoPort <= 65535 ? body.dokodemoPort : existing?.dokodemoPort || 443)
          : undefined,
        dokodemoNetwork: protocol === 'dokodemo'
          ? (['tcp', 'udp', 'tcp,udp'].includes(String(body.dokodemoNetwork)) ? String(body.dokodemoNetwork) : existing?.dokodemoNetwork || 'tcp,udp')
          : undefined,
        isDefault: body.isDefault !== undefined ? body.isDefault === true : existing?.isDefault ?? outboundId === DIRECT_OUTBOUND_ID,
        legacy: existing?.legacy,
        createdAt: existing?.createdAt || now,
        updatedAt: now,
      },
    };
  }
  // Create one user's membership (client credential) on a template.
  async function createMembershipForInbound(
    tpl: StoredInbound,
    userBody: any,
    groupId: string | undefined,
    actorLabel: string,
  ): Promise<{ config?: StoredConfig; siblings?: StoredConfig[]; error?: string }> {
    const members = inboundTemplateMembers(appData.configs, tpl.id);
    const sharedTarget = tpl.port > 0
      ? members.find((m) => m.port === tpl.port && normalizeProtocol(m.protocol) === tpl.protocol)
      : undefined;
    const result = await createConfigFromBody({
      remark: userBody.remark,
      protocol: tpl.protocol,
      port: kernelKindOf(tpl.protocol) ? 0 : sharedTarget ? tpl.port : tpl.port > 0 ? tpl.port : freePortForProtocol(tpl.protocol),
      password: undefined,
      sni: tpl.sni || defaultSniFor(tpl.protocol),
      sniList: tpl.sni ? [tpl.sni] : [],
      tlsSource: tpl.tlsSource,
      trafficLimitGB: userBody.trafficLimitGB ?? 0,
      expireDays: userBody.expireDays ?? 0,
      notes: userBody.notes || '',
      tags: userBody.tags || [],
      insecure: tpl.insecure,
      userGroup: userBody.userGroup,
      expireOnFirstUse: userBody.expireOnFirstUse,
      trafficResetDays: userBody.trafficResetDays,
      deviceLimit: userBody.deviceLimit,
      groupId,
      outboundId: tpl.outboundId,
      sharedInboundId: sharedTarget?.id,
      obfsEnabled: tpl.protocol === 'hysteria2' ? tpl.obfsEnabled !== false : undefined,
      obfsPassword: tpl.protocol === 'hysteria2' ? tpl.obfsPassword : undefined,
      portHopping: tpl.protocol === 'hysteria2' ? Boolean(tpl.portHopping) : undefined,
      portRangeEnd: tpl.protocol === 'hysteria2' && tpl.portHopping
        ? (sharedTarget ? sharedTarget.portRangeEnd : (tpl.port > 0 ? tpl.port : freePortForProtocol(tpl.protocol)) + 99)
        : undefined,
      hopIntervalSec: tpl.hopIntervalSec,
      tuicCongestion: tpl.tuicCongestion,
      transport: tpl.transport, transportPath: tpl.transportPath,
      transportHost: tpl.transportHost, mkcpHeaderType: tpl.mkcpHeaderType,
      mkcpSeed: tpl.mkcpSeed, xhttpMode: tpl.xhttpMode,
      fallbacks: tpl.fallbacks,
      dokodemoAddress: tpl.dokodemoAddress, dokodemoPort: tpl.dokodemoPort,
      dokodemoNetwork: tpl.dokodemoNetwork,
      autoRenewDays: userBody.autoRenewDays,
      autoRenewResetTraffic: userBody.autoRenewResetTraffic,
      hwidLimit: userBody.hwidLimit,
    }, actorLabel);
    if (!result.config) return { error: String(result.payload?.error || 'create failed') };
    const cfg = result.config;
    cfg.inboundTemplateId = tpl.id;
    cfg.sniList = tpl.sniList?.length ? tpl.sniList : cfg.sniList;
    const outboundDef = normalizeOutboundSettings(appData.outboundSettings).outbounds.find((o) => o.id === tpl.outboundId);
    cfg.locationTwin = outboundDef && isLocationOutboundType(outboundDef.type) ? true : undefined;
    if (userBody.ipLimit) cfg.ipLimit = userBody.ipLimit;
    if (Array.isArray(userBody.trustedIps)) cfg.trustedIps = userBody.trustedIps;
    let restart = false;
    if (tpl.wsPath && cfg.wsPath !== tpl.wsPath && !sharedTarget) { cfg.wsPath = tpl.wsPath; restart = true; }
    if (tpl.grpcServiceName && cfg.grpcServiceName !== tpl.grpcServiceName && !sharedTarget) { cfg.grpcServiceName = tpl.grpcServiceName; restart = true; }
    saveData(appData);
    if (restart) await startAnyTlsServer(cfg, 'inbound template fields applied');
    return { config: cfg, siblings: result.siblings };
  }
  // Create a whole user from a selected inbound set (dropdown).
  async function createUserFromInbounds(
    body: any,
    actorLabel: string,
  ): Promise<{ status: number; payload: any; config?: StoredConfig; siblings?: StoredConfig[] }> {
    ensureInboundTemplates();
    const ids: string[] = [...new Set((body.inboundIds as unknown[]).filter((x): x is string => typeof x === 'string'))];
    if (!ids.length) {
      return { status: 400, payload: { error: 'inboundIds must select at least one inbound', field: 'inboundIds' } };
    }
    const templates: StoredInbound[] = [];
    for (const id of ids) {
      const tpl = (appData.inbounds || []).find((t) => t.id === id);
      if (!tpl) return { status: 400, payload: { error: `Inbound not found: ${id}`, field: 'inboundIds' } };
      if (!tpl.enabled) return { status: 400, payload: { error: `Inbound "${tpl.name}" is disabled`, field: 'inboundIds' } };
      if (LITE_RAILWAY && !isLiteAllowedProtocol(tpl.protocol)) return { status: 400, payload: { error: 'Railway lite: only VLESS Reality inbound is available', field: 'inboundIds' } };
      templates.push(tpl);
    }
    if (typeof body.remark !== 'string' || !body.remark.trim()) {
      return { status: 400, payload: { error: 'remark is required', field: 'remark' } };
    }
    const groupId = body.groupId || 'grp-' + crypto.randomBytes(6).toString('hex');
    const created: StoredConfig[] = [];
    const skipped: Array<{ inbound: string; reason: string }> = [];
    beginCoreBatch();
    try {
      for (const tpl of templates) {
        const r = await createMembershipForInbound(tpl, body, groupId, actorLabel);
        if (r.config) created.push(r.config, ...(r.siblings || []));
        else skipped.push({ inbound: tpl.name, reason: r.error || 'create failed' });
      }
    } finally {
      await endCoreBatch();
    }
    if (!created.length) {
      return { status: 400, payload: { error: 'No inbound membership could be created', skipped } };
    }
    // One subscription token + expiry for the whole user.
    for (const m of created) {
      m.groupId = groupId;
      m.subToken = created[0].subToken;
      m.expireAt = created[0].expireAt;
    }
    addAudit(appData, 'config.create-inbounds', `${created[0].remark} inbounds x${templates.length} configs x${created.length}${actorLabel}`);
    saveData(appData);
    return {
      status: 201,
      payload: { success: true, config: toAdminConfig(created[0]), created: created.map(toAdminConfig), skipped },
      config: created[0],
      siblings: created.slice(1),
    };
  }

  // Shared by the admin panel and the token API (1.2.6) so both paths
  // create users with identical validation, grouping and process start.
  // actorLabel is '' from the panel, ' via API token "name"' from the API.
  const createConfigFromBody = async (
    rawBody: any,
    actorLabel: string,
  ): Promise<{ status: number; payload: any; config?: StoredConfig; siblings?: StoredConfig[] }> => {
    const body = rawBody || {};
    if (LITE_RAILWAY && !Array.isArray(body.inboundIds)) {
      // Lite: one shared VLESS Reality inbound only. 'all' becomes the
      // single lite config; anything else is honestly rejected.
      if (body.protocol && body.protocol !== 'vless' && body.protocol !== 'all') {
        return { status: 400, payload: { error: 'Railway lite: only VLESS Reality (Xray TCP) is available; UDP/sing-box protocols are disabled', field: 'protocol' } };
      }
      body.protocol = 'vless';
      body.locationRotationOutboundIds = undefined;
      body.locationRotation = undefined;
      body.outboundId = DIRECT_OUTBOUND_ID;
      if (!body.sharedInboundId) {
        const existing = appData.configs.find((c) => isLiteAllowedProtocol(c.protocol));
        if (existing) body.sharedInboundId = existing.id;
        else { body.port = LITE_PORT; if (!body.sni) { body.sni = DEFAULT_REALITY_SNI; body.sniList = [body.sni]; } }
      }
    }
    // Inbounds dropdown (1.2.35): user = memberships of selected inbounds.
    if (Array.isArray(body.inboundIds)) {
      return createUserFromInbounds(body, actorLabel);
    }
    // All protocols (1.2.22): build every protocol for one user in one
    // go, each on its own free port with generated credentials, all in
    // the same profile/subscription. With location rotation each
    // supported protocol also gets its Tor/Psiphon twin beside direct.
    if (body.protocol === 'all') {
      const rotation = resolveLocationRotationIds(body);
      if (rotation.error) return { status: 400, payload: { error: rotation.error, field: 'locationRotationOutboundId' } };
      const created: StoredConfig[] = [];
      const skipped: Array<{ protocol: string; reason: string }> = [];
      const existingDirect = new Set(
        appData.configs
          .filter((c) => c.remark.trim().toLowerCase() === String(body.remark || '').trim().toLowerCase() && !c.locationTwin)
          .map((c) => normalizeProtocol(c.protocol)),
      );
      beginCoreBatch();
      try {
      for (const protocol of ALL_CONFIG_PROTOCOLS) {
        if (existingDirect.has(protocol)) {
          // Still top up its location twin when rotation is on.
          if (rotation.ids.length) {
            const base = appData.configs.find((c) => c.remark.trim().toLowerCase() === String(body.remark || '').trim().toLowerCase() && !c.locationTwin && normalizeProtocol(c.protocol) === protocol);
            const twins = base ? await createLocationTwins(base, rotation.ids) : [];
            created.push(...twins);
          }
          continue;
        }
        const result = await createConfigFromBody({
          ...body,
          protocol,
          port: kernelKindOf(protocol) ? 0 : freePortForProtocol(protocol),
          password: '',
          sni: defaultSniFor(protocol),
          sniList: defaultSniFor(protocol) ? [defaultSniFor(protocol)] : [],
          tlsSource: body.tlsSource,
          obfsEnabled: protocol === 'hysteria2' ? true : undefined,
          obfsPassword: undefined,
          portHopping: protocol === 'hysteria2' ? true : undefined,
          portRangeEnd: undefined,
          awgAddress: undefined,
          sharedInboundId: undefined,
          outboundId: rotation.ids.length ? DIRECT_OUTBOUND_ID : body.outboundId,
          locationRotationOutboundIds: rotation.ids,
          locationRotation: undefined,
        }, actorLabel);
        if (result.config) created.push(result.config, ...(result.siblings || []));
        else skipped.push({ protocol, reason: String(result.payload?.error || 'create failed') });
      }
      } finally {
        await endCoreBatch();
      }
      if (!created.length) {
        return { status: 400, payload: { error: 'No protocol could be created', skipped } };
      }
      addAudit(appData, 'config.create-all', `${created[0].remark} all protocols x${created.length}${rotation.ids.length ? ` +${rotation.ids.length} location twins` : ''}${actorLabel}`);
      saveData(appData);
      return {
        status: 201,
        payload: { success: true, config: toAdminConfig(created[0]), created: created.map(toAdminConfig), skipped },
        config: created[0],
        siblings: created.slice(1),
      };
    }
    const rotation = resolveLocationRotationIds(body);
    if (rotation.error) return { status: 400, payload: { error: rotation.error, field: 'locationRotationOutboundId' } };
    // Rotation means Direct beside location: the main entry is direct.
    if (rotation.ids.length) body.outboundId = DIRECT_OUTBOUND_ID;
    // Shared inbound join (1.2.4): protocol/port/server settings come
    // from the target inbound; the new user keeps own credential,
    // limit, expiry and subscription.
    let joinTarget: StoredConfig | null = null;
    if (typeof body.sharedInboundId === 'string' && body.sharedInboundId) {
      joinTarget = appData.configs.find((c) => c.id === body.sharedInboundId) || null;
      if (!joinTarget) {
        return { status: 404, payload: { error: 'Shared inbound target not found', field: 'sharedInboundId' } };
      }
      if (!isSharedInboundProtocol(joinTarget.protocol)) {
        return { status: 400, payload: { error: 'This protocol cannot run as a shared multi-user inbound', field: 'sharedInboundId' } };
      }
      body.protocol = normalizeProtocol(joinTarget.protocol);
      body.port = joinTarget.port;
      body.sni = joinTarget.sni;
      body.sniList = joinTarget.sniList;
      body.tlsSource = joinTarget.tlsSource;
      body.obfsEnabled = Boolean(joinTarget.obfsPassword);
      body.obfsPassword = joinTarget.obfsPassword;
      body.portHopping = Boolean(joinTarget.portRangeEnd);
      body.portRangeEnd = joinTarget.portRangeEnd;
      body.hopIntervalSec = joinTarget.hopIntervalSec;
      body.tuicCongestion = joinTarget.tuicCongestion;
      body.outboundId = inboundPrimary(joinTarget).outboundId;
    }
    // Kernel protocols always join their one interface: the settings
    // port is authoritative, whatever port the client suggested.
    const createKernelKind = kernelKindOf(body.protocol);
    if (createKernelKind && !joinTarget) {
      body.port = kernelSettings(createKernelKind).port;
      body.sni = '';
      body.sniList = [];
    }
    const validated = validateConfigInput(body);
    if (!validated.ok) {
      return { status: 400, payload: { error: validated.error, field: validated.field } };
    }
    if (validated.value.outboundId) {
      const target = normalizeOutboundSettings(appData.outboundSettings).outbounds
        .find((o) => o.id === validated.value.outboundId);
      if (!target || !target.enabled) {
        return { status: 400, payload: { error: 'Chosen outbound does not exist or is disabled', field: 'outboundId' } };
      }
    }
    const joinInboundId = joinTarget
      ? joinTarget.inboundId || joinTarget.id
      : kernelKindOf(validated.value.protocol)
        ? KERNEL_SPECS[kernelKindOf(validated.value.protocol) as KernelProtocol].inboundId
        : undefined;
    const conflict = portConflict(validated.value.port, undefined, validated.value.protocol, validated.value.portRangeEnd, joinInboundId);
    if (conflict) {
      return { status: 409, payload: { error: conflict, field: 'port' } };
    }
    const groupId = resolveGroupId(validated.value.remark, body.groupId);
    const config = createStoredConfig(validated, groupId);
    const configKernelKind = kernelKindOf(config.protocol);
    if (configKernelKind) {
      const err = prepareKernelConfig(
        configKernelKind,
        config,
        validated.value.awgAddress,
      );
      if (err) {
        return {
          status: 409,
          payload: { error: err, field: 'awgAddress' },
        };
      }
    }
    if (joinTarget && joinInboundId) {
      // Stamp the target too (first join turns it into an inbound).
      for (const m of inboundMembers(joinTarget)) m.inboundId = joinInboundId;
      config.inboundId = joinInboundId;
      config.inboundUsername = inboundUsernameOf(config);
      // Server settings are the primary's; drop own copies that would
      // shadow them (reality keys, ws path, inner key, ...).
      copyInboundServerSettings(inboundPrimary(joinTarget), config);
      if (normalizeProtocol(config.protocol) === 'ss2022' && !isValidSs2022Key(inboundPrimary(joinTarget).sharedServerKey || '')) {
        inboundPrimary(joinTarget).sharedServerKey = generateSs2022Key();
        config.sharedServerKey = inboundPrimary(joinTarget).sharedServerKey;
      }
    }
    if (groupId) {
      for (const m of appData.configs) {
        if (configGroupKey(m) === `g:${groupId}` || m.id === groupId) {
          m.groupId = groupId;
          // One subscription link for the whole group: the existing link
          // now carries every protocol, nothing already shared breaks.
          config.subToken = m.subToken;
        }
      }
    }
    appData.configs.unshift(config);
    addAudit(
      appData,
      'config.create',
      `${config.remark} ${normalizeProtocol(config.protocol)} port ${config.port}${groupId ? ' (group)' : ''}${joinTarget ? ` (shared inbound ${config.port}, ${inboundMembers(config).length} users)` : ''}${actorLabel}`,
    );
    saveData(appData);
    await nftAddConfigRules(config.port, normalizeProtocol(config.protocol), config.portRangeEnd);
    await startAnyTlsServer(config, joinTarget ? 'shared member joined' : '');
    if (config.externalSubs?.length) {
      await refreshStaleExternalSubs([config], true).catch(() => {});
    }
    let siblings: StoredConfig[] = [];
    if (config.protocol === 'vless' && (config.sniList?.length || 0) > 1) {
      siblings = await createRealitySiblings(config, (config.sniList as string[]).slice(1));
      config.sniList = [config.sni];
      saveData(appData);
    }
    if (rotation.ids.length) {
      siblings = [...siblings, ...(await createLocationTwins(config, rotation.ids))];
    }
    return {
      status: 201,
      payload: { success: true, config: toAdminConfig(config), siblings: siblings.map(toAdminConfig) },
      config,
      siblings,
    };
  };

  api.post('/configs', requireAuth, async (req: Request, res: Response) => {
    const result = await createConfigFromBody(req.body || {}, '');
    res.status(result.status === 201 ? 200 : result.status).json(result.payload);
  });
  // --- Inbounds section API (1.2.35) ---------------------------------
  api.get('/inbounds', requireAuth, (req: Request, res: Response) => {
    const templates = ensureInboundTemplates();
    const q = typeof req.query.q === 'string' ? req.query.q : '';
    res.json({
      inbounds: templates
        .filter((t) => matchesSearch(q, [t.name, t.protocol, t.port, t.sni,
          ...inboundTemplateMembers(appData.configs, t.id).map((m) => m.remark)]))
        .map((t) => inboundView(t, true)),
    });
  });
  api.post('/inbounds', requireAuth, (req: Request, res: Response) => {
    if (LITE_RAILWAY && !isLiteAllowedProtocol((req.body || {}).protocol)) {
      res.status(400).json({ error: 'Railway lite: only VLESS Reality inbound is available', field: 'protocol' });
      return;
    }
    ensureInboundTemplates();
    const validated = validateInboundBody(req.body || {});
    if (validated.ok === false) {
      res.status(validated.status).json({ error: validated.error, field: validated.field });
      return;
    }
    appData.inbounds = [...(appData.inbounds || []), validated.value];
    addAudit(appData, 'inbound.create', `${validated.value.name} ${validated.value.protocol} port ${validated.value.port || 'auto'} via ${validated.value.outboundId}`);
    saveData(appData);
    res.status(201).json({ success: true, inbound: inboundView(validated.value, true) });
  });
  const editInboundHandler = async (req: Request, res: Response) => {
    ensureInboundTemplates();
    const existing = (appData.inbounds || []).find((t) => t.id === req.params.id);
    if (!existing) {
      res.status(404).json({ error: 'Inbound not found' });
      return;
    }
    const validated = validateInboundBody(req.body || {}, existing);
    if (validated.ok === false) {
      res.status(validated.status).json({ error: validated.error, field: validated.field });
      return;
    }
    const next = validated.value;
    const members = inboundTemplateMembers(appData.configs, existing.id);
    const notes: string[] = [];
    appData.inbounds = (appData.inbounds || []).map((t) => (t.id === existing.id ? next : t));
    // Propagate server fields to every client membership. Credentials,
    // subscription tokens and counters are deliberately untouched.
    const memberPorts = [...new Set(members.map((m) => m.port))];
    const moveSharedPort = next.port > 0 && memberPorts.length === 1 && memberPorts[0] !== next.port
      && normalizeProtocol(next.protocol) !== 'amneziawg';
    if (next.port > 0 && memberPorts.length > 1) {
      notes.push('Existing clients keep their own ports; the fixed port applies to future members only.');
    }
    const cleanup: Array<() => Promise<void>> = [];
    if (moveSharedPort) await syncTrafficCounters().catch(() => {});
    beginCoreBatch();
    try {
      for (const m of members) {
        m.sni = next.sni;
        m.sniList = next.sniList;
        m.insecure = next.insecure;
        m.tlsSource = next.tlsSource;
        m.outboundId = next.outboundId;
        const outboundDef = normalizeOutboundSettings(appData.outboundSettings).outbounds.find((o) => o.id === next.outboundId);
        m.locationTwin = outboundDef && isLocationOutboundType(outboundDef.type) ? true : undefined;
        if (next.wsPath) m.wsPath = next.wsPath;
        if (next.grpcServiceName) m.grpcServiceName = next.grpcServiceName;
        if (normalizeProtocol(m.protocol) === 'hysteria2') {
          m.obfsPassword = next.obfsEnabled
            ? next.obfsPassword || m.obfsPassword || crypto.randomBytes(18).toString('base64url')
            : undefined;
          m.portRangeEnd = next.portHopping ? (moveSharedPort ? next.port : m.port) + 99 : undefined;
          m.hopIntervalSec = next.hopIntervalSec;
        }
        if (normalizeProtocol(m.protocol) === 'tuic') m.tuicCongestion = next.tuicCongestion;
        m.transport = next.transport; m.transportPath = next.transportPath;
        m.transportHost = next.transportHost; m.mkcpHeaderType = next.mkcpHeaderType;
        m.mkcpSeed = next.mkcpSeed; m.xhttpMode = next.xhttpMode;
        m.fallbacks = next.fallbacks;
        m.dokodemoAddress = next.dokodemoAddress; m.dokodemoPort = next.dokodemoPort;
        m.dokodemoNetwork = next.dokodemoNetwork;
        if (moveSharedPort) {
          const oldPort = m.port;
          m.port = next.port;
          m.lastCounterBytes = null;
          cleanup.push(async () => {
            await nftRemoveConfigRules(oldPort, normalizeProtocol(m.protocol));
            await ufwDelete(oldPort, normalizeProtocol(m.protocol));
          });
        }
      }
      saveData(appData);
      // Restart each affected primary once (batch reconciles cores).
      const primaries = new Map<string, StoredConfig>();
      for (const m of members) primaries.set(inboundPrimary(m).id, inboundPrimary(m));
      for (const primary of primaries.values()) {
        if (next.enabled && activeInboundMembers(primary).length > 0) {
          await nftAddConfigRules(primary.port, normalizeProtocol(primary.protocol), primary.portRangeEnd);
          await startAnyTlsServer(primary, 'inbound edited');
        } else {
          const proc = activeProcesses.get(primary.id);
          if (proc) proc.keepAlive = false;
          await stopAnyTlsServer(primary.id);
          cleanup.push(() => nftRemoveConfigRules(primary.port, normalizeProtocol(primary.protocol)));
        }
      }
    } finally {
      await endCoreBatch();
    }
    await runCleanupBatch(cleanup);
    addAudit(appData, 'inbound.edit', `${next.name} ${next.protocol} port ${next.port || 'auto'} clients=${members.length} enabled=${next.enabled}`);
    saveData(appData);
    res.json({ success: true, inbound: inboundView(next, true), notes });
  };
  api.patch('/inbounds/:id', requireAuth, editInboundHandler);
  api.put('/inbounds/:id', requireAuth, editInboundHandler);
  api.post('/inbounds/:id/toggle', requireAuth, async (req: Request, res: Response) => {
    const existing = (appData.inbounds || []).find((t) => t.id === req.params.id);
    if (!existing) {
      res.status(404).json({ error: 'Inbound not found' });
      return;
    }
    req.body = { ...(req.body || {}), enabled: !existing.enabled };
    await editInboundHandler(req, res);
  });

  // Manual rotating-SNI apply (1.2.38): rotate now to the next ticked
  // SNI, or apply one chosen ticked SNI. An unsaved ticked list from
  // the form may ride along and is persisted first.
  api.post('/inbounds/:id/sni-rotate', requireAuth, async (req: Request, res: Response) => {
    ensureInboundTemplates();
    const existing = (appData.inbounds || []).find((t) => t.id === req.params.id);
    if (!existing) {
      res.status(404).json({ error: 'Inbound not found' });
      return;
    }
    if (req.body?.sniList !== undefined) {
      if (!Array.isArray(req.body.sniList)
        || req.body.sniList.some((x: unknown) => typeof x !== 'string' || !isValidHostname(String(x).trim().toLowerCase()))) {
        res.status(400).json({ error: 'sniList must contain valid hostnames only', field: 'sniList' });
        return;
      }
      existing.sniList = normalizeSniRotationList(req.body.sniList);
    }
    if (normalizeSniRotationList(existing.sniList).length < 2) {
      res.status(400).json({ error: 'Tick at least two scanned SNIs to rotate', field: 'sniList' });
      return;
    }
    const to = typeof req.body?.sni === 'string' ? req.body.sni : undefined;
    if (to && !normalizeSniRotationList(existing.sniList).includes(to.trim().toLowerCase())) {
      res.status(400).json({ error: 'Chosen SNI is not in the ticked rotation list', field: 'sni' });
      return;
    }
    const rotatedTo = await rotateInboundSni(existing, { to, reason: 'manual' });
    if (!rotatedTo) {
      res.status(400).json({ error: 'Already on the chosen SNI', field: 'sni' });
      return;
    }
    res.json({ success: true, rotatedTo, inbound: inboundView(existing, true) });
  });
  api.post('/inbounds/:id/clone', requireAuth, (req: Request, res: Response) => {
    ensureInboundTemplates();
    const existing = (appData.inbounds || []).find((t) => t.id === req.params.id);
    if (!existing) {
      res.status(404).json({ error: 'Inbound not found' });
      return;
    }
    const now = new Date().toISOString();
    const clone: StoredInbound = {
      ...existing,
      id: 'inb-' + crypto.randomBytes(6).toString('hex'),
      name: `${existing.name} (copy)`.slice(0, 64),
      port: 0,
      legacy: undefined,
      createdAt: now,
      updatedAt: now,
    };
    appData.inbounds = [...(appData.inbounds || []), clone];
    addAudit(appData, 'inbound.clone', `${existing.name} -> ${clone.name}`);
    saveData(appData);
    res.status(201).json({ success: true, inbound: inboundView(clone, true) });
  });
  api.delete('/inbounds/:id', requireAuth, async (req: Request, res: Response) => {
    ensureInboundTemplates();
    const existing = (appData.inbounds || []).find((t) => t.id === req.params.id);
    if (!existing) {
      res.status(404).json({ error: 'Inbound not found' });
      return;
    }
    const members = inboundTemplateMembers(appData.configs, existing.id);
    const detach = req.query.detach === '1' || (req.body && req.body.detach === true);
    if (members.length > 0 && !detach) {
      res.status(409).json({
        error: `Inbound "${existing.name}" still has ${members.length} client(s). Confirm detach to remove those memberships.`,
        code: 'inbound-has-clients',
        clients: members.map(inboundClientView),
      });
      return;
    }
    const cleanup: Array<() => Promise<void>> = [];
    if (members.length) await syncTrafficCounters().catch(() => {});
    beginCoreBatch();
    try {
      for (const m of [...members]) {
        await deleteConfig(m, { skipTrafficSync: true, cleanup });
      }
    } finally {
      await endCoreBatch();
    }
    await runCleanupBatch(cleanup);
    appData.inbounds = (appData.inbounds || []).filter((t) => t.id !== existing.id);
    addAudit(appData, 'inbound.delete', `${existing.name} detachedClients=${members.length}`);
    saveData(appData);
    res.json({ success: true, detachedClients: members.length });
  });
  api.post('/inbounds/:id/reset-traffic', requireAuth, async (req: Request, res: Response) => {
    const existing = (appData.inbounds || []).find((t) => t.id === req.params.id);
    if (!existing) {
      res.status(404).json({ error: 'Inbound not found' });
      return;
    }
    await syncTrafficCounters().catch(() => {});
    const members = inboundTemplateMembers(appData.configs, existing.id);
    for (const m of members) {
      m.trafficUsedBytes = 0;
      m.inboundTrafficUsedBytes = 0;
      m.lastCounterBytes = null;
      m.trafficHistory = [...(m.trafficHistory || []), { t: new Date().toISOString(), usedBytes: 0 }].slice(-72);
      if (m.status === 'expired' && !isExpired(m)) m.status = 'active';
    }
    addAudit(appData, 'inbound.reset-traffic', `${existing.name} clients=${members.length}`);
    saveData(appData);
    beginCoreBatch();
    try {
      for (const m of members) {
        if (m.status === 'active' && !isExpired(m)) await activateConfig(m);
      }
    } finally {
      await endCoreBatch();
    }
    res.json({ success: true, inbound: inboundView(existing, true) });
  });
  // Per-client traffic reset (Sanaei parity), beside renew.
  api.post('/configs/:id/reset-traffic', requireAuth, async (req: Request, res: Response) => {
    const cfg = appData.configs.find((c) => c.id === req.params.id);
    if (!cfg) {
      res.status(404).json({ error: 'Configuration not found' });
      return;
    }
    await syncTrafficCounters().catch(() => {});
    cfg.trafficUsedBytes = 0;
    cfg.lastCounterBytes = null;
    cfg.trafficHistory = [...(cfg.trafficHistory || []), { t: new Date().toISOString(), usedBytes: 0 }].slice(-72);
    if (cfg.status === 'expired' && !isExpired(cfg)) cfg.status = 'active';
    addAudit(appData, 'config.reset-traffic', `${cfg.remark} ${normalizeProtocol(cfg.protocol)} port ${cfg.port}`);
    saveData(appData);
    if (cfg.status === 'active' && !isExpired(cfg)) await activateConfig(cfg);
    res.json({ success: true, config: toAdminConfig(cfg) });
  });


  // --- Sanaei superset API (1.2.36) ----------------------------------
  const sanaeiSettings = () => normalizeSanaeiSettings(appData.sanaei);
  api.get('/sanaei/settings', requireAuth, (_req: Request, res: Response) => {
    res.json(sanaeiSettingsView(appData.sanaei));
  });
  api.put('/sanaei/settings', requireAuth, (req: Request, res: Response) => {
    appData.sanaei = normalizeSanaeiSettings(req.body || {}, sanaeiSettings());
    addAudit(appData, 'sanaei.settings', `ipEnforcement=${appData.sanaei.ipEnforcement} nodes=${appData.sanaei.nodes.length} subTemplate=${appData.sanaei.subTemplate.enabled} bot=${appData.sanaei.bot.telegramEnabled || appData.sanaei.bot.discordEnabled}`);
    saveData(appData);
    res.json({ success: true, ...sanaeiSettingsView(appData.sanaei) });
  });
  api.get('/sanaei/capabilities', requireAuth, (_req: Request, res: Response) => {
    res.json({ capabilities: NEW_PROTOCOL_CAPABILITIES, postgresImplemented: false });
  });
  api.get('/sanaei/geo', requireAuth, (req: Request, res: Response) => {
    res.json({
      source: 'Curated category names from the public v2fly domain-list-community / geoip lists (geosite.dat/geoip.dat shipped with Xray). The panel does not download or parse the .dat files.',
      categories: searchGeoCategories(req.query.q, req.query.kind),
    });
  });
  api.get('/outbounds/presets', requireAuth, (_req: Request, res: Response) => {
    res.json({ presets: OUTBOUND_PRESETS });
  });
  api.post('/outbounds/presets/:id', requireAuth, async (req: Request, res: Response) => {
    const preset = OUTBOUND_PRESETS.find((p) => p.id === req.params.id);
    if (!preset) { res.status(404).json({ error: 'Preset not found' }); return; }
    const current = normalizeOutboundSettings(appData.outboundSettings);
    if (current.outbounds.some((o) => o.id === preset.id)) {
      res.status(409).json({ error: 'Preset outbound already exists; edit its credentials in Outbounds' });
      return;
    }
    const body = req.body || {};
    const next = {
      ...current,
      outbounds: [...current.outbounds, {
        id: preset.id, name: preset.name, type: preset.type, enabled: true,
        host: typeof body.host === 'string' && body.host.trim() ? body.host.trim() : preset.host,
        port: typeof body.port === 'number' ? body.port : preset.port,
        username: typeof body.username === 'string' ? body.username : '',
        password: typeof body.password === 'string' ? body.password : '',
      }],
    };
    const validated = validateOutboundSettingsInput(next, current);
    if (!validated.ok) { res.status(400).json({ error: validated.error, field: validated.field }); return; }
    appData.outboundSettings = validated.value;
    addAudit(appData, 'outbound.preset-create', `${preset.name} (${preset.provider}) placeholder created; credentials are write-only`);
    saveData(appData);
    await syncAllAnyTlsProcesses().catch(() => {});
    res.status(201).json({ success: true, preset: preset.id, note: preset.note });
  });
  // Balancers live inside outboundSettings (routing rules target them
  // via balancerId); this is a focused CRUD over that list.
  api.get('/balancers', requireAuth, (_req: Request, res: Response) => {
    res.json({ balancers: normalizeOutboundSettings(appData.outboundSettings).balancers || [] });
  });
  api.put('/balancers', requireAuth, async (req: Request, res: Response) => {
    const current = normalizeOutboundSettings(appData.outboundSettings);
    const validated = validateOutboundSettingsInput(
      { ...current, balancers: Array.isArray(req.body?.balancers) ? req.body.balancers : [] }, current);
    if (!validated.ok) { res.status(400).json({ error: validated.error, field: validated.field }); return; }
    appData.outboundSettings = validated.value;
    addAudit(appData, 'balancer.update', `${validated.value.balancers?.length || 0} balancer(s)`);
    saveData(appData);
    await syncAllAnyTlsProcesses().catch(() => {});
    res.json({ success: true, balancers: validated.value.balancers || [] });
  });
  api.post('/sanaei/sub-template/preview', requireAuth, (req: Request, res: Response) => {
    const html = typeof req.body?.html === 'string' ? req.body.html : sanaeiSettings().subTemplate.html;
    res.json({
      html: renderSubTemplate(html, {
        remark: 'Sample user', status: 'active', usedGB: '12.50', limitGB: '100.00',
        remainingGB: '87.50', percent: '12.5', daysRemaining: '24',
        expireAt: new Date(Date.now() + 24 * 86400000).toISOString(),
        host: effectiveHost(), protocols: 'anytls, vless', links: 'anytls://…', subUrl: '/sub/…',
      }),
    });
  });
  api.post('/sanaei/bot/test', requireAuth, async (req: Request, res: Response) => {
    const bot = sanaeiSettings().bot;
    const channel = req.body?.channel === 'discord' ? 'discord' : 'telegram';
    const scrub = (msg: string) => [bot.telegramToken, bot.discordWebhookUrl]
      .filter(Boolean).reduce((acc, secret) => acc.split(secret as string).join('******'), msg).slice(0, 300);
    try {
      if (channel === 'telegram') {
        if (!bot.telegramToken) { res.status(400).json({ error: 'Telegram bot token is not set' }); return; }
        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), 8000);
        try {
          const r = await fetch(`https://api.telegram.org/bot${bot.telegramToken}/getMe`, { signal: ctrl.signal });
          const data: any = await r.json().catch(() => ({}));
          if (!r.ok || !data.ok) throw new Error(`Telegram getMe failed (HTTP ${r.status})`);
          let sent = false;
          if (bot.telegramChatId) {
            const r2 = await fetch(`https://api.telegram.org/bot${bot.telegramToken}/sendMessage`, {
              method: 'POST', signal: ctrl.signal,
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ chat_id: bot.telegramChatId, text: 'TipUI panel bot test ✓' }),
            });
            sent = r2.ok;
            if (!r2.ok) throw new Error(`Telegram sendMessage failed (HTTP ${r2.status}); check the chat id`);
          }
          addAudit(appData, 'sanaei.bot-test', `telegram ok sent=${sent}`);
          res.json({ success: true, channel, botUsername: data.result?.username || null, sent });
        } finally { clearTimeout(timer); }
        return;
      }
      if (!bot.discordWebhookUrl) { res.status(400).json({ error: 'Discord webhook URL is not set' }); return; }
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 8000);
      try {
        const r = await fetch(bot.discordWebhookUrl, {
          method: 'POST', signal: ctrl.signal,
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ content: 'TipUI panel bot test ✓' }),
        });
        if (!r.ok) throw new Error(`Discord webhook failed (HTTP ${r.status})`);
        addAudit(appData, 'sanaei.bot-test', 'discord ok');
        res.json({ success: true, channel, sent: true });
      } finally { clearTimeout(timer); }
    } catch (err: any) {
      res.status(502).json({ error: scrub(String(err?.message || 'bot test failed')) });
    }
  });
  // Nodes: address + write-only token; health/remote inbounds via the
  // remote panel's token API (/api/v1/*). Copy creates a local template
  // stub only — credentials/counters never move between panels.
  const nodeFetch = async (node: { address: string; token?: string }, pathSuffix: string) => {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 8000);
    try {
      const r = await fetch(`${node.address.replace(/\/$/, '')}${pathSuffix}`, {
        signal: ctrl.signal,
        headers: node.token ? { Authorization: `Bearer ${node.token}` } : {},
      });
      const data: any = await r.json().catch(() => ({}));
      return { ok: r.ok, status: r.status, data };
    } finally { clearTimeout(timer); }
  };
  api.get('/nodes', requireAuth, (_req: Request, res: Response) => {
    res.json({ nodes: sanaeiSettings().nodes.map(nodeView) });
  });
  api.post('/nodes', requireAuth, (req: Request, res: Response) => {
    const body = req.body || {};
    const address = normalizeNodeAddress(body.address);
    if (!address) { res.status(400).json({ error: 'address must be an http(s) panel URL', field: 'address' }); return; }
    const settings = sanaeiSettings();
    const node = {
      id: 'node-' + crypto.randomBytes(6).toString('hex'),
      name: typeof body.name === 'string' && body.name.trim() ? body.name.trim().slice(0, 64) : address,
      address,
      token: typeof body.token === 'string' && body.token.trim() ? body.token.trim() : undefined,
      enabled: true, createdAt: new Date().toISOString(),
      lastCheckAt: null, lastStatus: 'unknown' as const, lastError: null,
      remoteVersion: null, remoteConfigCount: null,
    };
    settings.nodes = [...settings.nodes, node];
    appData.sanaei = settings;
    addAudit(appData, 'node.create', `${node.name} ${address} (token write-only)`);
    saveData(appData);
    res.status(201).json({ success: true, node: nodeView(node) });
  });
  api.delete('/nodes/:id', requireAuth, (req: Request, res: Response) => {
    const settings = sanaeiSettings();
    const before = settings.nodes.length;
    settings.nodes = settings.nodes.filter((n) => n.id !== req.params.id);
    if (settings.nodes.length === before) { res.status(404).json({ error: 'Node not found' }); return; }
    appData.sanaei = settings;
    addAudit(appData, 'node.delete', req.params.id);
    saveData(appData);
    res.json({ success: true });
  });
  api.post('/nodes/:id/ping', requireAuth, async (req: Request, res: Response) => {
    const settings = sanaeiSettings();
    const node = settings.nodes.find((n) => n.id === req.params.id);
    if (!node) { res.status(404).json({ error: 'Node not found' }); return; }
    const started = Date.now();
    try {
      const r = await nodeFetch(node, '/api/v1/status');
      node.lastCheckAt = new Date().toISOString();
      node.lastStatus = r.ok ? 'online' : 'offline';
      node.lastError = r.ok ? null : `HTTP ${r.status}${node.token ? '' : ' (no token set)'}`;
      node.remoteVersion = typeof r.data?.version === 'string' ? r.data.version : null;
      node.remoteConfigCount = typeof r.data?.configs === 'number' ? r.data.configs
        : typeof r.data?.stats?.configs === 'number' ? r.data.stats.configs : null;
    } catch (err: any) {
      node.lastCheckAt = new Date().toISOString();
      node.lastStatus = 'offline';
      node.lastError = String(err?.name === 'AbortError' ? 'timeout after 8s' : err?.message || 'unreachable').slice(0, 200);
    }
    appData.sanaei = settings;
    saveData(appData);
    res.json({ success: node.lastStatus === 'online', latencyMs: Date.now() - started, node: nodeView(node) });
  });
  api.get('/nodes/:id/inbounds', requireAuth, async (req: Request, res: Response) => {
    const node = sanaeiSettings().nodes.find((n) => n.id === req.params.id);
    if (!node) { res.status(404).json({ error: 'Node not found' }); return; }
    if (!node.token) { res.status(400).json({ error: 'Node has no API token; add one to list remote inbounds' }); return; }
    try {
      const r = await nodeFetch(node, '/api/v1/configs');
      if (!r.ok) { res.status(502).json({ error: `Remote panel returned HTTP ${r.status}` }); return; }
      const configs = Array.isArray(r.data?.configs) ? r.data.configs : [];
      res.json({
        node: nodeView(node),
        inbounds: configs.map((c: any) => ({
          id: c.id, remark: c.remark, protocol: c.protocol, port: c.port, status: c.status,
        })),
        note: 'Remote configs via the node token API; copy creates a local template stub only.',
      });
    } catch (err: any) {
      res.status(502).json({ error: String(err?.message || 'node unreachable').slice(0, 200) });
    }
  });
  api.post('/nodes/:id/copy-inbound', requireAuth, async (req: Request, res: Response) => {
    const node = sanaeiSettings().nodes.find((n) => n.id === req.params.id);
    if (!node) { res.status(404).json({ error: 'Node not found' }); return; }
    const protocol = normalizeProtocol(req.body?.protocol);
    ensureInboundTemplates();
    const tpl: StoredInbound = {
      id: 'inb-' + crypto.randomBytes(6).toString('hex'),
      name: `${String(req.body?.name || req.body?.remark || 'Node inbound').slice(0, 48)} (from ${node.name})`.slice(0, 64),
      protocol, port: 0, enabled: true, outboundId: DIRECT_OUTBOUND_ID,
      sni: defaultSniFor(protocol), sniList: [], insecure: true,
      isDefault: false, createdAt: new Date().toISOString(), updatedAt: new Date().toISOString(),
    };
    appData.inbounds = [...(appData.inbounds || []), tpl];
    addAudit(appData, 'node.copy-inbound', `${tpl.name} ${protocol} stub from ${node.name} (no credentials copied)`);
    saveData(appData);
    res.status(201).json({
      success: true, inbound: inboundView(tpl, true),
      note: 'Local template stub only: port auto, fresh credentials for new members; nothing was copied from the node.',
    });
  });

  // -------------------------------------------------- Plans + CSV (1.2.14)
  // Saved plans applied to a user profile or a whole user group with a
  // preview first; secret-free CSV export/import of users.
  api.get('/plans', requireAuth, (_req: Request, res: Response) => {
    res.json({ plans: normalizePlans(appData.plans), max: PLANS_MAX });
  });

  api.post('/plans', requireAuth, (req: Request, res: Response) => {
    const validated = validatePlanInput(req.body || {});
    if (!validated.ok) {
      res.status(400).json({ error: validated.error, field: validated.field });
      return;
    }
    appData.plans = normalizePlans(appData.plans);
    if (appData.plans.length >= PLANS_MAX) {
      res.status(400).json({ error: `At most ${PLANS_MAX} saved plans; delete one first` });
      return;
    }
    if (appData.plans.some((plan) => plan.name.toLowerCase() === validated.value.name.toLowerCase())) {
      res.status(409).json({ error: 'A plan with this name already exists', field: 'name' });
      return;
    }
    const now = new Date().toISOString();
    const plan: SavedPlan = {
      id: 'plan-' + crypto.randomBytes(6).toString('hex'),
      ...validated.value,
      createdAt: now,
      updatedAt: now,
    };
    appData.plans.push(plan);
    addAudit(appData, 'plan.create', `"${plan.name}" ${plan.trafficLimitGB}GB/${plan.expireDays}d devices=${plan.deviceLimit || 'unlimited'} group=${plan.userGroup || '-'}`);
    saveData(appData);
    res.status(201).json({ success: true, plan, plans: appData.plans });
  });

  api.put('/plans/:id', requireAuth, (req: Request, res: Response) => {
    const validated = validatePlanInput(req.body || {});
    if (!validated.ok) {
      res.status(400).json({ error: validated.error, field: validated.field });
      return;
    }
    appData.plans = normalizePlans(appData.plans);
    const plan = appData.plans.find((item) => item.id === req.params.id);
    if (!plan) {
      res.status(404).json({ error: 'Plan not found' });
      return;
    }
    if (
      appData.plans.some(
        (item) => item.id !== plan.id && item.name.toLowerCase() === validated.value.name.toLowerCase(),
      )
    ) {
      res.status(409).json({ error: 'A plan with this name already exists', field: 'name' });
      return;
    }
    Object.assign(plan, validated.value, { updatedAt: new Date().toISOString() });
    addAudit(appData, 'plan.update', `"${plan.name}" ${plan.trafficLimitGB}GB/${plan.expireDays}d devices=${plan.deviceLimit || 'unlimited'} group=${plan.userGroup || '-'}`);
    saveData(appData);
    res.json({ success: true, plan, plans: appData.plans });
  });

  api.delete('/plans/:id', requireAuth, (req: Request, res: Response) => {
    appData.plans = normalizePlans(appData.plans);
    const plan = appData.plans.find((item) => item.id === req.params.id);
    if (!plan) {
      res.status(404).json({ error: 'Plan not found' });
      return;
    }
    appData.plans = appData.plans.filter((item) => item.id !== plan.id);
    addAudit(appData, 'plan.delete', `"${plan.name}"`);
    saveData(appData);
    res.json({ success: true, plans: appData.plans });
  });

  api.post('/plans/:id/apply', requireAuth, async (req: Request, res: Response) => {
    const body = req.body || {};
    appData.plans = normalizePlans(appData.plans);
    const plan = appData.plans.find((item) => item.id === req.params.id);
    if (!plan) {
      res.status(404).json({ error: 'Plan not found' });
      return;
    }
    const targetIds = new Set<string>();
    if (Array.isArray(body.configIds)) {
      for (const id of body.configIds) {
        if (typeof id !== 'string') continue;
        const cfg = appData.configs.find((c) => c.id === id);
        if (cfg) for (const member of groupMembers(appData.configs, cfg)) targetIds.add(member.id);
      }
    }
    if (typeof body.userGroup === 'string' && body.userGroup.trim()) {
      const group = body.userGroup.trim();
      for (const cfg of appData.configs) {
        if ((cfg.userGroup || '') === group) targetIds.add(cfg.id);
      }
    }
    const targets = appData.configs.filter((c) => targetIds.has(c.id));
    if (!targets.length) {
      res.status(400).json({ error: 'Choose at least one user or a user group with members' });
      return;
    }
    const preview = body.preview === true;
    const changes = planApplyChanges(plan, targets, new Date(), !preview);
    if (preview) {
      res.json({ success: true, preview: true, plan, changes });
      return;
    }
    addAudit(
      appData,
      'plan.apply',
      `"${plan.name}" applied to ${targets.length} config(s): ${[...new Set(targets.map((c) => c.remark))].slice(0, 10).join(', ')}`,
    );
    saveData(appData);
    await syncAllAnyTlsProcesses().catch(() => {});
    res.json({
      success: true,
      preview: false,
      plan,
      changes,
      configs: targets.map(toAdminConfig),
    });
  });

  api.get('/users/export.csv', requireAuth, (_req: Request, res: Response) => {
    const stamp = new Date().toISOString().slice(0, 10);
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="tipui-users-${stamp}.csv"`);
    res.send(buildUsersCsv(appData.configs));
  });

  api.post('/users/import-csv', requireAuth, async (req: Request, res: Response) => {
    const body = req.body || {};
    const validated = validateUsersCsv(body.csv);
    const errors = [...validated.errors];
    const existingRemarks = new Set(
      appData.configs.map((c) => c.remark.trim().toLowerCase()),
    );
    const rows = validated.rows.filter((row) => {
      if (existingRemarks.has(row.remark.toLowerCase())) {
        errors.push({ row: row.row, error: `user "${row.remark}" already exists` });
        return false;
      }
      if (row.port && portConflict(row.port, undefined, row.protocol)) {
        errors.push({ row: row.row, error: `port ${row.port} is already in use` });
        return false;
      }
      return true;
    });
    errors.sort((a, b) => a.row - b.row);
    if (body.preview === true) {
      res.json({ success: true, preview: true, wouldCreate: rows.length, rows, errors });
      return;
    }
    const created: Array<{ row: number; remark: string; id: string }> = [];
    const center = normalizeTlsCenter(appData.tlsCenter, appData.configs);
    for (const row of rows) {
      let port = row.port;
      if (!port && row.protocol !== 'amneziawg') {
        port = 20000;
        while (port < 65436 && portConflict(port, undefined, row.protocol)) port += 1;
      }
      const result = await createConfigFromBody(
        {
          remark: row.remark,
          protocol: row.protocol,
          port: port || 20000,
          sni:
            row.sni ||
            (row.protocol === 'anytls'
              ? center.anytlsSnis[0] || DEFAULT_SNI
              : row.protocol === 'vless' || row.protocol === 'shadowtls'
                ? center.realityDests[0] || DEFAULT_REALITY_SNI
                : ''),
          trafficLimitGB: row.trafficLimitGB,
          expireDays: row.expireDays,
          userGroup: row.userGroup,
          deviceLimit: row.deviceLimit,
          tags: row.tags,
          notes: row.notes,
          insecure: true,
        },
        ' via CSV import',
      );
      if (result.config) {
        created.push({ row: row.row, remark: row.remark, id: result.config.id });
      } else {
        errors.push({
          row: row.row,
          error: String(result.payload?.error || 'create failed'),
        });
      }
    }
    errors.sort((a, b) => a.row - b.row);
    addAudit(
      appData,
      'users.csv-import',
      `CSV import: ${created.length} created, ${errors.length} row error(s)`,
    );
    saveData(appData);
    res.json({ success: true, preview: false, created, errors });
  });


  // -------------------------------------------------- Token API (1.2.6)
  // Admin side: create/list/revoke tokens in Settings. The raw token is
  // returned exactly once; only its SHA-256 hash is stored (core.ts).
  // Creating/revoking needs the current admin password, like the secret
  // path change. Programmatic side: /api/v1/* with
  // `Authorization: Bearer tipui_…`, read/write scopes, per-token rate
  // limit and audit entries. The v1 surface lives under the same secret
  // base path as the admin API (dispatcher below), never on the public
  // subscription surface.
  const apiHits = new Map<string, number[]>();
  const apiAuthFailHits = new Map<string, number[]>();
  const apiAuthFailAuditAt = new Map<string, number>();
  const apiRateLimitPerMin = (() => {
    const raw = Number(process.env.TIP_API_RATE_LIMIT_PER_MIN);
    return Number.isInteger(raw) && raw >= 1 && raw <= 10000 ? raw : API_RATE_LIMIT_PER_MIN;
  })();

  const publicConfigView = (cfg: StoredConfig) =>
    buildPublicConfigView(cfg, {
      online: isRecentlyOnline(cfg),
      processStatus: processStatusFor(cfg),
      sharedMemberCount: inboundMembers(cfg).length,
    });

  /** Full subscription URLs for a config (carry the sub token: write-only). */
  const subscriptionUrls = (cfg: StoredConfig) => {
    const ssl = appData.ssl;
    let origin: string;
    if (ssl?.domain && ssl.status === 'active') {
      origin = `https://${ssl.domain}`;
    } else {
      try {
        origin = new URL(panelPublicUrl()).origin;
      } catch {
        origin = `http://${appData.publicHost || cachedServerIp || appData.serverIp}:${appData.panelPort}`;
      }
    }
    const page = `${origin}/sub/${cfg.subToken}`;
    return {
      page,
      tipPro: `${origin}/api/sub/${cfg.subToken}/tippro`,
      // Legacy alias kept for compatibility with existing integrations.
      tipClient: `${origin}/api/sub/${cfg.subToken}/tipclient`,
      // Legacy alias kept for compatibility with existing integrations.
      hiddify: `${origin}/api/sub/${cfg.subToken}/hiddify`,
      singbox: `${origin}/api/sub/${cfg.subToken}/singbox`,
      clash: `${origin}/api/sub/${cfg.subToken}/clash`,
      direct: `${origin}/api/sub/${cfg.subToken}/direct`,
      raw: `${origin}/api/sub/${cfg.subToken}/raw`,
      base64: `${origin}/api/sub/${cfg.subToken}/base64`,
      router: `${origin}/api/sub/${cfg.subToken}/router`,
      singboxRouter: `${origin}/api/sub/${cfg.subToken}/singbox-router`,
      clashRouter: `${origin}/api/sub/${cfg.subToken}/clash-router`,
    };
  };

  api.get('/settings/api-tokens', requireAuth, (_req: Request, res: Response) => {
    res.json({
      apiTokens: (appData.apiTokens || []).map((record) => buildApiTokenView(record)),
      max: API_TOKENS_MAX,
      rateLimitPerMin: apiRateLimitPerMin,
      apiBasePath: `${basePath()}/api/v1`,
    });
  });

  api.post('/settings/api-tokens', requireAuth, (req: Request, res: Response) => {
    const body = req.body || {};
    if (typeof body.currentPassword !== 'string' || !body.currentPassword) {
      res.status(400).json({ error: 'Current password is required to create an API token' });
      return;
    }
    if (!verifyAdminPassword(body.currentPassword)) {
      res.status(400).json({ error: 'Incorrect current password' });
      return;
    }
    const validated = validateApiTokenInput(body);
    if (!validated.ok) {
      res.status(400).json({ error: validated.error, field: validated.field });
      return;
    }
    appData.apiTokens = appData.apiTokens || [];
    if (appData.apiTokens.length >= API_TOKENS_MAX) {
      res.status(400).json({ error: `At most ${API_TOKENS_MAX} API tokens; revoke one first` });
      return;
    }
    const { token, record } = createApiToken(validated.value);
    appData.apiTokens.push(record);
    addAudit(
      appData,
      'api.token-create',
      `"${record.name}" scopes=${record.scopes.join(',')}${record.expiresAt ? ` expires=${record.expiresAt.slice(0, 10)}` : ' no-expiry'}`,
    );
    saveData(appData);
    // The raw token leaves the server exactly here, exactly once.
    res.status(201).json({
      success: true,
      token,
      apiToken: buildApiTokenView(record),
      apiBasePath: `${basePath()}/api/v1`,
    });
  });

  api.delete('/settings/api-tokens/:id', requireAuth, (req: Request, res: Response) => {
    const body = req.body || {};
    if (typeof body.currentPassword !== 'string' || !body.currentPassword) {
      res.status(400).json({ error: 'Current password is required to revoke an API token' });
      return;
    }
    if (!verifyAdminPassword(body.currentPassword)) {
      res.status(400).json({ error: 'Incorrect current password' });
      return;
    }
    const record = (appData.apiTokens || []).find((t) => t.id === req.params.id);
    if (!record) {
      res.status(404).json({ error: 'API token not found' });
      return;
    }
    appData.apiTokens = (appData.apiTokens || []).filter((t) => t.id !== record.id);
    addAudit(appData, 'api.token-revoke', `"${record.name}" (${record.tokenHint})`);
    saveData(appData);
    res.json({ success: true });
  });

  const requireApiToken = (scope: ApiTokenScope) =>
    (req: Request, res: Response, next: NextFunction): void => {
      const ip = clientIp(req);
      const now = Date.now();
      const failGate = rateLimitExceeded(
        apiAuthFailHits.get(ip) || [],
        now,
        API_AUTH_FAIL_LIMIT_PER_MIN,
        60_000,
      );
      apiAuthFailHits.set(ip, failGate.kept);
      if (failGate.limited) {
        res.setHeader('Retry-After', String(failGate.retryAfterSec));
        res.status(429).json({
          error: 'Too many failed API authentication attempts. Try again later.',
          retryAfterSec: failGate.retryAfterSec,
        });
        return;
      }
      const header = req.headers.authorization || '';
      const presented = header.startsWith('Bearer ') ? header.slice('Bearer '.length).trim() : '';
      const record = verifyApiToken(appData.apiTokens, presented);
      if (!record) {
        apiAuthFailHits.set(ip, [...failGate.kept, now]);
        // Audit at most once a minute per IP so a scanner cannot flood
        // the 200-entry audit log and push real history out.
        if (now - (apiAuthFailAuditAt.get(ip) || 0) >= 60_000) {
          apiAuthFailAuditAt.set(ip, now);
          addAudit(
            appData,
            'api.auth-failed',
            `Failed API auth from ${ip.replace(/^(\d+\.\d+)\.\d+\.\d+$/, '$1.*.*')}`,
          );
          saveData(appData);
        }
        res.setHeader('WWW-Authenticate', 'Bearer');
        res.status(401).json({ error: 'Invalid or expired API token' });
        return;
      }
      if (!apiTokenHasScope(record, scope)) {
        res.status(403).json({ error: `This API token lacks the '${scope}' scope` });
        return;
      }
      const gate = rateLimitExceeded(
        apiHits.get(`${record.id}:${ip}`) || [],
        now,
        apiRateLimitPerMin,
        60_000,
      );
      if (gate.limited) {
        apiHits.set(`${record.id}:${ip}`, gate.kept);
        res.setHeader('Retry-After', String(gate.retryAfterSec));
        res.status(429).json({
          error: 'API rate limit exceeded. Try again later.',
          retryAfterSec: gate.retryAfterSec,
        });
        return;
      }
      apiHits.set(`${record.id}:${ip}`, [...gate.kept, now]);
      // lastUsedAt is bookkeeping, not worth a disk write per request.
      if (!record.lastUsedAt || now - Date.parse(record.lastUsedAt) >= 60_000) {
        record.lastUsedAt = new Date(now).toISOString();
        saveData(appData);
      }
      (req as any).apiToken = record;
      next();
    };

  const apiActorLabel = (req: Request): string => {
    const record = (req as any).apiToken as ApiTokenRecord | undefined;
    return record ? ` via API token "${record.name}"` : '';
  };

  api.get('/v1/status', requireApiToken('read'), async (_req: Request, res: Response) => {
    await expireOverdueConfigs();
    res.json({
      panel: 'TipUI',
      panelVersion: PANEL_VERSION,
      uptimeSeconds: Math.round(os.uptime()),
      sslStatus: appData.ssl?.status || 'none',
      trafficAccounting: {
        enabled: appData.settings.trafficAccounting,
        method: trafficState.method,
        lastSyncAt: trafficState.lastSyncAt,
      },
      stats: buildApiStats(appData.configs),
    });
  });

  api.get('/v1/profiles', requireApiToken('read'), async (_req: Request, res: Response) => {
    await expireOverdueConfigs();
    res.json({ profiles: buildPublicProfilesView(appData.configs) });
  });

  api.get('/v1/configs', requireApiToken('read'), async (req: Request, res: Response) => {
    await expireOverdueConfigs();
    const protocol = typeof req.query.protocol === 'string' ? req.query.protocol : '';
    const status = typeof req.query.status === 'string' ? req.query.status : '';
    const userGroup = typeof req.query.userGroup === 'string' ? req.query.userGroup : '';
    const q = typeof req.query.q === 'string' ? req.query.q.trim().toLowerCase() : '';
    const configs = appData.configs.filter((cfg) => {
      if (protocol && normalizeProtocol(cfg.protocol) !== protocol) return false;
      if (status && cfg.status !== status) return false;
      if (userGroup && (cfg.userGroup || '') !== userGroup) return false;
      if (q && !cfg.remark.toLowerCase().includes(q)) return false;
      return true;
    });
    res.json({ configs: configs.map(publicConfigView) });
  });

  api.get('/v1/configs/:id', requireApiToken('read'), async (req: Request, res: Response) => {
    await expireOverdueConfigs();
    const cfg = appData.configs.find((c) => c.id === req.params.id);
    if (!cfg) {
      res.status(404).json({ error: 'Configuration not found' });
      return;
    }
    res.json({ config: publicConfigView(cfg) });
  });

  api.post('/v1/configs', requireApiToken('write'), async (req: Request, res: Response) => {
    const result = await createConfigFromBody(req.body || {}, apiActorLabel(req));
    if (!result.config) {
      res.status(result.status).json(result.payload);
      return;
    }
    res.status(201).json({
      success: true,
      config: publicConfigView(result.config),
      siblings: (result.siblings || []).map(publicConfigView),
      subscription: subscriptionUrls(result.config),
    });
  });

  api.delete('/v1/configs/:id', requireApiToken('write'), async (req: Request, res: Response) => {
    const cfg = appData.configs.find((c) => c.id === req.params.id);
    if (!cfg) {
      res.status(404).json({ error: 'Configuration not found' });
      return;
    }
    const label = `${cfg.remark} port ${cfg.port}${apiActorLabel(req)}`;
    await deleteConfig(cfg);
    reconcileLocationSidecars();
    addAudit(appData, 'config.delete', label);
    saveData(appData);
    res.json({ success: true });
  });

  const setConfigEnabledViaApi = async (
    req: Request,
    res: Response,
    enabled: boolean,
  ): Promise<void> => {
    const cfg = appData.configs.find((c) => c.id === req.params.id);
    if (!cfg) {
      res.status(404).json({ error: 'Configuration not found' });
      return;
    }
    if (enabled) {
      if (isExpired(cfg)) {
        res.status(400).json({ error: 'Config is expired; renew it before enabling' });
        return;
      }
      if (cfg.status !== 'active') {
        await activateConfig(cfg);
        addAudit(appData, 'config.enable', `${cfg.remark} -> active${apiActorLabel(req)}`);
        saveData(appData);
      }
    } else if (cfg.status === 'active') {
      await deactivateConfig(cfg, 'disabled');
      addAudit(appData, 'config.disable', `${cfg.remark} -> disabled${apiActorLabel(req)}`);
      saveData(appData);
    }
    res.json({ success: true, status: cfg.status, config: publicConfigView(cfg) });
  };

  api.post('/v1/configs/:id/enable', requireApiToken('write'), (req: Request, res: Response) => {
    void setConfigEnabledViaApi(req, res, true);
  });

  api.post('/v1/configs/:id/disable', requireApiToken('write'), (req: Request, res: Response) => {
    void setConfigEnabledViaApi(req, res, false);
  });

  api.post('/v1/configs/:id/renew', requireApiToken('write'), async (req: Request, res: Response) => {
    const cfg = appData.configs.find((c) => c.id === req.params.id);
    if (!cfg) {
      res.status(404).json({ error: 'Configuration not found' });
      return;
    }
    const parsed = parseRenewOptions(req.body || {});
    if (!parsed.ok) {
      res.status(400).json({ error: parsed.error });
      return;
    }
    applyRenew(cfg, parsed.value);
    addAudit(
      appData,
      'config.renew',
      `${cfg.remark} +${parsed.value.addDays}d +${parsed.value.addTrafficGB}GB reset=${parsed.value.resetTraffic}${apiActorLabel(req)}`,
    );
    saveData(appData);
    if (cfg.status === 'active' && !isExpired(cfg)) {
      await activateConfig(cfg);
    }
    res.json({ success: true, config: publicConfigView(cfg) });
  });

  // Subscription links carry the user's sub token, so they need 'write'
  // even though this is a GET: a read-only token must never leak them.
  api.get(
    '/v1/configs/:id/subscription',
    requireApiToken('write'),
    (req: Request, res: Response) => {
      const cfg = appData.configs.find((c) => c.id === req.params.id);
      if (!cfg) {
        res.status(404).json({ error: 'Configuration not found' });
        return;
      }
      res.json({ subscription: subscriptionUrls(cfg) });
    },
  );


  // -------------------------------------------------- Sales API (1.2.30)
  // Bot/site auto-provisioning. Sales-scope tokens only; generic
  // read/write tokens cannot call these, sales tokens cannot call the
  // generic v1 API. See docs/SALES-API-FA.md.
  const salesSettings = () => {
    appData.sales = normalizeSalesSettings(appData.sales);
    return appData.sales;
  };
  const findSalesUser = (ref: string): StoredConfig[] | null => {
    const cfg =
      appData.configs.find((c) => c.externalRef && c.externalRef === ref) ||
      appData.configs.find((c) => (c.groupId || c.id) === ref) ||
      appData.configs.find((c) => c.id === ref);
    return cfg ? groupMembers(appData.configs, cfg) : null;
  };
  const salesUserPayload = (members: StoredConfig[]) => ({
    success: true,
    user: buildSalesUserView(members, subscriptionUrls(members[0])),
  });
  const recordIdempotency = (
    action: 'create' | 'renew',
    key: string,
    externalRef: string,
    userId: string,
  ) => {
    if (!key) return;
    const sales = salesSettings();
    sales.idempotency = sales.idempotency.filter(
      (r) => !(r.key === key && r.action === action),
    );
    sales.idempotency.push({
      key,
      action,
      externalRef,
      userId,
      createdAt: new Date().toISOString(),
    });
    sales.idempotency = normalizeSalesSettings(sales).idempotency;
  };
  const idempotentReplay = (action: 'create' | 'renew', key: string) => {
    if (!key) return null;
    const record = salesSettings().idempotency.find(
      (r) => r.key === key && r.action === action,
    );
    if (!record) return null;
    return findSalesUser(record.userId) || findSalesUser(record.externalRef);
  };

  api.get('/settings/sales', requireAuth, (_req: Request, res: Response) => {
    const sales = salesSettings();
    res.json({
      locationOutboundIds: sales.locationOutboundIds,
      locationCap: SALES_LOCATION_CAP,
      locations: locationOutbounds().map((o) => ({
        id: o.id,
        label: locationOutboundLabel(o),
        type: o.type,
      })),
      plans: normalizePlans(appData.plans),
      salesBasePath: `${basePath()}/api/sales/v1`,
    });
  });

  api.put('/settings/sales', requireAuth, (req: Request, res: Response) => {
    const body = req.body || {};
    const wanted = Array.isArray(body.locationOutboundIds)
      ? body.locationOutboundIds.filter((x: unknown) => typeof x === 'string' && x)
      : [];
    const valid = locationOutbounds().map((o) => o.id);
    const ids = [...new Set<string>(wanted)].filter((id) => valid.includes(id));
    if (ids.length !== [...new Set<string>(wanted)].length) {
      res.status(400).json({ error: 'Chosen location outbound does not exist or is disabled' });
      return;
    }
    if (ids.length > SALES_LOCATION_CAP) {
      res.status(400).json({ error: `At most ${SALES_LOCATION_CAP} sales locations` });
      return;
    }
    salesSettings().locationOutboundIds = ids;
    addAudit(appData, 'sales.settings', `sales locations=${ids.length ? ids.join(',') : 'direct-only'}`);
    saveData(appData);
    res.json({ success: true, locationOutboundIds: ids });
  });

  api.get('/sales/v1/plans', requireApiToken('sales'), (_req: Request, res: Response) => {
    res.json({
      plans: normalizePlans(appData.plans).map((p) => ({
        id: p.id,
        name: p.name,
        expireDays: p.expireDays,
        trafficLimitGB: p.trafficLimitGB,
        deviceLimit: p.deviceLimit,
      })),
    });
  });

  api.post('/sales/v1/users', requireApiToken('sales'), async (req: Request, res: Response) => {
    const validated = validateSalesCreateInput(
      req.body || {},
      req.headers['idempotency-key'] as string | undefined,
    );
    if (!validated.ok) {
      res.status(400).json({ error: validated.error, field: validated.field });
      return;
    }
    const input = validated.value;
    const replay = idempotentReplay('create', input.idempotencyKey);
    if (replay) {
      res.json({ ...salesUserPayload(replay), idempotentReplay: true });
      return;
    }
    const existing = findSalesUser(input.externalRef);
    if (existing && existing[0].externalRef === input.externalRef) {
      res.status(409).json({
        error: 'externalRef already exists; renew it or use a new reference',
        ...salesUserPayload(existing),
      });
      return;
    }
    const plan = input.planId
      ? normalizePlans(appData.plans).find((p) => p.id === input.planId)
      : undefined;
    if (input.planId && !plan) {
      res.status(404).json({ error: 'Plan not found', field: 'planId' });
      return;
    }
    let remark =
      input.username ||
      `sale-${input.externalRef.replace(/[^A-Za-z0-9_.-]+/g, '-').slice(0, 32)}`;
    if (appData.configs.some((c) => c.remark.trim().toLowerCase() === remark.toLowerCase())) {
      remark = `${remark}-${crypto.randomBytes(3).toString('hex')}`;
    }
    const locationIds = salesSettings().locationOutboundIds.filter((id) =>
      locationOutbounds().some((o) => o.id === id),
    );
    // Sales default inbound set (1.2.35): enabled default inbounds,
    // with location inbounds only for the sales-settings locations.
    // Falls back to the historical All flow when no templates exist.
    ensureInboundTemplates();
    const salesInboundIds = (appData.inbounds || [])
      .filter((t) => t.enabled && (t.outboundId === DIRECT_OUTBOUND_ID
        ? t.isDefault
        : locationIds.includes(t.outboundId)))
      .map((t) => t.id);
    const result = await createConfigFromBody(
      salesInboundIds.length
        ? {
            inboundIds: salesInboundIds,
            remark,
            expireDays: input.expireDays ?? plan?.expireDays ?? 30,
            trafficLimitGB: input.trafficLimitGB ?? plan?.trafficLimitGB ?? 0,
            deviceLimit: input.deviceLimit ?? plan?.deviceLimit ?? 0,
            userGroup: plan?.userGroup || 'sales',
            notes: `sales externalRef=${input.externalRef}`,
            tags: ['sales'],
            insecure: true,
          }
        : {
        protocol: 'all',
        remark,
        expireDays: input.expireDays ?? plan?.expireDays ?? 30,
        trafficLimitGB: input.trafficLimitGB ?? plan?.trafficLimitGB ?? 0,
        deviceLimit: input.deviceLimit ?? plan?.deviceLimit ?? 0,
        userGroup: plan?.userGroup || 'sales',
        notes: `sales externalRef=${input.externalRef}`,
        tags: ['sales'],
        insecure: true,
        locationRotationOutboundIds: locationIds,
          },
      apiActorLabel(req),
    );
    if (!result.config) {
      res.status(result.status).json(result.payload);
      return;
    }
    const members = groupMembers(appData.configs, result.config);
    for (const member of members) member.externalRef = input.externalRef;
    const userId = result.config.groupId || result.config.id;
    recordIdempotency('create', input.idempotencyKey, input.externalRef, userId);
    addAudit(
      appData,
      'sales.create',
      `${remark} ref=${input.externalRef} plan=${plan?.name || 'explicit'} configs=${members.length}${apiActorLabel(req)}`,
    );
    saveData(appData);
    res.status(201).json(salesUserPayload(members));
  });

  api.get('/sales/v1/users/:ref', requireApiToken('sales'), async (req: Request, res: Response) => {
    await expireOverdueConfigs();
    const members = findSalesUser(decodeURIComponent(req.params.ref));
    if (!members) {
      res.status(404).json({ error: 'Sales user not found' });
      return;
    }
    res.json(salesUserPayload(members));
  });

  api.post('/sales/v1/users/:ref/renew', requireApiToken('sales'), async (req: Request, res: Response) => {
    const validated = validateSalesRenewInput(
      req.body || {},
      req.headers['idempotency-key'] as string | undefined,
    );
    if (!validated.ok) {
      res.status(400).json({ error: validated.error, field: validated.field });
      return;
    }
    const input = validated.value;
    const replay = idempotentReplay('renew', input.idempotencyKey);
    if (replay) {
      res.json({ ...salesUserPayload(replay), idempotentReplay: true });
      return;
    }
    const members = findSalesUser(decodeURIComponent(req.params.ref));
    if (!members) {
      res.status(404).json({ error: 'Sales user not found' });
      return;
    }
    const plan = input.planId
      ? normalizePlans(appData.plans).find((p) => p.id === input.planId)
      : undefined;
    if (input.planId && !plan) {
      res.status(404).json({ error: 'Plan not found', field: 'planId' });
      return;
    }
    const addDays = input.addDays ?? plan?.expireDays ?? 0;
    const addTrafficGB =
      input.addTrafficGB || (plan && plan.trafficLimitGB > 0 ? plan.trafficLimitGB : 0);
    for (const member of members) {
      applyRenew(member, { addDays, addTrafficGB, resetTraffic: false });
      if (plan) member.deviceLimit = plan.deviceLimit || undefined;
    }
    recordIdempotency(
      'renew',
      input.idempotencyKey,
      members[0].externalRef || '',
      members[0].groupId || members[0].id,
    );
    addAudit(
      appData,
      'sales.renew',
      `${members[0].remark} ref=${members[0].externalRef || '-'} +${addDays}d +${addTrafficGB}GB${apiActorLabel(req)}`,
    );
    saveData(appData);
    beginCoreBatch();
    try {
      for (const member of members) {
        if (member.status === 'active' && !isExpired(member)) await activateConfig(member);
      }
    } finally {
      await endCoreBatch();
    }
    res.json(salesUserPayload(groupMembers(appData.configs, members[0])));
  });

  const setSalesUserEnabled = async (
    req: Request,
    res: Response,
    enabled: boolean,
  ): Promise<void> => {
    const members = findSalesUser(decodeURIComponent(req.params.ref));
    if (!members) {
      res.status(404).json({ error: 'Sales user not found' });
      return;
    }
    if (enabled && members.every((m) => isExpired(m))) {
      res.status(400).json({ error: 'User is expired; renew before enabling' });
      return;
    }
    const cleanup: Array<() => Promise<void>> = [];
    if (!enabled) await syncTrafficCounters().catch(() => {});
    beginCoreBatch();
    try {
      for (const member of members) {
        if (enabled) {
          if (!isExpired(member)) await activateConfig(member);
        } else if (member.status === 'active') {
          await deactivateConfig(member, 'disabled', { skipTrafficSync: true, cleanup });
        }
      }
    } finally {
      await endCoreBatch();
    }
    await runCleanupBatch(cleanup);
    addAudit(
      appData,
      enabled ? 'sales.enable' : 'sales.disable',
      `${members[0].remark} ref=${members[0].externalRef || '-'}${apiActorLabel(req)}`,
    );
    saveData(appData);
    res.json(salesUserPayload(groupMembers(appData.configs, members[0])));
  };

  api.post('/sales/v1/users/:ref/disable', requireApiToken('sales'), (req: Request, res: Response) => {
    void setSalesUserEnabled(req, res, false);
  });
  api.post('/sales/v1/users/:ref/enable', requireApiToken('sales'), (req: Request, res: Response) => {
    void setSalesUserEnabled(req, res, true);
  });

  // Add the OTHER protocol to the same user group (1.1.1): the existing
  // config keeps running untouched; the new one joins its subscription.
  api.post('/configs/:id/add-protocol', requireAuth, async (req: Request, res: Response) => {
    const base = appData.configs.find((c) => c.id === req.params.id);
    if (!base) {
      res.status(404).json({ error: 'Configuration not found' });
      return;
    }
    const body = req.body || {};
    // All missing protocols + location twins (1.2.22): one tap completes
    // the profile; every supported protocol gets Direct + location.
    if (body.protocol === 'all') {
      const rotation = resolveLocationRotationIds(
        body.locationRotation === false ? body : { ...body, locationRotation: true },
      );
      if (rotation.error) {
        res.status(400).json({ error: rotation.error, field: 'locationRotationOutboundId' });
        return;
      }
      const members = groupMembers(appData.configs, base);
      const haveDirect = new Set(members.filter((m) => !m.locationTwin).map((m) => normalizeProtocol(m.protocol)));
      const created: StoredConfig[] = [];
      beginCoreBatch();
      try {
      for (const protocol of ALL_CONFIG_PROTOCOLS) {
        if (haveDirect.has(protocol)) continue;
        const result = await createConfigFromBody({
          remark: base.remark, protocol,
          port: kernelKindOf(protocol) ? 0 : freePortForProtocol(protocol),
          password: '', sni: defaultSniFor(protocol),
          sniList: defaultSniFor(protocol) ? [defaultSniFor(protocol)] : [],
          trafficLimitGB: base.trafficLimitGB, expireDays: base.expireDays,
          notes: base.notes, tags: base.tags, insecure: true,
          userGroup: base.userGroup, expireOnFirstUse: base.expireOnFirstUse,
          trafficResetDays: base.trafficResetDays, deviceLimit: base.deviceLimit,
          groupId: base.groupId || base.id,
          outboundId: rotation.ids.length ? DIRECT_OUTBOUND_ID : base.outboundId,
          locationRotationOutboundIds: rotation.ids,
          obfsEnabled: protocol === 'hysteria2' ? true : undefined,
          portHopping: protocol === 'hysteria2' ? true : undefined,
        }, '');
        if (result.config) created.push(result.config, ...(result.siblings || []));
      }
      if (rotation.ids.length) {
        for (const member of groupMembers(appData.configs, base).filter((m) => !m.locationTwin)) {
          created.push(...(await createLocationTwins(member, rotation.ids)));
        }
      }
      } finally {
        await endCoreBatch();
      }
      addAudit(appData, 'config.add-protocol', `${base.remark} +all x${created.length} (group)`);
      res.json({ success: true, created: created.map(toAdminConfig), group: groupMembers(appData.configs, base).map(toAdminConfig) });
      return;
    }
    const existingProtocols = new Set(groupMembers(appData.configs, base).filter((m) => !m.locationTwin).map((m) => normalizeProtocol(m.protocol)));
    const other: ConfigProtocol = (['anytls', 'vless', 'vless-ws', 'vless-grpc', 'vmess', 'trojan', 'ss2022', 'shadowtls', 'ssh', 'hysteria2', 'tuic', 'amneziawg'] as ConfigProtocol[]).find((x) => !existingProtocols.has(x)) || 'vless';
    const protocol: ConfigProtocol =
      ['anytls', 'hysteria2', 'ssh', 'vless', 'vless-ws', 'vless-grpc', 'vmess', 'trojan', 'ss2022', 'tuic', 'shadowtls', 'amneziawg', 'mtproto', 'http', 'socks', 'dokodemo', 'tun'].includes(body.protocol) ? body.protocol : other;
    if (existingProtocols.has(protocol)) {
      res.status(409).json({ error: `This user already has ${protocol} in the profile`, field: 'protocol' });
      return;
    }
    // Reality rotation: top the profile up to at least 3 dests.
    if (protocol === 'vless' && body.rotation === true) {
      const members = groupMembers(appData.configs, base);
      const existingDests = new Set(
        members.filter((m) => normalizeProtocol(m.protocol) === 'vless').map((m) => m.sni),
      );
      const wanted: string[] = Array.isArray(body.sniList)
        ? body.sniList.filter((d: unknown) => typeof d === 'string' && isValidHostname(d.trim().toLowerCase())).map((d: string) => d.trim().toLowerCase())
        : [...REALITY_SCAN_CANDIDATES];
      const dests = [...new Set(wanted)].filter((d) => !existingDests.has(d));
      const need = Math.max(0, 3 - existingDests.size);
      const anchor = members.find((m) => normalizeProtocol(m.protocol) === 'vless') || base;
      const created = await createRealitySiblings(anchor, dests.slice(0, Math.max(need, dests.length ? need : 0)));
      addAudit(appData, 'config.add-protocol', `${base.remark} +reality-rotation x${created.length} (group)`);
      res.json({ success: true, created: created.map(toAdminConfig), group: groupMembers(appData.configs, base).map(toAdminConfig) });
      return;
    }
    let port = kernelKindOf(protocol) ? kernelSettings(kernelKindOf(protocol) as KernelProtocol).port : typeof body.port === 'number' ? body.port : 0;
    if (!port) {
      port = 20000;
      while (
        portConflict(port, undefined, protocol, protocol === 'hysteria2' ? port + 99 : undefined) &&
        port < 65436
      ) port += 100;
    }
    const validated = validateConfigInput({
      remark: base.remark,
      protocol,
      port,
      password: isUuidProtocol(protocol) || protocol === 'ss2022' || protocol === 'tuic' ? (typeof body.password === 'string' && body.password ? body.password : undefined) : typeof body.password === 'string' && body.password ? body.password : base.password,
      sni:
        protocol === 'anytls'
          ? normalizeTlsCenter(appData.tlsCenter, appData.configs).anytlsSnis[0] || DEFAULT_SNI
          : protocol === 'vless'
            ? normalizeTlsCenter(appData.tlsCenter, appData.configs).realityDests[0] || DEFAULT_REALITY_SNI
            : typeof body.sni === 'string'
              ? body.sni
              : '',
      sniList:
        protocol === 'anytls'
          ? [normalizeTlsCenter(appData.tlsCenter, appData.configs).anytlsSnis[0] || DEFAULT_SNI]
          : protocol === 'vless'
            ? [normalizeTlsCenter(appData.tlsCenter, appData.configs).realityDests[0] || DEFAULT_REALITY_SNI]
            : [],
      tlsSource: body.tlsSource,
      trafficLimitGB: base.trafficLimitGB,
      expireDays: base.expireDays,
      notes: base.notes,
      userGroup: base.userGroup, expireOnFirstUse: base.expireOnFirstUse, trafficResetDays: base.trafficResetDays,
      deviceLimit: base.deviceLimit,
      outboundId: typeof body.outboundId === 'string' ? body.outboundId : base.outboundId,
      tags: base.tags,
      insecure: true,
      obfsEnabled: protocol === 'hysteria2',
      portHopping: protocol === 'hysteria2',
      portRangeEnd: protocol === 'hysteria2' ? port + 99 : undefined,
      hopIntervalSec: 30,
      tuicUuid: typeof body.tuicUuid === 'string' ? body.tuicUuid : undefined,
      tuicCongestion: body.tuicCongestion,
    });
    if (!validated.ok) {
      res.status(400).json({ error: validated.error, field: validated.field });
      return;
    }
    const conflict = portConflict(
      validated.value.port, undefined, protocol, validated.value.portRangeEnd,
      kernelKindOf(protocol) ? KERNEL_SPECS[kernelKindOf(protocol) as KernelProtocol].inboundId : undefined,
    );
    if (conflict) {
      res.status(409).json({ error: conflict, field: 'port' });
      return;
    }
    const groupId = base.groupId || base.id;
    base.groupId = groupId;
    const config = createStoredConfig(validated, groupId);
    const addKernelKind = kernelKindOf(protocol);
    if (addKernelKind) {
      const err = prepareKernelConfig(addKernelKind, config);
      if (err) {
        res.status(409).json({ error: err, field: 'awgAddress' });
        return;
      }
    }
    config.subToken = base.subToken;
    // Same expiry moment as the base config, not a fresh period.
    config.expireAt = base.expireAt;
    appData.configs.unshift(config);
    addAudit(appData, 'config.add-protocol', `${config.remark} +${protocol} port ${config.port} (group)`);
    saveData(appData);
    await nftAddConfigRules(config.port, protocol, config.portRangeEnd);
    await startAnyTlsServer(config, 'second protocol added');
    const rotation = resolveLocationRotationIds(
      body.locationRotation === false ? body : { ...body, locationRotation: true },
    );
    const twins = rotation.ids.length ? await createLocationTwins(config, rotation.ids) : [];
    res.json({ success: true, config: toAdminConfig(config), locationTwins: twins.map(toAdminConfig), group: groupMembers(appData.configs, config).map(toAdminConfig) });
  });

  // Bulk create must be registered before /api/configs/:id routes.
  api.post('/configs/bulk', requireAuth, async (req: Request, res: Response) => {
    const body = req.body || {};
    const { count, remarkPrefix, startPort } = body;
    if (typeof count !== 'number' || !Number.isInteger(count) || count < 1 || count > 100) {
      res.status(400).json({ error: 'count must be an integer between 1 and 100', field: 'count' });
      return;
    }
    if (typeof remarkPrefix !== 'string' || remarkPrefix.trim().length < 1 || remarkPrefix.trim().length > 56) {
      res.status(400).json({ error: 'remarkPrefix must be between 1 and 56 characters', field: 'remarkPrefix' });
      return;
    }
    let firstPort = 8443;
    if (startPort !== undefined && startPort !== null) {
      if (typeof startPort !== 'number' || !Number.isInteger(startPort) || startPort < 1 || startPort > 65535) {
        res.status(400).json({ error: 'startPort must be an integer between 1 and 65535', field: 'startPort' });
        return;
      }
      firstPort = startPort;
    }

    // Validate the shared fields once with a dummy remark/port.
    const shared = validateConfigInput({
      remark: remarkPrefix.trim(),
      protocol: body.protocol,
      port: firstPort,
      sni: body.sni,
      sniList: body.sniList,
      trafficLimitGB: body.trafficLimitGB,
      expireDays: body.expireDays,
      notes: body.notes,
      tags: body.tags,
      insecure: body.insecure,
      obfsEnabled: body.obfsEnabled,
      portHopping: body.portHopping,
      hopIntervalSec: body.hopIntervalSec,
      tlsSource: body.tlsSource,
      tuicCongestion: body.tuicCongestion,
      userGroup: body.userGroup, expireOnFirstUse: body.expireOnFirstUse, trafficResetDays: body.trafficResetDays, outboundId: body.outboundId, deviceLimit: body.deviceLimit,
    });
    if (!shared.ok) {
      res.status(400).json({ error: shared.error, field: shared.field });
      return;
    }

    // Shared inbound bulk (1.2.4): every created user joins ONE
    // inbound on the start port, each with its own credential.
    // Kernel bulk always joins the one kernel interface (1.2.7/1.2.12).
    const bulkKernelKind = kernelKindOf(shared.value.protocol);
    if (bulkKernelKind) firstPort = kernelSettings(bulkKernelKind).port;
    const sharedInboundBulk = body.sharedInbound === true || Boolean(bulkKernelKind);
    if (sharedInboundBulk && !isSharedInboundProtocol(shared.value.protocol)) {
      res.status(400).json({ error: 'This protocol cannot run as a shared multi-user inbound', field: 'sharedInbound' });
      return;
    }
    const created: StoredConfig[] = [];
    const skipped: { port: number; reason: string }[] = [];
    let port = firstPort;
    let bulkInboundId: string | undefined = bulkKernelKind ? KERNEL_SPECS[bulkKernelKind].inboundId : undefined;
    while (created.length < count && port <= 65535) {
      const conflict = portConflict(port, undefined, shared.value.protocol, shared.value.portHopping ? port + 99 : undefined, bulkInboundId);
      if (conflict) {
        if (sharedInboundBulk && created.length > 0) {
          skipped.push({ port, reason: conflict });
          break;
        }
        skipped.push({ port, reason: conflict });
        port++;
        continue;
      }
      const index = created.length + 1;
      const remark = `${remarkPrefix.trim()}-${String(index).padStart(2, '0')}`.slice(0, 64);
      const validated = validateConfigInput({ ...shared.value, remark, port, password: undefined, obfsPassword: sharedInboundBulk && created.length > 0 ? created[0].obfsPassword : undefined, tuicUuid: undefined, portRangeEnd: shared.value.portHopping ? port + 99 : undefined });
      if (!validated.ok) {
        skipped.push({ port, reason: validated.error });
        if (sharedInboundBulk) break;
        port++;
        continue;
      }
      const config = createStoredConfig(validated);
      if (bulkKernelKind) {
        const err = prepareKernelConfig(bulkKernelKind, config);
        if (err) {
          skipped.push({ port, reason: err });
          break;
        }
        bulkInboundId = KERNEL_SPECS[bulkKernelKind].inboundId;
        config.inboundId = bulkInboundId;
      }
      if (sharedInboundBulk) {
        if (!bulkInboundId) bulkInboundId = config.id;
        config.inboundId = bulkInboundId;
        config.inboundUsername = inboundUsernameOf(config);
        if (created.length > 0) copyInboundServerSettings(created[0], config);
        if (normalizeProtocol(config.protocol) === 'ss2022' && !isValidSs2022Key(created[0]?.sharedServerKey || config.sharedServerKey || '')) {
          config.sharedServerKey = generateSs2022Key();
          if (created[0]) created[0].sharedServerKey = config.sharedServerKey;
        }
      }
      appData.configs.unshift(config);
      created.push(config);
      if (!sharedInboundBulk) port += shared.value.portHopping ? 100 : 1;
    }
    if (created.length < count) {
      skipped.push({ port: 65535, reason: 'No more free ports available' });
    }

    addAudit(appData, 'config.bulk-create', `${created.length} configs from prefix "${remarkPrefix.trim()}"${sharedInboundBulk ? ` (shared inbound port ${firstPort})` : ''}`);
    saveData(appData);
    if (sharedInboundBulk && created.length) {
      await nftAddConfigRules(created[0].port, normalizeProtocol(created[0].protocol), created[0].portRangeEnd);
      await startAnyTlsServer(created[0], 'shared inbound bulk create');
    } else {
      for (const config of created) {
        await nftAddConfigRules(config.port, normalizeProtocol(config.protocol), config.portRangeEnd);
        await startAnyTlsServer(config);
      }
    }
    res.json({ success: true, created: created.map(toAdminConfig), skipped });
  });

  api.post('/configs/bulk-action', requireAuth, async (req: Request, res: Response) => {
    const body = req.body || {};
    const { ids, action } = body;
    if (!Array.isArray(ids) || ids.length < 1 || ids.length > 500 || ids.some((i) => typeof i !== 'string')) {
      res.status(400).json({ error: 'ids must be an array of 1 to 500 config ids' });
      return;
    }
    if (!['enable', 'disable', 'delete', 'renew'].includes(action)) {
      res.status(400).json({ error: "action must be one of 'enable', 'disable', 'delete', 'renew'" });
      return;
    }
    let renewOpts: RenewOptions | null = null;
    if (action === 'renew') {
      const parsed = parseRenewOptions(body.renew || {});
      if (!parsed.ok) {
        res.status(400).json({ error: parsed.error });
        return;
      }
      renewOpts = parsed.value;
    }

    const results: { id: string; success: boolean; error?: string }[] = [];
    // 1.2.32: profile delete/disable/enable is a bulk action over every
    // member config. Batch consolidated cores so each profile family
    // reconciles ONCE at the end (previously every member delete fully
    // rebuilt/reloaded/restarted its core: ~1-2 minutes for an All
    // profile with locations, worse while the phone was connected).
    // One traffic sync up front; nft/ufw cleanup runs in parallel after.
    const cleanup: Array<() => Promise<void>> = [];
    if (action === 'delete' || action === 'disable') {
      await syncTrafficCounters().catch(() => {});
    }
    beginCoreBatch();
    try {
      for (const id of ids) {
        const cfg = appData.configs.find((c) => c.id === id);
        if (!cfg) {
          results.push({ id, success: false, error: 'Configuration not found' });
          continue;
        }
        try {
          if (action === 'enable') {
            if (isExpired(cfg)) {
              results.push({ id, success: false, error: 'Config is expired; renew it first' });
              continue;
            }
            await activateConfig(cfg);
          } else if (action === 'disable') {
            await deactivateConfig(cfg, 'disabled', { skipTrafficSync: true, cleanup });
          } else if (action === 'delete') {
            await deleteConfig(cfg, { skipTrafficSync: true, cleanup });
          } else if (action === 'renew' && renewOpts) {
            applyRenew(cfg, renewOpts);
            if (cfg.status === 'active' && !isExpired(cfg)) {
              await activateConfig(cfg);
            }
          }
          results.push({ id, success: true });
        } catch (err: any) {
          results.push({ id, success: false, error: err.message });
        }
      }
    } finally {
      await endCoreBatch();
    }
    await runCleanupBatch(cleanup);
    addAudit(appData, `config.bulk-${action}`, `${results.filter((r) => r.success).length}/${ids.length} configs`);
    saveData(appData);
    res.json({ success: true, results });
  });

  // Edit a whole user/profile after creation (1.2.34). Until now the
  // panel could only edit ONE member config at a time, so renaming a
  // user or changing expiry/volume/device cap meant editing every
  // protocol twin by hand (and the profile card had no edit at all).
  // PATCH applies the shared fields to every member, adds/removes
  // location twins and protocol twins to match the requested sets,
  // and preserves subscription token, credentials, ports and traffic
  // counters of everything that stays. One core batch for the edit.
  const editProfileHandler = async (req: Request, res: Response) => {
    const base = appData.configs.find((c) => c.id === req.params.id);
    if (!base) {
      res.status(404).json({ error: 'Configuration not found' });
      return;
    }
    const body = req.body || {};
    const bad = (error: string, field: string) => res.status(400).json({ error, field });
    if (body.remark !== undefined && (typeof body.remark !== 'string' || body.remark.trim().length < 1 || body.remark.trim().length > 64 || /[\u0000-\u001f\u007f]/.test(body.remark))) {
      bad('remark must be between 1 and 64 characters', 'remark'); return;
    }
    if (body.trafficLimitGB !== undefined && (typeof body.trafficLimitGB !== 'number' || !Number.isFinite(body.trafficLimitGB) || body.trafficLimitGB < 0 || body.trafficLimitGB > 100000)) {
      bad('trafficLimitGB must be a number between 0 and 100000', 'trafficLimitGB'); return;
    }
    if (body.expireDays !== undefined && (typeof body.expireDays !== 'number' || !Number.isInteger(body.expireDays) || body.expireDays < 0 || body.expireDays > 3650)) {
      bad('expireDays must be an integer between 0 and 3650', 'expireDays'); return;
    }
    if (body.expireAt !== undefined && body.expireAt !== null && (typeof body.expireAt !== 'string' || !Number.isFinite(new Date(body.expireAt).getTime()))) {
      bad('expireAt must be an ISO date or null', 'expireAt'); return;
    }
    if (body.deviceLimit !== undefined && (typeof body.deviceLimit !== 'number' || !Number.isInteger(body.deviceLimit) || body.deviceLimit < 0 || body.deviceLimit > DEVICE_LIMIT_MAX)) {
      bad(`deviceLimit must be an integer between 0 and ${DEVICE_LIMIT_MAX}`, 'deviceLimit'); return;
    }
    if (body.userGroup !== undefined && (typeof body.userGroup !== 'string' || body.userGroup.trim().length > 32 || /[\u0000-\u001f\u007f]/.test(body.userGroup))) {
      bad('userGroup must be at most 32 characters', 'userGroup'); return;
    }
    if (body.notes !== undefined && (typeof body.notes !== 'string' || body.notes.length > 500)) {
      bad('notes must be at most 500 characters', 'notes'); return;
    }
    if (body.tags !== undefined && (!Array.isArray(body.tags) || body.tags.some((x: unknown) => typeof x !== 'string' || x.length > 32) || body.tags.length > 16)) {
      bad('tags must be an array of up to 16 short strings', 'tags'); return;
    }
    if (body.enabled !== undefined && typeof body.enabled !== 'boolean') {
      bad('enabled must be a boolean', 'enabled'); return;
    }
    if (body.externalRef !== undefined && (typeof body.externalRef !== 'string' || body.externalRef.length > 128 || /[\u0000-\u001f\u007f]/.test(body.externalRef))) {
      bad('externalRef must be at most 128 characters', 'externalRef'); return;
    }
    let wantedInbounds: StoredInbound[] | null = null;
    if (body.inboundIds !== undefined) {
      if (!Array.isArray(body.inboundIds) || body.inboundIds.length < 1 || body.inboundIds.some((x: unknown) => typeof x !== 'string')) {
        bad('inboundIds must select at least one inbound', 'inboundIds'); return;
      }
      ensureInboundTemplates();
      wantedInbounds = [];
      for (const id of [...new Set(body.inboundIds as string[])]) {
        const tpl = (appData.inbounds || []).find((t) => t.id === id);
        if (!tpl) { bad(`Inbound not found: ${id}`, 'inboundIds'); return; }
        if (!tpl.enabled) { bad(`Inbound "${tpl.name}" is disabled`, 'inboundIds'); return; }
        wantedInbounds.push(tpl);
      }
    }
    if (body.ipLimit !== undefined && (typeof body.ipLimit !== 'number' || !Number.isInteger(body.ipLimit) || body.ipLimit < 0 || body.ipLimit > 100)) {
      bad('ipLimit must be an integer between 0 and 100', 'ipLimit'); return;
    }
    let wantedProtocols: ConfigProtocol[] | null = null;
    if (body.protocols !== undefined) {
      if (!Array.isArray(body.protocols) || body.protocols.length < 1 || body.protocols.some((p: unknown) => ![...ALL_CONFIG_PROTOCOLS, 'mtproto', 'http', 'socks', 'dokodemo', 'tun'].includes(p as ConfigProtocol))) {
        bad('protocols must be a non-empty array of known protocols', 'protocols'); return;
      }
      wantedProtocols = [...new Set(body.protocols)] as ConfigProtocol[];
    }
    let wantedLocations: string[] | null = null;
    if (body.locationOutboundIds !== undefined) {
      if (!Array.isArray(body.locationOutboundIds) || body.locationOutboundIds.some((x: unknown) => typeof x !== 'string')) {
        bad('locationOutboundIds must be an array of outbound ids', 'locationOutboundIds'); return;
      }
      const rotation = resolveLocationRotationIds({ locationRotationOutboundIds: body.locationOutboundIds });
      if (rotation.error) { bad(rotation.error, 'locationOutboundIds'); return; }
      wantedLocations = rotation.ids;
    }
    const members = groupMembers(appData.configs, base);
    if (body.externalRef) {
      const clash = appData.configs.find((c) => c.externalRef === body.externalRef && !members.some((m) => m.id === c.id));
      if (clash) {
        res.status(409).json({ error: 'externalRef already belongs to another user', field: 'externalRef' });
        return;
      }
    }
    // Ensure a stable groupId before any rename, so legacy remark-keyed
    // groups stay one profile under the new name.
    const groupId = base.groupId || base.id;
    for (const m of members) m.groupId = groupId;

    const created: StoredConfig[] = [];
    const removed: string[] = [];
    const cleanup: Array<() => Promise<void>> = [];
    beginCoreBatch();
    try {
      // Inbound set (1.2.35 dropdown): remove memberships of inbounds
      // no longer selected, create memberships for newly selected
      // ones. Token/credentials/ports of staying members untouched.
      if (wantedInbounds) {
        ensureInboundTemplates();
        const wantedIds = new Set(wantedInbounds.map((t) => t.id));
        const drop = groupMembers(appData.configs, base).filter(
          (m) => !m.inboundTemplateId || !wantedIds.has(m.inboundTemplateId),
        );
        if (drop.length) await syncTrafficCounters().catch(() => {});
        for (const m of drop) {
          removed.push(m.id);
          await deleteConfig(m, { skipTrafficSync: true, cleanup });
        }
        const haveIds = new Set(
          groupMembers(appData.configs, base).map((m) => m.inboundTemplateId).filter(Boolean),
        );
        for (const tpl of wantedInbounds) {
          if (haveIds.has(tpl.id)) continue;
          const anchor = groupMembers(appData.configs, base)[0] || base;
          const r = await createMembershipForInbound(tpl, {
            remark: body.remark !== undefined ? body.remark.trim() : anchor.remark,
            trafficLimitGB: body.trafficLimitGB !== undefined ? body.trafficLimitGB : anchor.trafficLimitGB,
            expireDays: anchor.expireDays,
            notes: anchor.notes, tags: anchor.tags,
            userGroup: anchor.userGroup, expireOnFirstUse: anchor.expireOnFirstUse,
            trafficResetDays: anchor.trafficResetDays, deviceLimit: anchor.deviceLimit,
            ipLimit: anchor.ipLimit, trustedIps: anchor.trustedIps,
          }, groupId, '');
          if (r.config) {
            r.config.subToken = anchor.subToken;
            r.config.expireAt = anchor.expireAt;
            r.config.externalRef = anchor.externalRef;
            created.push(r.config, ...(r.siblings || []));
          }
        }
      }
      // Protocol set: delete direct members (and their twins) whose
      // protocol is no longer wanted; create missing protocols.
      if (wantedProtocols && !wantedInbounds) {
        const drop = groupMembers(appData.configs, base).filter(
          (m) => !wantedProtocols!.includes(normalizeProtocol(m.protocol)),
        );
        if (drop.length) await syncTrafficCounters().catch(() => {});
        for (const m of drop) {
          removed.push(m.id);
          await deleteConfig(m, { skipTrafficSync: true, cleanup });
        }
        const have = new Set(
          groupMembers(appData.configs, base).filter((m) => !m.locationTwin).map((m) => normalizeProtocol(m.protocol)),
        );
        for (const protocol of wantedProtocols) {
          if (have.has(protocol)) continue;
          const anchor = groupMembers(appData.configs, base)[0] || base;
          const result = await createConfigFromBody({
            remark: anchor.remark, protocol,
            port: kernelKindOf(protocol) ? 0 : freePortForProtocol(protocol),
            password: '', sni: defaultSniFor(protocol),
            sniList: defaultSniFor(protocol) ? [defaultSniFor(protocol)] : [],
            trafficLimitGB: anchor.trafficLimitGB, expireDays: anchor.expireDays,
            notes: anchor.notes, tags: anchor.tags, insecure: true,
            userGroup: anchor.userGroup, expireOnFirstUse: anchor.expireOnFirstUse,
            trafficResetDays: anchor.trafficResetDays, deviceLimit: anchor.deviceLimit,
            groupId, outboundId: DIRECT_OUTBOUND_ID,
            obfsEnabled: protocol === 'hysteria2' ? true : undefined,
            portHopping: protocol === 'hysteria2' ? true : undefined,
          }, '');
          if (result.config) {
            result.config.subToken = anchor.subToken;
            result.config.expireAt = anchor.expireAt;
            result.config.externalRef = anchor.externalRef;
            created.push(result.config, ...(result.siblings || []));
          }
        }
      }
      // Location set: delete twins for locations no longer wanted,
      // create missing twins for every direct member that supports it.
      if (wantedLocations && !wantedInbounds) {
        const dropTwins = groupMembers(appData.configs, base).filter(
          (m) => m.locationTwin && !wantedLocations!.includes(m.outboundId || ''),
        );
        if (dropTwins.length) await syncTrafficCounters().catch(() => {});
        for (const m of dropTwins) {
          removed.push(m.id);
          await deleteConfig(m, { skipTrafficSync: true, cleanup });
        }
        for (const member of groupMembers(appData.configs, base).filter((m) => !m.locationTwin)) {
          created.push(...(await createLocationTwins(member, wantedLocations)));
        }
      }
      // Shared fields on every remaining member. Token, credentials,
      // ports and counters are deliberately untouched.
      for (const m of groupMembers(appData.configs, base)) {
        if (body.remark !== undefined) m.remark = body.remark.trim();
        if (body.trafficLimitGB !== undefined) m.trafficLimitGB = body.trafficLimitGB;
        if (body.deviceLimit !== undefined) m.deviceLimit = body.deviceLimit || undefined;
        if (body.ipLimit !== undefined) m.ipLimit = body.ipLimit || undefined;
        if (body.autoRenewDays !== undefined && Number.isInteger(body.autoRenewDays) && body.autoRenewDays >= 0 && body.autoRenewDays <= 3650) {
          m.autoRenewDays = body.autoRenewDays || undefined;
          m.autoRenewResetTraffic = body.autoRenewDays ? body.autoRenewResetTraffic !== false : undefined;
        }
        if (body.hwidLimit !== undefined && Number.isInteger(body.hwidLimit) && body.hwidLimit >= 0 && body.hwidLimit <= 100) {
          m.hwidLimit = body.hwidLimit || undefined;
        }
        if (body.enabled === true) { m.ipBlocked = undefined; m.ipBlockedReason = undefined; }
        if (body.userGroup !== undefined) m.userGroup = body.userGroup.trim() || undefined;
        if (body.notes !== undefined) m.notes = body.notes;
        if (body.tags !== undefined) m.tags = body.tags.map((x: string) => x.trim()).filter(Boolean);
        if (body.externalRef !== undefined) m.externalRef = body.externalRef || undefined;
        if (body.expireAt !== undefined) {
          m.expireAt = body.expireAt ? new Date(body.expireAt).toISOString() : null;
          if (body.expireDays === undefined && m.expireAt) {
            m.expireDays = Math.max(0, Math.ceil((new Date(m.expireAt).getTime() - Date.now()) / 86400000));
          }
        }
        if (body.expireDays !== undefined) {
          m.expireDays = body.expireDays;
          if (body.expireAt === undefined) {
            m.expireAt = body.expireDays <= 0 ? null
              : m.expireOnFirstUse && !m.firstUsedAt ? null
              : new Date(new Date(m.firstUsedAt || m.createdAt).getTime() + body.expireDays * 86400000).toISOString();
          }
        }
        if (m.status === 'expired' && !isExpired(m)) m.status = 'active';
        if (m.status === 'active' && isExpired(m)) m.status = 'expired';
      }
      if (body.enabled !== undefined) {
        for (const m of groupMembers(appData.configs, base)) {
          if (body.enabled) {
            if (!isExpired(m)) await activateConfig(m);
          } else {
            await deactivateConfig(m, 'disabled', { skipTrafficSync: true, cleanup });
          }
        }
      } else {
        // Revive members whose raised limit/expiry un-expired them.
        for (const m of groupMembers(appData.configs, base)) {
          if (m.status === 'active' && activeInboundMembers(m).length > 0 && processStatusFor(m) !== 'running') {
            await activateConfig(m);
          }
        }
      }
    } finally {
      await endCoreBatch();
    }
    await runCleanupBatch(cleanup);
    const anchor = groupMembers(appData.configs, base)[0] || base;
    addAudit(appData, 'config.edit-profile', `${anchor.remark} members=${groupMembers(appData.configs, base).length} created=${created.length} removed=${removed.length}`);
    saveData(appData);
    res.json({
      success: true,
      config: toAdminConfig(anchor),
      group: groupMembers(appData.configs, base).map(toAdminConfig),
      created: created.map(toAdminConfig),
      removed,
    });
  };
  api.patch('/configs/:id/profile', requireAuth, editProfileHandler);
  api.put('/configs/:id/profile', requireAuth, editProfileHandler);

  const updateConfigHandler = async (req: Request, res: Response) => {
    const cfg = appData.configs.find((c) => c.id === req.params.id);
    if (!cfg) {
      res.status(404).json({ error: 'Configuration not found' });
      return;
    }
    const body = req.body || {};
    const merged = {
      remark: body.remark !== undefined ? body.remark : cfg.remark,
      protocol: body.protocol !== undefined ? body.protocol : normalizeProtocol(cfg.protocol),
      port: body.port !== undefined ? body.port : cfg.port,
      password: body.password !== undefined && body.password !== '' ? body.password : cfg.password,
      sni: body.sni !== undefined ? body.sni : cfg.sni,
      sniList: body.sniList !== undefined ? body.sniList : cfg.sniList,
      trafficLimitGB: body.trafficLimitGB !== undefined ? body.trafficLimitGB : cfg.trafficLimitGB,
      expireDays: body.expireDays !== undefined ? body.expireDays : cfg.expireDays,
      notes: body.notes !== undefined ? body.notes : cfg.notes,
      tags: body.tags !== undefined ? body.tags : cfg.tags,
      insecure: body.insecure !== undefined ? body.insecure : cfg.insecure,
      obfsEnabled:
        body.obfsEnabled !== undefined ? body.obfsEnabled : Boolean(cfg.obfsPassword),
      obfsPassword: body.obfsPassword !== undefined ? body.obfsPassword : cfg.obfsPassword,
      portHopping:
        body.portHopping !== undefined ? body.portHopping : Boolean(cfg.portRangeEnd),
      portRangeEnd: body.portRangeEnd !== undefined ? body.portRangeEnd : cfg.portRangeEnd,
      hopIntervalSec: body.hopIntervalSec !== undefined ? body.hopIntervalSec : cfg.hopIntervalSec,
      tlsSource: body.tlsSource !== undefined ? body.tlsSource : cfg.tlsSource,
      tuicUuid: body.tuicUuid !== undefined ? body.tuicUuid : cfg.tuicUuid,
      tuicCongestion: body.tuicCongestion !== undefined ? body.tuicCongestion : cfg.tuicCongestion,
      userGroup: body.userGroup !== undefined ? body.userGroup : cfg.userGroup,
      expireOnFirstUse: body.expireOnFirstUse !== undefined ? body.expireOnFirstUse : cfg.expireOnFirstUse,
      trafficResetDays: body.trafficResetDays !== undefined ? body.trafficResetDays : cfg.trafficResetDays,
      extraHosts: body.extraHosts !== undefined ? body.extraHosts : cfg.extraHosts,
      externalSubs: body.externalSubs !== undefined ? body.externalSubs : cfg.externalSubs,
      awgAddress: body.awgAddress !== undefined ? body.awgAddress : cfg.awgAddress,
      outboundId: body.outboundId !== undefined ? body.outboundId : cfg.outboundId,
      deviceLimit: body.deviceLimit !== undefined ? body.deviceLimit : cfg.deviceLimit,
    };
    const mergedKernelKind = kernelKindOf(merged.protocol);
    if (mergedKernelKind) {
      merged.port = kernelSettings(mergedKernelKind).port;
      merged.sni = '';
      merged.sniList = [];
      if (normalizeProtocol(cfg.protocol) === mergedKernelKind) merged.password = cfg.password;
    }
    // Shared inbound member: port/protocol are the inbound's, server
    // settings belong to the primary. Editing them here would silently
    // diverge, so reject port/protocol changes and ignore server
    // fields for non-primary members (UI explains this).
    const sharedMembers = inboundMembers(cfg);
    const isSharedMember = sharedMembers.length > 1;
    const isPrimaryMember = inboundPrimary(cfg).id === cfg.id;
    if (isSharedMember && ((body.port !== undefined && body.port !== cfg.port) || (body.protocol !== undefined && body.protocol !== normalizeProtocol(cfg.protocol)))) {
      res.status(409).json({
        error: 'This user is on a shared inbound; port and protocol belong to the inbound. Unshare the user first to change them.',
        field: 'port',
        code: 'shared-inbound-locked',
      });
      return;
    }
    if (isSharedMember && !isPrimaryMember) {
      const primary = inboundPrimary(cfg);
      merged.sni = primary.sni;
      merged.sniList = primary.sniList;
      merged.tlsSource = primary.tlsSource;
      merged.obfsEnabled = Boolean(primary.obfsPassword);
      merged.obfsPassword = primary.obfsPassword;
      merged.portHopping = Boolean(primary.portRangeEnd);
      merged.portRangeEnd = primary.portRangeEnd;
      merged.hopIntervalSec = primary.hopIntervalSec;
      merged.tuicCongestion = primary.tuicCongestion;
      merged.outboundId = primary.outboundId;
    }
    if (isUuidProtocol(merged.protocol) && !isValidUuid(merged.password)) merged.password = crypto.randomUUID();
    if (merged.protocol === 'ss2022' && !isValidSs2022Key(merged.password)) merged.password = generateSs2022Key();
    const validated = validateConfigInput(merged, { passwordRequired: true });
    if (!validated.ok) {
      res.status(400).json({ error: validated.error, field: validated.field });
      return;
    }
    if (validated.value.outboundId) {
      const target = normalizeOutboundSettings(appData.outboundSettings).outbounds
        .find((o) => o.id === validated.value.outboundId);
      if (!target || !target.enabled) {
        res.status(400).json({ error: 'Chosen outbound does not exist or is disabled', field: 'outboundId' });
        return;
      }
    }
    const v = validated.value;
    const conflict = portConflict(
      v.port, cfg.id, v.protocol, v.portRangeEnd,
      kernelKindOf(v.protocol) ? KERNEL_SPECS[kernelKindOf(v.protocol) as KernelProtocol].inboundId : undefined,
    );
    if (conflict) {
      res.status(409).json({ error: conflict, field: 'port' });
      return;
    }

    // Kernel address pre-check BEFORE mutating the config, so a
    // clash/out-of-subnet address fails cleanly with nothing changed.
    const updateKernelKind = kernelKindOf(v.protocol);
    const wantedKernelAddress =
      updateKernelKind === 'amneziawg' ? v.awgAddress : undefined;
    if (updateKernelKind && wantedKernelAddress) {
      const settings = kernelSettings(updateKernelKind);
      const label = KERNEL_SPECS[updateKernelKind].label;
      const field = 'awgAddress';
      if (!isValidWireGuardAddress(settings, wantedKernelAddress)) {
        res.status(409).json({
          error: `${label} address ${wantedKernelAddress} is outside the tunnel subnet ${settings.subnet} (or is the server/network/broadcast address)`,
          field,
        });
        return;
      }
      const clash = appData.configs.find(
        (c) => c.id !== cfg.id && normalizeProtocol(c.protocol) === updateKernelKind && peerGet(c, updateKernelKind, 'Address') === wantedKernelAddress,
      );
      if (clash) {
        res.status(409).json({ error: `${label} address ${wantedKernelAddress} is already used by "${clash.remark}"`, field });
        return;
      }
    }
    const oldOutboundId = cfg.outboundId;
        const oldAwgAddress = cfg.awgAddress;
    const oldPort = cfg.port;
    const oldProtocol = normalizeProtocol(cfg.protocol);
    const protocolChanged = v.protocol !== oldProtocol;
    const oldSniForConvert = cfg.sni;
    if (protocolChanged && body.confirmProtocolChange !== true) {
      res.status(409).json({
        error:
          `Changing the protocol converts THIS config from ${oldProtocol} to ${v.protocol}; ` +
          `the ${oldProtocol} tunnel will stop and clients must re-import. ` +
          'To keep both, cancel and use "Add second protocol" instead. ' +
          'Resend with confirmProtocolChange=true to convert.',
        field: 'protocol',
        code: 'protocol-change-confirm',
      });
      return;
    }
    const portChanged = v.port !== cfg.port || protocolChanged;
    const hy2OptionsChanged =
      (v.obfsEnabled ? v.obfsPassword || cfg.obfsPassword : undefined) !== cfg.obfsPassword ||
      (v.portHopping ? v.portRangeEnd : undefined) !== cfg.portRangeEnd;
    const passwordChanged = v.password !== cfg.password;
    const tlsSourceChanged =
      isTlsSourceProtocol(v.protocol) && v.tlsSource !== normalizeTlsSource(cfg.tlsSource);
    const expireDaysProvided = body.expireDays !== undefined && body.expireDays !== null;

    cfg.remark = v.remark;
    cfg.protocol = v.protocol;
    if (protocolChanged) {
      cfg.certPinSha256 = undefined;
      // Converted to Hysteria2: the AnyTLS camouflage SNI/rotation must not
      // survive (it blocks the panel domain certificate).
      if (v.protocol !== 'anytls' && v.protocol !== 'vless' && v.protocol !== 'shadowtls' && v.sni === oldSniForConvert) {
        v.sni = '';
        v.sniList = [];
      }
      if (v.protocol === 'vless' && !cfg.realityPrivateKey) {
        const kp = generateRealityKeyPair();
        cfg.realityPrivateKey = kp.privateKey; cfg.realityPublicKey = kp.publicKey;
        cfg.realityShortId = generateRealityShortId();
      }
      if (v.protocol === 'vless-ws' && !cfg.wsPath) cfg.wsPath = '/tip-' + crypto.randomBytes(6).toString('hex');
      if (v.protocol === 'vless-grpc' && !cfg.grpcServiceName) cfg.grpcServiceName = 'tip-' + crypto.randomBytes(6).toString('hex');
    }
    cfg.port = v.port;
    if (isSharedMember && isPrimaryMember) {
      // The inbound moved: every member moves with it.
      for (const m of sharedMembers) m.port = v.port;
    }
    cfg.password = v.password as string;
    cfg.sni = v.sni;
    cfg.sniList = v.sniList;
    cfg.trafficLimitGB = v.trafficLimitGB;
    cfg.userGroup = v.userGroup || undefined;
    cfg.expireOnFirstUse = v.expireOnFirstUse || undefined;
    cfg.trafficResetDays = v.trafficResetDays || undefined;
    cfg.extraHosts = v.extraHosts.length ? v.extraHosts : undefined;
    cfg.outboundId = v.outboundId;
    cfg.deviceLimit = v.deviceLimit || undefined;
    cfg.transport = v.transport !== 'tcp' ? v.transport : undefined;
    cfg.transportPath = v.transport === 'httpupgrade' || v.transport === 'xhttp'
      ? v.transportPath || cfg.transportPath || '/tip-' + crypto.randomBytes(6).toString('hex') : v.transportPath;
    cfg.transportHost = v.transportHost;
    cfg.mkcpHeaderType = v.mkcpHeaderType;
    cfg.mkcpSeed = v.transport === 'mkcp' ? v.mkcpSeed || cfg.mkcpSeed || crypto.randomBytes(12).toString('base64url') : v.mkcpSeed;
    cfg.xhttpMode = v.xhttpMode;
    cfg.fallbacks = v.fallbacks.length ? v.fallbacks : undefined;
    cfg.dokodemoAddress = v.dokodemoAddress;
    cfg.dokodemoPort = v.dokodemoPort;
    cfg.dokodemoNetwork = v.dokodemoNetwork;
    cfg.autoRenewDays = v.autoRenewDays || undefined;
    cfg.autoRenewResetTraffic = v.autoRenewDays ? v.autoRenewResetTraffic : undefined;
    cfg.hwidLimit = v.hwidLimit || undefined;
    if ((v.protocol === 'http' || v.protocol === 'socks' || v.protocol === 'mtproto') && !cfg.inboundUsername) {
      cfg.inboundUsername = inboundUsernameOf(cfg);
    }
    if (v.protocol === 'mtproto' && !isValidMtprotoSecret(cfg.password)) cfg.password = generateMtprotoSecret();
    cfg.externalSubs = v.externalSubs.length
      ? v.externalSubs.map((s) => {
          const existing = (cfg.externalSubs || []).find((x) => x.url === s.url);
          return existing
            ? { ...existing, name: s.name, enabled: s.enabled }
            : { id: s.id || 'ext-' + crypto.randomBytes(6).toString('hex'), name: s.name, url: s.url, enabled: s.enabled, lastFetchedAt: null, lastError: null };
        })
      : undefined;
    cfg.notes = v.notes;
    cfg.tags = v.tags;
    cfg.insecure = v.insecure;
    cfg.obfsPassword =
      v.protocol === 'hysteria2' && v.obfsEnabled
        ? v.obfsPassword || cfg.obfsPassword || crypto.randomBytes(18).toString('base64url')
        : undefined;
    cfg.portRangeEnd = v.protocol === 'hysteria2' && v.portHopping ? v.portRangeEnd : undefined;
    cfg.hopIntervalSec = v.protocol === 'hysteria2' ? v.hopIntervalSec : undefined;
    cfg.tlsSource = isTlsSourceProtocol(v.protocol) ? v.tlsSource : undefined;
    const tuicChanged = v.protocol === 'tuic' && (v.tuicUuid !== cfg.tuicUuid || v.tuicCongestion !== normalizeTuicCongestion(cfg.tuicCongestion));
    cfg.tuicUuid = v.protocol === 'tuic' ? v.tuicUuid || cfg.tuicUuid || crypto.randomUUID() : undefined;
    cfg.tuicCongestion = v.protocol === 'tuic' ? v.tuicCongestion : undefined;
    if (updateKernelKind) {
      const err = prepareKernelConfig(updateKernelKind, cfg, wantedKernelAddress);
      if (err) {
        res.status(409).json({ error: err, field: 'awgAddress' });
        return;
      }
    }
    const oldKernelKind = kernelKindOf(oldProtocol);
    if (oldKernelKind && oldKernelKind !== updateKernelKind) {
      // Converted away from a kernel protocol: peer identity goes, and
      // when no live user of that kind remains the interface is torn
      // down below.
      peerSet(cfg, oldKernelKind, 'PrivateKey', undefined);
      peerSet(cfg, oldKernelKind, 'PublicKey', undefined);
      peerSet(cfg, oldKernelKind, 'PresharedKey', undefined);
      peerSet(cfg, oldKernelKind, 'Address', undefined);
      peerSet(cfg, oldKernelKind, 'LastRxBytes', undefined);
      peerSet(cfg, oldKernelKind, 'LastTxBytes', undefined);
      peerSet(cfg, oldKernelKind, 'LastHandshakeAt', undefined);
      const cfgAny = cfg as unknown as Record<string, unknown>; if (cfgAny.inboundId === KERNEL_SPECS.amneziawg.inboundId) cfgAny.inboundId = undefined;
    }
    if (v.protocol === 'shadowtls') { if (!isValidSs2022Key(cfg.shadowtlsInnerKey || '')) cfg.shadowtlsInnerKey = generateSs2022Key(); cfg.shadowtlsInnerPort = allocateShadowTlsInnerPort(appData.configs, cfg.shadowtlsInnerPort || 30000 + (v.port % 20000), cfg.id); if (!cfg.sni && !v.sni) { v.sni='www.microsoft.com'; v.sniList=[v.sni]; } } else { cfg.shadowtlsInnerKey = undefined; cfg.shadowtlsInnerPort = undefined; }
    if (tlsSourceChanged && v.tlsSource === 'panel') cfg.certPinSha256 = undefined;
    if (expireDaysProvided || body.expireOnFirstUse !== undefined) {
      cfg.expireDays = v.expireDays;
      cfg.expireAt = v.expireDays <= 0 ? null
        : v.expireOnFirstUse && !cfg.firstUsedAt ? null
        : new Date(new Date(cfg.firstUsedAt || cfg.createdAt).getTime() + v.expireDays * 86400000).toISOString();
    }

    // Re-evaluate expiry after edits (e.g. raised traffic limit revives it).
    if (cfg.status === 'expired' && !isExpired(cfg)) cfg.status = 'active';
    if (cfg.status === 'active' && isExpired(cfg)) cfg.status = 'expired';

    addAudit(
      appData,
      'config.update',
      `${cfg.remark} port ${cfg.port}${protocolChanged ? ` protocol ${oldProtocol}->${v.protocol} (converted)` : ''}`,
    );
    saveData(appData);

    if (portChanged) {
      await syncTrafficCounters().catch(() => {});
      await nftRemoveConfigRules(oldPort, oldProtocol);
      cfg.lastCounterBytes = null;
      saveData(appData);
      await ufwDelete(oldPort, oldProtocol);
    }
    if (oldKernelKind && oldKernelKind !== updateKernelKind &&
        !appData.configs.some((c) => normalizeProtocol(c.protocol) === oldKernelKind && c.status === 'active' && !isExpired(c))) {
      await teardownKernelInterface(oldKernelKind);
      const kernelPrimary = appData.configs.find((c) => normalizeProtocol(c.protocol) === oldKernelKind);
      if (kernelPrimary) activeProcesses.delete(kernelPrimary.id);
    }
    if (activeInboundMembers(cfg).length > 0) {
      if (hy2OptionsChanged && !portChanged) await nftRemoveConfigRules(cfg.port, normalizeProtocol(cfg.protocol));
      await nftAddConfigRules(cfg.port, normalizeProtocol(cfg.protocol), cfg.portRangeEnd);
      if (portChanged || passwordChanged || hy2OptionsChanged || tlsSourceChanged || tuicChanged || cfg.awgAddress !== oldAwgAddress || v.sni !== oldSniForConvert || cfg.outboundId !== oldOutboundId || processStatusFor(cfg) !== 'running' || isSharedMember) {
        await startAnyTlsServer(
          cfg,
          protocolChanged ? `protocol converted ${oldProtocol}->${v.protocol}` : 'config edited',
        );
      }
    } else {
      await stopAnyTlsServer(inboundPrimary(cfg).id);
      await nftRemoveConfigRules(cfg.port, normalizeProtocol(cfg.protocol));
    }
    if (cfg.externalSubs?.length) {
      await refreshStaleExternalSubs([cfg]).catch(() => {});
    }
    res.json({ success: true, config: toAdminConfig(cfg) });
  };

  api.put('/configs/:id', requireAuth, updateConfigHandler);
  api.patch('/configs/:id', requireAuth, updateConfigHandler);

  api.delete('/configs/:id', requireAuth, async (req: Request, res: Response) => {
    const cfg = appData.configs.find((c) => c.id === req.params.id);
    if (!cfg) {
      res.status(404).json({ error: 'Configuration not found' });
      return;
    }
    const label = `${cfg.remark} port ${cfg.port}`;
    await deleteConfig(cfg);
    addAudit(appData, 'config.delete', label);
    saveData(appData);
    res.json({ success: true, message: 'Configuration deleted successfully' });
  });

  api.post('/configs/:id/toggle', requireAuth, async (req: Request, res: Response) => {
    const cfg = appData.configs.find((c) => c.id === req.params.id);
    if (!cfg) {
      res.status(404).json({ error: 'Configuration not found' });
      return;
    }
    if (cfg.status === 'active') {
      await deactivateConfig(cfg, 'disabled');
    } else {
      if (isExpired(cfg)) {
        res.status(400).json({ error: 'Config is expired; renew it before enabling' });
        return;
      }
      await activateConfig(cfg);
    }
    addAudit(appData, 'config.toggle', `${cfg.remark} -> ${cfg.status}`);
    saveData(appData);
    res.json({ success: true, status: cfg.status, config: toAdminConfig(cfg) });
  });

  api.post('/configs/:id/renew', requireAuth, async (req: Request, res: Response) => {
    const cfg = appData.configs.find((c) => c.id === req.params.id);
    if (!cfg) {
      res.status(404).json({ error: 'Configuration not found' });
      return;
    }
    const parsed = parseRenewOptions(req.body || {});
    if (!parsed.ok) {
      res.status(400).json({ error: parsed.error });
      return;
    }
    applyRenew(cfg, parsed.value);
    addAudit(
      appData,
      'config.renew',
      `${cfg.remark} +${parsed.value.addDays}d +${parsed.value.addTrafficGB}GB reset=${parsed.value.resetTraffic}`,
    );
    saveData(appData);
    if (cfg.status === 'active' && !isExpired(cfg)) {
      await activateConfig(cfg);
    }
    res.json({ success: true, config: toAdminConfig(cfg) });
  });

  api.post('/configs/:id/rotate-sub', requireAuth, (req: Request, res: Response) => {
    const cfg = appData.configs.find((c) => c.id === req.params.id);
    if (!cfg) {
      res.status(404).json({ error: 'Configuration not found' });
      return;
    }
    const token = crypto.randomBytes(24).toString('base64url');
    for (const m of groupMembers(appData.configs, cfg)) m.subToken = token;
    addAudit(appData, 'config.rotate-sub', cfg.remark);
    saveData(appData);
    res.json({ success: true, subToken: cfg.subToken, subUrlPath: `/sub/${cfg.subToken}` });
  });

  // Leave a shared inbound (1.2.4): own free port + own process again.
  // The remaining members keep running; a promoted primary inherits
  // the server settings. Clients must refresh the subscription.
  api.post('/configs/:id/unshare', requireAuth, async (req: Request, res: Response) => {
    const cfg = appData.configs.find((c) => c.id === req.params.id);
    if (!cfg) {
      res.status(404).json({ error: 'Configuration not found' });
      return;
    }
    const unshareKernelKind = kernelKindOf(cfg.protocol);
    if (unshareKernelKind) {
      const spec = KERNEL_SPECS[unshareKernelKind];
      res.status(400).json({
        error: `${spec.label} users always share the one kernel interface (${spec.iface}) with per-peer counting; there is no solo ${spec.label} inbound to unshare to.`,
      });
      return;
    }
    const members = inboundMembers(cfg);
    if (members.length <= 1) {
      res.status(400).json({ error: 'This config is not on a shared inbound' });
      return;
    }
    const primary = inboundPrimary(cfg);
    const remaining = members.filter((m) => m.id !== cfg.id);
    let port = typeof req.body?.port === 'number' ? req.body.port : 0;
    if (!port) {
      port = 20000;
      while (portConflict(port, cfg.id, normalizeProtocol(cfg.protocol), normalizeProtocol(cfg.protocol) === 'hysteria2' ? port + 99 : undefined) && port < 65436) port += 100;
    }
    const conflict = portConflict(port, cfg.id, normalizeProtocol(cfg.protocol), normalizeProtocol(cfg.protocol) === 'hysteria2' ? port + 99 : undefined);
    if (conflict) {
      res.status(409).json({ error: conflict, field: 'port' });
      return;
    }
    await syncTrafficCounters().catch(() => {});
    // Own copy of the server settings so the solo config keeps working;
    // a promoted primary inherits them before anything is cleared.
    if (primary.id === cfg.id && remaining.length > 1) {
      copyInboundServerSettings(cfg, remaining[0]);
    }
    copyInboundServerSettings(primary, cfg);
    cfg.inboundId = undefined;
    cfg.inboundUsername = undefined;
    cfg.sharedServerKey = undefined;
    cfg.inboundTrafficUsedBytes = undefined;
    cfg.lastCounterBytes = null;
    cfg.port = port;
    if (normalizeProtocol(cfg.protocol) === 'hysteria2' && cfg.portRangeEnd) cfg.portRangeEnd = port + 99;
    if (remaining.length === 1) {
      // Last member becomes a normal solo config again.
      remaining[0].inboundId = undefined;
      remaining[0].inboundUsername = undefined;
      remaining[0].sharedServerKey = undefined;
    }
    addAudit(appData, 'config.unshare', `${cfg.remark} left shared inbound -> port ${port}`);
    saveData(appData);
    if (primary.id === cfg.id && remaining.length > 1) {
      await stopAnyTlsServer(cfg.id);
      activeProcesses.delete(cfg.id);
      saveData(appData);
      if (activeInboundMembers(remaining[0]).length > 0) await startAnyTlsServer(remaining[0], 'primary promoted after unshare');
    } else if (activeInboundMembers(remaining[0]).length > 0) {
      await startAnyTlsServer(remaining[0], 'member unshared');
    }
    if (cfg.status === 'active' && !isExpired(cfg)) {
      await nftAddConfigRules(cfg.port, normalizeProtocol(cfg.protocol), cfg.portRangeEnd);
      await startAnyTlsServer(cfg, 'unshared');
    }
    res.json({ success: true, config: toAdminConfig(cfg) });
  });

  api.post('/configs/:id/external-subs/refresh', requireAuth, async (req: Request, res: Response) => {
    const cfg = appData.configs.find((c) => c.id === req.params.id);
    if (!cfg) {
      res.status(404).json({ error: 'Configuration not found' });
      return;
    }
    await refreshStaleExternalSubs([cfg], true);
    addAudit(appData, 'config.external-subs-refresh', cfg.remark);
    res.json({ success: true, config: toAdminConfig(cfg) });
  });

  api.get('/configs/:id/process', requireAuth, async (req: Request, res: Response) => {
    const cfg = appData.configs.find((c) => c.id === req.params.id);
    if (!cfg) {
      res.status(404).json({ error: 'Configuration not found' });
      return;
    }
    const protocol = normalizeProtocol(cfg.protocol);
    const binaryPath = protocol === 'amneziawg' ? getAmneziaWgBinaryPath() : protocol === 'hysteria2' ? getHysteriaBinaryPath() : protocol === 'ssh' ? getSshdBinaryPath() : isXrayProtocol(protocol) ? getXrayBinaryPath() : isSingBoxProtocol(protocol) || (protocol === 'anytls' && sharedInbound(cfg)) ? getSingBoxBinaryPath() : getAnyTlsBinaryPath();
    const info = activeProcesses.get(inboundPrimary(cfg).id);
    const portCheck = await checkPortListening(cfg.port, protocol);
    res.json({
      binaryPath,
      binaryExists: Boolean(binaryPath),
      status: processStatusFor(cfg),
      error: info?.error || cfg.processError || '',
      pid: info?.pid ?? null,
      port: cfg.port,
      isListening: portCheck.isListening,
      listenDetails: portCheck.details,
      startedAt: info?.startedAt ?? null,
      logs: (info?.logs || []).map((line) => redactLogText(line, knownSecrets())),
    });
  });

  api.post('/configs/:id/restart-process', requireAuth, async (req: Request, res: Response) => {
    const cfg = appData.configs.find((c) => c.id === req.params.id);
    if (!cfg) {
      res.status(404).json({ error: 'Configuration not found' });
      return;
    }
    if (cfg.status !== 'active') {
      res.json({ success: false, status: 'disabled', pid: null, error: 'Config is not active' });
      return;
    }
    const proc = activeProcesses.get(inboundPrimary(cfg).id);
    if (proc) proc.keepAlive = true;
    const started = await startAnyTlsServer(cfg);
    const after = activeProcesses.get(inboundPrimary(cfg).id);
    res.json({
      success: started,
      status: processStatusFor(cfg),
      pid: after?.pid ?? null,
      error: after?.error || '',
    });
  });


  // -------------------------------------------------- SNI scan (admin only)
  // Server half of the SNI scan: TLS handshake to candidate:443 with cert
  // validation + latency. The browser half (reachability from the user's
  // Iran network) runs in the panel UI; ranking combines both. SSRF-safe:
  // hostnames only, resolved addresses must all be public, short timeout,
  // bounded concurrency and candidates, rate-limited per client IP.
  const sniScanHits = new Map<string, number[]>();
  api.post('/sni-scan', requireAuth, async (req: Request, res: Response) => {
    const ip = clientIp(req);
    const now = Date.now();
    const hits = (sniScanHits.get(ip) || []).filter((t) => now - t < 60_000);
    if (hits.length >= 6) {
      res.status(429).json({ error: 'SNI scan rate limit: wait a minute and retry' });
      return;
    }
    hits.push(now);
    sniScanHits.set(ip, hits);

    const raw: unknown[] = Array.isArray(req.body?.candidates) ? req.body.candidates : SNI_SCAN_CANDIDATES;
    const candidates: string[] = [];
    for (const item of raw) {
      if (typeof item !== 'string') continue;
      const domain = item.trim().toLowerCase();
      if (!isValidHostname(domain)) {
        res.status(400).json({ error: `Invalid SNI candidate: ${item}`, field: 'candidates' });
        return;
      }
      if (!candidates.includes(domain)) candidates.push(domain);
    }
    if (candidates.length === 0 || candidates.length > SNI_SCAN_MAX_CANDIDATES) {
      res.status(400).json({ error: `candidates must be 1..${SNI_SCAN_MAX_CANDIDATES} hostnames`, field: 'candidates' });
      return;
    }

    const probe = async (domain: string): Promise<SniProbeResult> => {
      const started = Date.now();
      try {
        const addresses = await dns.promises.lookup(domain, { all: true });
        if (addresses.length === 0) return { domain, ok: false, ms: null, error: 'DNS: no address' };
        if (addresses.some((a) => isPrivateOrReservedIp(a.address))) {
          return { domain, ok: false, ms: null, error: 'resolves to a private/reserved address (blocked)' };
        }
        const target = addresses[0].address;
        return await new Promise<SniProbeResult>((resolve) => {
          const socket = tls.connect(
            { host: target, port: 443, servername: domain, timeout: 4000, rejectUnauthorized: true, ALPNProtocols: ['h2', 'http/1.1'] },
            () => {
              const ms = Date.now() - started;
              const authorized = socket.authorized;
              const tlsVersion = socket.getProtocol();
              const alpn = socket.alpnProtocol || null;
              socket.destroy();
              resolve(
                authorized
                  ? { domain, ok: true, ms, error: null, tlsVersion, alpn }
                  : { domain, ok: false, ms, error: 'certificate not authorized', tlsVersion, alpn },
              );
            },
          );
          socket.on('timeout', () => {
            socket.destroy();
            resolve({ domain, ok: false, ms: null, error: 'TLS timeout (4s)' });
          });
          socket.on('error', (err: Error) => {
            resolve({ domain, ok: false, ms: null, error: `TLS: ${err.message}`.slice(0, 120) });
          });
        });
      } catch (err: any) {
        return { domain, ok: false, ms: null, error: `DNS: ${err?.code || err?.message || 'failed'}`.slice(0, 120) };
      }
    };

    const results: SniProbeResult[] = [];
    const queue = [...candidates];
    const workers = Array.from({ length: Math.min(4, queue.length) }, async () => {
      while (queue.length > 0) {
        const domain = queue.shift() as string;
        results.push(await probe(domain));
      }
    });
    await Promise.all(workers);
    results.sort((a, b) => candidates.indexOf(a.domain) - candidates.indexOf(b.domain));
    res.json({ results, scannedAt: new Date().toISOString() });
  });

  // -------------------------------------------------- Public subscription
  // Path-based format (/api/sub/:token/hiddify) is the primary form since
  // 1.0.2: a ?format= query inside the hiddify://import/ deep link made
  // Hiddify 5.9.15 fail the profile fetch with NET_TIMEOUT. The legacy
  // query form stays supported for already-shared links.
  const handleSubscription = async (req: Request, res: Response) => {
    const ip = clientIp(req);
    const now = Date.now();
    const hits = (subHits.get(ip) || []).filter((t) => now - t < SUB_RATE_WINDOW_MS);
    if (hits.length >= SUB_RATE_LIMIT) {
      const retryAfterSec = Math.max(1, Math.ceil((hits[0] + SUB_RATE_WINDOW_MS - now) / 1000));
      res.setHeader('Retry-After', String(retryAfterSec));
      res.status(429).json({ error: 'Too many requests', retryAfterSec });
      return;
    }
    hits.push(now);
    subHits.set(ip, hits);

    const token = req.params.token;
    const cfg = appData.configs.find((c) => {
      const a = Buffer.from(c.subToken);
      const b = Buffer.from(token);
      return a.length === b.length && crypto.timingSafeEqual(a, b);
    });
    if (!cfg) {
      // Uniform 404: never reveal whether a token format was close.
      res.status(404).json({ error: 'Not found' });
      return;
    }

    // Device-limit signal (1.2.14): the IP fetching this user's
    // subscription. Warning-only unless hard enforcement is on (1.2.36).
    noteSeenIp(cfg, ip, 'subscription');
    // 1.2.36 device HWID (clients that send x-hwid): recorded capped,
    // used only by the opt-in enforcement decision above.
    const hwid = String(req.headers['x-hwid'] || '').trim().slice(0, 128);
    if (hwid && /^[A-Za-z0-9._-]+$/.test(hwid)) {
      let hwidChanged = false;
      for (const m of groupMembers(appData.configs, cfg)) {
        const list = m.seenHwids || [];
        if (!list.includes(hwid)) { m.seenHwids = [...list, hwid].slice(-50); hwidChanged = true; }
      }
      if (hwidChanged) { try { saveData(appData); } catch {} noteSeenIp(cfg, ip, 'subscription'); }
    }
    const host = effectiveHost();
    // 1.1.1 group subscription: every protocol of this user side by side.
    // Only active, unexpired members are emitted to clients; the summary
    // still shows the whole group transparently.
    const members = groupMembers(appData.configs, cfg);
    const liveMembers = members.filter((m) => m.status === 'active' && !isExpired(m) && inboundTemplateEnabled(m));
    const emitMembers = liveMembers.length ? liveMembers : members;
    // Self-heal (1.2.4): a ShadowTLS/TUIC config whose inner key /
    // UUID is missing would emit a subscription that can never
    // authenticate (inner-SS cipher auth failure / TUIC silence).
    // Generate once, persist, restart that inbound, then emit.
    for (const m of emitMembers) {
      const proto = normalizeProtocol(m.protocol);
      let healed = false;
      if (proto === 'shadowtls' && !isValidSs2022Key(inboundPrimary(m).shadowtlsInnerKey || '')) {
        inboundPrimary(m).shadowtlsInnerKey = generateSs2022Key();
        healed = true;
      }
      if (proto === 'tuic' && !isValidUuid(m.tuicUuid)) {
        m.tuicUuid = crypto.randomUUID();
        healed = true;
      }
      const healKernelKind = kernelKindOf(proto);
      if (healKernelKind) {
        ensureKernelServerKey(healKernelKind);
        if (!isValidWireGuardKey(peerGet(m, healKernelKind, 'PrivateKey') || '') || !peerGet(m, healKernelKind, 'Address')) {
          if (!prepareKernelConfig(healKernelKind, m)) healed = true;
        }
      }
      if (healed) {
        addAudit(appData, 'config.key-healed', `${m.remark} ${proto} key regenerated; refresh subscription`);
        saveData(appData);
        await startAnyTlsServer(m, 'key healed').catch(() => {});
      }
    }
    const toParams = (m: StoredConfig) => {
      // Shared inbound: server settings are the primary's, credential
      // is the member's own effective client password (1.2.4).
      const primary = inboundPrimary(m);
      const shared = inboundMembers(m).length > 1;
      const serverCfg = shared ? { ...m, sni: primary.sni, sniList: primary.sniList, tlsSource: primary.tlsSource, certPinSha256: primary.certPinSha256 } : m;
      const tls = isTlsSourceProtocol(m.protocol)
        ? resolveTlsLinkParams(serverCfg, appData.ssl, host)
        : null;
      // Location rotation labels (1.2.22): twin entries carry their
      // Tor/Psiphon location; the direct sibling is labelled Direct so
      // the user can tell/rotate them apart in the client.
      const outboundDef = normalizeOutboundSettings(appData.outboundSettings).outbounds
        .find((o) => o.id === (m.outboundId || ''));
      const hasTwinSibling = emitMembers.some(
        (x) => x.locationTwin && normalizeProtocol(x.protocol) === normalizeProtocol(m.protocol),
      );
      const locationLabel = outboundDef && isLocationOutboundType(outboundDef.type)
        ? locationOutboundLabel(outboundDef)
        : hasTwinSibling && !m.locationTwin
          ? 'Direct'
          : undefined;
      return applyLiteLinkAddress({
      locationLabel,
      host,
      extraHosts: m.extraHosts,
      protocol: normalizeProtocol(m.protocol),
      port: m.port,
      password: effectiveClientPassword(m, primary, shared),
      sni: tls ? tls.serverName : primary.sni,
      sniList: primary.sniList,
      insecure: tls ? tls.certMode === 'pinSHA256' : m.insecure,
      remark: locationLabel ? `${m.remark} · ${locationLabel}` : m.remark,
      tlsSource: tls ? tls.tlsSource : undefined,
      certPinSha256: tls ? tls.certPinSha256 : primary.certPinSha256,
      obfsPassword: primary.obfsPassword,
      portRangeEnd: primary.portRangeEnd,
      hopIntervalSec: primary.hopIntervalSec,
      sshUsername: m.sshUsername,
      sshHostKey: primary.sshHostKey,
      realityPublicKey: primary.realityPublicKey,
      realityShortId: primary.realityShortId,
      wsPath: primary.wsPath,
      liteWsTls: undefined as boolean | undefined,
      grpcServiceName: primary.grpcServiceName,
      uuid: m.tuicUuid,
      congestionControl: normalizeTuicCongestion(primary.tuicCongestion),
      shadowtlsInnerKey: primary.shadowtlsInnerKey,
      awgPrivateKey: m.awgPrivateKey,
      awgServerPublicKey: amneziaWgSettings().serverPublicKey,
      awgPresharedKey: m.awgPresharedKey,
      awgAddress: m.awgAddress,
      awgDns: amneziaWgSettings().dns,
      awgMtu: amneziaWgSettings().mtu,
      awgObfuscation: amneziaWgSettings().obfuscation,
      // 1.2.28: WG/AWG peer endpoint as public IPv4 literal; a domain
      // peer address in a sing-box endpoint is not resolved by TipPro.
      kernelEndpointHost:
        cachedServerIp && cachedServerIp !== '127.0.0.1' ? cachedServerIp : undefined,
      certDomain: tls ? tls.certDomain : undefined,
      transport: primary.transport, transportPath: primary.transportPath,
      transportHost: primary.transportHost, mkcpHeaderType: primary.mkcpHeaderType,
      mkcpSeed: primary.mkcpSeed, xhttpMode: primary.xhttpMode,
      proxyUsername: inboundUsernameOf(m),
      dokodemoAddress: primary.dokodemoAddress, dokodemoPort: primary.dokodemoPort,
      dokodemoNetwork: primary.dokodemoNetwork,
      });
    };
    // External subscriptions of the whole profile, refreshed when
    // stale; on fetch failure the last good cache is served.
    await refreshStaleExternalSubs(emitMembers).catch(() => {});
    const externalSubs = emitMembers.flatMap((m) => (m.externalSubs || []).filter((s) => s.enabled));
    const externalOutbounds = externalSubs.flatMap((s) => s.cachedOutbounds || []);
    const externalLinks = externalSubs.flatMap((s) => s.cachedLinks || []);
    const paramsList = emitMembers.map(toParams);
    // 1.2.60 lite: every VLESS user also gets the WS entry on the
    // panel HTTPS domain (same UUID, secret path). Works with no TCP
    // proxy at all; Reality stays beside it when the proxy exists.
    if (LITE_RAILWAY) {
      const publicDomain = String(process.env.RAILWAY_PUBLIC_DOMAIN || '').trim();
      const reqHost = String(req.get('host') || '').trim();
      const forwardedProto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim();
      const hostOnly = (publicDomain || reqHost).replace(/:\d+$/, '');
      const tlsEdge = Boolean(publicDomain) || forwardedProto === 'https';
      const wsPort = tlsEdge ? 443 : Number(/:(\d+)$/.exec(reqHost)?.[1] || 80);
      if (hostOnly) {
        for (const m of emitMembers) {
          if (!isLiteAllowedProtocol(m.protocol)) continue;
          const base = toParams(m);
          paramsList.push({
            ...base, protocol: 'vless-ws' as const, host: hostOnly, port: wsPort,
            wsPath: liteWsPath(), liteWsTls: tlsEdge,
            remark: `${m.remark} · WS`,
            extraHosts: undefined, locationLabel: undefined,
          });
        }
      }
    }
    const params = paramsList[0] || toParams(cfg);
    const format =
      typeof req.params.format === 'string'
        ? req.params.format
        : typeof req.query.format === 'string'
          ? req.query.format
          : 'json';
    const link = generateDirectLink(params);
    const groupSummary = subscriptionGroupSummary(members);

    const setSubHeaders = () => {
      res.setHeader('Cache-Control', 'no-store');
      const totalBytes = groupSummary.trafficLimitBytes ?? 0;
      const expiries = members.map((m) => m.expireAt).filter(Boolean) as string[];
      const expireUnix = expiries.length
        ? Math.floor(new Date(expiries.sort()[0]).getTime() / 1000)
        : 0;
      res.setHeader('profile-title', `base64:${Buffer.from(cfg.remark, 'utf-8').toString('base64')}`);
      res.setHeader(
        'subscription-userinfo',
        `upload=0; download=${groupSummary.trafficUsedBytes}; total=${totalBytes}; expire=${expireUnix}`,
      );
      res.setHeader('profile-update-interval', '12');
      res.setHeader('support-url', `https://github.com/${GITHUB_FORK}`);
      res.setHeader('profile-web-page-url', `${req.protocol}://${req.get('host')}/sub/${cfg.subToken}`);
    };

    if (format === 'amneziawg-conf' || format === 'amneziawg') {
      // AmneziaWG has no standard share-link form: both the direct
      // format and the -conf format honestly serve the .conf text.
      const kernelParams = paramsList.find((x) => x.protocol === 'amneziawg');
      if (!kernelParams) {
        res.status(404).json({ error: 'This profile has no AmneziaWG config' });
        return;
      }
      setSubHeaders();
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.setHeader(
        'Content-Disposition',
        `attachment; filename="${kernelParams.remark.replace(/[^A-Za-z0-9_-]+/g, '-').slice(0, 32) || 'tipui'}-amneziawg.conf"`,
      );
      res.send(generateAmneziaWgClientConfig(kernelParams));
      return;
    }
    if (['anytls', 'hysteria2', 'ssh', 'vless', 'vless-ws', 'vless-grpc', 'vmess', 'trojan', 'ss2022', 'tuic', 'shadowtls', 'mtproto', 'http', 'socks', 'dokodemo', 'tun', 'direct'].includes(format)) {
      setSubHeaders();
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      const wanted =
        format === 'direct' ? paramsList : paramsList.filter((x) => x.protocol === format);
      const ownLinks = wanted.flatMap((x) =>
        expandLinkParamsHosts([x]).flatMap((y) => directLinksFor(y)),
      );
      const extra = format === 'direct' ? externalLinks : [];
      res.send([...ownLinks, ...extra].join('\n') + '\n');
      return;
    }
    // 1.2.40 standard/router subscription formats. `router` is the
    // base64 link subscription router panels import directly; the
    // router sing-box/Clash forms are portable outbounds/proxies only.
    if (['raw', 'links', 'router-raw', 'base64', 'router'].includes(format)) {
      setSubHeaders();
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      const links = subscriptionRawLinks(paramsList, externalLinks);
      res.send(format === 'raw' || format === 'links' || format === 'router-raw'
        ? links.join('\n') + '\n'
        : encodeSubscriptionBase64(links) + '\n');
      return;
    }
    if (['singbox-router', 'sing-box-router', 'router-singbox'].includes(format)) {
      setSubHeaders();
      res.json(generateSingBoxRouterMulti(paramsList, { extraOutbounds: externalOutbounds }));
      return;
    }
    if (['clash-router', 'router-clash', 'yaml'].includes(format)) {
      setSubHeaders();
      res.setHeader('Content-Type', 'text/yaml; charset=utf-8');
      res.send(generateClashRouterMulti(paramsList, { extraOutbounds: externalOutbounds }));
      return;
    }
    if (format === 'tippro' || format === 'tipclient' || format === 'hiddify' || format === 'singbox') {
      setSubHeaders();
      res.json(
        format === 'tippro' || format === 'tipclient' || format === 'hiddify'
          ? generateHiddifySingBoxMulti(paramsList, { extraOutbounds: externalOutbounds })
          : generateSingBoxFullMulti(paramsList, { extraOutbounds: externalOutbounds }),
      );
      return;
    }
    if (format === 'singbox-outbound') {
      res.json(generateSingBox(params));
      return;
    }
    if (format === 'clash') {
      setSubHeaders();
      res.setHeader('Content-Type', 'text/yaml; charset=utf-8');
      res.send(generateClashMulti(paramsList, { extraOutbounds: externalOutbounds }));
      return;
    }
    if (format === 'html' || format === 'page') {
      const sanaei = normalizeSanaeiSettings(appData.sanaei);
      if (!sanaei.subTemplate.enabled || !sanaei.subTemplate.html.trim()) {
        res.status(404).json({ error: 'Custom subscription template is not enabled' });
        return;
      }
      const summary2 = groupSummary;
      const gb = (bytes: number | null) => bytes === null ? '∞' : (bytes / 1024 ** 3).toFixed(2);
      const html = renderSubTemplate(sanaei.subTemplate.html, {
        remark: cfg.remark,
        status: summary2.status,
        usedGB: gb(summary2.trafficUsedBytes),
        limitGB: gb(summary2.trafficLimitBytes),
        remainingGB: gb(summary2.trafficRemainingBytes),
        percent: summary2.trafficPercent === null ? '' : summary2.trafficPercent.toFixed(1),
        daysRemaining: summary2.daysRemaining === null ? '∞' : String(summary2.daysRemaining),
        expireAt: (members.map((m) => m.expireAt).filter(Boolean) as string[]).sort()[0] || '',
        host,
        protocols: [...new Set(members.map((m) => normalizeProtocol(m.protocol)))].join(', '),
        links: paramsList.flatMap((x) => directLinksFor(x)).join('\n'),
        subUrl: `${req.protocol}://${req.get('host')}/sub/${cfg.subToken}`,
      });
      setSubHeaders();
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.setHeader('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; img-src https: data:");
      res.send(html);
      return;
    }
    if (format !== 'json') {
      res.status(400).json({
        error: "format must be one of 'json', 'html', 'direct', 'raw', 'base64', 'router', 'singbox-router', 'clash-router', a protocol name, 'amneziawg-conf', 'tippro', 'tipclient', 'singbox', 'singbox-outbound', 'clash'",
      });
      return;
    }

    const summary = groupSummary;
    res.json({
      remark: cfg.remark,
      status: summary.status,
      trafficUsedBytes: summary.trafficUsedBytes,
      trafficLimitGB:
        summary.trafficLimitBytes === null ? 0 : summary.trafficLimitBytes / 1024 ** 3,
      trafficLimitBytes: summary.trafficLimitBytes,
      trafficRemainingBytes: summary.trafficRemainingBytes,
      trafficPercent: summary.trafficPercent,
      expireAt: (members.map((m) => m.expireAt).filter(Boolean) as string[]).sort()[0] || null,
      daysRemaining: summary.daysRemaining,
      updatedAt: summary.updatedAt,
      host,
      protocol: params.protocol,
      protocols: [...new Set(members.map((m) => normalizeProtocol(m.protocol)))],
      port: cfg.port,
      sni: cfg.sni,
      link,
      links: [
        ...paramsList.flatMap((x) => expandLinkParamsHosts([x]).flatMap((y) => directLinksFor(y))),
        ...externalLinks,
      ],
      sharedInbound: (() => {
        const sharedMembers = members.filter((m) => sharedInbound(m));
        if (!sharedMembers.length) return null;
        const primary = inboundPrimary(sharedMembers[0]);
        const sharedKernelKind = kernelKindOf(sharedMembers[0].protocol);
        return {
          memberCount: inboundMembers(sharedMembers[0]).length,
          totalUsedBytes: sharedKernelKind
            ? inboundMembers(sharedMembers[0]).reduce((a, m) => a + Math.max(0, m.trafficUsedBytes || 0), 0)
            : primary.inboundTrafficUsedBytes || 0,
          counting: sharedKernelKind ? 'per-peer' : 'shared',
          note: sharedKernelKind
            ? `${KERNEL_SPECS[sharedKernelKind].label} traffic is counted exactly per peer from the kernel; your personal cap, expiry and disable apply to your peer only.`
            : 'Traffic counting is shared for this inbound: the total is real, per-user usage inside a shared inbound is not separated, so a personal traffic cap is not auto-enforced there. Expiry and disable still apply per user.',
        };
      })(),
      amneziawg: (() => {
        const awg = members.find((m) => normalizeProtocol(m.protocol) === 'amneziawg');
        if (!awg) return null;
        const awgParams = paramsList.find((x) => x.protocol === 'amneziawg');
        return {
          address: awg.awgAddress || null,
          port: awg.port,
          conf: awgParams ? generateAmneziaWgClientConfig(awgParams) : null,
          confUrl: `/api/sub/${cfg.subToken}/amneziawg-conf`,
        };
      })(),
      externalSubs: externalSubs.map((s) => ({
        name: s.name,
        entryCount: (s.cachedOutbounds || []).filter((o) => !o.__detourOnly).length,
        lastFetchedAt: s.lastFetchedAt || null,
        lastError: s.lastError || null,
      })),
      members: members.map((m) => {
        const ms = subscriptionSummary(m);
        return {
          remark: m.remark,
          protocol: normalizeProtocol(m.protocol),
          port: m.port,
          status: ms.status,
          trafficUsedBytes: ms.trafficUsedBytes,
          trafficLimitBytes: ms.trafficLimitBytes,
          expireAt: m.expireAt,
          sni: isTlsSourceProtocol(m.protocol)
            ? resolveTlsLinkParams(m, appData.ssl, host).serverName
            : effectiveSni(m.sni),
          certMode: isTlsSourceProtocol(m.protocol)
            ? resolveTlsLinkParams(m, appData.ssl, host).certMode
            : undefined,
          tlsSource: isTlsSourceProtocol(m.protocol)
            ? normalizeTlsSource(m.tlsSource)
            : undefined,
          tuicCongestion: normalizeProtocol(m.protocol) === 'tuic' ? normalizeTuicCongestion(m.tuicCongestion) : undefined,
          awgAddress: normalizeProtocol(m.protocol) === 'amneziawg' ? m.awgAddress : undefined,
        };
      }),
      formats: {
        tipPro: `/api/sub/${cfg.subToken}/tippro`,
        tipClient: `/api/sub/${cfg.subToken}/tipclient`,
        hiddify: `/api/sub/${cfg.subToken}/hiddify`,
        anytls: `/api/sub/${cfg.subToken}/anytls`,
        hysteria2: `/api/sub/${cfg.subToken}/hysteria2`,
        tuic: `/api/sub/${cfg.subToken}/tuic`,
        shadowtls: `/api/sub/${cfg.subToken}/shadowtls`,
        amneziawg: `/api/sub/${cfg.subToken}/amneziawg`,
        amneziawgConf: `/api/sub/${cfg.subToken}/amneziawg-conf`,
        ssh: `/api/sub/${cfg.subToken}/ssh`,
        vless: `/api/sub/${cfg.subToken}/vless`,
        direct: `/api/sub/${cfg.subToken}/direct`,
        singbox: `/api/sub/${cfg.subToken}/singbox`,
        clash: `/api/sub/${cfg.subToken}/clash`,
        raw: `/api/sub/${cfg.subToken}/raw`,
        base64: `/api/sub/${cfg.subToken}/base64`,
        router: `/api/sub/${cfg.subToken}/router`,
        singboxRouter: `/api/sub/${cfg.subToken}/singbox-router`,
        clashRouter: `/api/sub/${cfg.subToken}/clash-router`,
      },
      antiLeakNote:
        'The TipPro subscription returns a full sing-box JSON config with every protocol of this user side by side (some TipPro builds cannot parse anytls:// links). Apply the panel guide: Service mode VPN, Region Other, Sites in Iran off, App-based routing off, Ads and malware off, IPv6 off, Remote DNS inside the tunnel.',
    });
  };
  app.get('/api/sub/:token/:format', handleSubscription);
  app.get('/api/sub/:token', handleSubscription);
  // 1.2.31 compat: a subscription URL copied from the panel address bar
  // carries the hidden panel path (<secret>/api/sub/:token/...). The
  // secret-path dispatcher strips the prefix and lands on the admin
  // router, which had no subscription route and 404'd, so the phone
  // kept a stale profile. Register the same handler on the admin
  // router: identical token auth, rate limit and formats; no other
  // admin route becomes public.
  api.get('/sub/:token/:format', handleSubscription);
  api.get('/sub/:token', handleSubscription);

  // -------------------------------------------------- Server status
  api.get('/server/status', requireAuth, async (_req: Request, res: Response) => {
    const { cpuUsage, cpuReady } = sampleCpuUsage();
    const { netRxBps, netTxBps } = sampleNetRates();
    let totalMem = os.totalmem();
    let cgroupUsedMem: number | null = null;
    try {
      const maxRaw = fs.readFileSync('/sys/fs/cgroup/memory.max', 'utf8').trim();
      const curRaw = fs.readFileSync('/sys/fs/cgroup/memory.current', 'utf8').trim();
      const max = Number(maxRaw); const cur = Number(curRaw);
      if (Number.isFinite(max) && max > 0 && max < totalMem && Number.isFinite(cur) && cur >= 0) { totalMem = max; cgroupUsedMem = Math.min(cur, max); }
    } catch { /* host memory */ }
    // MemAvailable, not total-freemem: page cache is reclaimable and
    // counting it as used made a healthy 1GB box look 90% full.
    const usedMem = cgroupUsedMem ?? Math.max(0, totalMem - memAvailableMB() * 1024 * 1024);

    let diskUsedGB: number | null = null;
    let diskTotalGB: number | null = null;
    try {
      const stats = fs.statfsSync(DATA_DIR);
      const total = stats.blocks * stats.bsize;
      const free = stats.bavail * stats.bsize;
      diskTotalGB = Math.round((total / 1024 ** 3) * 100) / 100;
      diskUsedGB = Math.round(((total - free) / 1024 ** 3) * 100) / 100;
    } catch {}

    const binaryPath = getAnyTlsBinaryPath();
    const anytlsInstalled = Boolean(binaryPath);
    const hysteriaInstalled = Boolean(getHysteriaBinaryPath());
    const xrayInstalled = Boolean(getXrayBinaryPath());
    const singboxInstalled = Boolean(getSingBoxBinaryPath());
    // Probe core versions in parallel: a slow/hung binary must not stack
    // its timeout on top of the others and stall the dashboard.
    const [anytlsVersion, hysteriaVersion, xrayVersion, singboxVersion] = await Promise.all([
      anytlsInstalled ? getAnytlsVersion() : Promise.resolve('unknown'),
      hysteriaInstalled ? getHysteriaVersion() : Promise.resolve('unknown'),
      xrayInstalled ? getXrayVersion() : Promise.resolve('unknown'),
      singboxInstalled ? getSingboxVersion() : Promise.resolve('unknown'),
    ]);

    const activeConfigs = appData.configs.filter((c) => c.status === 'active');
    // Count distinct inbounds via their primary: shared members and
    // consolidated profile cores share one process slot, so a raw
    // per-config lookup permanently reported "partial" (1.2.27 fix).
    const inboundPrimaries = new Map<string, StoredConfig>();
    for (const c of activeConfigs) {
      const primary = inboundPrimary(c);
      if (activeInboundMembers(primary).length > 0) inboundPrimaries.set(primary.id, primary);
    }
    const runningCount = [...inboundPrimaries.keys()].filter(
      (id) => activeProcesses.get(id)?.status === 'running',
    ).length;
    let coreStatus: 'running' | 'partial' | 'stopped' | 'not-installed';
    if (!singboxInstalled && !hysteriaInstalled && !xrayInstalled) coreStatus = 'not-installed';
    else if (inboundPrimaries.size > 0 && runningCount === inboundPrimaries.size) coreStatus = 'running';
    else if (runningCount > 0) coreStatus = 'partial';
    else coreStatus = 'stopped';

    const expiringSoon = activeConfigs
      .map((c) => ({ id: c.id, remark: c.remark, daysRemaining: daysRemaining(c.expireAt) }))
      .filter((w) => w.daysRemaining !== null && w.daysRemaining >= 0 && w.daysRemaining <= 7);
    const trafficHigh = activeConfigs
      .filter((c) => c.trafficLimitGB > 0)
      .map((c) => ({
        id: c.id,
        remark: c.remark,
        percent: Math.round((c.trafficUsedBytes / (c.trafficLimitGB * 1024 ** 3)) * 1000) / 10,
      }))
      .filter((w) => w.percent >= 80);

    res.json({
      cpuUsage,
      cpuReady,
      memoryUsedMB: Math.round(usedMem / 1024 / 1024),
      memoryTotalMB: Math.round(totalMem / 1024 / 1024),
      diskUsedGB,
      diskTotalGB,
      netRxBps,
      netTxBps,
      uptimeSeconds: Math.round(os.uptime()),
      serverIp: cachedServerIp,
      publicHost: appData.publicHost,
      panelPort: appData.panelPort,
      anytlsInstalled,
      anytlsVersion,
      hysteriaInstalled,
      hysteriaVersion,
      xrayInstalled,
      xrayVersion,
      singboxInstalled,
      singboxVersion,
      amneziawgInstalled: Boolean(getAmneziaWgBinaryPath()),
      amneziawg: buildAmneziaWgView(appData.amneziawg, appData.configs),
      coreStatus,
      runningInbounds: runningCount,
      totalInbounds: inboundPrimaries.size,
      resources: tunnelResourceStats(),
      activeConfigsCount: activeConfigs.length,
      totalConfigsCount: appData.configs.length,
      // 1.2.43: users = distinct profiles, configs counted separately.
      activeUsersCount: new Set(activeConfigs.filter((c) => !isExpired(c)).map((c) => configGroupKey(c))).size,
      totalUsersCount: new Set(appData.configs.map((c) => configGroupKey(c))).size,
      onlineUsersCount: new Set(appData.configs.filter((c) => isRecentlyOnline(c)).map((c) => configGroupKey(c))).size,
      osInfo: `${os.type()} ${os.release()} (${os.arch()})`,
      isStandalone: isStandalone(),
      settings: appData.settings,
      trafficAccounting: {
        enabled: appData.settings.trafficAccounting,
        method: trafficState.method,
        lastSyncAt: trafficState.lastSyncAt,
        error: trafficState.error,
      },
      panelVersion: PANEL_VERSION,
      panelBasePath: appData.panelBasePath || '',
      ssl: appData.ssl || { ...EMPTY_SSL },
      warnings: { expiringSoon, trafficHigh },
    });
  });

  // Public, minimal system info (no IP, no config data).
  const systemInfoHandler = (_req: Request, res: Response) => {
    res.json({
      isStandalone: isStandalone(), panelVersion: PANEL_VERSION,
      lite: LITE_RAILWAY ? 'railway' : null,
      litePort: LITE_RAILWAY ? LITE_PORT : null,
      liteRegion: LITE_RAILWAY ? railwayRegion() : null,
      litePsiphon: LITE_RAILWAY ? litePsiphonEnabled() : null,
    });
  };
  app.get('/api/system-info', systemInfoHandler);
  api.get('/system-info', systemInfoHandler);

  // -------------------------------------------------- Live logs + diagnostics
  const logHits = new Map<string, number[]>();

  api.get('/logs', requireAuth, (req: Request, res: Response) => {
    const ip = clientIp(req);
    const now = Date.now();
    const hits = (logHits.get(ip) || []).filter((t) => now - t < 60_000);
    if (hits.length >= 180) {
      res.setHeader('Retry-After', '30');
      res.status(429).json({ error: 'Too many log requests' });
      return;
    }
    hits.push(now);
    logHits.set(ip, hits);

    const sinceRaw = Number(req.query.since);
    const limitRaw = Number(req.query.limit);
    const levelRaw = typeof req.query.level === 'string' ? req.query.level : 'all';
    const sourceRaw = typeof req.query.source === 'string' ? req.query.source : 'all';
    if (!['all', 'info', 'warn', 'error'].includes(levelRaw)) {
      res.status(400).json({ error: "level must be one of 'all', 'info', 'warn', 'error'" });
      return;
    }
    const entries = filterLogEntries(liveLogs, {
      sinceId: Number.isFinite(sinceRaw) && sinceRaw > 0 ? sinceRaw : 0,
      level: levelRaw as LogLevel | 'all',
      source: sourceRaw,
      limit: Number.isFinite(limitRaw) && limitRaw > 0 ? limitRaw : 300,
    });
    const sources = [
      { id: 'panel', label: 'Panel' },
      ...appData.configs.map((c) => ({ id: c.id, label: `${c.remark} :${c.port}` })),
    ];
    res.json({
      entries,
      lastId: liveLogs.length ? liveLogs[liveLogs.length - 1].id : 0,
      sources,
      serverTime: new Date().toISOString(),
    });
  });

  interface EgressInfo {
    ipv4: string | null;
    country: string | null;
    city: string | null;
    source: string;
    error: string | null;
  }
  let egressCache: { at: number; value: EgressInfo } | null = null;

  async function fetchEgress(): Promise<EgressInfo> {
    if (egressCache && Date.now() - egressCache.at < 10 * 60 * 1000) return egressCache.value;
    let value: EgressInfo;
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 4000);
      try {
        const res = await fetch('https://ipapi.co/json/', {
          signal: controller.signal,
          headers: { 'User-Agent': 'TipsTopNetwork-AnyTLS-Panel' },
        });
        if (!res.ok) throw new Error(`ipapi.co responded ${res.status}`);
        const json: any = await res.json();
        value = {
          ipv4: typeof json.ip === 'string' && isValidHost(json.ip) ? json.ip : null,
          country: typeof json.country_name === 'string' ? json.country_name : null,
          city: typeof json.city === 'string' ? json.city : null,
          source: 'ipapi.co',
          error: null,
        };
      } finally {
        clearTimeout(timer);
      }
    } catch (err: any) {
      value = {
        ipv4: cachedServerIp && cachedServerIp !== '127.0.0.1' ? cachedServerIp : null,
        country: null,
        city: null,
        source: 'panel-detected-ip (geo lookup failed)',
        error: redactLogText(String(err.message || err), knownSecrets()),
      };
    }
    egressCache = { at: Date.now(), value };
    return value;
  }

  function serverAddresses(): { ipv4: string[]; ipv6: string[] } {
    const ipv4: string[] = [];
    const ipv6: string[] = [];
    const ifaces = os.networkInterfaces();
    for (const name of Object.keys(ifaces)) {
      for (const iface of ifaces[name] || []) {
        if (iface.internal) continue;
        if (iface.family === 'IPv4') ipv4.push(iface.address);
        else if (iface.family === 'IPv6' && !iface.address.toLowerCase().startsWith('fe80:')) ipv6.push(iface.address);
      }
    }
    return { ipv4: [...new Set(ipv4)], ipv6: [...new Set(ipv6)] };
  }

  function dnsResolvers(): string[] {
    const found = new Set<string>();
    try {
      for (const server of dns.getServers()) if (server) found.add(server);
    } catch {}
    try {
      const resolv = fs.readFileSync('/etc/resolv.conf', 'utf-8');
      for (const line of resolv.split('\n')) {
        const m = /^\s*nameserver\s+(\S+)/.exec(line);
        if (m) found.add(m[1]);
      }
    } catch {}
    return [...found];
  }

  api.get('/diagnostics', requireAuth, async (req: Request, res: Response) => {
    refreshExternalSslState();
    const lang = req.query.lang === 'en' ? 'en' : 'fa';
    const binaryPath = getAnyTlsBinaryPath();
    const [egress, coreVersion, panelCheck, processChecks] = await Promise.all([
      fetchEgress(),
      binaryPath ? getAnytlsVersion() : Promise.resolve('unknown'),
      // 1.2.49: probe the actual bind port (internal backend under
      // Caddy HTTPS), not settings panelPort.
      checkPortListening(PORT),
      Promise.all(appData.configs.map((c) => checkPortListening(c.port, normalizeProtocol(c.protocol)))),
    ]);
    const addresses = serverAddresses();
    // Local UDP/ufw facts for Hysteria2 diagnostics. These are deliberately
    // labelled local-only: neither ss nor ufw can prove that the VPS
    // provider firewall lets UDP in from the phone.
    const [ssResult, ufwResult] = await Promise.all([
      commandExists('ss')
        ? execFileAsync('ss', ['-lunp'], 5000).catch(() => null)
        : Promise.resolve(null),
      commandExists('ufw')
        ? execFileAsync('ufw', ['status', 'verbose'], 5000).catch(() => null)
        : Promise.resolve(null),
    ]);
    const udpFirewallFor = (port: number, listening: boolean) => {
      const parsed = ufwResult
        ? parseUfwUdpRule(ufwResult.stdout, port)
        : {
            ufwStatus: commandExists('ufw') ? ('unknown' as const) : ('not-installed' as const),
            ufwRule: 'unknown' as const,
          };
      return {
        localListening: ssResult ? parseSsUdpListening(ssResult.stdout, port) : listening,
        ...parsed,
        providerCheckRequired: true as const,
      };
    };
    // Fresh kernel counters so AWG peer verdicts are current.
    await syncKernelTraffic('amneziawg').catch(() => false);
    const kernelPeers = (kind: KernelProtocol) =>
      appData.configs
        .filter((c) => normalizeProtocol(c.protocol) === kind)
        .map((c) => ({
          remark: c.remark,
          lastHandshakeAt: peerGet(c, kind, 'LastHandshakeAt') || null,
          rxBytes: peerGet(c, kind, 'LastRxBytes') ?? null,
          txBytes: peerGet(c, kind, 'LastTxBytes') ?? null,
        }));
    // 1.2.50/1.2.51: own-probe EOF/reset/kex noise is not a diagnostic error.
    const recentErrors = diagnosticErrorEntries(liveLogs, 20).map(
      (e) => `[${e.t}] [${e.level}] [${e.sourceLabel}] ${e.message}`,
    );
    const input = {
      generatedAt: new Date().toISOString(),
      panelVersion: PANEL_VERSION,
      coreVersion,
      coreInstalled: Boolean(binaryPath),
      hysteriaVersion: getHysteriaBinaryPath() ? await getHysteriaVersion() : 'unknown',
      hysteriaInstalled: Boolean(getHysteriaBinaryPath()),
      xrayVersion: getXrayBinaryPath() ? await getXrayVersion() : 'unknown',
      xrayInstalled: Boolean(getXrayBinaryPath()),
      singboxInstalled: Boolean(getSingBoxBinaryPath()),
      singboxVersion: getSingBoxBinaryPath() ? await getSingboxVersion() : 'unknown',
      standalone: isStandalone(),
      osInfo: `${os.type()} ${os.release()} (${os.arch()})`,
      uptimeSeconds: Math.round(os.uptime()),
      publicHost: appData.publicHost,
      panelPort: appData.panelPort,
      panelListening: panelCheck.isListening,
      panelListenPort: PORT,
      panelBindHost: BIND_HOST,
      panelBackendPort: appData.panelBackendPort ?? null,
      ssl: appData.ssl
        ? {
            domain: appData.ssl.domain,
            status: appData.ssl.status,
            provider: appData.ssl.provider,
            httpsPort: appData.ssl.httpsPort ?? null,
            expiresAt: appData.ssl.expiresAt,
            issuer: appData.ssl.issuer ?? null,
            issuedAt: appData.ssl.issuedAt ?? null,
            certDomains: appData.ssl.certDomains ?? [],
            lastError: appData.ssl.lastError
              ? redactLogText(appData.ssl.lastError, knownSecrets())
              : null,
          }
        : null,
      secretPathSet: Boolean(basePath()),
      secretPathMasked: maskSecretPath(basePath()),
      panelUrlMasked: maskPanelUrl(panelPublicUrl(), basePath()),
      subscriptionUrl: appData.ssl?.domain ? `https://${appData.ssl.domain}/sub/...` : undefined,
      egress,
      serverIpv4: addresses.ipv4,
      serverIpv6: addresses.ipv6,
      dnsResolvers: dnsResolvers(),
      trafficAccounting: {
        enabled: appData.settings.trafficAccounting,
        method: trafficState.method,
        lastSyncAt: trafficState.lastSyncAt,
        error: trafficState.error,
      },
      resources: tunnelResourceStats(),
      amneziawg: {
        installed: Boolean(getAmneziaWgBinaryPath()),
        moduleLoaded: amneziaWgModuleLoaded(),
        interfaceUp: await kernelInterfaceUp('amneziawg'),
        syncOk: kernelSyncState.amneziawg.ok,
        syncError: kernelSyncState.amneziawg.error || null,
        port: amneziaWgSettings().port,
        subnet: amneziaWgSettings().subnet,
        ...(() => { const v = buildAmneziaWgView(appData.amneziawg, appData.configs); return { peerCount: v.peerCount, activePeerCount: v.activePeerCount }; })(),
        hasObfuscation: Boolean(amneziaWgSettings().obfuscation),
        peers: kernelPeers('amneziawg'),
      },
      tailscaleOutbounds: normalizeOutboundSettings(appData.outboundSettings).outbounds
        .filter((o) => o.type === 'tailscale')
        .map((o) => o.name),
      locationOutbounds: normalizeOutboundSettings(appData.outboundSettings).outbounds
        .filter((o) => isLocationOutboundType(o.type))
        .map((o) => {
          const rt = locationSidecars.runtime()[o.id];
          return `${o.name} (${o.type} ${o.country}, ${rt?.state || 'down'}${rt?.exitIp ? ` exit=${rt.exitIp}/${rt.exitCountry || '?'}` : ''}${rt?.reason ? ` reason: ${rt.reason}` : ''})`;
        }),
      security: {
        totpEnabled: buildTotpView(normalizeAdminTotp(appData.admin.totp)).enabled,
        blockedIpCount: buildLoginGuardView(appData.loginGuard).filter((r) => r.blocked).length,
        planCount: normalizePlans(appData.plans).length,
        deviceOverLimitCount: (() => {
          const seenProfiles = new Set<string>();
          let count = 0;
          for (const c of appData.configs) {
            const key = configGroupKey(c);
            if (seenProfiles.has(key)) continue;
            seenProfiles.add(key);
            if (deviceUsageForProfile(groupMembers(appData.configs, c)).overLimit) count++;
          }
          return count;
        })(),
      },
      processes: appData.configs.map((c, i) => ({
        remark: c.remark,
        protocol: normalizeProtocol(c.protocol),
        port: c.port,
        status: processStatusFor(c),
        pid: activeProcesses.get(inboundPrimary(c).id)?.pid ?? null,
        listening: processChecks[i].isListening,
        sni: isTlsSourceProtocol(c.protocol)
          ? resolveTlsLinkParams(c, appData.ssl, effectiveHost()).serverName
          : effectiveSni(c.sni),
        insecure: isTlsSourceProtocol(c.protocol)
          ? resolveTlsLinkParams(c, appData.ssl, effectiveHost()).certMode === 'pinSHA256'
          : true,
        certMode: isTlsSourceProtocol(c.protocol)
          ? resolveTlsLinkParams(c, appData.ssl, effectiveHost()).certMode
          : undefined,
        tlsSource: isTlsSourceProtocol(c.protocol) ? normalizeTlsSource(c.tlsSource) : undefined,
        uptimeSeconds: (() => {
          const startedAt = activeProcesses.get(c.id)?.startedAt;
          return startedAt ? Math.max(0, Math.round((Date.now() - new Date(startedAt).getTime()) / 1000)) : null;
        })(),
        restartCount: activeProcesses.get(c.id)?.restartCount ?? 0,
        trafficLastHourBytes: (() => {
          const hist = (c.trafficHistory || []).filter(
            (h) => Date.now() - new Date(h.t).getTime() <= 3600_000,
          );
          if (hist.length < 2) return null;
          return Math.max(0, hist[hist.length - 1].usedBytes - hist[0].usedBytes);
        })(),
        obfs: c.obfsPassword ? 'salamander' : undefined,
        sshUsername: normalizeProtocol(c.protocol) === 'ssh' ? c.sshUsername : undefined,
        portRangeEnd: c.portRangeEnd,
        tuicCongestion: normalizeProtocol(c.protocol) === 'tuic' ? normalizeTuicCongestion(c.tuicCongestion) : undefined,
        udpFirewall:
          isUdpProtocol(c.protocol)
            ? udpFirewallFor(c.port, processChecks[i].isListening)
            : undefined,
        error: redactLogText(processStatusFor(c) === 'running' ? '' : activeProcesses.get(c.id)?.error || c.processError || '', knownSecrets()),
      })),
      recentErrors,
      ana: await (async () => {
        // 1.2.39 «گزارش تشخیصی برای آنا»: real panel facts, secrets masked.
        const pingTarget = '1.1.1.1:443';
        const ping = await new Promise<{ ms: number | null; error: string | null }>((resolve) => {
          const started = Date.now();
          const socket = net.connect({ host: '1.1.1.1', port: 443 });
          const done = (ms: number | null, error: string | null) => { socket.destroy(); resolve({ ms, error }); };
          socket.setTimeout(4000);
          socket.once('connect', () => done(Date.now() - started, null));
          socket.once('timeout', () => done(null, 'timeout after 4000ms'));
          socket.once('error', (err: any) => done(null, redactLogText(String(err?.message || err), knownSecrets())));
        });
        const byProtocol: Record<string, number> = {};
        for (const c of appData.configs) {
          const proto = normalizeProtocol(c.protocol);
          byProtocol[proto] = (byProtocol[proto] || 0) + 1;
        }
        const profileKeys = new Set(appData.configs.map((c) => configGroupKey(c)));
        const failed = appData.configs.filter((c) => processStatusFor(c) !== 'running' && c.status !== 'disabled');
        const lastErrLog = diagnosticErrorEntries(liveLogs, 1)[0];
        const stuckPoint = failed.length
          ? `${failed.length} config(s) not running: ${failed.slice(0, 5).map((c) => `${c.remark} [${normalizeProtocol(c.protocol)}] :${c.port} status=${processStatusFor(c)}`).join('; ')}`
          : !panelCheck.isListening
            ? `panel listen port ${BIND_HOST}:${PORT} not listening`
            : egress.error
              ? `egress lookup failed: ${egress.error}`
              : '';
        return {
          recentActions: (appData.auditLog || []).slice(-15).map((a: any) => ({
            t: String(a.t || ''),
            action: redactLogText(String(a.action || ''), knownSecrets()),
            detail: redactLogText(String(a.detail || ''), knownSecrets()),
          })),
          stuckPoint: redactLogText(stuckPoint, knownSecrets()),
          lastError: lastErrLog
            ? { code: lastErrLog.level, text: lastErrLog.message, at: lastErrLog.t }
            : null,
          network: { pingMs: ping.ms, pingTarget, pingError: ping.error },
          settingsMasked: {
            firewallAuto: Boolean(appData.settings.firewallAuto),
            trafficAccounting: Boolean(appData.settings.trafficAccounting),
            panelPort: appData.panelPort,
            panelListenPort: PORT,
            panelBindHost: BIND_HOST,
            panelBackendPort: appData.panelBackendPort ?? 'none',
            publicHostSet: Boolean(appData.publicHost),
            panelPathSet: Boolean(basePath()),
            secretPath: '******',
            sslDomainSet: Boolean(appData.ssl?.domain),
            sslStatus: appData.ssl?.status || 'none',
            totpEnabled: buildTotpView(normalizeAdminTotp(appData.admin.totp)).enabled,
            apiTokenCount: (appData.apiTokens || []).length,
            adminPassword: '******',
          },
          selfTest: [
            { name: 'panel listening', ok: panelCheck.isListening, detail: `${BIND_HOST}:${PORT}` + (PORT !== appData.panelPort ? ` (internal backend; settings panelPort=${appData.panelPort}` + (appData.ssl?.httpsPort ? `, public HTTPS=${appData.ssl.httpsPort} via Caddy` : '') + ')' : '') },
            { name: 'egress / exit IP', ok: Boolean(egress.ipv4), detail: egress.ipv4 ? `${egress.ipv4} via ${egress.source}` : egress.error || 'unknown' },
            { name: 'network ping', ok: ping.ms !== null, detail: ping.ms !== null ? `${pingTarget} ${ping.ms}ms` : ping.error || 'failed' },
            { name: 'configs running', ok: failed.length === 0, detail: `${appData.configs.length - failed.length}/${appData.configs.length} running` },
            { name: 'traffic accounting', ok: !trafficState.error, detail: trafficState.error || `method=${trafficState.method} lastSync=${trafficState.lastSyncAt || 'never'}` },
            { name: 'dns resolvers', ok: dnsResolvers().length > 0, detail: dnsResolvers().join(', ') || 'none' },
          ],
          counts: {
            inbounds: (appData.inbounds || []).length,
            configs: appData.configs.length,
            users: profileKeys.size,
            activeUsers: new Set(appData.configs.filter((c) => c.status === 'active' && !isExpired(c)).map((c) => configGroupKey(c))).size,
            onlineUsers: new Set(appData.configs.filter((c) => isRecentlyOnline(c)).map((c) => configGroupKey(c))).size,
            enabledConfigs: appData.configs.filter((c) => c.status !== 'disabled').length,
            byProtocol,
          },
        };
      })(),
    };
    res.json({ report: buildDiagnosticReport(input, lang), data: input });
  });

  // -------------------------------------------------- Backup / audit
  api.get('/backup/export', requireAuth, (_req: Request, res: Response) => {
    const stamp = new Date().toISOString().slice(0, 10);
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="tipui-backup-${stamp}.json"`);
    res.send(
      JSON.stringify(
        { version: PANEL_VERSION, exportedAt: new Date().toISOString(), data: stripBackupSecrets(appData) },
        null,
        2,
      ),
    );
  });

  api.post('/backup/import', requireAuth, async (req: Request, res: Response) => {
    const validated = validateBackup(req.body || {});
    if (!validated.ok) {
      res.status(400).json({ error: `Invalid backup: ${validated.error}` });
      return;
    }
    const imported = validated.value;

    // Always keep a rotating backup of the pre-import state.
    saveData(appData, { forceBackup: true });

    for (const id of Array.from(activeProcesses.keys())) {
      await stopAnyTlsServer(id);
    }
    activeProcesses.clear();
    await nftTeardown();
    await cleanupLegacyWireGuard();
    await teardownKernelInterface('amneziawg');

    // Never persist a plaintext admin password from an old backup.
    if (imported.admin.password) {
      const hashed = hashPasswordScrypt(imported.admin.password);
      imported.admin.passwordHash = hashed.passwordHash;
      imported.admin.salt = hashed.salt;
      imported.admin.passwordAlgo = 'scrypt';
      imported.admin.mustChangePassword = true;
      delete imported.admin.password;
    }
    const previousPanelPort = appData.panelPort;
    const currentAuth = getSession(req);
    // Migration guard (1.2.19): a backup restored on a new server must
    // not keep the old box's IP or claim its SSL certificate is active
    // here. Detect this server's public IP fresh, then sanitize.
    await detectServerIp().catch(() => {});
    const identity = sanitizeRestoredServerIdentity(imported, cachedServerIp);
    appData = imported;
    appDataRef.current = appData;
    normalizeData(appData);
    addAudit(appData, 'backup.import', `${appData.configs.length} configs imported`);
    saveData(appData);

    // Credentials may have changed: drop every other session.
    if (currentAuth) invalidateOtherSessions(currentAuth.token);

    cachedServerIp = appData.serverIp && appData.serverIp !== '127.0.0.1' ? appData.serverIp : cachedServerIp;
    if (identity.sslDowngraded) scheduleSslAutoVerify();
    await syncAllAnyTlsProcesses();
    syncTrafficCounters().catch(() => {});

    res.json({
      success: true,
      configsCount: appData.configs.length,
      message:
        (imported.panelPort !== previousPanelPort
          ? `Backup imported. Panel port in backup is ${imported.panelPort}; restart the panel to apply it.`
          : 'Backup imported successfully.') +
        (identity.sslDowngraded
          ? ' SSL was set to pending: point the domain DNS to this server, then Check status or re-issue SSL.'
          : ''),
    });
  });

  api.get('/audit', requireAuth, (_req: Request, res: Response) => {
    res.json({ auditLog: appData.auditLog.slice(-100).reverse() });
  });

  // -------------------------------------------------- Updates
  // In-panel update (fixed in 1.0.7): check on panel open (cached) and
  // manually, apply with explicit confirm. The updater runs OUTSIDE the
  // panel service cgroup (systemd-run transient unit, setsid fallback):
  // as a plain child it was killed mid-install when the installer
  // restarted anytls-panel. Progress/result live in a state file outside
  // the install dir so they survive the restart.
  const UPDATE_STATE_FILE =
    process.env.TIP_UPDATE_STATE_FILE || '/opt/anytls-panel-backups/update-state.json';
  const UPDATE_BACKUP_ROOT = process.env.TIP_UPDATE_BACKUP_ROOT || '/opt/anytls-panel-backups';
  const UPDATE_INSTALL_DIR = process.env.TIP_INSTALL_DIR || '/opt/anytls-panel';
  let updateCheckCache: { at: number; payload: any } | null = null;
  const updateHits = new Map<string, number[]>();

  function readUpdateState(): PanelUpdateState {
    try {
      return parseUpdateState(JSON.parse(fs.readFileSync(UPDATE_STATE_FILE, 'utf8')));
    } catch {
      return { ...IDLE_UPDATE_STATE };
    }
  }
  function writeUpdateState(state: PanelUpdateState): void {
    fs.mkdirSync(path.dirname(UPDATE_STATE_FILE), { recursive: true, mode: 0o700 });
    fs.writeFileSync(UPDATE_STATE_FILE, JSON.stringify(state), { mode: 0o600 });
  }

  async function fetchJson(url: string): Promise<any> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 6000);
    try {
      const res = await fetch(url, {
        signal: controller.signal,
        headers: {
          Accept: 'application/vnd.github+json',
          'User-Agent': 'TipsTopNetwork-TipUI',
          'Cache-Control': 'no-cache',
          Pragma: 'no-cache',
        },
        cache: 'no-store',
      });
      if (!res.ok) throw new Error(`GitHub API responded ${res.status}`);
      return await res.json();
    } finally {
      clearTimeout(timer);
    }
  }

  api.get('/update/check', requireAuth, async (req: Request, res: Response) => {
    const now = Date.now();
    const force = req.query.force === '1' || req.query.force === 'true';
    // 15 minutes, not 6 hours: a fresh release must show up quickly
    // (the stale "up to date" bug, 1.2.4).
    if (!force && updateCheckCache && now - updateCheckCache.at < 15 * 60 * 1000) {
      res.json({ ...updateCheckCache.payload, cached: true });
      return;
    }

    let anytlsGo: any;
    try {
      const release = await fetchJson('https://api.github.com/repos/anytls/anytls-go/releases/latest');
      anytlsGo = {
        latestVersion: release.tag_name || 'unknown',
        url: release.html_url || 'https://github.com/anytls/anytls-go/releases',
        publishedAt: release.published_at || null,
      };
    } catch (err: any) {
      anytlsGo = { error: `Could not check anytls-go releases: ${err.message}` };
    }

    let panelRepo: any;
    try {
      // Root cause of the stale-version bug: raw.githubusercontent
      // serves main/package.json through a CDN cache (max-age=300),
      // so a just-pushed release read as the old version. Fix: ask
      // the GitHub API for the current main commit (cache-busted),
      // read package.json AT that commit (immutable, never stale),
      // and keep a cache-busted raw-main read as fallback. The
      // higher of the two versions wins.
      const bust = now;
      const urls = panelVersionCheckUrls(GITHUB_FORK, null, bust);
      const commit = await fetchJson(urls.commitApi).catch(() => null);
      const sha = typeof commit?.sha === 'string' ? commit.sha : null;
      const atCommitUrls = panelVersionCheckUrls(GITHUB_FORK, sha, bust);
      const [pkgAtCommit, pkgRaw] = await Promise.all([
        sha ? fetchJson(atCommitUrls.packageAtCommit as string).catch(() => null) : Promise.resolve(null),
        fetchJson(urls.packageAtMain).catch(() => null),
      ]);
      const latestVersion = pickLatestPanelVersion([
        pkgAtCommit && typeof pkgAtCommit.version === 'string' ? pkgAtCommit.version : null,
        pkgRaw && typeof pkgRaw.version === 'string' ? pkgRaw.version : null,
      ]);
      if (!latestVersion && !commit) throw new Error('GitHub unreachable');
      panelRepo = {
        latestVersion,
        latestCommit: sha ? sha.slice(0, 7) : null,
        latestCommitDate: commit?.commit?.committer?.date || null,
        url: `https://github.com/${GITHUB_FORK}`,
      };
    } catch (err: any) {
      panelRepo = { error: `Could not check panel repository: ${err.message}` };
    }

    const coreCurrent = getAnyTlsBinaryPath() ? await getAnytlsVersion() : 'unknown';
    const summary = summarizeUpdateCheck({
      panelVersion: PANEL_VERSION,
      panelLatest: panelRepo.latestVersion,
      coreCurrent,
      coreLatest: anytlsGo.latestVersion,
      panelError: panelRepo.error || null,
      coreError: anytlsGo.error || null,
    });
    panelRepo.updateAvailable = summary.updateAvailable;
    const payload = {
      ...summary,
      anytlsVersion: coreCurrent,
      anytlsGo,
      panelRepo,
      updateState: readUpdateState(),
      checkedAt: new Date(now).toISOString(),
      cached: false,
    };
    // Never cache a failed panel check: the admin must be able to
    // retry and see a fresh, honest result.
    if (!summary.error) updateCheckCache = { at: now, payload };
    else updateCheckCache = null;
    res.json(payload);
  });

  api.get('/update/status', requireAuth, (_req: Request, res: Response) => {
    const state = readUpdateState();
    res.json({
      panelVersion: PANEL_VERSION,
      running: isUpdateRunning(state),
      state,
      updateCommand: UPDATE_COMMAND,
    });
  });

  api.post('/update/apply', requireAuth, (req: Request, res: Response) => {
    if (!req.body || req.body.confirm !== true) {
      res.status(400).json({ error: 'Update requires { confirm: true }' });
      return;
    }
    if (!isStandalone() || os.platform() !== 'linux') {
      res.status(400).json({ error: 'Panel update is only available on a standalone Linux install' });
      return;
    }
    if (typeof process.getuid === 'function' && process.getuid() !== 0 && process.env.TIP_UPDATE_SIMULATE !== '1') {
      res.status(400).json({ error: `Panel is not running as root. Update from SSH instead: ${UPDATE_COMMAND}` });
      return;
    }
    const current = readUpdateState();
    if (isUpdateRunning(current)) {
      res.status(409).json({ error: 'A panel update is already running.', state: current });
      return;
    }
    const ip = clientIp(req);
    const now = Date.now();
    const gate = rateLimitExceeded(updateHits.get(ip) || [], now, 3, 10 * 60 * 1000);
    updateHits.set(ip, gate.kept);
    if (gate.limited) {
      res.setHeader('Retry-After', String(gate.retryAfterSec));
      res.status(429).json({
        error: 'Panel update rate limit: at most 3 updates per 10 minutes.',
        retryAfterSec: gate.retryAfterSec,
      });
      return;
    }
    updateHits.set(ip, [...gate.kept, now]);

    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const backupRoot = path.join(UPDATE_BACKUP_ROOT, stamp);
    addAudit(appData, 'panel.update', `Update started from ${PANEL_VERSION}, backup at ${backupRoot}`);
    saveData(appData, { forceBackup: true });

    const simulated = process.env.TIP_UPDATE_SIMULATE === '1';
    try {
      fs.mkdirSync(backupRoot, { recursive: true, mode: 0o700 });
      writeUpdateState({
        status: 'running',
        fromVersion: PANEL_VERSION,
        toVersion: null,
        startedAt: new Date().toISOString(),
        finishedAt: null,
        error: null,
        backupPath: backupRoot,
      });
      if (simulated) {
        // Test hook only: no clone, no installer, no service restart.
        const failSim = process.env.TIP_UPDATE_SIMULATE_FAIL === '1';
        setTimeout(() => {
          writeUpdateState({
            status: failSim ? 'failed' : 'success',
            fromVersion: PANEL_VERSION,
            toVersion: failSim ? null : PANEL_VERSION,
            startedAt: new Date(now).toISOString(),
            finishedAt: new Date().toISOString(),
            error: failSim ? 'Simulated update failure' : null,
            backupPath: backupRoot,
          });
        }, 300);
      } else {
        const scriptPath = path.join(backupRoot, 'update.sh');
        fs.writeFileSync(
          scriptPath,
          buildPanelUpdateScript({
            backupRoot,
            stateFile: UPDATE_STATE_FILE,
            dataDir: DATA_DIR,
            fork: GITHUB_FORK,
            installDir: UPDATE_INSTALL_DIR,
            fromVersion: PANEL_VERSION,
          }),
          { mode: 0o700 },
        );
        const logFd = fs.openSync(path.join(backupRoot, 'update.log'), 'a', 0o600);
        // Own transient systemd unit when available so restarting the
        // panel service cannot kill the updater; setsid otherwise.
        const useSystemdRun =
          fs.existsSync('/run/systemd/system') &&
          (fs.existsSync('/usr/bin/systemd-run') || fs.existsSync('/bin/systemd-run'));
        const child = useSystemdRun
          ? spawn(
              'systemd-run',
              ['--unit=tip-panel-update', '--collect', '--quiet', 'bash', scriptPath],
              { detached: true, stdio: ['ignore', logFd, logFd], cwd: '/tmp' },
            )
          : spawn('setsid', ['bash', scriptPath], {
              detached: true,
              stdio: ['ignore', logFd, logFd],
              cwd: '/tmp',
            });
        child.on('error', (err) => {
          try {
            writeUpdateState({
              ...readUpdateState(),
              status: 'failed',
              finishedAt: new Date().toISOString(),
              error: `Failed to start updater: ${err.message}`,
            });
          } catch { /* state file unwritable; panel itself stays up */ }
        });
        child.unref();
        fs.closeSync(logFd);
      }
    } catch (err: any) {
      try {
        writeUpdateState({
          status: 'failed',
          fromVersion: PANEL_VERSION,
          toVersion: null,
          startedAt: new Date(now).toISOString(),
          finishedAt: new Date().toISOString(),
          error: `Failed to start updater: ${err.message}`,
          backupPath: backupRoot,
        });
      } catch { /* ignore */ }
      res.status(500).json({ error: `Failed to start updater: ${err.message}` });
      return;
    }

    res.status(202).json({
      success: true,
      started: true,
      simulated,
      fromVersion: PANEL_VERSION,
      backupPath: backupRoot,
      updateCommand: UPDATE_COMMAND,
      redirectPath: basePathRedirectPath(basePath()),
      message: 'Update started (fresh clone + installer, data preserved). The panel will restart when it finishes.',
    });
  });

  // -------------------------------------------------- Downloads (auth only)
  api.get('/download-zip', requireAuth, (_req: Request, res: Response) => {
    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Disposition', 'attachment; filename="anytls-panel-ubuntu.zip"');

    const archive = createZipArchive({ zlib: { level: 9 } });
    archive.on('error', (err: Error) => {
      console.error(`[Panel] Archiver error: ${err.message}`);
      if (!res.headersSent) res.status(500).json({ error: err.message });
    });
    archive.pipe(res);

    const projectRoot = process.cwd();
    const filesToInclude = [
      'install.sh',
      'package.json',
      'package-lock.json',
      'tsconfig.json',
      'vite.config.ts',
      'index.html',
      'server.ts',
      'metadata.json',
      'README.md',
      'CHANGELOG.md',
      '.gitignore',
    ];
    for (const file of filesToInclude) {
      const filePath = path.join(projectRoot, file);
      if (fs.existsSync(filePath)) archive.file(filePath, { name: file });
    }
    // Source trees only: never data/, node_modules/, dist/, tests/ or secrets.
    for (const dir of ['src', 'server']) {
      const dirPath = path.join(projectRoot, dir);
      if (fs.existsSync(dirPath)) {
        archive.glob('**/*', { cwd: dirPath, ignore: ['**/*.log'] }, { prefix: dir });
      }
    }
    const binDir = path.join(projectRoot, 'bin');
    if (fs.existsSync(binDir)) {
      archive.glob(
        '**/*',
        { cwd: binDir, ignore: ['anytls-server', 'anytls-client', '**/*.log'] },
        { prefix: 'bin' },
      );
    }
    archive.append('STANDALONE_PANEL=true\nVITE_STANDALONE=true\n', { name: '.env' });
    archive.finalize();
  });

  api.get('/install.sh', requireAuth, (_req: Request, res: Response) => {
    const installScriptPath = path.join(process.cwd(), 'install.sh');
    if (fs.existsSync(installScriptPath)) {
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.send(fs.readFileSync(installScriptPath, 'utf-8'));
    } else {
      res.status(404).send('# install.sh not found');
    }
  });

  api.use((_req: Request, res: Response) => {
    res.status(404).json({ error: 'Not found' });
  });
  // Dynamic secret-path dispatcher (1.0.5): the admin API lives under
  // <secret>/api when a secret path is set and 404s at the root; the
  // public subscription endpoints (/api/sub/..., /api/system-info) are
  // registered on `app` above and always stay at the root. Changing the
  // secret path in Settings applies immediately, old path included.
  app.use((req: Request, res: Response, next: NextFunction) => {
    const bp = basePath();
    if (bp && (req.path === bp || req.path.startsWith(`${bp}/`))) {
      req.url = req.url.slice(bp.length) || '/';
      (req as any).__tipUnderBase = true;
    } else if (bp && req.path.startsWith('/api/')) {
      res.status(404).json({ error: 'Not found' });
      return;
    }
    next();
  });
  app.use('/api', api);

  // -------------------------------------------------- Frontend serving
  if (process.env.NODE_ENV !== 'production') {
    try {
      const { createServer: createViteServer } = await import('vite');
      const vite = await createViteServer({
        server: { middlewareMode: true },
        appType: 'spa',
      });
      app.use(vite.middlewares);
    } catch (err: any) {
      console.warn(`[Panel] Vite dev middleware unavailable: ${err.message}`);
    }
  } else {
    const distPath = path.join(process.cwd(), 'dist');
    const indexPath = path.join(distPath, 'index.html');
    if (fs.existsSync(indexPath)) {
      const indexTemplate = fs.readFileSync(indexPath, 'utf8');
      const sendIndex = (_req: Request, res: Response) => {
        res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
        res.setHeader('Content-Type', 'text/html; charset=utf-8');
        res.send(
          indexTemplate.replace(
            '</head>',
            `<script>window.__TIP_BASE__=${JSON.stringify(basePath())};</script></head>`,
          ),
        );
      };
      app.use(
        express.static(distPath, {
          index: false,
          setHeaders: (res, filePath) => {
            if (filePath.endsWith('index.html')) {
              res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
            } else if (/\/assets\//.test(filePath) || /-[A-Za-z0-9_-]{8,}\.(js|css|woff2?)$/.test(filePath)) {
              // Vite hashed assets are content-addressed: cache forever.
              res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
            } else {
              res.setHeader('Cache-Control', 'no-cache');
            }
          },
        }),
      );
      // Public subscription page always at root /sub/:token.
      app.get('/sub/:token', sendIndex);
      app.get('*', (req: Request, res: Response) => {
        const bp = basePath();
        if (!bp || (req as any).__tipUnderBase) {
          sendIndex(req, res);
          return;
        }
        // 1.2.60 lite decoy: the bare domain root looks like a parked
        // site; the panel lives only under its secret path.
        if (LITE_RAILWAY && req.path === '/') {
          res.setHeader('Content-Type', 'text/html; charset=utf-8');
          res.send('<!doctype html><html><head><meta charset="utf-8"><title>Site under maintenance</title></head><body style="font-family:system-ui,sans-serif;text-align:center;padding:4rem 1rem;color:#444"><h1>Site under maintenance</h1><p>Please check back later.</p></body></html>');
          return;
        }
        res.status(404).send('Not found');
      });
    } else {
      app.get('*', (_req: Request, res: Response) => {
        res.status(503).send('Panel frontend is not built yet. Run: npm run build');
      });
    }
  }

  // JSON error handler (malformed bodies etc.)
  app.use((err: any, _req: Request, res: Response, _next: NextFunction) => {
    if (err && err.type === 'entity.parse.failed') {
      res.status(400).json({ error: 'Invalid JSON body' });
      return;
    }
    console.error(`[Panel] Unhandled error: ${err?.message || err}`);
    if (!res.headersSent) res.status(500).json({ error: 'Internal server error' });
  });

  const server = app.listen(PORT, BIND_HOST, async () => {
    console.log(
      `TipsTopNetwork TipUI v${PANEL_VERSION} running on http://${BIND_HOST}:${PORT}${basePath()}`,
    );
    console.log(`[Panel] Data directory: ${DATA_DIR}`);
    if (LITE_RAILWAY) {
      const region = railwayRegion();
      console.log(`[Panel] Railway lite: region=${region || 'unknown (free plan: Railway chooses; Virginia cannot be pinned)'} psiphon=${litePsiphonEnabled() ? 'on (TIPUI_LITE_PSIPHON)' : 'off (default, free-plan RAM)'} ws=loopback:${LITE_WS_PORT} behind the panel domain`);
      if (!process.env.RAILWAY_VOLUME_MOUNT_PATH && DATA_DIR === '/data') {
        console.warn('[Panel] Railway lite WARNING: no Volume detected (RAILWAY_VOLUME_MOUNT_PATH unset). Data on /data may be lost on redeploy; attach a Volume mounted at /data.');
      }
      // Warm the secret WS path so it is persisted from first boot.
      liteWsPath();
    }
    try {
      await expireOverdueConfigs();
      await cleanupLegacyWireGuard();
      reconcileLocationSidecars();
      await syncAllAnyTlsProcesses();
      startWatchdog();
      syncTrafficCounters().catch(() => {});
      reconcileSslLayout().catch((err) =>
        console.error(`[Panel] SSL layout reconciliation error: ${err.message}`),
      );
      // 1.2.9: clear a stale probe error stuck on an active SSL state
      // (e.g. recorded while Caddy was reloading during an update)
      // without waiting for the admin to reopen Settings.
      if (appData.ssl?.domain && appData.ssl.lastError) scheduleSslAutoVerify();
    } catch (err: any) {
      console.error(`[Panel] Failed to sync AnyTLS processes on startup: ${err.message}`);
    }
  });
  server.on('error', (err: any) => {
    console.error(`[Panel] Failed to listen on port ${PORT}: ${err.message}`);
    process.exit(1);
  });
  // 1.2.60 lite WS upgrade proxy: only the exact secret path is
  // forwarded to the loopback Xray WS inbound; every other upgrade
  // is dropped. TLS is terminated by the Railway edge.
  if (LITE_RAILWAY) {
    server.on('upgrade', (req, socket, head) => {
      let pathname = '';
      try { pathname = new URL(req.url || '/', 'http://localhost').pathname; } catch {}
      if (pathname !== liteWsPath()) { socket.destroy(); return; }
      const upstream = net.connect(LITE_WS_PORT, '127.0.0.1', () => {
        const headers = Object.entries(req.headers)
          .map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(', ') : v}`)
          .join('\r\n');
        upstream.write(
          `${req.method} ${req.url} HTTP/1.1\r\n${headers}\r\n\r\n`,
        );
        if (head && head.length) upstream.write(head);
        upstream.pipe(socket);
        socket.pipe(upstream);
      });
      upstream.on('error', () => socket.destroy());
      socket.on('error', () => upstream.destroy());
    });
  }
}

startServer().catch((err) => {
  console.error(`[Panel] Failed to start server: ${err.message}`);
  process.exit(1);
});
