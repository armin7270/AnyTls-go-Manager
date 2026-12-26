// Shared types mirroring the backend API contract.

export type ConfigStatus = 'active' | 'disabled' | 'expired';
export type ProcessStatus = 'running' | 'stopped' | 'failed' | 'disabled';
export type ConfigProtocol = 'anytls' | 'hysteria2' | 'ssh' | 'vless' | 'vless-ws' | 'vless-grpc' | 'vmess' | 'trojan' | 'ss2022' | 'tuic' | 'shadowtls' | 'amneziawg' | 'mtproto' | 'http' | 'socks' | 'dokodemo' | 'tun';
/** Xray stream transports (1.2.36, Sanaei parity). */
export type TransportType = 'tcp' | 'ws' | 'grpc' | 'mkcp' | 'httpupgrade' | 'xhttp' | 'quic' | 'h2';
export type BalancerStrategy = 'load' | 'fallback' | 'leastPing' | 'leastLoad' | 'random' | 'roundRobin';
export interface BalancerEntry {
  id: string;
  name: string;
  strategy: BalancerStrategy;
  /** Outbound ids, in priority order for fallback. */
  outboundIds: string[];
  enabled?: boolean;
  probeUrl?: string;
  probeIntervalSec?: number;
}
export interface NodeView {
  id: string;
  name: string;
  address: string;
  enabled?: boolean;
  status?: 'online' | 'offline' | 'unknown' | string;
  healthy?: boolean;
  latencyMs?: number | null;
  version?: string;
  userCount?: number;
  inboundCount?: number;
  lastCheckAt?: string | null;
  error?: string | null;
  createdAt?: string;
}
export interface SubscriptionTemplateView {
  template: string;
  variables?: string[];
  updatedAt?: string | null;
}
export interface BotSettingsView {
  telegram: { enabled: boolean; hasToken: boolean; chatId?: string; adminIds?: string };
  discord: { enabled: boolean; hasToken: boolean; channelId?: string; hasWebhook?: boolean };
}
export interface PwaSettingsView {
  enabled: boolean;
  name?: string;
  shortName?: string;
  themeColor?: string;
  language?: string;
}
export interface GeoCatalogEntry { kind: 'geosite' | 'geoip'; name: string; label?: string }
export type TuicCongestion = 'bbr' | 'cubic' | 'new_reno';
/** TLS center (1.2.0) certificate source for Hysteria2/Trojan. */
export type TlsSource = 'auto' | 'panel' | 'self-signed';

export interface TlsCenter {
  realityDests: string[];
  anytlsSnis: string[];
}

export interface TlsCenterEntry {
  domain: string;
  usedBy: Array<{ remark: string; protocol: ConfigProtocol; port: number }>;
}

export interface TlsSelection {
  id: string;
  remark: string;
  protocol: ConfigProtocol;
  port: number;
  status: ConfigStatus;
  tlsSource?: TlsSource;
  serverName: string;
  sniList?: string[];
  certMode?: 'domain' | 'pinSHA256' | 'none';
}

export interface TlsCenterView {
  panelCert: {
    domain: string;
    status: SslState['status'];
    active: boolean;
    provider: SslState['provider'];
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

// Outbounds + routing (1.2.5). Secrets are write-only: the API returns
// hasPassword/hasPrivateKey instead of values; sending an empty secret
// keeps the stored one.
export type OutboundType = 'direct' | 'socks' | 'http' | 'warp' | 'tailscale' | 'tor' | 'psiphon';
export type RoutingProtocol =
  | 'http' | 'tls' | 'quic' | 'dns' | 'bittorrent' | 'ssh' | 'rdp' | 'ntp' | 'stun';

export interface OutboundEntry {
  id: string;
  name: string;
  type: OutboundType;
  enabled: boolean;
  host?: string;
  port?: number;
  username?: string;
  hasPassword: boolean;
  hasPrivateKey: boolean;
  hasAuthKey: boolean;
  peerPublicKey?: string;
  hostname?: string;
  controlUrl?: string;
  exitNode?: string;
  acceptRoutes?: boolean;
  advertiseExitNode?: boolean;
  advertiseRoutes?: string[];
  endpointHost?: string;
  endpointPort?: number;
  localAddress?: string;
  localAddress6?: string;
  reserved?: number[];
  mtu?: number;
  /** Tor/Psiphon exit country (ISO alpha-2) + local SOCKS port. */
  country?: string;
  localPort?: number;
}

export interface OutboundRuntimeStatus {
  state: 'starting' | 'ready' | 'degraded' | 'down';
  reason?: string;
  exitIp?: string | null;
  exitCountry?: string | null;
  latencyMs?: number | null;
  lastCheckAt?: string | null;
  bootstrapPercent?: number | null;
  availableRegions?: string[];
  logTail?: string[];
}

export interface RoutingRule {
  id: string;
  name: string;
  enabled: boolean;
  outboundId: string;
  domains: string[];
  ips: string[];
  protocols: RoutingProtocol[];
  network: 'any' | 'tcp' | 'udp';
  /** 1.2.36: route via a balancer instead of a single outbound. */
  balancerId?: string;
}

export interface OutboundEngineSupport {
  protocol: ConfigProtocol;
  shared: boolean;
  engine: 'sing-box' | 'xray' | 'hysteria2' | 'anytls-go' | 'sshd' | 'amneziawg-kernel';
  chain: boolean;
  warp: boolean;
  tailscale: boolean;
  tor: boolean;
  psiphon: boolean;
  domainRouting: boolean;
  ipRouting: boolean;
  protocolRouting: RoutingProtocol[];
  networkRouting: boolean;
  directOnly: boolean;
}

export interface OutboundView {
  outbounds: OutboundEntry[];
  defaultOutboundId: string;
  rules: RoutingRule[];
  engines: OutboundEngineSupport[];
  routingActive: boolean;
  hasPsiphonBaseConfig: boolean;
  binaries: { tor: boolean; psiphon: boolean };
  runtime: Record<string, OutboundRuntimeStatus>;
  balancers?: BalancerEntry[];
  warnings: string[];
  restarted?: number;
  tested?: string;
}

/** Payload for PUT /api/outbounds (secrets optional/write-only). */
export interface OutboundSettingsPayload {
  outbounds: Array<Record<string, unknown>>;
  defaultOutboundId: string;
  rules: RoutingRule[];
  /** Write-only Psiphon base config; empty keeps, null clears. */
  psiphonBaseConfig?: string | null;
  balancers?: BalancerEntry[];
}

// Token API (1.2.6). The raw token is returned once at creation; list
// responses carry only the hint/scopes/dates, never the hash or token.
export type ApiTokenScope = 'read' | 'write' | 'sales';

export interface ApiTokenView {
  id: string;
  name: string;
  tokenHint: string;
  scopes: ApiTokenScope[];
  createdAt: string;
  lastUsedAt: string | null;
  expiresAt: string | null;
  expired: boolean;
}

export interface ApiTokensResponse {
  apiTokens: ApiTokenView[];
  max: number;
  rateLimitPerMin: number;
  apiBasePath: string;
}

export interface CreateApiTokenResponse {
  success: boolean;
  token: string;
  apiToken: ApiTokenView;
  apiBasePath: string;
}

export interface TrafficPoint {
  t: string;
  usedBytes: number;
}

export interface AnyTlsConfig {
  id: string;
  remark: string;
  protocol?: ConfigProtocol;
  port: number;
  password: string;
  sni: string;
  sniList?: string[];
  trafficLimitGB: number; // 0 = unlimited
  trafficUsedBytes: number;
  expireDays: number; // 0 = unlimited
  expireAt: string | null;
  createdAt: string;
  status: ConfigStatus;
  insecure: boolean;
  notes: string;
  tags: string[];
  subToken: string;
  subUrlPath: string;
  processRunning: boolean;
  processPid: number | null;
  processStatus: ProcessStatus;
  processError: string | null;
  trafficHistory: TrafficPoint[];
  certPinSha256?: string;
  tlsSource?: TlsSource;
  obfsPassword?: string;
  portRangeEnd?: number;
  hopIntervalSec?: number;
  groupId?: string;
  sshUsername?: string;
  sshHostKey?: string;
  realityPublicKey?: string;
  realityShortId?: string;
  wsPath?: string;
  grpcServiceName?: string;
  tuicUuid?: string;
  tuicCongestion?: TuicCongestion;
  shadowtlsInnerKey?: string;
  awgPublicKey?: string;
  awgAddress?: string;
  awgLastHandshakeAt?: string | null;
  userGroup?: string;
  expireOnFirstUse?: boolean;
  firstUsedAt?: string | null;
  trafficResetDays?: number;
  lastTrafficResetAt?: string | null;
  lastTrafficAt?: string | null;
  online?: boolean;
  /** Effective client credential (shared inbound: userpass / server:user). */
  clientPassword?: string;
  inboundId?: string;
  extraHosts?: string[];
  externalSubs?: ExternalSubInfo[];
  sharedInbound?: SharedInboundInfo | null;
  outboundId?: string;
  locationTwin?: boolean;
  /** Device limit (1.2.14): 0 = unlimited, warning-only. */
  deviceLimit?: number;
  externalRef?: string;
  recentIpCount?: number;
  recentIpsMasked?: string[];
  inboundTemplateId?: string;
  ipLimit?: number;
  trustedIps?: string[];
  overIpLimit?: boolean;
  deviceWindowHours?: number;
  overDeviceLimit?: boolean;
  /** 1.2.36 Sanaei parity (all optional/tolerant). */
  transport?: TransportType | string;
  transportPath?: string;
  transportHost?: string;
  autoRenew?: boolean;
  autoRenewDays?: number;
  autoRenewTrafficGB?: number;
  hardIpLimit?: boolean;
  hardDeviceLimit?: boolean;
  mtprotoSecret?: string;
  dokodemoAddress?: string;
  dokodemoPort?: number;
  dokodemoNetwork?: 'tcp' | 'udp' | 'tcp,udp';
  tunAddress?: string;
  tunMtu?: number;
  fallbackDest?: string;
  fallbackPort?: number;
  fallbackAlpn?: string;
  fallbackPath?: string;
}

// Security (1.2.14): TOTP secret never appears in these views.
export interface TotpView {
  enabled: boolean;
  enabledAt: string | null;
}

export interface LoginGuardEntry {
  ip: string;
  failures: number;
  windowStartedAt: string;
  lastFailureAt: string;
  blockCount: number;
  blockedUntil: string | null;
  blocked: boolean;
  retryAfterSec: number;
}

export interface SecurityView {
  totp: TotpView;
  loginGuard: LoginGuardEntry[];
}

export interface TotpSetupResponse {
  success: boolean;
  secret: string;
  secretFormatted: string;
  otpauthUrl: string;
  expiresInSec: number;
}

// Saved plans + CSV (1.2.14).
export interface SavedPlan {
  id: string;
  name: string;
  trafficLimitGB: number;
  expireDays: number;
  deviceLimit: number;
  userGroup: string;
  createdAt: string;
  updatedAt: string;
}

export interface PlanApplyChange {
  configId: string;
  remark: string;
  protocol: ConfigProtocol;
  before: { trafficLimitGB: number; expireDays: number; expireAt: string | null; deviceLimit: number; userGroup: string };
  after: { trafficLimitGB: number; expireDays: number; expireAt: string | null; deviceLimit: number; userGroup: string };
}

export interface PlanApplyResponse {
  success: boolean;
  preview: boolean;
  plan: SavedPlan;
  changes: PlanApplyChange[];
}

export interface CsvImportRowView {
  row: number;
  remark: string;
  protocol: ConfigProtocol;
  port?: number;
  trafficLimitGB: number;
  expireDays: number;
  userGroup: string;
  deviceLimit: number;
}

export interface CsvImportResponse {
  success: boolean;
  preview: boolean;
  wouldCreate?: number;
  rows?: CsvImportRowView[];
  created?: Array<{ row: number; remark: string; id: string }>;
  errors: Array<{ row: number; error: string }>;
}

export interface ExternalSubInfo {
  id: string;
  name: string;
  url: string;
  enabled: boolean;
  lastFetchedAt?: string | null;
  lastError?: string | null;
  entryCount?: number;
}

export interface SharedInboundInfo {
  id: string;
  primaryId: string;
  isPrimary: boolean;
  memberCount: number;
  activeMemberCount: number;
  totalUsedBytes: number;
  counting: 'shared' | 'per-peer';
}

/** Kernel (AmneziaWG) server view; server private key never leaves. */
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
  installed?: boolean;
  interfaceUp?: boolean;
  countingNote?: string;
  restarted?: boolean;
  readdressed?: number;
}

/** AmneziaWG obfuscation parameters (1.2.12); not secret, clients need them. */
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

/** AmneziaWG server view (1.2.12); server private key never leaves. */
export interface AmneziaWgView extends WireGuardView {
  obfuscation: AmneziaObfuscation | null;
  moduleLoaded?: boolean;
}

export interface SslState {
  domain: string;
  provider: 'caddy' | 'cloudflare' | 'certbot' | 'acme-ip';
  status: 'none' | 'pending' | 'active' | 'error';
  httpsPort?: number | null;
  expiresAt: string | null;
  issuer?: string | null;
  issuedAt?: string | null;
  certDomains?: string[];
  lastError: string | null;
  updatedAt: string;
}

export interface SslJobStep {
  id: 'dns' | 'proxy' | 'acme' | 'wait' | 'install' | 'verify';
  status: 'queued' | 'running' | 'done' | 'error' | 'skipped';
  startedAt: string | null;
  finishedAt: string | null;
  detail: string | null;
}

export interface SslJob {
  domain: string;
  provider: string;
  status: 'running' | 'done' | 'error';
  startedAt: string;
  finishedAt: string | null;
  steps: SslJobStep[];
  log: string[];
}

export interface SslStatusResponse {
  ssl: SslState;
  daysLeft: number | null;
  publicHost: string;
  serverIp: string;
  panelPort: number;
  panelBasePath?: string;
  panelUrl?: string;
  isStandalone: boolean;
  jobRunning: boolean;
  job?: SslJob | null;
  live: { reachable: boolean; expiresAt: string | null; error: string | null } | null;
}

export interface InboundClientView {
  configId: string;
  remark: string;
  groupId: string;
  port: number;
  status: ConfigStatus;
  online: boolean;
  trafficUsedBytes: number;
  trafficLimitGB: number;
  expireAt: string | null;
  expireDays: number;
  deviceLimit: number;
  ipLimit: number;
  overIpLimit: boolean;
  recentIpCount: number;
  processStatus: ProcessStatus;
  subUrlPath: string;
}

export interface InboundView {
  id: string;
  name: string;
  protocol: ConfigProtocol;
  protocolLabel: string;
  transport: string;
  port: number;
  ports: number[];
  enabled: boolean;
  isDefault: boolean;
  legacy?: boolean;
  outboundId: string;
  outboundName: string;
  outboundType: string;
  sni: string;
  sniList?: string[];
  sniRotationEnabled?: boolean;
  sniRotationIntervalMin?: number;
  sniRotatedAt?: string;
  insecure: boolean;
  tlsSource?: TlsSource;
  wsPath?: string;
  grpcServiceName?: string;
  obfsEnabled?: boolean;
  hasObfsPassword?: boolean;
  portHopping?: boolean;
  hopIntervalSec?: number;
  tuicCongestion?: TuicCongestion;
  userCount: number;
  clientCount: number;
  onlineCount: number;
  trafficUsedBytes: number;
  status: 'running' | 'stopped' | 'disabled' | 'no-users';
  clients?: InboundClientView[];
  transportType?: TransportType | string;
  transportPath?: string;
  transportHost?: string;
  fallbackDest?: string;
  fallbackPort?: number;
  fallbackAlpn?: string;
  fallbackPath?: string;
  dokodemoAddress?: string;
  dokodemoPort?: number;
  dokodemoNetwork?: string;
  tunAddress?: string;
  tunMtu?: number;
  hasMtprotoSecret?: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface ConfigsResponse {
  configs: AnyTlsConfig[];
  serverIp: string;
  publicHost: string;
  ssl?: SslState;
  tlsCenter?: TlsCenter;
  binaryInstalled: boolean;
  hysteriaInstalled?: boolean;
  sshInstalled?: boolean;
  xrayInstalled?: boolean;
  singboxInstalled?: boolean;
  amneziawgInstalled?: boolean;
  amneziawg?: AmneziaWgView;
  onlineCount?: number;
  protocolStats?: Array<{protocol:string;configs:number;online:number;usedBytes:number}>;
  inbounds?: InboundView[];
}

export interface ConfigPayload {
  remark: string;
  protocol: ConfigProtocol | 'all';
  port: number;
  password: string;
  sni: string;
  sniList?: string[];
  trafficLimitGB: number;
  expireDays: number;
  insecure: boolean;
  notes: string;
  tags: string[];
  groupId?: string;
  tlsSource?: TlsSource;
  confirmProtocolChange?: boolean;
  obfsEnabled?: boolean;
  obfsPassword?: string;
  portHopping?: boolean;
  portRangeEnd?: number;
  hopIntervalSec?: number;
  tuicUuid?: string;
  tuicCongestion?: TuicCongestion;
  awgAddress?: string;
  userGroup?: string;
  expireOnFirstUse?: boolean;
  trafficResetDays?: number;
  extraHosts?: string[];
  externalSubs?: Array<{ name: string; url: string; enabled: boolean }>;
  sharedInboundId?: string;
  outboundId?: string;
  locationRotationOutboundId?: string;
  locationRotationOutboundIds?: string[];
  deviceLimit?: number;
  inboundIds?: string[];
  ipLimit?: number;
  transport?: TransportType | string;
  transportPath?: string;
  transportHost?: string;
  autoRenew?: boolean;
  autoRenewDays?: number;
  autoRenewTrafficGB?: number;
  hardIpLimit?: boolean;
  hardDeviceLimit?: boolean;
  fallbackDest?: string;
  fallbackPort?: number;
  fallbackAlpn?: string;
  fallbackPath?: string;
  dokodemoAddress?: string;
  dokodemoPort?: number;
  dokodemoNetwork?: string;
  tunAddress?: string;
  tunMtu?: number;
}

export interface ToggleResponse {
  status: ConfigStatus;
  processStatus: ProcessStatus;
  processError: string | null;
}

export interface RenewOptions {
  addDays: number;
  addTrafficGB: number;
  resetTraffic: boolean;
}

export interface RotateSubResponse {
  subToken: string;
  subUrlPath: string;
}

export interface BulkCreatePayload {
  count: number;
  protocol: ConfigProtocol;
  remarkPrefix: string;
  startPort?: number;
  trafficLimitGB: number;
  expireDays: number;
  sni: string;
  sniList?: string[];
  insecure: boolean;
  tags: string[];
  notes: string;
  obfsEnabled?: boolean;
  portHopping?: boolean;
  hopIntervalSec?: number;
  tlsSource?: TlsSource;
  tuicCongestion?: TuicCongestion;
  sharedInbound?: boolean;
  userGroup?: string;
  expireOnFirstUse?: boolean;
  trafficResetDays?: number;
  deviceLimit?: number;
}

export interface BulkCreateResponse {
  created: number | AnyTlsConfig[];
  skipped: number | Array<{ remark?: string; port?: number; reason?: string }>;
}

export type BulkAction = 'enable' | 'disable' | 'delete' | 'renew';

export interface ConfigProcessDetails {
  binaryExists: boolean;
  status: ProcessStatus | string;
  pid: number | null;
  port: number;
  isListening: boolean;
  listenDetails: string;
  startedAt: string | null;
  logs: string[];
  error: string | null;
}

export interface TrafficAccounting {
  enabled: boolean;
  method: string;
  lastSyncAt: string | null;
  error: string | null;
}

export interface ServerWarnings {
  expiringSoon: Array<{ id: string; remark: string; daysRemaining: number }>;
  trafficHigh: Array<{ id: string; remark: string; percent: number }>;
}

export interface ServerStatus {
  cpuUsage: number;
  cpuReady: boolean;
  memoryUsedMB: number;
  memoryTotalMB: number;
  diskUsedGB: number;
  diskTotalGB: number;
  netRxBps: number;
  netTxBps: number;
  uptimeSeconds: number;
  serverIp: string;
  publicHost: string;
  panelPort: number;
  anytlsInstalled: boolean;
  anytlsVersion: string;
  hysteriaInstalled?: boolean;
  sshInstalled?: boolean;
  xrayInstalled?: boolean;
  singboxInstalled?: boolean;
  amneziawgInstalled?: boolean;
  amneziawg?: AmneziaWgView;
  hysteriaVersion?: string;
  xrayVersion?: string;
  singboxVersion?: string;
  coreStatus: string;
  activeConfigsCount: number;
  totalConfigsCount: number;
  activeUsersCount?: number;
  totalUsersCount?: number;
  onlineUsersCount?: number;
  osInfo: string;
  isStandalone: boolean;
  trafficAccounting: TrafficAccounting;
  panelVersion: string;
  settings?: { firewallAuto: boolean; trafficAccounting: boolean };
  panelBasePath?: string;
  panelUrl?: string;
  ssl?: SslState;
  warnings: ServerWarnings;
}

export interface LoginResponse {
  token: string;
  username: string;
  mustChangePassword: boolean;
}

export interface MeResponse {
  isLoggedIn: boolean;
  username: string;
  panelPort: number;
  mustChangePassword: boolean;
}

export interface SettingsUpdatePayload {
  currentPassword: string;
  newPassword?: string;
  newPort?: number;
  publicHost?: string;
  firewallAuto?: boolean;
  trafficAccounting?: boolean;
}

export interface SettingsUpdateResponse {
  success: boolean;
  portChanged: boolean;
  newPort: number | null;
  message: string;
}

export interface AuditEntry {
  t: string;
  action: string;
  detail: string;
}

export interface PanelUpdateState {
  status: 'idle' | 'running' | 'success' | 'failed';
  fromVersion: string | null;
  toVersion: string | null;
  startedAt: string | null;
  finishedAt: string | null;
  error: string | null;
  backupPath: string | null;
}

export interface UpdateCheckResponse {
  panelVersion: string;
  coreLatest?: string | null;
  coreCurrent?: string;
  panelLatest?: string | null;
  updateAvailable?: boolean | null;
  error?: string | null;
  checkedAt?: string;
  cached?: boolean;
  updateState?: PanelUpdateState;
  anytlsGo?: { latestVersion?: string; url?: string; error?: string };
  panelRepo?: {
    latestVersion?: string | null;
    updateAvailable?: boolean | null;
    latestCommit?: string | null;
    url?: string;
    error?: string;
  };
}

export interface SystemInfo {
  isStandalone: boolean;
  panelVersion: string;
  lite?: string | null;
  litePort?: number | null;
  liteRegion?: string | null;
  litePsiphon?: boolean | null;
}

export interface SubInfo {
  remark: string;
  status: ConfigStatus | string;
  trafficUsedBytes: number;
  trafficLimitGB: number;
  trafficLimitBytes: number | null;
  trafficRemainingBytes: number | null;
  trafficPercent: number | null;
  expireAt: string | null;
  daysRemaining: number | null;
  updatedAt: string;
  host: string;
  protocol?: ConfigProtocol;
  protocols?: ConfigProtocol[];
  port: number;
  sni: string;
  link: string;
  links?: string[];
  members?: Array<{
    remark: string;
    protocol: ConfigProtocol;
    port: number;
    status: string;
    trafficUsedBytes: number;
    trafficLimitBytes: number | null;
    expireAt: string | null;
    sni: string;
    certMode?: string;
    tlsSource?: TlsSource;
    tuicCongestion?: TuicCongestion;
      awgAddress?: string;
  }>;
  sharedInbound?: {
    memberCount: number;
    totalUsedBytes: number;
    counting: 'shared' | 'per-peer';
    note: string;
  } | null;
  amneziawg?: {
    address: string | null;
    port: number;
    conf: string | null;
    confUrl: string;
  } | null;
  externalSubs?: Array<{
    name: string;
    entryCount: number;
    lastFetchedAt: string | null;
    lastError: string | null;
  }>;
}

export type LogLevel = 'info' | 'warn' | 'error';

export interface LiveLogEntry {
  id: number;
  t: string;
  level: LogLevel;
  source: string;
  sourceLabel: string;
  message: string;
}

export interface LogsResponse {
  entries: LiveLogEntry[];
  lastId: number;
  sources: Array<{ id: string; label: string }>;
  serverTime: string;
}

export interface DiagnosticsResponse {
  report: string;
  data: Record<string, unknown>;
}

export interface SniProbeResult {
  domain: string;
  ok: boolean;
  ms: number | null;
  error: string | null;
}

export interface SalesSettingsView {
  locationOutboundIds: string[];
  locationCap: number;
  locations: Array<{ id: string; label: string; type: string }>;
  plans: Array<{ id: string; name: string; expireDays: number; trafficLimitGB: number; deviceLimit: number }>;
  salesBasePath: string;
}
