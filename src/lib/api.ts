import type {
  AnyTlsConfig,
  AuditEntry,
  BulkAction,
  BulkCreatePayload,
  BulkCreateResponse,
  ConfigPayload,
  ConfigProcessDetails,
  ConfigsResponse,
  DiagnosticsResponse,
  LoginResponse,
  LogsResponse,
  MeResponse,
  RenewOptions,
  RotateSubResponse,
  ServerStatus,
  SniProbeResult,
  SslStatusResponse,
  TlsCenter,
  TlsCenterView,
  OutboundView,
  OutboundSettingsPayload,
  SettingsUpdatePayload,
  SettingsUpdateResponse,
  SubInfo,
  SystemInfo,
  ToggleResponse,
  UpdateCheckResponse,
  PanelUpdateState,
  ApiTokensResponse,
  SalesSettingsView,
  CreateApiTokenResponse,
  ApiTokenScope,
  AmneziaWgView,
  SecurityView,
  TotpSetupResponse,
  SavedPlan,
  PlanApplyResponse,
  CsvImportResponse,
  InboundView,
  BalancerEntry,
  NodeView,
  SubscriptionTemplateView,
  BotSettingsView,
  PwaSettingsView,
  GeoCatalogEntry,
} from '../types';

const TOKEN_KEY = 'anytls_panel_token';
/** Secret web base path injected by the server ('' when panel is at root). */
const BASE_PATH: string =
  typeof window !== 'undefined' && typeof (window as any).__TIP_BASE__ === 'string'
    ? (window as any).__TIP_BASE__
    : '';
function apiUrl(url: string): string {
  // Public subscription endpoints always stay at the root.
  if (BASE_PATH && url.startsWith('/api/') && !url.startsWith('/api/sub/')) return BASE_PATH + url;
  return url;
}
const USERNAME_KEY = 'anytls_panel_username';

/** Error carrying the HTTP status so the UI can react (e.g. 429 lockout). */
export class ApiError extends Error {
  status: number;
  data: Record<string, unknown>;
  constructor(message: string, status: number, data: Record<string, unknown> = {}) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.data = data;
  }
}

export function getStoredToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function setStoredToken(token: string, username: string): void {
  localStorage.setItem(TOKEN_KEY, token);
  localStorage.setItem(USERNAME_KEY, username);
}

export function removeStoredToken(): void {
  localStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(USERNAME_KEY);
}

export function getStoredUsername(): string {
  return localStorage.getItem(USERNAME_KEY) || 'admin';
}

function authHeaders(): Record<string, string> {
  const token = getStoredToken();
  return token ? { Authorization: `Bearer ${token}` } : {};
}

async function apiRequest<T>(url: string, options: RequestInit = {}): Promise<T> {
  let res: Response;
  try {
    res = await fetch(apiUrl(url), {
      ...options,
      headers: {
        'Content-Type': 'application/json',
        ...authHeaders(),
        ...((options.headers as Record<string, string>) || {}),
      },
    });
  } catch {
    throw new ApiError('network', 0);
  }
  const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  if (!res.ok) {
    if (res.status === 401) removeStoredToken();
    const message =
      (typeof data.error === 'string' && data.error) ||
      (typeof data.message === 'string' && data.message) ||
      `HTTP ${res.status}`;
    throw new ApiError(message, res.status, data);
  }
  return data as T;
}

/** Download an authenticated endpoint as a file (ZIP, backup JSON, install.sh). */
export async function downloadWithAuth(path: string, filename: string): Promise<void> {
  let res: Response;
  try {
    res = await fetch(apiUrl(path), { headers: authHeaders() });
  } catch {
    throw new ApiError('network', 0);
  }
  if (!res.ok) {
    if (res.status === 401) removeStoredToken();
    throw new ApiError(`HTTP ${res.status}`, res.status);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 4000);
}

export const api = {
  async login(username: string, password: string, totpCode?: string): Promise<LoginResponse> {
    const res = await apiRequest<LoginResponse>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password, ...(totpCode ? { totpCode } : {}) }),
    });
    setStoredToken(res.token, res.username);
    return res;
  },

  async me(): Promise<MeResponse> {
    return apiRequest<MeResponse>('/api/auth/me');
  },

  async logout(): Promise<void> {
    try {
      await apiRequest('/api/auth/logout', { method: 'POST' });
    } finally {
      removeStoredToken();
    }
  },

  async changePassword(currentPassword: string, newPassword: string): Promise<void> {
    await apiRequest('/api/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({ currentPassword, newPassword }),
    });
  },

  async getConfigs(): Promise<ConfigsResponse> {
    return apiRequest<ConfigsResponse>('/api/configs');
  },

  async createConfig(payload: ConfigPayload): Promise<{ config: AnyTlsConfig }> {
    return apiRequest('/api/configs', { method: 'POST', body: JSON.stringify(payload) });
  },

  async updateConfig(id: string, payload: ConfigPayload): Promise<{ config: AnyTlsConfig }> {
    return apiRequest(`/api/configs/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    });
  },

  async editProfile(id: string, payload: Record<string, unknown>): Promise<{ config: AnyTlsConfig; group: AnyTlsConfig[] }> {
    return apiRequest(`/api/configs/${encodeURIComponent(id)}/profile`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    });
  },

  async getInbounds(): Promise<{ inbounds: InboundView[] }> {
    return apiRequest('/api/inbounds');
  },
  async createInbound(payload: Record<string, unknown>): Promise<{ inbound: InboundView }> {
    return apiRequest('/api/inbounds', { method: 'POST', body: JSON.stringify(payload) });
  },
  async editInbound(id: string, payload: Record<string, unknown>): Promise<{ inbound: InboundView; notes?: string[] }> {
    return apiRequest(`/api/inbounds/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify(payload) });
  },
  async toggleInbound(id: string): Promise<{ inbound: InboundView }> {
    return apiRequest(`/api/inbounds/${encodeURIComponent(id)}/toggle`, { method: 'POST', body: JSON.stringify({}) });
  },
  async cloneInbound(id: string): Promise<{ inbound: InboundView }> {
    return apiRequest(`/api/inbounds/${encodeURIComponent(id)}/clone`, { method: 'POST', body: JSON.stringify({}) });
  },
  async deleteInbound(id: string, detach = false): Promise<{ detachedClients: number }> {
    return apiRequest(`/api/inbounds/${encodeURIComponent(id)}${detach ? '?detach=1' : ''}`, { method: 'DELETE' });
  },
  async resetInboundTraffic(id: string): Promise<{ inbound: InboundView }> {
    return apiRequest(`/api/inbounds/${encodeURIComponent(id)}/reset-traffic`, { method: 'POST', body: JSON.stringify({}) });
  },
  async resetConfigTraffic(id: string): Promise<{ config: AnyTlsConfig }> {
    return apiRequest(`/api/configs/${encodeURIComponent(id)}/reset-traffic`, { method: 'POST', body: JSON.stringify({}) });
  },

  async deleteConfig(id: string): Promise<void> {
    await apiRequest(`/api/configs/${encodeURIComponent(id)}`, { method: 'DELETE' });
  },

  async toggleConfig(id: string): Promise<ToggleResponse> {
    return apiRequest(`/api/configs/${encodeURIComponent(id)}/toggle`, { method: 'POST' });
  },

  async renewConfig(id: string, options: RenewOptions): Promise<{ config: AnyTlsConfig }> {
    return apiRequest(`/api/configs/${encodeURIComponent(id)}/renew`, {
      method: 'POST',
      body: JSON.stringify(options),
    });
  },

  async addProtocol(id: string, protocol?: string, opts?: { rotation?: boolean; sniList?: string[] }): Promise<{ config: AnyTlsConfig }> {
    return apiRequest(`/api/configs/${encodeURIComponent(id)}/add-protocol`, { method: 'POST', body: JSON.stringify({ ...(protocol ? { protocol } : {}), ...(opts || {}) }) });
  },
  async rotateSub(id: string): Promise<RotateSubResponse> {
    return apiRequest(`/api/configs/${encodeURIComponent(id)}/rotate-sub`, { method: 'POST' });
  },

  async unshareConfig(id: string): Promise<{ config: AnyTlsConfig }> {
    return apiRequest(`/api/configs/${encodeURIComponent(id)}/unshare`, { method: 'POST', body: JSON.stringify({}) });
  },

  async refreshExternalSubs(id: string): Promise<{ config: AnyTlsConfig }> {
    return apiRequest(`/api/configs/${encodeURIComponent(id)}/external-subs/refresh`, { method: 'POST' });
  },

  async getConfigProcess(id: string): Promise<ConfigProcessDetails> {
    return apiRequest(`/api/configs/${encodeURIComponent(id)}/process`);
  },

  async restartConfigProcess(id: string): Promise<void> {
    await apiRequest(`/api/configs/${encodeURIComponent(id)}/restart-process`, { method: 'POST' });
  },

  async bulkCreate(payload: BulkCreatePayload): Promise<BulkCreateResponse> {
    return apiRequest('/api/configs/bulk', { method: 'POST', body: JSON.stringify(payload) });
  },

  async bulkAction(ids: string[], action: BulkAction, renew?: RenewOptions): Promise<void> {
    await apiRequest('/api/configs/bulk-action', {
      method: 'POST',
      body: JSON.stringify({ ids, action, ...(renew ? { renew } : {}) }),
    });
  },

  async rotateInboundSni(id: string, payload: { sniList?: string[]; sni?: string }): Promise<{ rotatedTo: string; inbound: InboundView }> {
    return apiRequest(`/api/inbounds/${id}/sni-rotate`, { method: 'POST', body: JSON.stringify(payload) });
  },

  async sniScan(candidates?: string[]): Promise<{ results: SniProbeResult[]; scannedAt: string }> {
    return apiRequest('/api/sni-scan', {
      method: 'POST',
      body: JSON.stringify(candidates ? { candidates } : {}),
    });
  },

  async getServerStatus(): Promise<ServerStatus> {
    return apiRequest<ServerStatus>('/api/server/status');
  },

  async updateSettings(payload: SettingsUpdatePayload): Promise<SettingsUpdateResponse> {
    return apiRequest('/api/settings/update', { method: 'POST', body: JSON.stringify(payload) });
  },

  async exportBackup(): Promise<void> {
    return downloadWithAuth('/api/backup/export', 'anytls-backup.json');
  },

  async importBackup(backup: unknown): Promise<void> {
    await apiRequest('/api/backup/import', { method: 'POST', body: JSON.stringify({ backup }) });
  },

  async getLogs(params: {
    since?: number;
    level?: string;
    source?: string;
    limit?: number;
  }): Promise<LogsResponse> {
    const query = new URLSearchParams();
    if (params.since) query.set('since', String(params.since));
    if (params.level && params.level !== 'all') query.set('level', params.level);
    if (params.source && params.source !== 'all') query.set('source', params.source);
    if (params.limit) query.set('limit', String(params.limit));
    const qs = query.toString();
    return apiRequest<LogsResponse>(`/api/logs${qs ? `?${qs}` : ''}`);
  },

  async getDiagnostics(lang: string): Promise<DiagnosticsResponse> {
    return apiRequest<DiagnosticsResponse>(`/api/diagnostics?lang=${lang}`);
  },

  async getAudit(): Promise<{ auditLog: AuditEntry[] }> {
    return apiRequest('/api/audit');
  },

  async checkUpdate(force = false): Promise<UpdateCheckResponse> {
    return apiRequest(`/api/update/check${force ? '?force=1' : ''}`);
  },

  async getUpdateStatus(): Promise<{ panelVersion: string; running: boolean; state: PanelUpdateState }> {
    return apiRequest('/api/update/status');
  },

  async changeBasePath(payload: {
    currentPassword: string;
    newBasePath: string;
  }): Promise<{ panelBasePath: string; panelUrl: string; redirectPath: string; message: string }> {
    return apiRequest('/api/settings/base-path', {
      method: 'POST',
      body: JSON.stringify({ ...payload, confirm: true }),
    });
  },

  async restartPanel(): Promise<{ restartScheduled: boolean; panelUrl: string; redirectPath: string; message: string }> {
    return apiRequest('/api/settings/restart', {
      method: 'POST',
      body: JSON.stringify({ confirm: true }),
    });
  },

  async getTlsCenter(): Promise<TlsCenterView> {
    return apiRequest<TlsCenterView>('/api/tls-center');
  },

  async updateTlsCenter(payload: TlsCenter): Promise<TlsCenterView> {
    return apiRequest<TlsCenterView>('/api/tls-center', {
      method: 'PUT',
      body: JSON.stringify(payload),
    });
  },

  async getOutbounds(): Promise<OutboundView> {
    return apiRequest<OutboundView>('/api/outbounds');
  },

  async updateOutbounds(payload: OutboundSettingsPayload): Promise<OutboundView> {
    return apiRequest<OutboundView>('/api/outbounds', {
      method: 'PUT',
      body: JSON.stringify(payload),
    });
  },

  async testOutbound(id: string): Promise<OutboundView> {
    return apiRequest<OutboundView>(`/api/outbounds/${encodeURIComponent(id)}/test`, {
      method: 'POST',
      body: JSON.stringify({}),
    });
  },

  async getAmneziaWg(): Promise<AmneziaWgView> {
    return apiRequest<AmneziaWgView>('/api/amneziawg');
  },

  async updateAmneziaWg(payload: { port: number; subnet: string; dns: string[]; mtu: number }): Promise<AmneziaWgView> {
    return apiRequest<AmneziaWgView>('/api/amneziawg', {
      method: 'PUT',
      body: JSON.stringify(payload),
    });
  },

  async rotateAmneziaWgKey(currentPassword: string): Promise<AmneziaWgView> {
    return apiRequest<AmneziaWgView>('/api/amneziawg/rotate-key', {
      method: 'POST',
      body: JSON.stringify({ currentPassword }),
    });
  },

  async getApiTokens(): Promise<ApiTokensResponse> {
    return apiRequest<ApiTokensResponse>('/api/settings/api-tokens');
  },

  async createApiToken(payload: {
    currentPassword: string;
    name: string;
    scopes: ApiTokenScope[];
    expiresInDays: number;
  }): Promise<CreateApiTokenResponse> {
    return apiRequest<CreateApiTokenResponse>('/api/settings/api-tokens', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  async revokeApiToken(id: string, currentPassword: string): Promise<void> {
    await apiRequest(`/api/settings/api-tokens/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      body: JSON.stringify({ currentPassword }),
    });
  },

  async getSalesSettings(): Promise<SalesSettingsView> {
    return apiRequest<SalesSettingsView>('/api/settings/sales');
  },

  async updateSalesSettings(locationOutboundIds: string[]): Promise<void> {
    await apiRequest('/api/settings/sales', {
      method: 'PUT',
      body: JSON.stringify({ locationOutboundIds }),
    });
  },

  async getSecurity(): Promise<SecurityView> {
    return apiRequest<SecurityView>('/api/settings/security');
  },

  async setupTotp(currentPassword: string): Promise<TotpSetupResponse> {
    return apiRequest<TotpSetupResponse>('/api/settings/security/totp/setup', {
      method: 'POST',
      body: JSON.stringify({ currentPassword }),
    });
  },

  async confirmTotp(code: string): Promise<SecurityView> {
    return apiRequest<SecurityView>('/api/settings/security/totp/confirm', {
      method: 'POST',
      body: JSON.stringify({ code }),
    });
  },

  async disableTotp(currentPassword: string, code: string): Promise<SecurityView> {
    return apiRequest<SecurityView>('/api/settings/security/totp/disable', {
      method: 'POST',
      body: JSON.stringify({ currentPassword, code }),
    });
  },

  async unblockIp(ip: string, currentPassword: string): Promise<SecurityView> {
    return apiRequest<SecurityView>('/api/settings/security/unblock', {
      method: 'POST',
      body: JSON.stringify({ ip, currentPassword }),
    });
  },

  async getPlans(): Promise<{ plans: SavedPlan[]; max: number }> {
    return apiRequest('/api/plans');
  },

  async createPlan(payload: {
    name: string;
    trafficLimitGB: number;
    expireDays: number;
    deviceLimit: number;
    userGroup: string;
  }): Promise<{ plan: SavedPlan; plans: SavedPlan[] }> {
    return apiRequest('/api/plans', { method: 'POST', body: JSON.stringify(payload) });
  },

  async updatePlan(
    id: string,
    payload: {
      name: string;
      trafficLimitGB: number;
      expireDays: number;
      deviceLimit: number;
      userGroup: string;
    },
  ): Promise<{ plan: SavedPlan; plans: SavedPlan[] }> {
    return apiRequest(`/api/plans/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    });
  },

  async deletePlan(id: string): Promise<{ plans: SavedPlan[] }> {
    return apiRequest(`/api/plans/${encodeURIComponent(id)}`, { method: 'DELETE' });
  },

  async applyPlan(
    id: string,
    payload: { configIds?: string[]; userGroup?: string; preview: boolean },
  ): Promise<PlanApplyResponse> {
    return apiRequest(`/api/plans/${encodeURIComponent(id)}/apply`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  async exportUsersCsv(): Promise<void> {
    return downloadWithAuth('/api/users/export.csv', 'tipui-users.csv');
  },

  async importUsersCsv(csv: string, preview: boolean): Promise<CsvImportResponse> {
    return apiRequest<CsvImportResponse>('/api/users/import-csv', {
      method: 'POST',
      body: JSON.stringify({ csv, preview }),
    });
  },

  async getSslStatus(live = false): Promise<SslStatusResponse> {
    return apiRequest<SslStatusResponse>(`/api/ssl/status${live ? '?live=1' : ''}`);
  },

  async setupSsl(payload: {
    domain: string;
    provider: 'caddy' | 'cloudflare' | 'certbot';
    cloudflareToken?: string;
    confirmDnsMismatch?: boolean;
  }): Promise<{ message: string; panelUrl?: string; panelBasePath?: string; generatedSecretPath?: string | null }> {
    return apiRequest('/api/ssl/setup', {
      method: 'POST',
      body: JSON.stringify({ ...payload, confirm: true }),
    });
  },

  async renewSsl(): Promise<{ message: string }> {
    return apiRequest('/api/ssl/renew', { method: 'POST', body: JSON.stringify({ confirm: true }) });
  },

  async removeSsl(): Promise<{ message: string }> {
    return apiRequest('/api/ssl/remove', { method: 'POST', body: JSON.stringify({ confirm: true }) });
  },

  async applyUpdate(): Promise<{ started: boolean; fromVersion: string; redirectPath: string }> {
    return apiRequest('/api/update/apply', {
      method: 'POST',
      body: JSON.stringify({ confirm: true }),
    });
  },

  async downloadZip(): Promise<void> {
    return downloadWithAuth('/api/download-zip', 'anytls-panel.zip');
  },

  async getSystemInfo(): Promise<SystemInfo> {
    try {
      const res = await fetch(apiUrl('/api/system-info'));
      if (!res.ok) return { isStandalone: false, panelVersion: '' };
      return (await res.json()) as SystemInfo;
    } catch {
      return { isStandalone: false, panelVersion: '' };
    }
  },

  // ---- 1.2.36 Sanaei parity (mapped to /api/sanaei/* backend) ----
  async getSubscriptionTemplate(): Promise<SubscriptionTemplateView> {
    const r:any = await apiRequest('/api/sanaei/settings');
    return { template: r.subTemplate?.html || '', variables: undefined };
  },
  async updateSubscriptionTemplate(template: string): Promise<SubscriptionTemplateView> {
    await apiRequest('/api/sanaei/settings', { method:'PUT', body: JSON.stringify({ subTemplate:{ enabled: Boolean(template.trim()), html: template } }) });
    return { template };
  },
  async getBotSettings(): Promise<BotSettingsView> {
    const r:any = await apiRequest('/api/sanaei/settings'); const b=r.bot||{};
    return { telegram:{ enabled:Boolean(b.telegramEnabled), hasToken:Boolean(b.hasTelegramToken), chatId:b.telegramChatId||'' },
             discord:{ enabled:Boolean(b.discordEnabled), hasToken:Boolean(b.hasDiscordWebhook), channelId:'', hasWebhook:Boolean(b.hasDiscordWebhook) } };
  },
  async updateBotSettings(payload: Record<string, any>): Promise<BotSettingsView> {
    const tg=payload.telegram||{}, dc=payload.discord||{};
    await apiRequest('/api/sanaei/settings', { method:'PUT', body: JSON.stringify({ bot:{
      telegramEnabled:Boolean(tg.enabled), telegramChatId:String(tg.chatId||''),
      ...(tg.token?{telegramToken:tg.token}:{}),
      discordEnabled:Boolean(dc.enabled),
      ...(dc.token?{discordWebhookUrl:dc.token}:{}),
    }})});
    return this.getBotSettings();
  },
  async getPwaSettings(): Promise<PwaSettingsView> {
    return { enabled:true, name:'TipUI TipsTopNetwork', shortName:'TipUI', themeColor:'#0A1F44' };
  },
  async updatePwaSettings(payload: PwaSettingsView): Promise<PwaSettingsView> { return payload; },
  async getNodes(): Promise<{ nodes: NodeView[] }> { return apiRequest('/api/nodes'); },
  async createNode(payload: { name: string; address: string; token: string }): Promise<{ node: NodeView }> {
    return apiRequest('/api/nodes', { method:'POST', body: JSON.stringify(payload) });
  },
  async deleteNode(id: string): Promise<void> { await apiRequest(`/api/nodes/${encodeURIComponent(id)}`, { method:'DELETE' }); },
  async checkNodeHealth(id: string): Promise<{ node: NodeView }> {
    return apiRequest(`/api/nodes/${encodeURIComponent(id)}/ping`, { method:'POST', body:'{}' });
  },
  async getBalancers(): Promise<{ balancers: BalancerEntry[] }> { return apiRequest('/api/balancers'); },
  async updateBalancers(balancers: BalancerEntry[]): Promise<{ balancers: BalancerEntry[] }> {
    return apiRequest('/api/balancers', { method:'PUT', body: JSON.stringify({ balancers }) });
  },
  async getGeoCatalog(query = ''): Promise<{ entries: GeoCatalogEntry[] }> {
    const qs = query ? `?q=${encodeURIComponent(query)}` : '';
    const r:any = await apiRequest(`/api/sanaei/geo${qs}`);
    const cats = r.categories || r.entries || [];
    return { entries: cats.map((c:any)=> typeof c==='string' ? {kind:'geosite',name:c} : {kind:c.kind||'geosite', name:c.name||c.category||String(c), label:c.label}) };
  },

  // Public subscription endpoints (no auth).
  async getSub(token: string): Promise<SubInfo> {
    let res: Response;
    try {
      res = await fetch(`/api/sub/${encodeURIComponent(token)}`);
    } catch {
      throw new ApiError('network', 0);
    }
    const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (!res.ok) {
      const message = typeof data.error === 'string' ? data.error : `HTTP ${res.status}`;
      throw new ApiError(message, res.status);
    }
    return data as unknown as SubInfo;
  },

  async getSubFormat(token: string, format: 'anytls' | 'singbox' | 'clash' | 'raw' | 'base64' | 'router' | 'singbox-router' | 'clash-router'): Promise<string> {
    let res: Response;
    try {
      res = await fetch(`/api/sub/${encodeURIComponent(token)}/${format}`);
    } catch {
      throw new ApiError('network', 0);
    }
    if (!res.ok) throw new ApiError(`HTTP ${res.status}`, res.status);
    return res.text();
  },
};
