import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type FormEvent,
  type ReactNode,
} from 'react';
import QRCode from 'qrcode';
import {
  Activity,
  AlertTriangle,
  Ban,
  ClipboardList,
  ArrowDown,
  ArrowUp,
  CalendarClock,
  Check,
  Copy,
  Cpu,
  Dices,
  Download,
  Eye,
  EyeOff,
  FileDown,
  Gauge,
  Globe,
  History,
  Infinity as InfinityIcon,
  KeyRound,
  Languages,
  LayoutGrid,
  Link2,
  List,
  Loader2,
  Lock,
  LogOut,
  Menu,
  Moon,
  Pause,
  Play,
  Pencil,
  Plus,
  Power,
  QrCode,
  RefreshCw,
  RotateCcw,
  Route,
  Scale,
  ScrollText,
  Send,
  Search,
  Server,
  Settings,
  Share2,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Sun,
  Table,
  Trash2,
  Upload,
  User,
  Users,
  X,
} from 'lucide-react';
import type {
  AnyTlsConfig,
  ConfigProtocol,
  AuditEntry,
  ConfigPayload,
  ConfigProcessDetails,
  LiveLogEntry,
  ProcessStatus,
  RenewOptions,
  ServerStatus,
  SslState,
  SslStatusResponse,
  TlsCenter,
  TlsCenterView,
  OutboundEntry,
  OutboundType,
  OutboundView,
  RoutingProtocol,
  RoutingRule,
  TlsSource,
  TuicCongestion,
  SubInfo,
  UpdateCheckResponse,
  PanelUpdateState,
  ApiTokenView,
  SalesSettingsView,
  AmneziaWgView,
  SecurityView,
  SavedPlan,
  PlanApplyChange,
  CsvImportResponse,
  InboundView,
  BalancerEntry,
  BalancerStrategy,
  NodeView,
  TransportType,
} from './types';
import { api, ApiError, getStoredToken, getStoredUsername } from './lib/api';
import {
  daysRemaining,
  formatBps,
  formatBytes,
  formatDate,
  formatNumber,
  formatUptime,
  generateAnyTlsLink,
  generateClashYaml,
  generateRandomPassword,
  hiddifySubscriptionImportLink,
  subscriptionFetchWarning,
  generateSingBoxJson,
  trafficPercent,
  SNI_PRESETS,
  REALITY_SNI_PRESETS,
  REALITY_SCAN_CANDIDATES,
  SNI_SCAN_CANDIDATES,
  rankSniCandidates,
  sniLatencyBand,
  type SniProbe,
  type SniRank,
  DEFAULT_SNI,
  DEFAULT_REALITY_SNI,
  effectiveSni,
} from './lib/formatters';
import { LANGS, langDir, makeT, type Lang, type TFunction } from './lib/i18n';
import { ALL_PROTOCOLS, filterProfiles, groupProfiles, protocolOf, sortProfiles, type Profile } from './lib/profiles';

/* ------------------------------------------------------------------ */
/* UI context: language, theme, toasts                                 */
/* ------------------------------------------------------------------ */

type Theme = 'dark' | 'light';
type ToastType = 'success' | 'error' | 'info';
interface ToastItem {
  id: number;
  message: string;
  type: ToastType;
}

interface UiContextValue {
  lang: Lang;
  t: TFunction;
  theme: Theme;
  setLang: (lang: Lang) => void;
  toggleTheme: () => void;
  toast: (message: string, type?: ToastType) => void;
  copyText: (text: string) => Promise<void>;
}

const UiContext = createContext<UiContextValue | null>(null);

function useUi(): UiContextValue {
  const ctx = useContext(UiContext);
  if (!ctx) throw new Error('UiContext missing');
  return ctx;
}

function initialLang(): Lang {
  const stored = localStorage.getItem('anytls_lang');
  return LANGS.some((l) => l.code === stored) ? (stored as Lang) : 'fa';
}
function initialTheme(): Theme {
  return localStorage.getItem('anytls_theme') === 'dark' ? 'dark' : 'light'; // 1.2.44 Stitch: light default
}

function UiProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState<Lang>(initialLang);
  const [theme, setTheme] = useState<Theme>(initialTheme);
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const toastId = useRef(0);

  useEffect(() => {
    const el = document.documentElement;
    el.lang = lang;
    el.dir = langDir(lang);
    el.dataset.theme = theme;
    localStorage.setItem('anytls_lang', lang);
    localStorage.setItem('anytls_theme', theme);
  }, [lang, theme]);

  const t = useMemo(() => makeT(lang), [lang]);

  const toast = useCallback((message: string, type: ToastType = 'success') => {
    const id = ++toastId.current;
    setToasts((prev) => [...prev.slice(-3), { id, message, type }]);
    setTimeout(() => setToasts((prev) => prev.filter((x) => x.id !== id)), 3600);
  }, []);

  const copyText = useCallback(
    async (text: string) => {
      try {
        await navigator.clipboard.writeText(text);
        toast(t('copied'));
      } catch {
        // Fallback for non-secure contexts (plain HTTP panel).
        try {
          const ta = document.createElement('textarea');
          ta.value = text;
          ta.style.position = 'fixed';
          ta.style.opacity = '0';
          document.body.appendChild(ta);
          ta.select();
          document.execCommand('copy');
          ta.remove();
          toast(t('copied'));
        } catch {
          toast(t('copyFailed'), 'error');
        }
      }
    },
    [t, toast],
  );

  const value: UiContextValue = {
    lang,
    t,
    theme,
    setLang: setLangState,
    toggleTheme: () => setTheme((prev) => (prev === 'dark' ? 'light' : 'dark')),
    toast,
    copyText,
  };

  return (
    <UiContext.Provider value={value}>
      {children}
      <div className="toast-stack" aria-live="polite">
        {toasts.map((item) => (
          <div key={item.id} className={`toast ${item.type === 'info' ? '' : item.type}`}>
            {item.type === 'error' ? (
              <AlertTriangle size={17} style={{ color: 'var(--error)' }} />
            ) : (
              <Check size={17} style={{ color: 'var(--connected)' }} />
            )}
            <span>{item.message}</span>
          </div>
        ))}
      </div>
    </UiContext.Provider>
  );
}

/* ------------------------------------------------------------------ */
/* Brand + small shared components                                     */
/* ------------------------------------------------------------------ */

/** Official TipsTopNetwork double-peak mark (geometry from brand assets). */
function Logo({ size = 40 }: { size?: number }) {
  const uid = useId().replace(/[^a-zA-Z0-9]/g, '');
  const small = `pkS${uid}`;
  const big = `pkB${uid}`;
  const glow = `pkGlow${uid}`;
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 512 512"
      role="img"
      aria-label="TipsTopNetwork"
      style={{ flex: 'none' }}
    >
      <defs>
        <linearGradient id={small} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#9BE7FB" />
          <stop offset="1" stopColor="#35B6E9" />
        </linearGradient>
        <linearGradient id={big} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#FFFFFF" />
          <stop offset="1" stopColor="#C9EFFF" />
        </linearGradient>
        <filter id={glow} x="-60%" y="-60%" width="220%" height="220%">
          <feGaussianBlur stdDeviation="27" result="b" />
          <feFlood floodColor="#38BDF8" floodOpacity="0.75" />
          <feComposite in2="b" operator="in" />
          <feMerge>
            <feMergeNode />
            <feMergeNode in="SourceGraphic" />
          </feMerge>
        </filter>
      </defs>
      <g filter={`url(#${glow})`}>
        <polygon points="83.5,406 187,226 269.8,406" fill={`url(#${small})`} />
        <polygon points="200.8,406 283.6,106 428.5,406" fill={`url(#${big})`} />
      </g>
    </svg>
  );
}

function BrandLockup({ version }: { version?: string }) {
  const { t } = useUi();
  return (
    <div className="flex items-center gap-3 min-w-0">
      <span className="brand-tile">
        <Logo size={34} />
      </span>
      <span className="min-w-0">
        <span className="wordmark block" dir="ltr" style={{ textAlign: 'start' }} aria-label="TipsTopNetwork">
          T<span className="wm-i">ı</span>psTop<span className="wm-network">Network</span>
        </span>
        <span className="brand-sub block mt-0.5">
          TIPUI PANEL
          {version ? (
            <>
              {' · '}
              <span className="mono">{version}</span>
            </>
          ) : null}
        </span>
        <span className="brand-underline block mt-1.5" style={{ width: 132 }} aria-hidden="true" />
      </span>
    </div>
  );
}

function LangThemeButtons() {
  const { lang, setLang, theme, toggleTheme, t } = useUi();
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const onDoc = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener('mousedown', onDoc);
    return () => document.removeEventListener('mousedown', onDoc);
  }, [open]);
  const current = LANGS.find((l) => l.code === lang) ?? LANGS[0];
  return (
    <div className="rounds">
      <div className="relative" ref={ref}>
        <button
          type="button"
          className="orb"
          onClick={() => setOpen((v) => !v)}
          aria-haspopup="menu"
          aria-expanded={open}
          aria-label={t('language')}
        >
          {current.short}
          <small>{current.label}</small>
        </button>
        {open && (
          <div className="menu-panel lang-menu" role="menu">
            {LANGS.map((l) => (
              <button
                key={l.code}
                type="button"
                role="menuitemradio"
                aria-checked={l.code === lang}
                className="menu-item"
                onClick={() => { setLang(l.code); setOpen(false); }}
              >
                <span className="lang-short">{l.short}</span>
                {l.label}
                {l.code === lang && <Check size={15} style={{ marginInlineStart: 'auto', color: 'var(--connected)' }} />}
              </button>
            ))}
          </div>
        )}
      </div>
      <button
        type="button"
        className="orb"
        onClick={toggleTheme}
        aria-label={theme === 'dark' ? t('themeLight') : t('themeDark')}
      >
        {theme === 'dark' ? <Sun size={20} /> : <Moon size={20} />}
        <small>{theme === 'dark' ? t('themeLight') : t('themeDark')}</small>
      </button>
    </div>
  );
}

function Modal({
  title,
  onClose,
  children,
  wide,
  dismissible = true,
}: {
  title: string;
  onClose: () => void;
  children: ReactNode;
  wide?: boolean;
  dismissible?: boolean;
}) {
  const { t } = useUi();
  useEffect(() => {
    if (!dismissible) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [dismissible, onClose]);

  return (
    <div
      className="modal-overlay"
      onMouseDown={(e) => {
        if (dismissible && e.target === e.currentTarget) onClose();
      }}
    >
      <div className={`modal-panel ${wide ? 'wide' : ''}`} role="dialog" aria-modal="true" aria-label={title}>
        <div
          className="flex items-center justify-between gap-3 px-6 py-5"
          style={{ borderBottom: '1px solid var(--border)' }}
        >
          <h2 className="font-bold" style={{ fontSize: '1.05rem' }}>{title}</h2>
          {dismissible && (
            <button type="button" className="icon-btn" onClick={onClose} aria-label={t('close')}>
              <X size={18} />
            </button>
          )}
        </div>
        <div className="px-6 py-5">{children}</div>
      </div>
    </div>
  );
}

interface ConfirmState {
  title: string;
  message: string;
  confirmLabel: string;
  danger?: boolean;
  onConfirm: () => void | Promise<void>;
}

function ConfirmDialog({ state, onClose }: { state: ConfirmState; onClose: () => void }) {
  const { t } = useUi();
  const [busy, setBusy] = useState(false);
  return (
    <Modal title={state.title} onClose={onClose}>
      <p className="text-sm leading-7">{state.message}</p>
      <div className="flex gap-2 mt-5">
        <button type="button" className="btn flex-1" onClick={onClose} disabled={busy}>
          {t('cancel')}
        </button>
        <button
          type="button"
          className={`btn flex-1 ${state.danger ? 'btn-danger' : 'btn-primary'}`}
          disabled={busy}
          onClick={async () => {
            setBusy(true);
            try {
              await state.onConfirm();
              onClose();
            } finally {
              setBusy(false);
            }
          }}
        >
          {busy && <Loader2 size={16} className="spin" />}
          {state.confirmLabel}
        </button>
      </div>
    </Modal>
  );
}

function Field({
  label,
  error,
  children,
}: {
  label: string;
  error?: string;
  children: ReactNode;
}) {
  return (
    <label className="field block min-w-0">
      <span className="field-label">{label}</span>
      {children}
      {error && <span className="field-error block">{error}</span>}
    </label>
  );
}

function Switch({
  checked,
  onChange,
  label,
}: {
  checked: boolean;
  onChange: (value: boolean) => void;
  label: string;
}) {
  return (
    <div className="flex items-center justify-between gap-3 py-1">
      <span className="text-sm font-semibold">{label}</span>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        aria-label={label}
        className="switch"
        onClick={() => onChange(!checked)}
      />
    </div>
  );
}

/** Required clean SNI with the original upstream presets. No off switch:
 *  without SNI the self-signed AnyTLS cert never connects in TipPro. */
function SniField({
  sni,
  setSni,
  sniList,
  setSniList,
  error,
  presets,
  reality,
  rotationEnabled,
  setRotationEnabled,
  rotationIntervalMin,
  setRotationIntervalMin,
  onRotateNow,
  minRotation,
  requiredSni = true,
}: {
  sni: string;
  setSni: (value: string) => void;
  sniList?: string[];
  setSniList?: (value: string[]) => void;
  error?: string;
  presets?: readonly string[];
  reality?: boolean;
  /** Inbound Reality rotation controls (1.2.38); absent in config form. */
  rotationEnabled?: boolean;
  setRotationEnabled?: (value: boolean) => void;
  rotationIntervalMin?: number;
  setRotationIntervalMin?: (value: number) => void;
  onRotateNow?: (ticked: string[]) => Promise<string | null>;
  minRotation?: number;
  requiredSni?: boolean;
}) {
  const { t, toast } = useUi();
  type ScanState = 'queued' | 'testing' | 'done';
  const [scanStates, setScanStates] = useState<Record<string, ScanState>>({});
  const [scanRanks, setScanRanks] = useState<SniRank[] | null>(null);
  const [scanning, setScanning] = useState(false);
  const [selected, setSelected] = useState<string[]>(() => (sniList || []).slice(0, 4));
  const [rotating, setRotating] = useState(false);
  const minTicked = minRotation ?? (reality ? 3 : 2);

  const browserProbe = async (domain: string): Promise<SniProbe> => {
    const started = performance.now();
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), 4000);
    try {
      // Reachability from the user's own network (Iran path). no-cors:
      // opaque response still proves DNS+TCP+TLS reached the domain.
      await fetch(`https://${domain}/`, {
        mode: 'no-cors',
        cache: 'no-store',
        signal: controller.signal,
      });
      return { domain, ok: true, ms: Math.round(performance.now() - started), error: null };
    } catch {
      return { domain, ok: false, ms: null, error: 'unreachable / timeout from browser' };
    } finally {
      window.clearTimeout(timer);
    }
  };

  const runScan = async () => {
    if (scanning) return;
    const manual = sni.trim().toLowerCase();
    const candidates = reality ? [...REALITY_SCAN_CANDIDATES] : [...SNI_SCAN_CANDIDATES];
    if (manual && /^[a-z0-9.-]+\.[a-z]{2,}$/.test(manual) && !candidates.includes(manual)) {
      candidates.push(manual);
    }
    setScanning(true);
    setScanRanks(null);
    setScanStates(Object.fromEntries(candidates.map((d) => [d, 'queued' as ScanState])));
    try {
      const serverPromise = api.sniScan(candidates).then((r) => r.results);
      const browserResults: SniProbe[] = [];
      const queue = [...candidates];
      const workers = Array.from({ length: Math.min(4, queue.length) }, async () => {
        while (queue.length > 0) {
          const domain = queue.shift() as string;
          setScanStates((prev) => ({ ...prev, [domain]: 'testing' }));
          browserResults.push(await browserProbe(domain));
          setScanStates((prev) => ({ ...prev, [domain]: 'done' }));
        }
      });
      const [serverResults] = await Promise.all([serverPromise, Promise.all(workers)]);
      const ranks = rankSniCandidates(serverResults, browserResults, reality);
      setScanRanks(ranks);
      setSelected((prev) => {
        const kept = prev.filter((d) => ranks.some((r) => r.domain === d && !r.rejected));
        return kept.length ? kept.slice(0, 4) : ranks.filter((r) => !r.rejected).slice(0, 3).map((r) => r.domain);
      });
    } catch (err: any) {
      toast(err?.message || t('sniScanFailed'), 'error');
      setScanStates({});
    } finally {
      setScanning(false);
    }
  };

  const winner = scanRanks?.find((r) => !r.rejected) || null;

  return (
    <div>
      <Field label={reality ? t('realitySniLabel') : t('fieldSniRequired')} error={error}>
        <input
          className="input mono"
          dir="ltr"
          placeholder={DEFAULT_SNI}
          value={sni}
          onChange={(e) => setSni(e.target.value)}
          required={requiredSni}
        />
      </Field>
      <div className="flex flex-wrap items-center gap-1.5 mt-2">
        <span className="text-xs" style={{ color: 'var(--muted)' }}>
          {t('sniPresets')}:
        </span>
        {(presets || SNI_PRESETS).map((d) => (
          <button
            key={d}
            type="button"
            className={`tab-btn mono ${sni.trim().toLowerCase() === d ? 'active' : ''}`}
            onClick={() => setSni(d)}
          >
            {d}
          </button>
        ))}
        <button type="button" className="btn btn-secondary btn-sm" onClick={runScan} disabled={scanning}>
          {scanning ? t('sniScanTesting') : t('sniScan')}
        </button>
      </div>
      <p className="text-xs mt-2 leading-relaxed" style={{ color: 'var(--muted)' }}>
        {reality ? t('realitySniHint') : t('sniHint')}
      </p>
      {(scanning || scanRanks) && (
        <div className="sni-scan-box">
          <p className="text-xs leading-relaxed mb-2" style={{ color: 'var(--muted)' }}>
            {reality ? t('realityScanHint') : t('sniScanHint')}
          </p>
          <p className="text-xs leading-relaxed mb-2" style={{ color: 'var(--muted)' }}>
            {t('sniBandLegend')}
          </p>
          {scanRanks && setSniList && (
            <div className="sni-scan-tools">
              <span className="text-xs font-bold">
                {selected.length} {t('sniTicked')}
              </span>
              <span className="flex-1" />
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => {
                  const all = scanRanks.filter((r) => !r.rejected).slice(0, 4).map((r) => r.domain);
                  setSelected(all);
                  if (setRotationEnabled) setSniList(all);
                }}
              >
                {t('selectAll')}
              </button>
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => { setSelected([]); if (setRotationEnabled) setSniList([]); }}>
                {t('deselectAll')}
              </button>
            </div>
          )}
          <ul className="sni-scan-list">
            {(scanRanks ||
              Object.keys(scanStates).map((domain) => ({
                domain,
                server: null,
                browser: null,
                score: null,
                rejected: false,
                reason: null,
              }) as SniRank)
            ).map((r) => {
              const state = scanStates[r.domain];
              const isWinner = winner?.domain === r.domain;
              const ticked = selected.includes(r.domain);
              return (
                <li key={r.domain} className={`sni-scan-row ${ticked ? 'ticked' : ''} ${r.rejected ? 'rejected' : ''}`}>
                  {scanRanks && setSniList ? (
                    <input
                      type="checkbox"
                      className="sni-tick"
                      checked={ticked}
                      disabled={r.rejected}
                      onChange={(e) => {
                        const next = e.target.checked
                          ? [...selected, r.domain].slice(0, 4)
                          : selected.filter((d) => d !== r.domain);
                        setSelected(next);
                        if (setRotationEnabled) setSniList(next);
                      }}
                      aria-label={`${r.domain} — ${t('sniTicked')}`}
                    />
                  ) : (
                    <span className="sni-tick-spacer" aria-hidden="true" />
                  )}
                  <span className="sni-scan-main">
                    <span className="sni-scan-domain">
                      {scanRanks && (
                        <span
                          aria-hidden
                          className="sni-dot"
                          style={{
                            background:
                              sniLatencyBand(r.browser?.ms ?? null, Boolean(r.browser?.ok)) === 'green'
                                ? 'var(--connected)'
                                : sniLatencyBand(r.browser?.ms ?? null, Boolean(r.browser?.ok)) === 'yellow'
                                  ? 'var(--connecting)'
                                  : 'var(--error)',
                          }}
                        />
                      )}
                      <span className="mono font-bold" dir="ltr">{r.domain}</span>
                      {isWinner && <span className="badge badge-ok">{t('sniScanWinner')}</span>}
                      {scanRanks && (
                        <span className={r.rejected ? 'badge badge-error' : 'badge badge-ok'}>
                          {r.rejected ? t('sniScanFail') : t('sniScanPass')}
                        </span>
                      )}
                    </span>
                    {!scanRanks && (
                      <span className="text-xs" style={{ color: 'var(--muted)' }}>
                        {state === 'testing' ? t('sniScanTesting') : state === 'done' ? t('sniScanPass') : t('sniScanQueued')}
                      </span>
                    )}
                    {scanRanks && (
                      <span className="sni-pings">
                        <span className="sni-ping">
                          {t('sniPing')} {t('sniScanServer')}:{' '}
                          <bdi className="mono font-bold">{r.server?.ok ? `${r.server.ms} ms` : '—'}</bdi>
                        </span>
                        <span className="sni-ping">
                          {t('sniPing')} {t('sniScanBrowser')}:{' '}
                          <bdi className="mono font-bold">{r.browser?.ok ? `${r.browser.ms} ms` : '—'}</bdi>
                        </span>
                        {reality && r.server && (
                          <span className="sni-ping mono" dir="ltr">
                            {r.server.tlsVersion || '?'} / {r.server.alpn || 'no ALPN'}
                          </span>
                        )}
                        {r.rejected && r.reason && (
                          <span className="text-xs" style={{ color: 'var(--error)' }}>{r.reason}</span>
                        )}
                      </span>
                    )}
                  </span>
                </li>
              );
            })}
          </ul>
          {winner && (
            <div className="flex flex-wrap gap-2 mt-3">
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => {
                  setSni(winner.domain);
                  if (setSniList && selected.length === 0) setSniList([winner.domain]);
                  toast(t('sniScanApplied'));
                }}
              >
                {t('sniSelectBest')}: <span className="mono" dir="ltr">{winner.domain}</span>
              </button>
              {setSniList && selected.length >= minTicked && (
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => {
                    const ordered = (scanRanks || [])
                      .map((r) => r.domain)
                      .filter((d) => selected.includes(d))
                      .slice(0, 4);
                    setSni(ordered[0]);
                    setSniList(ordered);
                    toast(t('sniRotationApplied'));
                  }}
                >
                  {t('sniRotationApply')} ({selected.length})
                </button>
              )}
            </div>
          )}
        </div>
      )}
      {setSniList && (
        <div className="sni-rotation-box">
          <p className="text-xs leading-relaxed" style={{ color: 'var(--muted)' }}>
            <strong style={{ color: 'var(--text)' }}>{reality ? t('realityRotation') : t('sniRotation')}:</strong>{' '}
            <span className="mono" dir="ltr">
              {(sniList && sniList.length > 0 ? sniList : [sni]).join(' · ')}
            </span>
            <br />
            {setRotationEnabled ? t('sniRotationInboundHint') : reality ? t('realityRotationHint') : t('sniRotationHint')}
          </p>
          {setRotationEnabled && setRotationIntervalMin && (
            <>
              <Switch
                checked={Boolean(rotationEnabled)}
                onChange={setRotationEnabled}
                label={t('sniRotationAuto')}
              />
              <div className="form-grid-2">
                <Field label={t('sniRotationInterval')}>
                  <input
                    className="input mono"
                    dir="ltr"
                    inputMode="numeric"
                    min={5}
                    max={1440}
                    value={rotationIntervalMin ?? 60}
                    onChange={(e) => setRotationIntervalMin(Number(e.target.value) || 60)}
                  />
                </Field>
                {onRotateNow && (
                  <div className="flex items-end">
                    <button
                      type="button"
                      className="btn btn-orange w-full"
                      disabled={rotating || selected.length < 2}
                      onClick={async () => {
                        setRotating(true);
                        try {
                          const ordered = (scanRanks || [])
                            .map((r) => r.domain)
                            .filter((d) => selected.includes(d));
                          const ticked = ordered.length >= 2 ? ordered : selected;
                          const rotatedTo = await onRotateNow(ticked);
                          if (rotatedTo) {
                            setSni(rotatedTo);
                            setSniList(ticked);
                            toast(t('sniRotationNowDone'));
                          }
                        } catch (err: any) {
                          toast(err?.message || t('sniRotationNeedTwo'), 'error');
                        } finally {
                          setRotating(false);
                        }
                      }}
                    >
                      {rotating && <Loader2 size={16} className="spin" />}
                      {t('sniRotationNow')}
                    </button>
                  </div>
                )}
              </div>
              {rotationEnabled && selected.length < 2 && (
                <p className="text-xs font-semibold" style={{ color: 'var(--error)' }} role="alert">
                  {t('sniRotationNeedTwo')}
                </p>
              )}
            </>
          )}
        </div>
      )}
    </div>
  );
}

function InsecureField({
  insecure,
  setInsecure,
}: {
  insecure: boolean;
  setInsecure: (value: boolean) => void;
}) {
  const { t } = useUi();
  return (
    <div>
      <Switch checked={insecure} onChange={setInsecure} label={t('fieldInsecure')} />
      <p className="text-xs leading-relaxed" style={{ color: 'var(--muted)' }}>
        {t('insecureHint')}
      </p>
      {!insecure && (
        <p className="text-xs font-semibold leading-relaxed mt-1" style={{ color: 'var(--error)' }} role="alert">
          {t('insecureOffWarning')}
        </p>
      )}
    </div>
  );
}

function StatusBadge({ status }: { status: AnyTlsConfig['status'] | string }) {
  const { t } = useUi();
  if (status === 'active')
    return (
      <span className="badge badge-green">
        <span className="dot" />
        {t('statusActive')}
      </span>
    );
  if (status === 'expired')
    return (
      <span className="badge badge-red">
        <span className="dot" />
        {t('statusExpired')}
      </span>
    );
  return (
    <span className="badge">
      <span className="dot" />
      {t('statusDisabled')}
    </span>
  );
}

function ProcessBadge({
  config,
  onClick,
}: {
  config: AnyTlsConfig;
  onClick?: () => void;
}) {
  const { t } = useUi();
  const map: Record<ProcessStatus, { label: string; cls: string }> = {
    running: { label: t('listening'), cls: 'badge-green' },
    stopped: { label: t('standby'), cls: 'badge-amber' },
    failed: { label: t('failed'), cls: 'badge-red' },
    disabled: { label: t('procDisabled'), cls: '' },
  };
  const item = map[config.processStatus] ?? map.stopped;
  const inner = (
    <>
      <span className="dot" />
      <span dir="ltr">{item.label}</span>
    </>
  );
  if (onClick) {
    return (
      <button
        type="button"
        className={`badge ${item.cls}`}
        onClick={onClick}
        title={config.processError || t('viewLogs')}
        aria-label={`${item.label} — ${t('viewLogs')}`}
      >
        {inner}
      </button>
    );
  }
  return <span className={`badge ${item.cls}`}>{inner}</span>;
}

function TrafficBar({ usedBytes, limitGB }: { usedBytes: number; limitGB: number }) {
  const { t, lang } = useUi();
  const percent = trafficPercent(usedBytes, limitGB);
  if (percent === null) {
    return (
      <div className="flex items-center gap-2 text-sm">
        <InfinityIcon size={16} style={{ color: 'var(--accent)' }} />
        <span className="mono" dir="ltr">
          {formatBytes(usedBytes)}
        </span>
        <span style={{ color: 'var(--muted)' }}>{t('unlimited')}</span>
      </div>
    );
  }
  const tone = percent >= 90 ? 'danger' : percent >= 70 ? 'warn' : 'ok';
  return (
    <div>
      <div className="flex items-center justify-between text-xs mb-1" style={{ color: 'var(--muted)' }}>
        <span className="mono" dir="ltr">
          {formatBytes(usedBytes)} / {formatBytes(limitGB * 1024 ** 3)}
        </span>
        <span className="font-bold" style={{ color: 'var(--text)' }}>
          {formatNumber(Math.round(percent), lang)}٪
        </span>
      </div>
      <div className="progress" role="progressbar" aria-valuenow={Math.round(percent)} aria-valuemin={0} aria-valuemax={100}>
        <div className={tone} style={{ width: `${percent}%` }} />
      </div>
    </div>
  );
}

function ExpiryText({ expireAt }: { expireAt: string | null }) {
  const { t, lang } = useUi();
  const days = daysRemaining(expireAt);
  if (days === null) return <span>{t('noExpiry')}</span>;
  if (days <= 0)
    return (
      <span style={{ color: 'var(--error)', fontWeight: 700 }}>
        {t('expiredAgo')} · {formatDate(expireAt, lang)}
      </span>
    );
  return (
    <span style={days <= 3 ? { color: 'var(--connecting)', fontWeight: 700 } : undefined}>
      {t('daysLeft', { days: formatNumber(days, lang) })} · {formatDate(expireAt, lang)}
    </span>
  );
}

/** Tiny usage trend from trafficHistory (cumulative bytes over time). */
function Sparkline({ config }: { config: AnyTlsConfig }) {
  const { t } = useUi();
  const points = (config.trafficHistory || []).filter((p) => Number.isFinite(p.usedBytes));
  if (points.length < 2) return null;
  const width = 120;
  const height = 32;
  const max = Math.max(...points.map((p) => p.usedBytes), 1);
  const min = Math.min(...points.map((p) => p.usedBytes), 0);
  const span = Math.max(max - min, 1);
  const coords = points.map((p, i) => {
    const x = (i / (points.length - 1)) * (width - 4) + 2;
    const y = height - 3 - ((p.usedBytes - min) / span) * (height - 6);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });
  return (
    <svg
      width={width}
      height={height}
      viewBox={`0 0 ${width} ${height}`}
      role="img"
      aria-label={t('usageTrend')}
      style={{ display: 'block', direction: 'ltr' }}
    >
      <polyline
        points={coords.join(' ')}
        fill="none"
        stroke="var(--accent)"
        strokeWidth="2"
        strokeLinejoin="round"
        strokeLinecap="round"
      />
    </svg>
  );
}

function errorMessage(err: unknown, t: TFunction): string {
  if (err instanceof ApiError) {
    if (err.status === 0) return t('networkError');
    return err.message || t('genericError');
  }
  return t('genericError');
}

/* ------------------------------------------------------------------ */
/* Auth views                                                          */
/* ------------------------------------------------------------------ */

function AuthShell({ children }: { children: ReactNode }) {
  return (
    <main className="auth-wrap">
      <div className="w-full flex items-center justify-between" style={{ maxWidth: '27rem' }}>
        <BrandLockup />
        <LangThemeButtons />
      </div>
      <div className="dot-wave w-full" style={{ maxWidth: '27rem' }} aria-hidden="true" />
      <div className="card auth-card">{children}</div>
    </main>
  );
}

function LoginView({
  onLoggedIn,
}: {
  onLoggedIn: (username: string, mustChangePassword: boolean) => void;
}) {
  const { t } = useUi();
  const [username, setUsername] = useState(getStoredUsername());
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [totpCode, setTotpCode] = useState('');
  const [totpNeeded, setTotpNeeded] = useState(false);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      const res = await api.login(username.trim(), password, totpNeeded ? totpCode.trim() : undefined);
      onLoggedIn(res.username, res.mustChangePassword);
    } catch (err) {
      if (err instanceof ApiError && err.data.totpRequired) {
        setTotpNeeded(true);
        setError(t(err.data.totpInvalid ? 'totpInvalidError' : 'totpRequiredError'));
      } else if (err instanceof ApiError && err.status === 429) setError(t('loginLocked'));
      else if (err instanceof ApiError && err.status === 0) setError(t('networkError'));
      else if (err instanceof ApiError && (err.status === 401 || err.status === 403))
        setError(t('loginFailed'));
      else setError(errorMessage(err, t));
    } finally {
      setBusy(false);
    }
  };

  return (
    <AuthShell>
      <h1 className="text-xl font-bold">{t('loginTitle')}</h1>
      <p className="text-sm mt-1 mb-5" style={{ color: 'var(--muted)' }}>
        {t('loginSubtitle')}
      </p>
      <form onSubmit={submit} className="flex flex-col gap-4">
        <Field label={t('username')}>
          <input
            className="input mono"
            dir="ltr"
            autoComplete="username"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            required
          />
        </Field>
        <Field label={t('password')}>
          <span className="relative block">
            <input
              className="input mono"
              dir="ltr"
              type={showPassword ? 'text' : 'password'}
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
            <button
              type="button"
              className="icon-btn"
              style={{ position: 'absolute', insetInlineEnd: 4, top: '50%', transform: 'translateY(-50%)', width: '2rem', height: '2rem' }}
              onClick={() => setShowPassword((v) => !v)}
              aria-label={showPassword ? t('hidePassword') : t('showPassword')}
            >
              {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
            </button>
          </span>
        </Field>
        {totpNeeded && (
          <Field label={t('totpCode')}>
            <input
              className="input mono"
              dir="ltr"
              inputMode="numeric"
              autoComplete="one-time-code"
              maxLength={6}
              placeholder="123456"
              value={totpCode}
              onChange={(e) => setTotpCode(e.target.value.replace(/[^0-9]/g, ''))}
              autoFocus
              required
            />
            <span className="block text-xs leading-6 mt-1" style={{ color: 'var(--muted)' }}>
              {t('totpCodeHint')}
            </span>
          </Field>
        )}
        {error && (
          <p className="text-sm font-semibold flex items-center gap-2" style={{ color: 'var(--error)' }} role="alert">
            <ShieldAlert size={16} />
            {error}
          </p>
        )}
        <button type="submit" className="btn btn-primary w-full" disabled={busy}>
          {busy && <Loader2 size={16} className="spin" />}
          {t('login')}
        </button>
      </form>
    </AuthShell>
  );
}

function ForcedPasswordChange({
  onDone,
  onLogout,
}: {
  onDone: () => void;
  onLogout: () => void;
}) {
  const { t, toast } = useUi();
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError('');
    if (next.length < 10) return setError(t('passwordMin'));
    if (next !== confirm) return setError(t('passwordMismatch'));
    setBusy(true);
    try {
      await api.changePassword(current, next);
      toast(t('passwordChanged'));
      onDone();
    } catch (err) {
      setError(errorMessage(err, t));
    } finally {
      setBusy(false);
    }
  };

  return (
    <AuthShell>
      <h1 className="text-xl font-bold flex items-center gap-2">
        <ShieldAlert size={22} style={{ color: 'var(--connecting)' }} />
        {t('mustChangeTitle')}
      </h1>
      <p className="text-sm mt-1 mb-5" style={{ color: 'var(--muted)' }}>
        {t('mustChangeText')}
      </p>
      <form onSubmit={submit} className="flex flex-col gap-4">
        <Field label={t('currentPassword')}>
          <input className="input mono" dir="ltr" type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} required />
        </Field>
        <Field label={t('newPassword')}>
          <input className="input mono" dir="ltr" type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} required />
        </Field>
        <Field label={t('confirmPassword')}>
          <input className="input mono" dir="ltr" type="password" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} required />
        </Field>
        {error && (
          <p className="text-sm font-semibold" style={{ color: 'var(--error)' }} role="alert">
            {error}
          </p>
        )}
        <button type="submit" className="btn btn-primary w-full" disabled={busy}>
          {busy && <Loader2 size={16} className="spin" />}
          {t('changePassword')}
        </button>
        <button type="button" className="btn btn-ghost w-full" onClick={onLogout}>
          <LogOut size={16} />
          {t('logout')}
        </button>
      </form>
    </AuthShell>
  );
}

/* ------------------------------------------------------------------ */
/* Config create / edit / bulk / renew                                 */
/* ------------------------------------------------------------------ */

function suggestFreePort(configs: AnyTlsConfig[]): number {
  const used = new Set(configs.map((c) => c.port));
  for (let i = 0; i < 200; i++) {
    const candidate = 10000 + Math.floor(Math.random() * 50000);
    if (!used.has(candidate)) return candidate;
  }
  let port = 20000;
  while (used.has(port)) port++;
  return port;
}

function parseTags(raw: string): string[] {
  return raw
    .split(/[,،]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

const HOSTNAME_RE = /^(?=.{1,253}$)([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/;

function ProtocolField({
  protocol,
  setProtocol,
  allowAll = false,
}: {
  protocol: ConfigProtocol | 'all';
  setProtocol: (p: ConfigProtocol | 'all') => void;
  allowAll?: boolean;
}) {
  const { t } = useUi();
  return (
    <div className="flex flex-col gap-2">
      <Field label={t('fieldProtocol')}>
        <div className="grid grid-cols-2 gap-2" role="radiogroup" aria-label={t('fieldProtocol')}>
          {allowAll && (
            <button
              type="button"
              role="radio"
              aria-checked={protocol === 'all'}
              className={`tab-btn flex-1 ${protocol === 'all' ? 'active' : ''}`}
              style={{ gridColumn: 'span 2' }}
              onClick={() => setProtocol('all')}
            >
              {t('protocolAll')}
            </button>
          )}
          <button
            type="button"
            role="radio"
            aria-checked={protocol === 'anytls'}
            className={`tab-btn flex-1 ${protocol === 'anytls' ? 'active' : ''}`}
            onClick={() => setProtocol('anytls')}
          >
            {t('protocolAnytls')}
          </button>
          <button
            type="button"
            role="radio"
            aria-checked={protocol === 'hysteria2'}
            className={`tab-btn flex-1 ${protocol === 'hysteria2' ? 'active' : ''}`}
            onClick={() => setProtocol('hysteria2')}
          >
            {t('protocolHysteria2')}
          </button>
          <button
            type="button"
            role="radio"
            aria-checked={protocol === 'ssh'}
            className={`tab-btn flex-1 ${protocol === 'ssh' ? 'active' : ''}`}
            onClick={() => setProtocol('ssh')}
          >
            {t('protocolSsh')}
          </button>
          <button
            type="button"
            role="radio"
            aria-checked={protocol === 'vless'}
            className={`tab-btn flex-1 ${protocol === 'vless' ? 'active' : ''}`}
            onClick={() => setProtocol('vless')}
          >
            {t('protocolVless')}
          </button>
          <button
            type="button"
            role="radio"
            aria-checked={protocol === 'vless-ws'}
            className={`tab-btn flex-1 ${protocol === 'vless-ws' ? 'active' : ''}`}
            onClick={() => setProtocol('vless-ws')}
          >
            {t('protocolVlessWs')}
          </button>
          <button
            type="button"
            role="radio"
            aria-checked={protocol === 'vless-grpc'}
            className={`tab-btn flex-1 ${protocol === 'vless-grpc' ? 'active' : ''}`}
            onClick={() => setProtocol('vless-grpc')}
          >
            {t('protocolVlessGrpc')}
          </button>
          <button
            type="button"
            role="radio"
            aria-checked={protocol === 'vmess'}
            className={`tab-btn flex-1 ${protocol === 'vmess' ? 'active' : ''}`}
            onClick={() => setProtocol('vmess')}
          >
            {t('protocolVmess')}
          </button>
          <button
            type="button"
            role="radio"
            aria-checked={protocol === 'trojan'}
            className={`tab-btn flex-1 ${protocol === 'trojan' ? 'active' : ''}`}
            onClick={() => setProtocol('trojan')}
          >
            {t('protocolTrojan')}
          </button>
          <button
            type="button"
            role="radio"
            aria-checked={protocol === 'ss2022'}
            className={`tab-btn flex-1 ${protocol === 'ss2022' ? 'active' : ''}`}
            onClick={() => setProtocol('ss2022')}
          >
            {t('protocolSs2022')}
          </button>
          <button
            type="button"
            role="radio"
            aria-checked={protocol === 'tuic'}
            className={`tab-btn flex-1 ${protocol === 'tuic' ? 'active' : ''}`}
            onClick={() => setProtocol('tuic')}
          >
            {t('protocolTuic')}
          </button>
          <button type="button" role="radio" aria-checked={protocol === 'shadowtls'} className={`tab-btn flex-1 ${protocol === 'shadowtls' ? 'active' : ''}`} onClick={() => setProtocol('shadowtls')}>
            {t('protocolShadowtls')}
          </button>
          <button type="button" role="radio" aria-checked={protocol === 'amneziawg'} className={`tab-btn flex-1 ${protocol === 'amneziawg' ? 'active' : ''}`} onClick={() => setProtocol('amneziawg')}>
            {t('protocolAmneziawg')}
          </button>
        </div>
      </Field>
      {protocol === 'hysteria2' && (
        <p className="text-xs" style={{ color: 'var(--muted)' }}>{t('protocolHy2Note')}</p>
      )}
      {protocol === 'ssh' && (
        <p className="text-xs" style={{ color: 'var(--muted)' }}>{t('protocolSshNote')}</p>
      )}
      {protocol === 'vless' && (
        <p className="text-xs" style={{ color: 'var(--muted)' }}>{t('protocolVlessNote')}</p>
      )}
      {(protocol === 'vless-ws' || protocol === 'vless-grpc' || protocol === 'vmess') && (
        <p className="text-xs" style={{ color: 'var(--muted)' }}>{t('protocolXrayPlainNote')}</p>
      )}
      {protocol === 'trojan' && (
        <p className="text-xs" style={{ color: 'var(--muted)' }}>{t('protocolTrojanNote')}</p>
      )}
      {protocol === 'ss2022' && (
        <p className="text-xs" style={{ color: 'var(--muted)' }}>{t('protocolSs2022Note')}</p>
      )}
      {protocol === 'tuic' && (
        <p className="text-xs leading-6" style={{ color: 'var(--connecting)' }}>{t('protocolTuicNote')}</p>
      )}
      {protocol === 'shadowtls' && (
        <p className="text-xs leading-6" style={{ color: 'var(--muted)' }}>{t('protocolShadowtlsNote')}</p>
      )}
      {protocol === 'amneziawg' && (
        <p className="text-xs leading-6" style={{ color: 'var(--connecting)' }}>{t('protocolAmneziawgNote')}</p>
      )}
    </div>
  );
}

/** TLS center (1.2.0) certificate-source picker for Hysteria2/Trojan:
 *  Auto (historical behaviour), panel certificate, or self-signed + pin
 *  with a name picked from the central AnyTLS catalog. */
function TlsSourceField({
  ssl,
  tlsSource,
  setTlsSource,
  selfSignedName,
  setSelfSignedName,
  anytlsSnis,
}: {
  ssl?: SslState;
  tlsSource: TlsSource;
  setTlsSource: (value: TlsSource) => void;
  selfSignedName: string;
  setSelfSignedName: (value: string) => void;
  anytlsSnis?: string[];
}) {
  const { t } = useUi();
  const active = ssl?.status === 'active' && ssl.domain;
  const options: Array<{ id: TlsSource; label: string; hint: string }> = [
    { id: 'auto', label: t('tlsSourceAuto'), hint: t('tlsSourceAutoHint') },
    { id: 'panel', label: t('tlsSourcePanel'), hint: t('tlsSourcePanelHint') },
    { id: 'self-signed', label: t('tlsSourceSelfSigned'), hint: t('tlsSourceSelfSignedHint') },
  ];
  const current = options.find((o) => o.id === tlsSource) || options[0];
  const names = anytlsSnis && anytlsSnis.length ? anytlsSnis : [...SNI_PRESETS];
  return (
    <Field label={t('tlsSource')}>
      <div
        className="rounded-xl p-3 flex flex-col gap-2 min-w-0"
        style={{ background: 'var(--surface2)', border: '1px solid var(--border)' }}
      >
        <div className="flex flex-wrap gap-1.5" role="radiogroup" aria-label={t('tlsSource')}>
          {options.map((o) => (
            <button
              key={o.id}
              type="button"
              role="radio"
              aria-checked={tlsSource === o.id}
              className={`tab-btn ${tlsSource === o.id ? 'active' : ''}`}
              onClick={() => setTlsSource(o.id)}
            >
              {o.label}
            </button>
          ))}
        </div>
        {active && tlsSource !== 'self-signed' ? (
          <span className="mono font-bold break-all" dir="ltr" style={{ textAlign: 'start' }}>
            {ssl.domain}
          </span>
        ) : null}
        <span className="text-xs leading-6" style={{ color: 'var(--muted)' }}>
          {current.hint}
          {!active && tlsSource !== 'self-signed' ? ` ${t('panelCertNone')}` : ''}
        </span>
        {tlsSource === 'self-signed' && (
          <span className="flex flex-col gap-2 min-w-0">
            <span className="text-xs font-bold">{t('tlsSelfSignedName')}</span>
            <input
              className="input mono"
              dir="ltr"
              placeholder="cloudflare.com"
              value={selfSignedName}
              onChange={(e) => setSelfSignedName(e.target.value)}
            />
            <span className="flex flex-wrap gap-1.5">
              {names.map((d) => (
                <button
                  key={d}
                  type="button"
                  className={`tab-btn mono ${selfSignedName.trim().toLowerCase() === d ? 'active' : ''}`}
                  onClick={() => setSelfSignedName(d)}
                >
                  {d}
                </button>
              ))}
            </span>
          </span>
        )}
      </div>
    </Field>
  );
}

function Hy2OptionsField({
  obfsEnabled, setObfsEnabled, obfsPassword, setObfsPassword,
  portHopping, setPortHopping, portRangeEnd, setPortRangeEnd,
  hopInterval, setHopInterval, basePort, simple,
}: {
  obfsEnabled: boolean; setObfsEnabled: (v: boolean) => void;
  obfsPassword: string; setObfsPassword: (v: string) => void;
  portHopping: boolean; setPortHopping: (v: boolean) => void;
  portRangeEnd: string; setPortRangeEnd: (v: string) => void;
  hopInterval: string; setHopInterval: (v: string) => void;
  basePort: string;
  simple?: boolean;
}) {
  const { t } = useUi();
  const toggle = (checked: boolean, onChange: (v: boolean) => void, label: string, hint: string) => (
    <div className="rounded-xl p-3 flex flex-col gap-2" style={{ background: 'var(--surface2)', border: '1px solid var(--border)' }}>
      <label className="flex items-center gap-2 cursor-pointer w-fit">
        <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)}
          style={{ width: '1.05rem', height: '1.05rem', accentColor: 'var(--accent)' }} />
        <span className="font-bold text-sm">{label}</span>
      </label>
      <span className="text-xs leading-6" style={{ color: 'var(--muted)' }}>{hint}</span>
    </div>
  );
  return (
    <div className="flex flex-col gap-3">
      {toggle(obfsEnabled, setObfsEnabled, t('obfsSalamander'), t('obfsHint'))}
      {obfsEnabled && !simple && (
        <Field label={t('obfsPasswordField')}>
          <span className="flex gap-2">
            <input className="input mono" dir="ltr" value={obfsPassword} onChange={(e) => setObfsPassword(e.target.value)} />
            <button type="button" className="btn btn-sm" onClick={() => setObfsPassword(generateRandomPassword(24))}>
              <Dices size={15} />
              {t('generatePassword')}
            </button>
          </span>
        </Field>
      )}
      {toggle(portHopping, (v) => {
        setPortHopping(v);
        if (v && !portRangeEnd) {
          const base = Number(basePort);
          if (Number.isInteger(base) && base > 0) setPortRangeEnd(String(Math.min(base + 99, 65535)));
        }
      }, t('portHopping'), t('portHoppingHint'))}
      {portHopping && !simple && (
        <div className="grid sm:grid-cols-2 gap-4">
          <Field label={t('portRangeEndField')}>
            <input className="input mono" dir="ltr" inputMode="numeric" value={portRangeEnd} onChange={(e) => setPortRangeEnd(e.target.value)} />
          </Field>
          <Field label={t('hopIntervalField')}>
            <input className="input mono" dir="ltr" inputMode="numeric" value={hopInterval} onChange={(e) => setHopInterval(e.target.value)} />
          </Field>
        </div>
      )}
    </div>
  );
}

function TuicOptionsField({
  congestion, setCongestion, uuid, setUuid,
}: {
  congestion: TuicCongestion; setCongestion: (v: TuicCongestion) => void;
  uuid?: string; setUuid?: (v: string) => void;
}) {
  const { t } = useUi();
  return (
    <div className="rounded-xl p-3 flex flex-col gap-2 min-w-0" style={{ background: 'var(--surface2)', border: '1px solid var(--border)' }}>
      <span className="text-xs font-bold">{t('tuicCongestion')}</span>
      <div className="flex flex-wrap gap-1.5" role="radiogroup" aria-label={t('tuicCongestion')}>
        {(['bbr', 'cubic', 'new_reno'] as TuicCongestion[]).map((c) => (
          <button key={c} type="button" role="radio" aria-checked={congestion === c}
            className={`tab-btn mono ${congestion === c ? 'active' : ''}`} dir="ltr"
            onClick={() => setCongestion(c)}>
            {c}
          </button>
        ))}
      </div>
      <span className="text-xs leading-6" style={{ color: 'var(--muted)' }}>{t('tuicCongestionHint')}</span>
      {setUuid && (
        <Field label={t('tuicUuid')}>
          <span className="flex gap-2 min-w-0">
            <input className="input mono min-w-0" dir="ltr" value={uuid || ''} onChange={(e) => setUuid(e.target.value)} />
            <button type="button" className="btn btn-sm shrink-0" onClick={() => setUuid(crypto.randomUUID())}>
              <Dices size={15} />
              {t('generatePassword')}
            </button>
          </span>
        </Field>
      )}
    </div>
  );
}

function SshField({ username }: { username?: string }) {
  const { t } = useUi();
  return (
    <Field label={t('sshAccount')}>
      <input className="input mono" dir="ltr" value={username || 'tip-…'} readOnly />
    </Field>
  );
}

function ConfigFormModal({
  editing,
  configs,
  ssl,
  tlsCenter,
  onClose,
  onSaved,
}: {
  editing: AnyTlsConfig | null;
  configs: AnyTlsConfig[];
  ssl?: SslState;
  tlsCenter?: TlsCenter;
  onClose: () => void;
  onSaved: () => Promise<void>;
}) {
  const { t, toast, lang } = useUi();
  const [remark, setRemark] = useState(editing?.remark ?? '');
  const [protocol, setProtocol] = useState<ConfigProtocol | 'all'>(editing?.protocol ?? 'anytls');
  const [port, setPort] = useState(String(editing?.port ?? suggestFreePort(configs)));
  const [password, setPassword] = useState(editing?.password ?? generateRandomPassword());
  const [sni, setSni] = useState(
    editing?.protocol === 'hysteria2' ? editing.sni || '' : editing?.sni ? effectiveSni(editing.sni) : DEFAULT_SNI,
  );
  const [sniList, setSniList] = useState<string[]>(editing?.sniList?.length ? editing.sniList : [editing?.sni ? effectiveSni(editing.sni) : DEFAULT_SNI]);
  const [trafficGB, setTrafficGB] = useState(String(editing?.trafficLimitGB ?? 50));
  const [days, setDays] = useState(String(editing?.expireDays ?? 30));
  const [insecure, setInsecure] = useState(editing?.insecure ?? true);
  const [tags, setTags] = useState((editing?.tags ?? []).join(', '));
  const [notes, setNotes] = useState(editing?.notes ?? '');
  const [userGroup, setUserGroup] = useState(editing?.userGroup ?? '');
  const [expireFirstUse, setExpireFirstUse] = useState(Boolean(editing?.expireOnFirstUse));
  const [trafficResetDays, setTrafficResetDays] = useState(String(editing?.trafficResetDays ?? 0));
  const [deviceLimit, setDeviceLimit] = useState(String(editing?.deviceLimit ?? 0));
  const [ipLimit, setIpLimit] = useState(String(editing?.ipLimit ?? 0));
  const [autoRenew, setAutoRenew] = useState(Boolean(editing?.autoRenew));
  const [autoRenewDays, setAutoRenewDays] = useState(String(editing?.autoRenewDays ?? 30));
  const [autoRenewTraffic, setAutoRenewTraffic] = useState(String(editing?.autoRenewTrafficGB ?? 0));
  const [hardIpLimit, setHardIpLimit] = useState(Boolean(editing?.hardIpLimit));
  const [hardDeviceLimit, setHardDeviceLimit] = useState(Boolean(editing?.hardDeviceLimit));
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [serverError, setServerError] = useState('');
  const [busy, setBusy] = useState(false);
  const [confirmConvert, setConfirmConvert] = useState(false);
  const [obfsEnabled, setObfsEnabled] = useState(editing ? Boolean(editing.obfsPassword) : true);
  const [obfsPassword, setObfsPassword] = useState(editing?.obfsPassword ?? generateRandomPassword(24));
  const [portHopping, setPortHopping] = useState(editing ? Boolean(editing.portRangeEnd) : true);
  const [portRangeEnd, setPortRangeEnd] = useState(
    editing?.portRangeEnd
      ? String(editing.portRangeEnd)
      : String(Math.min((editing?.port ?? Number(port) ?? 20000) + 99, 65535)),
  );
  const [hopInterval, setHopInterval] = useState(String(editing?.hopIntervalSec ?? 30));
  const [tlsSource, setTlsSource] = useState<TlsSource>(editing?.tlsSource ?? 'auto');
  const [selfSignedName, setSelfSignedName] = useState(
    editing?.tlsSource === 'self-signed' && editing?.sni ? editing.sni : '',
  );
  const [tuicUuid, setTuicUuid] = useState(editing?.tuicUuid ?? crypto.randomUUID());
  const [tuicCongestion, setTuicCongestion] = useState<TuicCongestion>(editing?.tuicCongestion ?? 'bbr');
  const [awgAddress, setAwgAddress] = useState(editing?.awgAddress ?? '');
  const converting = Boolean(editing) && protocol !== (editing?.protocol ?? 'anytls');
  const [sharedJoinId, setSharedJoinId] = useState('');
  const [extraHostsText, setExtraHostsText] = useState((editing?.extraHosts ?? []).join('\n'));
  const [externalSubsText, setExternalSubsText] = useState(
    (editing?.externalSubs ?? []).map((x) => (x.name && x.name !== 'External' ? `${x.name}|${x.url}` : x.url)).join('\n'),
  );
  const [outboundId, setOutboundId] = useState(editing?.outboundId ?? '');
  const [outboundOptions, setOutboundOptions] = useState<OutboundEntry[]>([]);
  const [outboundDefaultId, setOutboundDefaultId] = useState('direct');
  const [locationRotationIds, setLocationRotationIds] = useState<string[]>([]);
  const [inboundOptions, setInboundOptions] = useState<InboundView[]>([]);
  const [inboundIds, setInboundIds] = useState<string[]>([]);
  useEffect(() => {
    let alive = true;
    void api.getOutbounds().then((view) => {
      if (!alive) return;
      const enabled = view.outbounds.filter((o) => o.enabled);
      setOutboundOptions(enabled);
      setOutboundDefaultId(view.defaultOutboundId);
      if (!editing) {
        // All added Tor/Psiphon locations selected by default (1.2.23),
        // no count limit; admin can untick any.
        setLocationRotationIds(enabled.filter((o) => o.type === 'tor' || o.type === 'psiphon').map((o) => o.id));
      }
    }).catch(() => {});
    if (!editing) {
      void api.getInbounds().then((res) => {
        if (!alive) return;
        setInboundOptions(res.inbounds);
        setInboundIds(res.inbounds.filter((i) => i.enabled).map((i) => i.id));
      }).catch(() => {});
    }
    return () => { alive = false; };
  }, []);
  const editingShared = Boolean(editing?.sharedInbound);
  const joinTarget = sharedJoinId ? configs.find((c) => c.id === sharedJoinId) : undefined;
  const joinOptions = configs.filter(
    (c, i) => configs.findIndex((x) => (x.inboundId || x.id) === (c.inboundId || c.id)) === i,
  );

  const applyTemplate = (d: number, gb: number) => {
    setDays(String(d));
    setTrafficGB(String(gb));
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const nextErrors: Record<string, string> = {};
    const portNum = Number(port);
    const trafficNum = Number(trafficGB);
    const daysNum = Number(days);
    if (!remark.trim()) nextErrors.remark = t('errRemark');
    if (protocol !== 'all' && (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535)) nextErrors.port = t('errPort');
    else if (protocol !== 'amneziawg' && !joinTarget && !editingShared && configs.some((c) => c.port === portNum && (['hysteria2', 'tuic', 'amneziawg'].includes(c.protocol ?? 'anytls')) === (['hysteria2', 'tuic', 'amneziawg'].includes(protocol)) && c.id !== editing?.id))
      nextErrors.port = t('errPortTaken');
    if (protocol !== 'all' && protocol !== 'amneziawg' && !password) nextErrors.password = t('errPassword');
    if (Number.isNaN(trafficNum) || trafficNum < 0) nextErrors.traffic = t('errTraffic');
    if (!Number.isInteger(daysNum) || daysNum < 0) nextErrors.days = t('errDays');
    if ((protocol === 'anytls' || protocol === 'vless' || protocol === 'shadowtls') && !HOSTNAME_RE.test(sni.trim())) nextErrors.sni = t('errSni');
    if (
      (protocol === 'hysteria2' || protocol === 'trojan' || protocol === 'tuic') &&
      tlsSource === 'self-signed' &&
      selfSignedName.trim() &&
      !HOSTNAME_RE.test(selfSignedName.trim())
    )
      nextErrors.sni = t('errSni');
    setErrors(nextErrors);
    if (Object.keys(nextErrors).length) return;

    const payload: ConfigPayload = {
      remark: remark.trim(),
      protocol,
      port: portNum,
      password,
      // TLS center (1.2.0): Hysteria2/Trojan carry the chosen source;
      // a self-signed name may be picked from the central catalog.
      sni:
        protocol === 'anytls' || protocol === 'vless' || protocol === 'shadowtls'
          ? sni.trim().toLowerCase()
          : (protocol === 'hysteria2' || protocol === 'trojan' || protocol === 'tuic') && tlsSource === 'self-signed'
            ? selfSignedName.trim().toLowerCase()
            : '',
      tlsSource:
        protocol === 'hysteria2' || protocol === 'trojan' || protocol === 'tuic' ? tlsSource : undefined,
      tuicUuid: protocol === 'tuic' ? tuicUuid.trim() : undefined,
      tuicCongestion: protocol === 'tuic' ? tuicCongestion : undefined,
      awgAddress: protocol === 'amneziawg' && awgAddress.trim() ? awgAddress.trim() : undefined,
      sniList:
        protocol === 'anytls' || (protocol === 'vless' && !editing)
          ? [sni.trim().toLowerCase(), ...sniList.filter((d) => d !== sni.trim().toLowerCase())].slice(0, 4)
          : [],
      trafficLimitGB: trafficNum,
      expireDays: daysNum,
      insecure,
      notes: notes.trim(),
      tags: parseTags(tags),
      userGroup: userGroup.trim(),
      expireOnFirstUse: expireFirstUse,
      trafficResetDays: Math.max(0, Math.floor(Number(trafficResetDays) || 0)),
      deviceLimit: Math.max(0, Math.min(100, Math.floor(Number(deviceLimit) || 0))),
      ipLimit: Math.max(0, Math.floor(Number(ipLimit) || 0)),
      autoRenew,
      autoRenewDays: Math.max(0, Math.floor(Number(autoRenewDays) || 0)),
      autoRenewTrafficGB: Math.max(0, Number(autoRenewTraffic) || 0),
      hardIpLimit,
      hardDeviceLimit,
      confirmProtocolChange: converting ? confirmConvert : undefined,
      obfsEnabled: protocol === 'hysteria2' ? obfsEnabled : undefined,
      obfsPassword: protocol === 'hysteria2' && obfsEnabled ? obfsPassword : undefined,
      portHopping: protocol === 'hysteria2' ? portHopping : undefined,
      portRangeEnd:
        protocol === 'hysteria2' && portHopping
          ? Number(portRangeEnd) || Math.min(portNum + 99, 65535)
          : undefined,
      hopIntervalSec: protocol === 'hysteria2' ? Number(hopInterval) || 30 : undefined,
      extraHosts: extraHostsText.split('\n').map((x) => x.trim()).filter(Boolean),
      externalSubs: externalSubsText
        .split('\n')
        .map((x) => x.trim())
        .filter(Boolean)
        .map((line) => {
          const sep = line.indexOf('|');
          return sep > 0 && !line.slice(0, sep).includes('://')
            ? { name: line.slice(0, sep).trim(), url: line.slice(sep + 1).trim(), enabled: true }
            : { name: 'External', url: line, enabled: true };
        }),
      sharedInboundId: !editing && joinTarget ? joinTarget.id : undefined,
      outboundId: joinTarget ? joinTarget.outboundId || '' : outboundId,
      locationRotationOutboundIds: !editing && !joinTarget && locationRotationIds.length ? locationRotationIds : undefined,
      inboundIds: !editing && protocol === 'all' && inboundOptions.length ? inboundIds : undefined,
    };
    setBusy(true);
    setServerError('');
    try {
      if (editing) {
        await api.updateConfig(editing.id, payload);
        toast(t('updated'));
      } else {
        await api.createConfig(payload);
        toast(t('created'));
      }
      await onSaved();
      onClose();
    } catch (err) {
      setServerError(errorMessage(err, t));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal title={editing ? t('editTitle') : t('createTitle')} onClose={onClose} wide>
      <form onSubmit={submit} className="flex flex-col gap-4">
        <div className="flex flex-wrap gap-2">
          <button type="button" className="tab-btn" onClick={() => applyTemplate(30, 50)}>
            {t('template30')}
          </button>
          <button type="button" className="tab-btn" onClick={() => applyTemplate(90, 150)}>
            {t('template90')}
          </button>
          <button type="button" className="tab-btn" onClick={() => applyTemplate(0, 0)}>
            {t('templateUnlimited')}
          </button>
        </div>

        <ProtocolField
          allowAll={!editing}
          protocol={protocol}
          setProtocol={(p) => {
            setProtocol(p);
            // AnyTLS camouflage SNI is never a Hysteria2 server_name: clear
            // it on switch (also when editing) so the domain cert is used.
            if ((p === 'hysteria2' || p === 'tuic') && !['hysteria2', 'tuic'].includes(editing?.protocol ?? 'anytls')) setSni('');
            if (p === 'tuic' && !/^[0-9a-fA-F-]{36}$/.test(tuicUuid)) setTuicUuid(crypto.randomUUID());
            if (p === 'anytls' && !sni) setSni(DEFAULT_SNI);
            if (p === 'vless') {
              if (!sni || sni === DEFAULT_SNI) setSni(DEFAULT_REALITY_SNI);
              setSniList([DEFAULT_REALITY_SNI]);
            }
            if (p === 'vless' || p === 'vless-ws' || p === 'vless-grpc' || p === 'vmess') {
              if (!/^[0-9a-fA-F-]{36}$/.test(password)) setPassword(crypto.randomUUID());
            }
            if (p === 'ss2022') {
              const bytes = new Uint8Array(16);
              crypto.getRandomValues(bytes);
              setPassword(btoa(String.fromCharCode(...bytes)));
            }
          }}
        />
        {protocol === 'all' && (
          <p className="text-sm leading-7 rounded-xl p-3" style={{ background: 'var(--surface2)', border: '1px solid var(--border)', color: 'var(--text)' }}>
            {t('allProtocolsNote')}
          </p>
        )}
        {!editing && protocol === 'all' && inboundOptions.length > 0 && (
          <InboundMultiSelect inbounds={inboundOptions} selected={inboundIds} onChange={setInboundIds} />
        )}
        {!editing && joinOptions.length > 0 && (
          <Field label={t('sharedJoin')}>
            <select
              className="input"
              value={sharedJoinId}
              onChange={(e) => {
                setSharedJoinId(e.target.value);
                const target = configs.find((c) => c.id === e.target.value);
                if (target) {
                  setProtocol(target.protocol ?? 'anytls');
                  setPort(String(target.port));
                  if (['vless', 'vless-ws', 'vless-grpc', 'vmess'].includes(target.protocol ?? '') && !/^[0-9a-fA-F-]{36}$/.test(password)) setPassword(crypto.randomUUID());
                  if (target.protocol === 'ss2022') setPassword(btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(16)))));
                }
              }}
            >
              <option value="">{t('sharedJoinNone')}</option>
              {joinOptions.map((c) => (
                <option key={c.id} value={c.id}>
                  {(c.protocol ?? 'anytls')} · {c.remark} · :{c.port}
                  {c.sharedInbound ? ` · ${t('sharedInboundUsers', { count: c.sharedInbound.memberCount })}` : ''}
                </option>
              ))}
            </select>
            {joinTarget && (
              <span className="block text-xs leading-6 mt-1" style={{ color: 'var(--muted)' }}>
                {t('sharedJoinNote')} {(joinTarget.protocol ?? 'anytls') === 'amneziawg' ? t('awgCountingNote') : t('sharedCountingNote')}
                {(joinTarget.protocol ?? 'anytls') === 'anytls' ? ` ${t('sharedAnytlsNote')}` : ''} {t('refreshSubAfterJoin')}
              </span>
            )}
          </Field>
        )}
        {editingShared && (
          <p className="text-sm leading-7 rounded-xl p-3" style={{ background: 'var(--surface2)', border: '1px solid var(--border)', color: 'var(--text)' }}>
            <Users size={15} className="inline ms-1" />
            {t('sharedInbound')} · {t('sharedInboundUsers', { count: editing?.sharedInbound?.memberCount ?? 0 })} — {t('sharedPrimaryNote')} {editing?.sharedInbound?.counting === 'per-peer' ? t('awgCountingNote') : t('sharedCountingNote')}
          </p>
        )}
        {converting && (
          <div
            className="rounded-xl p-3 text-sm leading-7"
            style={{ background: 'var(--surface2)', border: '1px solid var(--connecting)', color: 'var(--text)' }}
            role="alert"
          >
            <p className="font-semibold">{t('protocolConvertWarning')}</p>
            <label className="flex items-center gap-1.5 mt-1 cursor-pointer w-fit">
              <input
                type="checkbox"
                checked={confirmConvert}
                onChange={(e) => setConfirmConvert(e.target.checked)}
                style={{ width: '1.05rem', height: '1.05rem', accentColor: 'var(--accent)' }}
              />
              <span className="font-bold">{t('protocolConvertConfirm')}</span>
            </label>
          </div>
        )}
        {!editing && remark.trim() && configs.some((c) => c.remark.trim().toLowerCase() === remark.trim().toLowerCase()) && (
          <p className="text-sm font-semibold" style={{ color: 'var(--accent)' }}>
            {t('groupSubNote')}
          </p>
        )}
        <div className="grid sm:grid-cols-2 gap-4">
          <Field label={t('fieldRemark')} error={errors.remark}>
            <input className="input" value={remark} onChange={(e) => setRemark(e.target.value)} />
          </Field>
          <Field label={t('fieldPort')} error={errors.port}>
            <span className="flex gap-2">
              <input className="input mono" dir="ltr" inputMode="numeric" value={port} disabled={Boolean(joinTarget) || editingShared || protocol === 'amneziawg'} onChange={(e) => setPort(e.target.value)} />
              <button type="button" className="btn btn-sm" onClick={() => setPort(String(suggestFreePort(configs)))}>
                <Dices size={15} />
                {t('suggestPort')}
              </button>
            </span>
          </Field>
          {protocol === 'amneziawg' ? (
            <Field label={t('awgAddressField')}>
              <input
                className="input mono"
                dir="ltr"
                value={awgAddress}
                onChange={(e) => setAwgAddress(e.target.value)}
                placeholder={'10.67.0.2/32'}
              />
              <span className="block text-xs leading-6 mt-1" style={{ color: 'var(--muted)' }}>{t('awgAddressHint')}</span>
              {editing?.awgPublicKey && (
                <span className="block text-xs mono break-all mt-1" dir="ltr" style={{ color: 'var(--muted)', textAlign: 'start' }}>
                  {t('wgPublicKey')}: {editing?.awgPublicKey}
                </span>
              )}
            </Field>
          ) : (
          <Field label={t('fieldPassword')} error={errors.password}>
            <span className="flex gap-2">
              <input className="input mono" dir="ltr" value={password} onChange={(e) => setPassword(e.target.value)} />
              <button type="button" className="btn btn-sm" onClick={() => setPassword(
                  ['vless', 'vless-ws', 'vless-grpc', 'vmess'].includes(protocol)
                    ? crypto.randomUUID()
                    : protocol === 'ss2022'
                      ? btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(16))))
                      : generateRandomPassword(),
                )}>
                <Dices size={15} />
                {t('generatePassword')}
              </button>
            </span>
          </Field>
          )}
          {protocol === 'hysteria2' || protocol === 'trojan' || protocol === 'tuic' ? (
            <TlsSourceField
              ssl={ssl}
              tlsSource={tlsSource}
              setTlsSource={setTlsSource}
              selfSignedName={selfSignedName}
              setSelfSignedName={setSelfSignedName}
              anytlsSnis={tlsCenter?.anytlsSnis}
            />
          ) : protocol === 'ssh' ? (
            <SshField username={editing?.sshUsername} />
          ) : protocol === 'anytls' || protocol === 'vless' || protocol === 'shadowtls' ? (
            <SniField
              sni={sni}
              setSni={setSni}
              sniList={sniList}
              setSniList={setSniList}
              error={errors.sni}
              presets={
                protocol === 'vless' || protocol === 'shadowtls'
                  ? tlsCenter?.realityDests?.length
                    ? tlsCenter.realityDests
                    : REALITY_SNI_PRESETS
                  : tlsCenter?.anytlsSnis?.length
                    ? tlsCenter.anytlsSnis
                    : undefined
              }
              reality={protocol === 'vless' || protocol === 'shadowtls'}
            />
          ) : null}
          <Field label={t('fieldTraffic')} error={errors.traffic}>
            <input className="input mono" dir="ltr" inputMode="decimal" value={trafficGB} onChange={(e) => setTrafficGB(e.target.value)} />
          </Field>
          <Field label={t('fieldDays')} error={errors.days}>
            <input className="input mono" dir="ltr" inputMode="numeric" value={days} onChange={(e) => setDays(e.target.value)} />
          </Field>
          <Field label={t('fieldTags')}>
            <input className="input" value={tags} onChange={(e) => setTags(e.target.value)} />
          </Field>
          <Field label={t('fieldNotes')}>
            <input className="input" value={notes} onChange={(e) => setNotes(e.target.value)} />
          </Field>
          <Field label={t('fieldUserGroup')}>
            <input className="input" value={userGroup} onChange={(e) => setUserGroup(e.target.value)} />
          </Field>
          <Field label={t('fieldTrafficReset')}>
            <input className="input mono" dir="ltr" inputMode="numeric" value={trafficResetDays} onChange={(e) => setTrafficResetDays(e.target.value)} />
          </Field>
          <Field label={t('fieldDeviceLimit')}>
            <input className="input mono" dir="ltr" inputMode="numeric" value={deviceLimit} onChange={(e) => setDeviceLimit(e.target.value)} />
            <span className="block text-xs leading-6 mt-1" style={{ color: 'var(--muted)' }}>{t('deviceLimitHint')}</span>
            {editing && (
              <span className={editing.overDeviceLimit ? 'badge badge-red' : 'badge'} title={t('deviceSeenIps')}>
                <Smartphone size={12} className="inline ms-1" />
                {t('deviceUsage')}: {formatNumber(editing.recentIpCount ?? 0, lang)}
                {editing.deviceLimit ? ` / ${formatNumber(editing.deviceLimit, lang)}` : ''}
                {editing.recentIpsMasked?.length ? ` · ${editing.recentIpsMasked.join(', ')}` : ''}
              </span>
            )}
          </Field>
          <label className="flex items-center gap-2 cursor-pointer">
            <input type="checkbox" checked={expireFirstUse} onChange={(e) => setExpireFirstUse(e.target.checked)} style={{ width: '1.05rem', height: '1.05rem', accentColor: 'var(--accent)' }} />
            <span className="text-sm font-semibold">{t('fieldExpireFirstUse')}</span>
          </label>
          <Field label={t('fieldIpLimit')}>
            <input className="input mono" dir="ltr" inputMode="numeric" value={ipLimit} onChange={(e) => setIpLimit(e.target.value)} />
          </Field>
        </div>
        <div className="inner-card flex flex-col gap-2">
          <Switch checked={autoRenew} onChange={setAutoRenew} label={t('autoRenew')} />
          {autoRenew && (
            <div className="form-grid">
              <Field label={t('autoRenewDays')}>
                <input className="input mono" dir="ltr" inputMode="numeric" value={autoRenewDays} onChange={(e) => setAutoRenewDays(e.target.value)} />
              </Field>
              <Field label={t('autoRenewTraffic')}>
                <input className="input mono" dir="ltr" inputMode="decimal" value={autoRenewTraffic} onChange={(e) => setAutoRenewTraffic(e.target.value)} />
              </Field>
            </div>
          )}
          <Switch checked={hardIpLimit} onChange={setHardIpLimit} label={t('hardIpLimit')} />
          <Switch checked={hardDeviceLimit} onChange={setHardDeviceLimit} label={t('hardDeviceLimit')} />
        </div>

        {protocol === 'hysteria2' && (
          <Hy2OptionsField
            obfsEnabled={obfsEnabled} setObfsEnabled={setObfsEnabled}
            obfsPassword={obfsPassword} setObfsPassword={setObfsPassword}
            portHopping={portHopping} setPortHopping={setPortHopping}
            portRangeEnd={portRangeEnd} setPortRangeEnd={setPortRangeEnd}
            hopInterval={hopInterval} setHopInterval={setHopInterval}
            basePort={port}
          />
        )}
        {protocol === 'tuic' && (
          <TuicOptionsField congestion={tuicCongestion} setCongestion={setTuicCongestion} uuid={tuicUuid} setUuid={setTuicUuid} />
        )}
        <div className="grid sm:grid-cols-2 gap-4">
          <Field label={t('extraHosts')}>
            <textarea className="input mono" dir="ltr" rows={3} value={extraHostsText} onChange={(e) => setExtraHostsText(e.target.value)} placeholder="cdn.example.com" />
            <span className="block text-xs leading-6 mt-1" style={{ color: 'var(--muted)' }}>{t('extraHostsNote')}</span>
          </Field>
          <Field label={t('externalSubs')}>
            <textarea className="input mono" dir="ltr" rows={3} value={externalSubsText} onChange={(e) => setExternalSubsText(e.target.value)} placeholder="https://example.com/sub" />
            <span className="block text-xs leading-6 mt-1" style={{ color: 'var(--muted)' }}>{t('externalSubsNote')}</span>
          </Field>
        </div>
        <Field label={t('cfgOutbound')}>
          <select
            className="input"
            value={joinTarget ? joinTarget.outboundId || '' : outboundId}
            disabled={Boolean(joinTarget)}
            onChange={(e) => setOutboundId(e.target.value)}
          >
            <option value="">
              {t('cfgOutboundDefault')}
              {(() => {
                const def = outboundOptions.find((o) => o.id === outboundDefaultId);
                return def ? ` — ${def.type === 'direct' ? t('obDirectName') : def.name}${def.country ? ` · ${countryLabel(def.country, lang)}` : ''}` : '';
              })()}
            </option>
            {outboundOptions.map((o) => (
              <option key={o.id} value={o.id}>
                {o.type === 'direct' ? t('obDirectName') : o.name}
                {o.country ? ` · ${countryLabel(o.country, lang)}` : ''}
                {o.type === 'tor' ? ' · Tor' : o.type === 'psiphon' ? ' · Psiphon' : ''}
              </option>
            ))}
          </select>
          <span className="block text-xs leading-6 mt-1" style={{ color: 'var(--muted)' }}>{t('cfgOutboundHint')}</span>
        </Field>
        {!editing && outboundOptions.some((o) => o.type === 'tor' || o.type === 'psiphon') && (
          <Field label={t('locationRotation')}>
            <div className="flex flex-wrap gap-1.5">
              {outboundOptions.filter((o) => o.type === 'tor' || o.type === 'psiphon').map((o) => {
                const checked = locationRotationIds.includes(o.id);
                return (
                  <label key={o.id} className={`badge cursor-pointer ${checked ? 'badge-blue' : ''}`} style={{ padding: '0.45rem 0.7rem' }}>
                    <input
                      type="checkbox"
                      checked={checked}
                      disabled={Boolean(joinTarget)}
                      onChange={(e) => setLocationRotationIds((prev) => e.target.checked ? [...prev, o.id] : prev.filter((x) => x !== o.id))}
                      style={{ width: '1rem', height: '1rem', accentColor: 'var(--accent)', marginInlineEnd: '0.35rem' }}
                    />
                    {o.name}{o.country ? ` · ${countryLabel(o.country, lang)}` : ''} · {o.type === 'tor' ? 'Tor' : 'Psiphon'}
                  </label>
                );
              })}
            </div>
            <span className="block text-xs leading-6 mt-1" style={{ color: 'var(--muted)' }}>{t('locationRotationHint')}</span>
          </Field>
        )}
        {protocol !== 'amneziawg' && <InsecureField insecure={insecure} setInsecure={setInsecure} />}

        {serverError && (
          <p className="text-sm font-semibold" style={{ color: 'var(--error)' }} role="alert">
            {serverError}
          </p>
        )}
        <div className="flex gap-2">
          <button type="button" className="btn flex-1" onClick={onClose} disabled={busy}>
            {t('cancel')}
          </button>
          <button type="submit" className="btn btn-primary flex-1" disabled={busy || (converting && !confirmConvert)}>
            {busy && <Loader2 size={16} className="spin" />}
            {editing ? t('save') : t('create')}
          </button>
        </div>
      </form>
    </Modal>
  );
}

function BulkCreateModal({
  ssl,
  tlsCenter,
  onClose,
  onSaved,
}: {
  ssl?: SslState;
  tlsCenter?: TlsCenter;
  onClose: () => void;
  onSaved: () => Promise<void>;
}) {
  const { t, toast, lang } = useUi();
  const [count, setCount] = useState('10');
  const [protocol, setProtocol] = useState<ConfigProtocol>('anytls');
  const [prefix, setPrefix] = useState('user');
  const [startPort, setStartPort] = useState('');
  const [trafficGB, setTrafficGB] = useState('50');
  const [days, setDays] = useState('30');
  const [sni, setSni] = useState(DEFAULT_SNI);
  const [sniList, setSniList] = useState<string[]>([DEFAULT_SNI]);
  const [insecure, setInsecure] = useState(true);
  const [obfsEnabled, setObfsEnabled] = useState(true);
  const [portHopping, setPortHopping] = useState(true);
  const [tags, setTags] = useState('');
  const [notes, setNotes] = useState('');
  const [tlsSource, setTlsSource] = useState<TlsSource>('auto');
  const [selfSignedName, setSelfSignedName] = useState('');
  const [tuicCongestion, setTuicCongestion] = useState<TuicCongestion>('bbr');
  const [sharedInboundBulk, setSharedInboundBulk] = useState(false);
  const [bulkDeviceLimit, setBulkDeviceLimit] = useState('0');
  const [error, setError] = useState('');
  const [result, setResult] = useState<string>('');
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError('');
    setResult('');
    const countNum = Number(count);
    if (!Number.isInteger(countNum) || countNum < 1 || countNum > 500) return setError(t('errBulkCount'));
    if (!prefix.trim()) return setError(t('errBulkPrefix'));
    if ((protocol === 'anytls' || protocol === 'vless' || protocol === 'shadowtls') && !HOSTNAME_RE.test(sni.trim())) return setError(t('errSni'));
    const startPortNum = startPort.trim() ? Number(startPort) : undefined;
    if (startPortNum !== undefined && (!Number.isInteger(startPortNum) || startPortNum < 1 || startPortNum > 65535))
      return setError(t('errPort'));
    setBusy(true);
    try {
      const res = await api.bulkCreate({
        count: countNum,
        protocol,
        remarkPrefix: prefix.trim(),
        ...(startPortNum !== undefined ? { startPort: startPortNum } : {}),
        trafficLimitGB: Math.max(0, Number(trafficGB) || 0),
        expireDays: Math.max(0, Math.floor(Number(days) || 0)),
        sni:
          protocol === 'anytls' || protocol === 'vless' || protocol === 'shadowtls'
            ? sni.trim().toLowerCase()
            : (protocol === 'hysteria2' || protocol === 'trojan' || protocol === 'tuic') && tlsSource === 'self-signed'
              ? selfSignedName.trim().toLowerCase()
              : '',
        tlsSource:
          protocol === 'hysteria2' || protocol === 'trojan' || protocol === 'tuic' ? tlsSource : undefined,
        tuicCongestion: protocol === 'tuic' ? tuicCongestion : undefined,
        sniList:
          protocol === 'anytls'
            ? [sni.trim().toLowerCase(), ...sniList.filter((d) => d !== sni.trim().toLowerCase())].slice(0, 4)
            : [],
        insecure,
        obfsEnabled: protocol === 'hysteria2' ? obfsEnabled : undefined,
        portHopping: protocol === 'hysteria2' ? portHopping : undefined,
        hopIntervalSec: protocol === 'hysteria2' ? 30 : undefined,
        tags: parseTags(tags),
        notes: notes.trim(),
        sharedInbound: sharedInboundBulk,
        deviceLimit: Math.max(0, Math.min(100, Math.floor(Number(bulkDeviceLimit) || 0))),
      });
      const created = Array.isArray(res.created) ? res.created.length : res.created;
      const skipped = Array.isArray(res.skipped) ? res.skipped.length : res.skipped;
      const message = t('bulkResult', {
        created: formatNumber(created, lang),
        skipped: formatNumber(skipped, lang),
      });
      setResult(message);
      toast(message);
      await onSaved();
    } catch (err) {
      setError(errorMessage(err, t));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal title={t('bulkTitle')} onClose={onClose} wide>
      <form onSubmit={submit} className="flex flex-col gap-4">
        <div className="flex flex-wrap gap-2">
          <button type="button" className="tab-btn" onClick={() => { setDays('30'); setTrafficGB('50'); }}>
            {t('template30')}
          </button>
          <button type="button" className="tab-btn" onClick={() => { setDays('90'); setTrafficGB('150'); }}>
            {t('template90')}
          </button>
          <button type="button" className="tab-btn" onClick={() => { setDays('0'); setTrafficGB('0'); }}>
            {t('templateUnlimited')}
          </button>
        </div>
        <ProtocolField protocol={protocol} setProtocol={(p) => { if (p === 'all') return; setProtocol(p); if (p === 'vless' && sni === DEFAULT_SNI) setSni(DEFAULT_REALITY_SNI); if (p === 'anytls' && sni === DEFAULT_REALITY_SNI) setSni(DEFAULT_SNI); }} />
        <label className="flex items-start gap-2 cursor-pointer">
          <input type="checkbox" checked={sharedInboundBulk} onChange={(e) => setSharedInboundBulk(e.target.checked)} style={{ width: '1.05rem', height: '1.05rem', accentColor: 'var(--accent)', marginTop: '0.25rem' }} />
          <span className="text-sm font-semibold leading-7">
            {t('sharedBulk')}
            <span className="block text-xs font-normal" style={{ color: 'var(--muted)' }}>
              {protocol === 'amneziawg' ? t('protocolAmneziawgNote') : t('sharedBulkNote')}{protocol === 'anytls' ? ` ${t('sharedAnytlsNote')}` : ''}
            </span>
          </span>
        </label>
        <div className="grid sm:grid-cols-2 gap-4">
          <Field label={t('bulkCount')}>
            <input className="input mono" dir="ltr" inputMode="numeric" value={count} onChange={(e) => setCount(e.target.value)} />
          </Field>
          <Field label={t('bulkPrefix')}>
            <input className="input" value={prefix} onChange={(e) => setPrefix(e.target.value)} />
          </Field>
          <Field label={`${t('bulkStartPort')} (${t('optional')})`}>
            <input className="input mono" dir="ltr" inputMode="numeric" value={startPort} disabled={protocol === 'amneziawg'} onChange={(e) => setStartPort(e.target.value)} />
          </Field>
          {protocol === 'hysteria2' || protocol === 'trojan' || protocol === 'tuic' ? (
            <TlsSourceField
              ssl={ssl}
              tlsSource={tlsSource}
              setTlsSource={setTlsSource}
              selfSignedName={selfSignedName}
              setSelfSignedName={setSelfSignedName}
              anytlsSnis={tlsCenter?.anytlsSnis}
            />
          ) : protocol === 'ssh' ? (
            <SshField />
          ) : protocol === 'anytls' || protocol === 'vless' || protocol === 'shadowtls' ? (
            <SniField
              sni={sni}
              setSni={setSni}
              sniList={protocol === 'vless' || protocol === 'shadowtls' ? undefined : sniList}
              setSniList={protocol === 'vless' || protocol === 'shadowtls' ? undefined : setSniList}
              presets={
                protocol === 'vless' || protocol === 'shadowtls'
                  ? tlsCenter?.realityDests?.length
                    ? tlsCenter.realityDests
                    : REALITY_SNI_PRESETS
                  : tlsCenter?.anytlsSnis?.length
                    ? tlsCenter.anytlsSnis
                    : undefined
              }
              reality={protocol === 'vless' || protocol === 'shadowtls'}
            />
          ) : null}
          <Field label={t('fieldTraffic')}>
            <input className="input mono" dir="ltr" inputMode="decimal" value={trafficGB} onChange={(e) => setTrafficGB(e.target.value)} />
          </Field>
          <Field label={t('fieldDays')}>
            <input className="input mono" dir="ltr" inputMode="numeric" value={days} onChange={(e) => setDays(e.target.value)} />
          </Field>
          <Field label={t('fieldDeviceLimit')}>
            <input className="input mono" dir="ltr" inputMode="numeric" value={bulkDeviceLimit} onChange={(e) => setBulkDeviceLimit(e.target.value)} />
          </Field>
          <Field label={t('fieldTags')}>
            <input className="input" value={tags} onChange={(e) => setTags(e.target.value)} />
          </Field>
          <Field label={t('fieldNotes')}>
            <input className="input" value={notes} onChange={(e) => setNotes(e.target.value)} />
          </Field>
        </div>
        {protocol === 'hysteria2' && (
          <Hy2OptionsField
            obfsEnabled={obfsEnabled} setObfsEnabled={setObfsEnabled}
            obfsPassword="" setObfsPassword={() => {}}
            portHopping={portHopping} setPortHopping={setPortHopping}
            portRangeEnd="" setPortRangeEnd={() => {}}
            hopInterval="30" setHopInterval={() => {}}
            basePort={startPort || '8443'}
            simple
          />
        )}
        {protocol === 'tuic' && (
          <TuicOptionsField congestion={tuicCongestion} setCongestion={setTuicCongestion} />
        )}
        {protocol !== 'amneziawg' && <InsecureField insecure={insecure} setInsecure={setInsecure} />}
        {error && (
          <p className="text-sm font-semibold" style={{ color: 'var(--error)' }} role="alert">
            {error}
          </p>
        )}
        {result && (
          <p className="text-sm font-semibold flex items-center gap-2" style={{ color: 'var(--connected)' }}>
            <Check size={16} />
            {result}
          </p>
        )}
        <div className="flex gap-2">
          <button type="button" className="btn flex-1" onClick={onClose} disabled={busy}>
            {t('close')}
          </button>
          <button type="submit" className="btn btn-primary flex-1" disabled={busy}>
            {busy && <Loader2 size={16} className="spin" />}
            {t('create')}
          </button>
        </div>
      </form>
    </Modal>
  );
}

function RenewModal({
  title,
  onClose,
  onSubmit,
}: {
  title: string;
  onClose: () => void;
  onSubmit: (options: RenewOptions) => Promise<void>;
}) {
  const { t } = useUi();
  const [addDays, setAddDays] = useState('30');
  const [addTraffic, setAddTraffic] = useState('0');
  const [resetTraffic, setResetTraffic] = useState(false);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      await onSubmit({
        addDays: Math.max(0, Math.floor(Number(addDays) || 0)),
        addTrafficGB: Math.max(0, Number(addTraffic) || 0),
        resetTraffic,
      });
      onClose();
    } catch (err) {
      setError(errorMessage(err, t));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal title={title} onClose={onClose}>
      <form onSubmit={submit} className="flex flex-col gap-4">
        <div className="form-grid-2">
          <Field label={t('addDays')}>
            <input className="input mono" dir="ltr" inputMode="numeric" value={addDays} onChange={(e) => setAddDays(e.target.value)} />
          </Field>
          <Field label={t('addTraffic')}>
            <input className="input mono" dir="ltr" inputMode="decimal" value={addTraffic} onChange={(e) => setAddTraffic(e.target.value)} />
          </Field>
        </div>
        <Switch checked={resetTraffic} onChange={setResetTraffic} label={t('resetTraffic')} />
        {error && (
          <p className="text-sm font-semibold" style={{ color: 'var(--error)' }} role="alert">
            {error}
          </p>
        )}
        <div className="flex gap-2">
          <button type="button" className="btn flex-1" onClick={onClose} disabled={busy}>
            {t('cancel')}
          </button>
          <button type="submit" className="btn btn-primary flex-1" disabled={busy}>
            {busy && <Loader2 size={16} className="spin" />}
            {t('renew')}
          </button>
        </div>
      </form>
    </Modal>
  );
}

/* ------------------------------------------------------------------ */
/* QR / share / process logs                                           */
/* ------------------------------------------------------------------ */

function subOriginOf(sslDomain?: string): string {
  return sslDomain ? `https://${sslDomain}` : window.location.origin;
}

function subUrlOf(config: AnyTlsConfig, sslDomain?: string): string {
  const path = config.subUrlPath || `/sub/${config.subToken}`;
  return `${subOriginOf(sslDomain)}${path.startsWith('/') ? path : `/${path}`}`;
}

function QrShareModal({
  config,
  host,
  sslDomain,
  sslStatus,
  onClose,
  onRotated,
  askConfirm,
}: {
  config: AnyTlsConfig;
  host: string;
  sslDomain?: string;
  sslStatus?: string;
  onClose: () => void;
  onRotated: () => Promise<void>;
  askConfirm: (state: ConfirmState) => void;
}) {
  const { t, toast, copyText } = useUi();
  const [tab, setTab] = useState<'anytls' | 'raw' | 'base64' | 'singbox-router' | 'clash-router' | 'singbox' | 'clash'>('anytls');
  const [qrDataUrl, setQrDataUrl] = useState('');
  const isAmneziaWg = config.protocol === 'amneziawg';
  const isKernel = isAmneziaWg;
  const [wgConf, setWgConf] = useState('');
  const [wgLink, setWgLink] = useState('');
  const [serverFormats, setServerFormats] = useState<Record<string, string>>({});
  useEffect(() => {
    if (!isKernel) return;
    let alive = true;
    // Peer private key never rides the admin config view; the intended
    // subscription surface is where the client config lives.
    api.getSub(config.subToken).then((info) => {
      if (!alive) return;
      const kernel = info.amneziawg;
      setWgConf(kernel?.conf || '');
      // AmneziaWG has no share-link form: its direct text is the .conf.
      setWgLink(kernel?.conf || '');
    }).catch(() => undefined);
    return () => { alive = false; };
  }, [isKernel, isAmneziaWg, config.subToken]);
  useEffect(() => {
    let alive = true;
    // 1.2.40: subscription formats come from the server so the whole
    // profile (every protocol) is what raw/base64/router copies carry.
    for (const format of ['raw', 'base64', 'singbox-router', 'clash-router', 'singbox', 'clash'] as const) {
      api.getSubFormat(config.subToken, format)
        .then((text) => { if (alive) setServerFormats((f) => ({ ...f, [format]: text })); })
        .catch(() => undefined);
    }
    return () => { alive = false; };
  }, [config.subToken]);
  const link = isKernel ? wgLink : generateAnyTlsLink(config, host);
  const qrPayload = isKernel ? wgConf : link;
  const contents: Record<typeof tab, string> = {
    anytls: isKernel ? wgConf : link,
    raw: serverFormats.raw || '',
    base64: serverFormats.base64 || '',
    'singbox-router': serverFormats['singbox-router'] || '',
    'clash-router': serverFormats['clash-router'] || '',
    singbox: serverFormats.singbox || (isKernel ? '' : generateSingBoxJson(config, host)),
    clash: serverFormats.clash || (isKernel ? '' : generateClashYaml(config, host)),
  };

  useEffect(() => {
    if (!qrPayload) { setQrDataUrl(''); return; }
    let alive = true;
    QRCode.toDataURL(qrPayload, { width: 512, margin: 2 })
      .then((url) => {
        if (alive) setQrDataUrl(url);
      })
      .catch(() => setQrDataUrl(''));
    return () => {
      alive = false;
    };
  }, [qrPayload]);

  const rotate = () => {
    askConfirm({
      title: t('rotateConfirmTitle'),
      message: t('rotateConfirmText', { remark: config.remark }),
      confirmLabel: t('rotateSub'),
      danger: true,
      onConfirm: async () => {
        try {
          await api.rotateSub(config.id);
          toast(t('rotated'));
          await onRotated();
          onClose();
        } catch (err) {
          toast(errorMessage(err, t), 'error');
        }
      },
    });
  };

  return (
    <Modal title={`${t('qrTitle')} — ${config.remark}`} onClose={onClose}>
      <div className="flex flex-col items-center gap-4">
        {qrDataUrl ? (
          <img
            src={qrDataUrl}
            alt={`QR ${config.remark}`}
            width={220}
            height={220}
            className="rounded-2xl"
            style={{ background: '#fff', padding: 8 }}
          />
        ) : (
          <div className="flex items-center justify-center" style={{ width: 220, height: 220 }}>
            <Loader2 size={28} className="spin" />
          </div>
        )}
        {qrDataUrl && (
          <a className="btn btn-sm" href={qrDataUrl} download={`${config.remark}-${config.protocol ?? 'anytls'}-qr.png`}>
            <Download size={15} />
            {t('downloadPng')}
          </a>
        )}

        <div className="flex gap-2 flex-wrap justify-center" role="tablist">
          {(
            [
              ['anytls', config.protocol === 'hysteria2' ? 'Hysteria2' : config.protocol === 'ssh' ? 'SSH' : config.protocol === 'vless' ? 'VLESS Reality' : config.protocol === 'vless-ws' ? 'VLESS WebSocket' : config.protocol === 'vless-grpc' ? 'VLESS gRPC' : config.protocol === 'vmess' ? 'VMess' : config.protocol === 'tuic' ? 'TUIC' : config.protocol === 'shadowtls' ? 'ShadowTLS' : config.protocol === 'trojan' ? 'Trojan' : config.protocol === 'ss2022' ? 'Shadowsocks 2022' : config.protocol === 'amneziawg' ? 'AmneziaWG .conf' : 'AnyTLS'],
              ['raw', 'Raw'],
              ['base64', 'Base64'],
              ['singbox-router', 'Router sing-box'],
              ['clash-router', 'Router Clash'],
              ['singbox', `sing-box ★`],
              ['clash', 'Clash'],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              role="tab"
              aria-selected={tab === key}
              className={`tab-btn ${tab === key ? 'active' : ''}`}
              onClick={() => setTab(key)}
            >
              {label}
            </button>
          ))}
        </div>

        <div className="w-full">
          <pre
            className="mono text-xs p-3 rounded-xl overflow-x-auto whitespace-pre-wrap break-all"
            dir="ltr"
            style={{ background: 'var(--surface2)', border: '1px solid var(--border)', maxHeight: 180, overflowY: 'auto' }}
          >
            {contents[tab]}
          </pre>
          <button type="button" className="btn btn-primary w-full mt-2" onClick={() => copyText(contents[tab])}>
            <Copy size={16} />
            {t('copy')}
          </button>
        </div>

        {isKernel && (
          <div className="w-full flex flex-col gap-2">
            <p className="text-xs leading-6" style={{ color: 'var(--muted)' }}>
              {t('awgQrNote')} {t('awgCountingNote')}
            </p>
            <a className="btn btn-sm w-full" href={`${subOriginOf(sslDomain)}/api/sub/${config.subToken}?format=amneziawg-conf`} download>
              <Download size={15} />
              {t('awgConfDownload')}
            </a>
          </div>
        )}
        {config.groupId && (
          <p className="text-sm font-semibold w-full" style={{ color: 'var(--accent)' }}>
            {t('groupSubNote')}
          </p>
        )}
        <AntiLeakGuide />

        <div className="w-full">
          {sslStatus && sslStatus !== 'active' && sslStatus !== 'none' && (
            <>
              <p className="text-sm leading-7 font-semibold mb-2" style={{ color: 'var(--connecting)' }} role="alert">
                {t('sslPendingShareWarning')}
              </p>
              <button type="button" className="btn btn-primary w-full mb-2" onClick={() => copyText(contents.singbox)}>
                <Copy size={16} />
                {t('copySingBox')}
              </button>
            </>
          )}
          <a className="btn btn-primary w-full" href={hiddifySubscriptionImportLink(subOriginOf(sslDomain), config.subToken, config.remark)}>
            <Share2 size={16} />
            {t('addToTipPro')}
          </a>
          <p className="text-xs mt-2 leading-relaxed" style={{ color: 'var(--muted)' }}>
            {t('directAddHint')}
          </p>
          <button type="button" className="btn w-full mt-2" onClick={() => copyText(link)}>
            <Link2 size={16} />
            {t('copyDirectLink')}
          </button>
          <p className="text-xs mt-2 leading-relaxed" style={{ color: 'var(--muted)' }}>
            {t('subTimeoutHint')}
          </p>
        </div>

        <div className="w-full" style={{ borderTop: '1px solid var(--border)', paddingTop: '1rem' }}>
          <span className="field-label">{t('subLink')}</span>
          <div className="flex gap-2">
            <input className="input mono text-xs" dir="ltr" readOnly value={subUrlOf(config, sslDomain)} />
            <button type="button" className="btn btn-sm" onClick={() => copyText(subUrlOf(config, sslDomain))}>
              <Copy size={15} />
              {t('copy')}
            </button>
          </div>
          <div className="flex gap-2 mt-3">
            <a className="btn btn-sm flex-1" href={subUrlOf(config, sslDomain)} target="_blank" rel="noreferrer">
              <Share2 size={15} />
              {t('openSubPage')}
            </a>
            <a
              className="btn btn-sm flex-1"
              href={hiddifySubscriptionImportLink(subOriginOf(sslDomain), config.subToken, config.remark)}
            >
              <Share2 size={15} />
              {t('addSubscriptionToTipPro')}
            </a>
            <button type="button" className="btn btn-sm btn-danger flex-1" onClick={rotate}>
              <RotateCcw size={15} />
              {t('rotateSub')}
            </button>
          </div>
          <button type="button" className="btn btn-sm w-full mt-3" onClick={() => copyText(`${subOriginOf(sslDomain)}/api/sub/${config.subToken}/router`)}>
            <Link2 size={15} />
            {t('subCopyRouterLink')}
          </button>
          <p className="text-xs mt-2 leading-relaxed" style={{ color: 'var(--muted)' }}>{t('subFormatsHint')}</p>
          {subscriptionFetchWarning(window.location.origin) && (
            <p className="text-xs mt-2 leading-relaxed font-semibold" style={{ color: 'var(--connecting)' }} role="alert">
              {t('subHttpsWarning')}
            </p>
          )}
        </div>
      </div>
    </Modal>
  );
}

function ProcessLogsModal({
  config,
  onClose,
}: {
  config: AnyTlsConfig;
  onClose: () => void;
}) {
  const { t, toast, lang } = useUi();
  const [details, setDetails] = useState<ConfigProcessDetails | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setError('');
    try {
      setDetails(await api.getConfigProcess(config.id));
    } catch (err) {
      setError(errorMessage(err, t));
    }
  }, [config.id, t]);

  useEffect(() => {
    void load();
  }, [load]);

  const restart = async () => {
    setBusy(true);
    try {
      await api.restartConfigProcess(config.id);
      toast(t('restarted'));
      await load();
    } catch (err) {
      toast(errorMessage(err, t), 'error');
    } finally {
      setBusy(false);
    }
  };

  const rows: Array<[string, ReactNode]> = details
    ? [
        [t('procStatus'), <span className="mono" dir="ltr" key="s">{details.status}</span>],
        [t('pid'), <span className="mono" dir="ltr" key="p">{details.pid ?? '—'}</span>],
        [t('port'), <span className="mono" dir="ltr" key="po">{details.port}</span>],
        [
          details.isListening ? t('listeningState') : t('notListening'),
          <span key="l" style={{ color: details.isListening ? 'var(--connected)' : 'var(--error)', fontWeight: 700 }}>
            {details.isListening ? t('yes') : t('no')}
            {details.listenDetails ? (
              <>
                {' · '}
                <span className="mono" dir="ltr">{details.listenDetails}</span>
              </>
            ) : null}
          </span>,
        ],
        [t('binaryExists'), details.binaryExists ? t('yes') : t('no')],
        [t('startedAt'), details.startedAt ? formatDate(details.startedAt, lang) : '—'],
      ]
    : [];

  return (
    <Modal title={t('logsTitle', { remark: config.remark })} onClose={onClose} wide>
      {error && (
        <div className="flex items-center justify-between gap-3 mb-3">
          <p className="text-sm font-semibold" style={{ color: 'var(--error)' }} role="alert">
            {error}
          </p>
          <button type="button" className="btn btn-sm" onClick={() => void load()}>
            <RefreshCw size={15} />
            {t('retry')}
          </button>
        </div>
      )}
      {!details && !error && (
        <div className="flex justify-center py-8">
          <Loader2 size={26} className="spin" />
        </div>
      )}
      {details && (
        <>
          <dl className="grid grid-cols-2 sm:grid-cols-3 gap-3 text-sm mb-4">
            {rows.map(([label, value]) => (
              <div key={label} className="rounded-xl p-3" style={{ background: 'var(--surface2)' }}>
                <dt className="text-xs font-bold mb-1" style={{ color: 'var(--muted)' }}>
                  {label}
                </dt>
                <dd>{value}</dd>
              </div>
            ))}
          </dl>
          {details.error && (
            <p className="text-sm font-semibold mb-3 mono" dir="ltr" style={{ color: 'var(--error)' }}>
              {details.error}
            </p>
          )}
          <pre
            className="mono text-xs p-3 rounded-xl overflow-auto whitespace-pre-wrap break-all"
            dir="ltr"
            style={{ background: 'var(--surface2)', border: '1px solid var(--border)', maxHeight: 300 }}
          >
            {details.logs.length ? details.logs.join('\n') : t('noLogs')}
          </pre>
        </>
      )}
      <div className="flex gap-2 mt-4">
        <button type="button" className="btn flex-1" onClick={() => void load()} disabled={busy}>
          <RefreshCw size={16} />
          {t('refresh')}
        </button>
        <button type="button" className="btn btn-primary flex-1" onClick={() => void restart()} disabled={busy}>
          {busy ? <Loader2 size={16} className="spin" /> : <RotateCcw size={16} />}
          {t('restartProcess')}
        </button>
      </div>
    </Modal>
  );
}

/* ------------------------------------------------------------------ */
/* Settings + install guide                                            */
/* ------------------------------------------------------------------ */

/* Token API (1.2.6): create/list/revoke API tokens in Settings. The raw
   token is shown exactly once; the server stores only its hash. */
function ApiTokensSection({ askConfirm }: { askConfirm: (state: ConfirmState) => void }) {
  const { t, toast, lang, copyText } = useUi();
  const [tokens, setTokens] = useState<ApiTokenView[] | null>(null);
  const [apiBasePath, setApiBasePath] = useState('/api/v1');
  const [rateLimit, setRateLimit] = useState(120);
  const [name, setName] = useState('');
  const [scope, setScope] = useState<'read' | 'write' | 'sales'>('read');
  const [expiryDays, setExpiryDays] = useState('0');
  const [password, setPassword] = useState('');
  const [createdToken, setCreatedToken] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const refresh = useCallback(async () => {
    try {
      const res = await api.getApiTokens();
      setTokens(res.apiTokens);
      setApiBasePath(res.apiBasePath);
      setRateLimit(res.rateLimitPerMin);
    } catch {
      setTokens([]);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const create = async () => {
    setError('');
    if (!name.trim()) return setError(t('apiTokenName'));
    if (!password) return setError(t('currentPassword'));
    const days = Number(expiryDays);
    if (!Number.isInteger(days) || days < 0 || days > 3650) return setError(t('apiTokenExpiryDays'));
    setBusy(true);
    try {
      const res = await api.createApiToken({
        currentPassword: password,
        name: name.trim(),
        scopes: scope === 'write' ? ['read', 'write'] : scope === 'sales' ? ['sales'] : ['read'],
        expiresInDays: days,
      });
      setCreatedToken(res.token);
      setName('');
      setPassword('');
      await refresh();
    } catch (err) {
      setError(errorMessage(err, t));
    } finally {
      setBusy(false);
    }
  };

  const revoke = (token: ApiTokenView) => {
    if (!password) return setError(t('currentPassword'));
    askConfirm({
      title: t('apiTokenRevoke'),
      message: `${token.name} (${token.tokenHint}) — ${t('apiTokenRevokeConfirm')}`,
      confirmLabel: t('apiTokenRevoke'),
      danger: true,
      onConfirm: async () => {
        try {
          await api.revokeApiToken(token.id, password);
          setPassword('');
          toast(t('apiTokenRevoke'));
          await refresh();
        } catch (err) {
          setError(errorMessage(err, t));
        }
      },
    });
  };

  const apiBaseUrl = `${window.location.origin}${apiBasePath}`;

  return (
    <div
      className="rounded-[20px] p-4 flex flex-col gap-3"
      style={{
        background: 'var(--surface2)',
        border: '1px solid var(--border)',
        boxShadow: 'inset 0 1px 0 rgba(255,255,255,0.08)',
      }}
    >
      <p className="text-xs leading-6" style={{ color: 'var(--muted)' }}>
        {t('apiTokensHint')}
      </p>
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <span className="badge badge-blue">
          {t('apiBaseUrl')}:{' '}
          <span className="mono" dir="ltr">
            {apiBaseUrl}
          </span>
        </span>
        <button type="button" className="btn btn-sm" onClick={() => copyText(apiBaseUrl)}>
          <Copy size={14} />
          {t('copy')}
        </button>
        <span className="badge">{t('apiRateLimit', { count: formatNumber(rateLimit, lang) })}</span>
      </div>

      {createdToken && (
        <div
          className="rounded-[16px] p-3 flex flex-col gap-2"
          style={{ background: 'var(--surface)', border: '1px solid var(--accent)' }}
          role="alert"
        >
          <p className="text-sm font-bold" style={{ color: 'var(--connecting)' }}>
            {t('apiTokenCreatedOnce')}
          </p>
          <div className="flex gap-2 items-stretch">
            <pre
              className="mono text-xs p-3 rounded-xl overflow-x-auto flex-1 break-all whitespace-pre-wrap"
              dir="ltr"
              style={{ background: 'var(--input-bg)', border: '1px solid var(--border)' }}
            >
              {createdToken}
            </pre>
            <button type="button" className="btn btn-sm self-center" onClick={() => copyText(createdToken)}>
              <Copy size={14} />
              {t('copy')}
            </button>
          </div>
          <button type="button" className="btn btn-sm self-start" onClick={() => setCreatedToken('')}>
            {t('apiTokenDismiss')}
          </button>
        </div>
      )}

      {tokens === null ? (
        <Loader2 size={18} className="spin" />
      ) : tokens.length === 0 ? (
        <p className="text-sm" style={{ color: 'var(--muted)' }}>
          {t('apiTokensEmpty')}
        </p>
      ) : (
        <ul className="flex flex-col gap-2">
          {tokens.map((token) => (
            <li
              key={token.id}
              className="flex flex-wrap items-center gap-2 rounded-xl px-3 py-2 text-sm"
              style={{ background: 'var(--surface)', border: '1px solid var(--border)' }}
            >
              <span className="font-bold">{token.name}</span>
              <span className="mono text-xs" dir="ltr" style={{ color: 'var(--muted)' }}>
                {token.tokenHint}
              </span>
              <span className={token.scopes.includes('sales') ? 'badge badge-green' : token.scopes.includes('write') ? 'badge badge-amber' : 'badge badge-blue'}>
                {token.scopes.includes('sales') ? 'sales' : token.scopes.includes('write') ? 'read+write' : 'read'}
              </span>
              {token.expired ? (
                <span className="badge badge-red">{t('apiTokenExpired')}</span>
              ) : (
                <span className="badge">
                  {t('apiTokenExpires')}:{' '}
                  {token.expiresAt ? formatDate(token.expiresAt, lang) : t('apiTokenNoExpiry')}
                </span>
              )}
              <span className="text-xs" style={{ color: 'var(--muted)' }}>
                {t('apiTokenLastUsed')}:{' '}
                {token.lastUsedAt ? formatDate(token.lastUsedAt, lang) : t('apiTokenNeverUsed')}
              </span>
              <button
                type="button"
                className="btn btn-sm btn-danger ms-auto"
                onClick={() => revoke(token)}
                disabled={busy}
              >
                <Trash2 size={14} />
                {t('apiTokenRevoke')}
              </button>
            </li>
          ))}
        </ul>
      )}

      <div className="grid sm:grid-cols-2 gap-4">
        <Field label={t('apiTokenName')}>
          <input className="input" value={name} onChange={(e) => setName(e.target.value)} maxLength={48} />
        </Field>
        <Field label={t('apiTokenScope')}>
          <select className="input" value={scope} onChange={(e) => setScope(e.target.value as 'read' | 'write' | 'sales')}>
            <option value="read">{t('apiScopeRead')}</option>
            <option value="write">{t('apiScopeWrite')}</option>
            <option value="sales">{t('apiScopeSales')}</option>
          </select>
        </Field>
        <Field label={t('apiTokenExpiryDays')}>
          <input
            className="input mono"
            dir="ltr"
            inputMode="numeric"
            value={expiryDays}
            onChange={(e) => setExpiryDays(e.target.value)}
          />
        </Field>
        <Field label={t('currentPassword')}>
          <input
            className="input mono"
            dir="ltr"
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </Field>
      </div>
      <p className="text-xs" style={{ color: 'var(--muted)' }}>
        {t('apiTokenPasswordHint')}
      </p>
      {error && (
        <p className="text-sm font-semibold" style={{ color: 'var(--error)' }} role="alert">
          {error}
        </p>
      )}
      <button type="button" className="btn btn-primary self-start" onClick={() => void create()} disabled={busy}>
        {busy && <Loader2 size={16} className="spin" />}
        <KeyRound size={16} />
        {t('apiTokenCreate')}
      </button>
    </div>
  );
}


function SalesSection() {
  const { t, toast, copyText } = useUi();
  const [view, setView] = useState<SalesSettingsView | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const refresh = useCallback(async () => {
    try {
      setView(await api.getSalesSettings());
    } catch {
      setView(null);
    }
  }, []);
  useEffect(() => {
    void refresh();
  }, [refresh]);

  const toggle = async (id: string) => {
    if (!view || busy) return;
    const selected = view.locationOutboundIds.includes(id)
      ? view.locationOutboundIds.filter((x) => x !== id)
      : [...view.locationOutboundIds, id];
    if (selected.length > view.locationCap) {
      setError(t('salesLocationCap', { count: view.locationCap }));
      return;
    }
    setBusy(true);
    setError('');
    try {
      await api.updateSalesSettings(selected);
      setView({ ...view, locationOutboundIds: selected });
      toast(t('salesSaved'));
    } catch (err) {
      setError(errorMessage(err, t));
    } finally {
      setBusy(false);
    }
  };

  const salesBaseUrl = view ? `${window.location.origin}${view.salesBasePath}` : '';
  return (
    <div
      className="rounded-[20px] p-4 flex flex-col gap-3"
      style={{
        background: 'var(--surface2)',
        border: '1px solid var(--border)',
        boxShadow: 'inset 0 1px 0 rgba(255,255,255,0.08)',
      }}
    >
      <p className="text-xs leading-6" style={{ color: 'var(--muted)' }}>
        {t('salesHint')}
      </p>
      {view === null ? (
        <Loader2 size={18} className="spin" />
      ) : (
        <>
          <div className="flex flex-wrap items-center gap-2 text-sm">
            <span className="badge badge-blue">
              {t('apiBaseUrl')}:{' '}
              <span className="mono" dir="ltr">
                {salesBaseUrl}
              </span>
            </span>
            <button type="button" className="btn btn-sm" onClick={() => copyText(salesBaseUrl)}>
              <Copy size={14} />
              {t('copy')}
            </button>
          </div>
          <p className="text-sm font-bold">{t('salesLocations')}</p>
          {view.locations.length === 0 ? (
            <p className="text-sm" style={{ color: 'var(--muted)' }}>
              {t('salesNoLocations')}
            </p>
          ) : (
            <div className="flex flex-col gap-2">
              {view.locations.map((loc) => (
                <label
                  key={loc.id}
                  className="flex items-center gap-2 rounded-xl px-3 py-2 text-sm cursor-pointer"
                  style={{ background: 'var(--surface)', border: '1px solid var(--border)' }}
                >
                  <input
                    type="checkbox"
                    checked={view.locationOutboundIds.includes(loc.id)}
                    disabled={busy}
                    onChange={() => void toggle(loc.id)}
                  />
                  <span className="font-bold">{loc.label}</span>
                  <span className="badge">{loc.type}</span>
                </label>
              ))}
            </div>
          )}
          <p className="text-xs leading-6" style={{ color: 'var(--muted)' }}>
            {t('salesPlansHint')}:{' '}
            {view.plans.map((p) => `${p.name} (${p.expireDays})`).join('، ') || '—'}
          </p>
        </>
      )}
      {error && (
        <p className="text-sm font-semibold" style={{ color: 'var(--error)' }} role="alert">
          {error}
        </p>
      )}
    </div>
  );
}

function SecuritySection({ askConfirm }: { askConfirm: (state: ConfirmState) => void }) {
  const { t, toast, lang, copyText } = useUi();
  const [view, setView] = useState<SecurityView | null>(null);
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [setup, setSetup] = useState<{ secret: string; secretFormatted: string; otpauthUrl: string } | null>(null);
  const [qrDataUrl, setQrDataUrl] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const refresh = useCallback(async () => {
    try {
      setView(await api.getSecurity());
    } catch {
      setView({ totp: { enabled: false, enabledAt: null }, loginGuard: [] });
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    if (!setup) {
      setQrDataUrl('');
      return;
    }
    let alive = true;
    QRCode.toDataURL(setup.otpauthUrl, { width: 512, margin: 2 })
      .then((url) => {
        if (alive) setQrDataUrl(url);
      })
      .catch(() => setQrDataUrl(''));
    return () => {
      alive = false;
    };
  }, [setup]);

  const startSetup = async () => {
    setError('');
    if (!password) return setError(t('currentPassword'));
    setBusy(true);
    try {
      const res = await api.setupTotp(password);
      setSetup(res);
      setPassword('');
      setCode('');
    } catch (err) {
      setError(errorMessage(err, t));
    } finally {
      setBusy(false);
    }
  };

  const confirmSetup = async () => {
    setError('');
    if (!/^\d{6}$/.test(code.trim())) return setError(t('totpCode'));
    setBusy(true);
    try {
      setView(await api.confirmTotp(code.trim()));
      setSetup(null);
      setCode('');
      toast(t('totpEnabled'));
    } catch (err) {
      setError(errorMessage(err, t));
    } finally {
      setBusy(false);
    }
  };

  const disable = async () => {
    setError('');
    if (!password) return setError(t('currentPassword'));
    if (!/^\d{6}$/.test(code.trim())) return setError(t('totpCode'));
    setBusy(true);
    try {
      setView(await api.disableTotp(password, code.trim()));
      setPassword('');
      setCode('');
      toast(t('totpDisabled'));
    } catch (err) {
      setError(errorMessage(err, t));
    } finally {
      setBusy(false);
    }
  };

  const unblock = (ip: string) => {
    if (!password) return setError(t('currentPassword'));
    askConfirm({
      title: t('loginGuardUnblock'),
      message: `${ip} — ${t('loginGuardUnblockConfirm')}`,
      confirmLabel: t('loginGuardUnblock'),
      onConfirm: async () => {
        try {
          setView(await api.unblockIp(ip, password));
          setPassword('');
          toast(t('loginGuardUnblock'));
        } catch (err) {
          setError(errorMessage(err, t));
        }
      },
    });
  };

  const totpEnabled = Boolean(view?.totp.enabled);

  return (
    <div
      className="rounded-[20px] p-4 flex flex-col gap-3"
      style={{
        background: 'var(--surface2)',
        border: '1px solid var(--border)',
        boxShadow: 'inset 0 1px 0 rgba(255,255,255,0.08)',
      }}
    >
      <p className="text-sm font-bold flex flex-wrap items-center gap-2">
        <ShieldCheck size={16} />
        {t('totpTitle')}
        <span className={totpEnabled ? 'badge badge-green' : 'badge'}>
          {totpEnabled ? t('totpEnabled') : t('totpDisabled')}
        </span>
        {totpEnabled && view?.totp.enabledAt && (
          <span className="text-xs font-normal" style={{ color: 'var(--muted)' }}>
            {t('totpEnabledAt')}: {formatDate(view.totp.enabledAt, lang)}
          </span>
        )}
      </p>
      <p className="text-xs leading-6" style={{ color: 'var(--muted)' }}>
        {t('totpHint')}
      </p>

      {setup && (
        <div
          className="rounded-[16px] p-3 flex flex-col gap-3"
          style={{ background: 'var(--surface)', border: '1px solid var(--accent)' }}
          role="alert"
        >
          <p className="text-sm font-semibold">{t('totpSetupStep1')}</p>
          <div className="flex flex-wrap gap-3 items-start">
            {qrDataUrl && (
              <img
                src={qrDataUrl}
                alt="TOTP QR"
                style={{ width: 168, height: 168, borderRadius: 12, background: '#fff', padding: 6 }}
              />
            )}
            <div className="flex flex-col gap-2 min-w-0 flex-1">
              <span className="text-xs font-bold">{t('totpSecretManual')}</span>
              <span className="mono text-sm break-all" dir="ltr" style={{ textAlign: 'start' }}>
                {setup.secretFormatted}
              </span>
              <button type="button" className="btn btn-sm self-start" onClick={() => copyText(setup.secret)}>
                <Copy size={14} />
                {t('copy')}
              </button>
            </div>
          </div>
          <p className="text-sm font-semibold">{t('totpSetupStep2')}</p>
          <div className="flex flex-wrap gap-2 items-end">
            <Field label={t('totpCode')}>
              <input
                className="input mono"
                dir="ltr"
                inputMode="numeric"
                autoComplete="one-time-code"
                maxLength={6}
                placeholder="123456"
                value={code}
                onChange={(e) => setCode(e.target.value.replace(/[^0-9]/g, ''))}
              />
            </Field>
            <button type="button" className="btn btn-primary" onClick={() => void confirmSetup()} disabled={busy}>
              {busy && <Loader2 size={16} className="spin" />}
              <Check size={16} />
              {t('totpConfirm')}
            </button>
            <button type="button" className="btn" onClick={() => setSetup(null)} disabled={busy}>
              {t('cancel')}
            </button>
          </div>
        </div>
      )}

      {!setup && (
        <div className="grid sm:grid-cols-2 gap-4">
          <Field label={t('currentPassword')}>
            <input
              className="input mono"
              dir="ltr"
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </Field>
          {totpEnabled && (
            <Field label={t('totpCode')}>
              <input
                className="input mono"
                dir="ltr"
                inputMode="numeric"
                autoComplete="one-time-code"
                maxLength={6}
                placeholder="123456"
                value={code}
                onChange={(e) => setCode(e.target.value.replace(/[^0-9]/g, ''))}
              />
            </Field>
          )}
        </div>
      )}
      {!setup && (
        <p className="text-xs" style={{ color: 'var(--muted)' }}>
          {totpEnabled ? t('totpDisableHint') : t('totpPasswordHint')}
        </p>
      )}
      {!setup &&
        (totpEnabled ? (
          <button type="button" className="btn btn-danger self-start" onClick={() => void disable()} disabled={busy}>
            {busy && <Loader2 size={16} className="spin" />}
            <ShieldAlert size={16} />
            {t('totpDisable')}
          </button>
        ) : (
          <button type="button" className="btn btn-primary self-start" onClick={() => void startSetup()} disabled={busy}>
            {busy && <Loader2 size={16} className="spin" />}
            <QrCode size={16} />
            {t('totpSetup')}
          </button>
        ))}
      <p className="text-xs leading-6" style={{ color: 'var(--muted)' }}>
        {t('totpRecoveryHint')}
      </p>

      <p className="text-sm font-bold flex items-center gap-2 mt-2">
        <Ban size={16} />
        {t('loginGuardTitle')}
      </p>
      <p className="text-xs leading-6" style={{ color: 'var(--muted)' }}>
        {t('loginGuardHint')}
      </p>
      {view === null ? (
        <Loader2 size={18} className="spin" />
      ) : view.loginGuard.length === 0 ? (
        <p className="text-sm" style={{ color: 'var(--muted)' }}>
          {t('loginGuardEmpty')}
        </p>
      ) : (
        <ul className="flex flex-col gap-2">
          {view.loginGuard.map((entry) => (
            <li
              key={entry.ip}
              className="flex flex-wrap items-center gap-2 rounded-xl px-3 py-2 text-sm"
              style={{ background: 'var(--surface)', border: '1px solid var(--border)' }}
            >
              <span className="mono font-bold" dir="ltr">
                {entry.ip}
              </span>
              {entry.blocked ? (
                <span className="badge badge-red">
                  {t('loginGuardBlocked')}
                  {entry.blockedUntil
                    ? ` · ${t('loginGuardBlockedUntil')} ${formatDate(entry.blockedUntil, lang)}`
                    : ''}
                </span>
              ) : (
                <span className="badge badge-amber">
                  {formatNumber(entry.failures, lang)} {t('loginGuardFailures')}
                </span>
              )}
              <span className="text-xs" style={{ color: 'var(--muted)' }}>
                {t('loginGuardBlockCount')}: {formatNumber(entry.blockCount, lang)} ·{' '}
                {t('loginGuardLastFailure')}: {formatDate(entry.lastFailureAt, lang)}
              </span>
              <button
                type="button"
                className="btn btn-sm ms-auto"
                onClick={() => unblock(entry.ip)}
                disabled={busy}
              >
                <Check size={14} />
                {t('loginGuardUnblock')}
              </button>
            </li>
          ))}
        </ul>
      )}
      {error && (
        <p className="text-sm font-semibold" style={{ color: 'var(--error)' }} role="alert">
          {error}
        </p>
      )}
    </div>
  );
}

function SettingsModal({
  status,
  publicHost,
  onClose,
  onSaved,
  askConfirm,
}: {
  status: ServerStatus | null;
  publicHost: string;
  onClose: () => void;
  onSaved: () => Promise<void>;
  askConfirm: (state: ConfirmState) => void;
}) {
  const { t, toast, lang, copyText } = useUi();
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [panelPort, setPanelPort] = useState(status ? String(status.panelPort) : '');
  const [host, setHost] = useState(publicHost || status?.publicHost || '');
  const [firewallAuto, setFirewallAuto] = useState(status?.settings?.firewallAuto ?? false);
  const [accounting, setAccounting] = useState(status?.trafficAccounting.enabled ?? true);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [audit, setAudit] = useState<AuditEntry[] | null>(null);
  const [update, setUpdate] = useState<UpdateCheckResponse | null>(null);
  const [updateBusy, setUpdateBusy] = useState(false);
  const [sslInfo, setSslInfo] = useState<SslStatusResponse | null>(null);
  const [sslDomain, setSslDomain] = useState(status?.ssl?.domain || '');
  const [sslMethod, setSslMethod] = useState<'caddy' | 'cloudflare' | 'certbot'>('caddy');
  const [sslToken, setSslToken] = useState('');
  const [sslDnsMismatch, setSslDnsMismatch] = useState(false);
  const [sslBusy, setSslBusy] = useState(false);
  const [secretPath, setSecretPath] = useState((status?.panelBasePath || '').replace(/^\//, ''));
  const [secretPassword, setSecretPassword] = useState('');
  const [secretBusy, setSecretBusy] = useState(false);
  const [secretError, setSecretError] = useState('');
  const [restartBusy, setRestartBusy] = useState(false);
  const [moving, setMoving] = useState<{ title: string; url: string } | null>(null);

  // Full-screen handover overlay (1.0.6): after a secret-path change or a
  // panel restart the admin is taken to the (new) address automatically
  // on the SAME origin — never via a stored host/IP, which lost the
  // session and stranded the admin on a dead address in 1.0.5.
  const goToPanelAddress = (redirectPath: string, title: string, waitForUp: boolean) => {
    const target = `${window.location.origin}${redirectPath || '/'}`;
    setMoving({ title, url: target });
    if (!waitForUp) {
      window.setTimeout(() => window.location.assign(target), 900);
      return;
    }
    const startedAt = Date.now();
    const poll = async () => {
      try {
        const res = await fetch(target, { cache: 'no-store' });
        if (res.ok && Date.now() - startedAt > 2500) {
          window.location.assign(target);
          return;
        }
      } catch {
        /* panel still down; keep waiting */
      }
      if (Date.now() - startedAt > 45000) {
        window.location.assign(target);
        return;
      }
      window.setTimeout(poll, 1500);
    };
    window.setTimeout(poll, 2000);
  };

  const restartPanel = () => {
    askConfirm({
      title: t('restartPanelConfirmTitle'),
      message: t('restartPanelConfirmMsg'),
      confirmLabel: t('restartPanel'),
      danger: true,
      onConfirm: async () => {
        setRestartBusy(true);
        try {
          const res = await api.restartPanel();
          goToPanelAddress(res.redirectPath, t('restartingPanel'), true);
        } catch (err) {
          toast(errorMessage(err, t), 'error');
          setRestartBusy(false);
        }
      },
    });
  };
  const fileRef = useRef<HTMLInputElement>(null);

  const refreshSsl = async (live = false) => {
    try {
      const res = await api.getSslStatus(live);
      setSslInfo(res);
      if (res.ssl.domain) setSslDomain(res.ssl.domain);
    } catch {
      /* status stays as last known */
    }
  };

  useEffect(() => {
    // Live loopback check on open: settles a recovered "pending" state
    // to active by itself when the certificate is already valid (1.0.8).
    void refreshSsl(true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const [sslNow, setSslNow] = useState(() => Date.now());
  useEffect(() => {
    // Live issuance steps (1.0.9): poll while a job runs / cert pending,
    // tick the real elapsed timer every second.
    if (!sslInfo?.jobRunning && sslInfo?.job?.status !== 'running' && sslInfo?.ssl?.status !== 'pending') return;
    const poll = window.setInterval(() => void refreshSsl(false), 2000);
    const tick = window.setInterval(() => setSslNow(Date.now()), 1000);
    return () => {
      window.clearInterval(poll);
      window.clearInterval(tick);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sslInfo?.jobRunning, sslInfo?.job?.status, sslInfo?.ssl?.status]);

  useEffect(() => {
    api
      .getAudit()
      .then((res) => setAudit(res.auditLog))
      .catch(() => setAudit([]));
  }, []);

  const save = async (e: FormEvent) => {
    e.preventDefault();
    setError('');
    if (newPassword && newPassword.length < 10) return setError(t('passwordMin'));
    if (newPassword && newPassword !== confirmPassword) return setError(t('passwordMismatch'));
    const portNum = panelPort.trim() ? Number(panelPort) : undefined;
    if (portNum !== undefined && (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535))
      return setError(t('errPort'));
    setBusy(true);
    try {
      const res = await api.updateSettings({
        currentPassword,
        ...(newPassword ? { newPassword } : {}),
        ...(portNum !== undefined && portNum !== status?.panelPort ? { newPort: portNum } : {}),
        publicHost: host.trim(),
        firewallAuto,
        trafficAccounting: accounting,
      });
      if (res.portChanged && res.newPort) {
        toast(t('portChangedMsg', { port: res.newPort }), 'info');
      } else {
        toast(res.message || t('settingsSaved'));
      }
      await onSaved();
      onClose();
    } catch (err) {
      setError(errorMessage(err, t));
    } finally {
      setBusy(false);
    }
  };

  const exportBackup = async () => {
    try {
      await api.exportBackup();
    } catch (err) {
      toast(errorMessage(err, t), 'error');
    }
  };

  const importFile = async (file: File) => {
    let parsed: unknown;
    try {
      parsed = JSON.parse(await file.text());
    } catch {
      toast(t('importInvalid'), 'error');
      return;
    }
    askConfirm({
      title: t('importBackup'),
      message: t('importConfirm'),
      confirmLabel: t('confirm'),
      danger: true,
      onConfirm: async () => {
        try {
          await api.importBackup(parsed);
          toast(t('imported'));
          await onSaved();
        } catch (err) {
          toast(errorMessage(err, t), 'error');
        }
      },
    });
  };

  const [updateState, setUpdateState] = useState<PanelUpdateState | null>(null);
  const checkUpdate = async (force = true) => {
    setUpdateBusy(true);
    try {
      const res = await api.checkUpdate(force);
      setUpdate(res);
      if (res.updateState) setUpdateState(res.updateState);
    } catch (err) {
      toast(errorMessage(err, t), 'error');
    } finally {
      setUpdateBusy(false);
    }
  };

  // Auto-check when Settings opens (server caches for 6h; manual check
  // forces a fresh one). Before 1.0.7 nothing checked until the admin
  // found and pressed the button, so updates looked absent.
  useEffect(() => {
    let alive = true;
    api
      .checkUpdate(false)
      .then((res) => {
        if (!alive) return;
        setUpdate(res);
        if (res.updateState) setUpdateState(res.updateState);
      })
      .catch(() => undefined);
    return () => {
      alive = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const applyUpdate = () => {
    askConfirm({
      title: t('applyUpdate'),
      message: t('updateConfirm'),
      confirmLabel: t('applyUpdate'),
      danger: true,
      onConfirm: async () => {
        try {
          const res = await api.applyUpdate();
          toast(t('updateStarted'), 'info');
          setUpdateState({
            status: 'running',
            fromVersion: res.fromVersion,
            toVersion: null,
            startedAt: new Date().toISOString(),
            finishedAt: null,
            error: null,
            backupPath: null,
          });
          // Poll progress; on success hand over to the same address
          // (panel restarts during install) and reload into the new
          // version. On failure stay here with the honest error.
          const startedAt = Date.now();
          const poll = async () => {
            try {
              const st = await api.getUpdateStatus();
              setUpdateState(st.state);
              if (st.state.status === 'success') {
                goToPanelAddress(res.redirectPath, t('updateDone'), true);
                return;
              }
              if (st.state.status === 'failed') {
                toast(`${t('updateFailed')} ${st.state.error || ''}`, 'error');
                return;
              }
            } catch {
              /* panel restarting mid-update; keep polling */
            }
            if (Date.now() - startedAt > 10 * 60 * 1000) return;
            window.setTimeout(poll, 3000);
          };
          window.setTimeout(poll, 3000);
        } catch (err) {
          toast(errorMessage(err, t), 'error');
        }
      },
    });
  };

  const setupSsl = () => {
    const domain = sslDomain.trim().toLowerCase();
    if (!domain) return;
    askConfirm({
      title: t('sslSetup'),
      message: `${t('sslSetupConfirm')} (${domain})`,
      confirmLabel: t('sslSetup'),
      onConfirm: async () => {
        setSslBusy(true);
        try {
          await api.setupSsl({
            domain,
            provider: sslMethod,
            ...(sslMethod === 'cloudflare' ? { cloudflareToken: sslToken.trim() } : {}),
            confirmDnsMismatch: sslDnsMismatch,
          });
          setSslToken('');
          toast(t('sslStarted'), 'info');
          await refreshSsl(false);
        } catch (err) {
          toast(errorMessage(err, t), 'error');
        } finally {
          setSslBusy(false);
        }
      },
    });
  };

  const renewSsl = async () => {
    setSslBusy(true);
    try {
      const res = await api.renewSsl();
      toast(res.message);
      await refreshSsl(true);
    } catch (err) {
      toast(errorMessage(err, t), 'error');
    } finally {
      setSslBusy(false);
    }
  };

  const removeSsl = () => {
    askConfirm({
      title: t('sslRemove'),
      message: t('sslRemoveConfirm'),
      confirmLabel: t('sslRemove'),
      danger: true,
      onConfirm: async () => {
        setSslBusy(true);
        try {
          const res = await api.removeSsl();
          toast(res.message);
          await refreshSsl(false);
          await onSaved();
        } catch (err) {
          toast(errorMessage(err, t), 'error');
        } finally {
          setSslBusy(false);
        }
      },
    });
  };

  const sslForPreview = sslInfo?.ssl || status?.ssl;
  const secretPreviewUrl = (() => {
    const clean = secretPath.trim().replace(/^\/+|\/+$/g, '');
    const pathPart = clean ? `/${clean}` : '';
    if (sslForPreview?.domain && (sslForPreview.status === 'active' || sslForPreview.status === 'pending')) {
      const port = sslForPreview.httpsPort || status?.panelPort;
      return `https://${sslForPreview.domain}${port && port !== 443 ? `:${port}` : ''}${pathPart}`;
    }
    return `${window.location.origin}${pathPart}`;
  })();

  const randomSecretPath = () => {
    const alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789';
    const bytes = new Uint8Array(12);
    window.crypto.getRandomValues(bytes);
    setSecretPath(`tip-${[...bytes].map((b) => alphabet[b % alphabet.length]).join('')}`);
    setSecretError('');
  };

  const saveSecretPath = () => {
    const clean = secretPath.trim().replace(/^\/+|\/+$/g, '');
    const sslActive = Boolean(
      sslForPreview?.domain && (sslForPreview.status === 'active' || sslForPreview.status === 'pending'),
    );
    if (!clean && sslActive) return setSecretError(t('basePathRequiredSsl'));
    if (
      clean &&
      (clean.length < 3 ||
        clean.length > 48 ||
        !/^[A-Za-z0-9][A-Za-z0-9_-]*$/.test(clean) ||
        ['api', 'sub', 'assets', 'login', 'admin', 'static'].includes(clean.toLowerCase()))
    ) {
      return setSecretError(t('basePathInvalid'));
    }
    if (!secretPassword) return setSecretError(t('currentPassword'));
    setSecretError('');
    askConfirm({
      title: t('basePathConfirmTitle'),
      message: `${t('basePathConfirmMsg')} ${secretPreviewUrl}`,
      confirmLabel: t('basePathSave'),
      onConfirm: async () => {
        setSecretBusy(true);
        try {
          const res = await api.changeBasePath({ currentPassword: secretPassword, newBasePath: clean });
          // Do NOT refresh data here: every API call under the old path
          // 404s now. Hand over to the new address on this same origin.
          goToPanelAddress(res.redirectPath, t('movingToNewAddress'), false);
        } catch (err) {
          setSecretError(errorMessage(err, t));
        } finally {
          setSecretBusy(false);
        }
      },
    });
  };

  const sectionTitle = (icon: ReactNode, label: string) => (
    <h3 className="font-bold flex items-center gap-2 mt-6 mb-3 first:mt-0">
      {icon}
      {label}
    </h3>
  );

  return (
    <Modal title={t('settingsTitle')} onClose={onClose} wide>
      <form onSubmit={save}>
        {sectionTitle(<ShieldCheck size={18} />, t('secPassword'))}
        <div className="grid sm:grid-cols-3 gap-4">
          <Field label={t('currentPassword')}>
            <input className="input mono" dir="ltr" type="password" autoComplete="current-password" value={currentPassword} onChange={(e) => setCurrentPassword(e.target.value)} required />
          </Field>
          <Field label={`${t('newPassword')} (${t('optional')})`}>
            <input className="input mono" dir="ltr" type="password" autoComplete="new-password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} />
          </Field>
          <Field label={t('confirmPassword')}>
            <input className="input mono" dir="ltr" type="password" autoComplete="new-password" value={confirmPassword} onChange={(e) => setConfirmPassword(e.target.value)} />
          </Field>
        </div>
        <p className="text-xs mt-2" style={{ color: 'var(--muted)' }}>
          {t('sensitiveHint')}
        </p>

        {sectionTitle(<Server size={18} />, t('secPanel'))}
        <div className="grid sm:grid-cols-2 gap-4">
          <Field label={t('panelPort')}>
            <input className="input mono" dir="ltr" inputMode="numeric" value={panelPort} onChange={(e) => setPanelPort(e.target.value)} />
          </Field>
          <Field label={t('publicHost')}>
            <input className="input mono" dir="ltr" placeholder="panel.example.com" value={host} onChange={(e) => setHost(e.target.value)} />
          </Field>
        </div>
        <p className="text-xs mt-2" style={{ color: 'var(--muted)' }}>
          {t('publicHostHint')}
        </p>
        <div className="mt-2">
          <Switch checked={firewallAuto} onChange={setFirewallAuto} label={t('firewallAuto')} />
          <Switch checked={accounting} onChange={setAccounting} label={t('trafficAccountingToggle')} />
        </div>

        {error && (
          <p className="text-sm font-semibold mt-3" style={{ color: 'var(--error)' }} role="alert">
            {error}
          </p>
        )}
        <button type="submit" className="btn btn-primary w-full mt-4" disabled={busy}>
          {busy && <Loader2 size={16} className="spin" />}
          {t('save')}
        </button>
      </form>

      {sectionTitle(<FileDown size={18} />, t('secBackup'))}
      <div className="flex flex-wrap gap-2">
        <button type="button" className="btn" onClick={() => void exportBackup()}>
          <Download size={16} />
          {t('exportBackup')}
        </button>
        <button type="button" className="btn" onClick={() => fileRef.current?.click()}>
          <Upload size={16} />
          {t('importBackup')}
        </button>
        <input
          ref={fileRef}
          type="file"
          accept="application/json,.json"
          className="hidden"
          onChange={(e) => {
            const file = e.target.files?.[0];
            if (file) void importFile(file);
            e.target.value = '';
          }}
        />
      </div>

      {sectionTitle(<RefreshCw size={18} />, t('secUpdate'))}
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <span className="badge badge-blue">
          {t('panelVersion')}: <span className="mono" dir="ltr">{status?.panelVersion || update?.panelVersion || '—'}</span>
        </span>
        {(status?.anytlsVersion || update?.coreCurrent) && (
          <span className="badge">
            {t('coreVersion')}: <span className="mono" dir="ltr">{update?.coreCurrent || status?.anytlsVersion}</span>
          </span>
        )}
        {update?.coreLatest && (
          <span className="badge badge-amber">
            {t('latestVersion')}: <span className="mono" dir="ltr">{update.coreLatest}</span>
          </span>
        )}
        {update?.panelRepo?.latestVersion && (
          <span className={update.panelRepo.updateAvailable ? 'badge badge-amber' : 'badge'}>
            {update.panelRepo.updateAvailable ? `${t('updateAvailable')}: ` : `${t('latestVersion')}: `}
            <span className="mono" dir="ltr">{update.panelRepo.latestVersion}</span>
          </span>
        )}
      </div>
      <p className="text-sm font-semibold mt-2" role="status">
        {updateState?.status === 'running' ? (
          <span style={{ color: 'var(--connecting)' }}>{t('updateRunning')}</span>
        ) : updateState?.status === 'failed' ? (
          <span style={{ color: 'var(--error)' }}>
            {t('updateFailed')} {updateState.error || ''}
          </span>
        ) : updateState?.status === 'success' && updateState.toVersion ? (
          <span style={{ color: 'var(--connected)' }}>
            {t('updateDone')}: <span className="mono" dir="ltr">{updateState.toVersion}</span>
          </span>
        ) : update?.error ? (
          <span style={{ color: 'var(--connecting)' }}>
            {t('updateCheckFailed')}: {update.error}
          </span>
        ) : update?.updateAvailable ? (
          <span style={{ color: 'var(--connecting)' }}>
            {t('updateAvailable')}: <span className="mono" dir="ltr">{update.panelLatest}</span>
          </span>
        ) : update ? (
          <span style={{ color: 'var(--connected)' }}>{t('updateUpToDate')}</span>
        ) : (
          <span style={{ color: 'var(--muted)' }}>{t('updateChecking')}</span>
        )}
      </p>
      <div className="flex flex-wrap gap-2 mt-3">
        <button type="button" className="btn" onClick={() => void checkUpdate(true)} disabled={updateBusy}>
          {updateBusy ? <Loader2 size={16} className="spin" /> : <RefreshCw size={16} />}
          {t('checkUpdate')}
        </button>
        {status?.isStandalone ? (
          <button
            type="button"
            className="btn btn-primary"
            onClick={applyUpdate}
            disabled={updateState?.status === 'running' || update?.updateAvailable === false}
          >
            {updateState?.status === 'running' ? <Loader2 size={16} className="spin" /> : <Download size={16} />}
            {t('applyUpdate')}
            {update?.panelLatest && update.updateAvailable ? (
              <span className="mono" dir="ltr">{update.panelLatest}</span>
            ) : null}
          </button>
        ) : (
          <p className="text-xs self-center" style={{ color: 'var(--muted)' }}>
            {t('updateOnlyStandalone')}
          </p>
        )}
      </div>

      <p className="text-xs font-bold mt-4 mb-2">{t('updateCommandTitle')}</p>
      <div className="flex gap-2 items-stretch">
        <pre className="mono text-xs p-3 rounded-xl overflow-x-auto flex-1" dir="ltr" style={{ background: 'var(--surface2)', border: '1px solid var(--border)' }}>
          {UPDATE_COMMAND}
        </pre>
        <button type="button" className="btn btn-sm self-center" onClick={() => copyText(UPDATE_COMMAND)}>
          <Copy size={15} />
          {t('copy')}
        </button>
      </div>
      <p className="text-xs mt-2" style={{ color: 'var(--muted)' }}>
        <span className="mono" dir="ltr">tip-ui</span>
      </p>

      {sectionTitle(<Lock size={18} />, t('secHttps'))}
      <p className="text-sm leading-7" style={{ color: 'var(--muted)' }}>
        {t('httpsGuide')}
      </p>
      {(() => {
        const ssl = sslInfo?.ssl || status?.ssl;
        const statusLabel =
          ssl?.status === 'active'
            ? t('sslStatusActive')
            : ssl?.status === 'pending'
              ? t('sslStatusPending')
              : ssl?.status === 'error'
                ? t('sslStatusError')
                : t('sslStatusNone');
        return (
          <div className="mt-3 flex flex-col gap-3">
            <div className="flex flex-wrap items-center gap-2 text-sm">
              <span className={ssl?.status === 'active' ? 'badge badge-green' : ssl?.status === 'error' ? 'badge badge-red' : 'badge'}>
                {statusLabel}
              </span>
              {ssl?.domain && (
                <span className="mono" dir="ltr">
                  {sslInfo?.panelUrl ||
                    status?.panelUrl ||
                    `https://${ssl.domain}${(ssl.httpsPort || status?.panelPort) !== 443 ? `:${ssl.httpsPort || status?.panelPort}` : ''}${status?.panelBasePath || ''}`}
                </span>
              )}
              {ssl?.domain && ssl.status === 'active' && (
                <span className="badge">
                  {t('sslSubUrl')}:{' '}
                  <span className="mono" dir="ltr">
                    https://{ssl.domain}/sub/…
                  </span>
                </span>
              )}
              {ssl?.provider && ssl.status !== 'none' && (
                <span className="badge">
                  {t('sslProvider')}: <span className="mono" dir="ltr">{ssl.provider}</span>
                </span>
              )}
              {ssl?.expiresAt && (
                <span className="badge">
                  {t('sslExpires')}: {formatDate(ssl.expiresAt, lang)}
                  {sslInfo?.daysLeft !== null && sslInfo?.daysLeft !== undefined
                    ? ` (${t('sslDaysLeft', { days: sslInfo.daysLeft })})`
                    : ''}
                </span>
              )}
              {ssl?.issuer && (
                <span className="badge">
                  {t('sslIssuer')}: <span className="mono" dir="ltr">{ssl.issuer}</span>
                </span>
              )}
              {ssl?.issuedAt && (
                <span className="badge">
                  {t('sslIssued')}: {formatDate(ssl.issuedAt, lang)}
                </span>
              )}
              {ssl?.certDomains && ssl.certDomains.length > 0 && (
                <span className="badge">
                  {t('sslCertDomains')}: <span className="mono" dir="ltr">{ssl.certDomains.join(', ')}</span>
                </span>
              )}
            </div>
            {sslInfo?.job && (
              <div
                className="rounded-[20px] p-4 flex flex-col gap-3"
                style={{
                  background: 'var(--surface2)',
                  border: '1px solid var(--border)',
                  boxShadow: 'inset 0 1px 0 rgba(255,255,255,0.08)',
                }}
              >
                <p className="text-sm font-bold flex flex-wrap items-center gap-2">
                  <Lock size={16} />
                  {t('sslJobTitle')}
                  <span className="mono" dir="ltr">{sslInfo.job.domain}</span>
                  <span className="badge">
                    {t('sslJobElapsed')}:{' '}
                    <span className="mono" dir="ltr">
                      {(() => {
                        const end = sslInfo.job.finishedAt ? Date.parse(sslInfo.job.finishedAt) : sslNow;
                        const sec = Math.max(0, Math.floor((end - Date.parse(sslInfo.job.startedAt)) / 1000));
                        return `${String(Math.floor(sec / 60)).padStart(2, '0')}:${String(sec % 60).padStart(2, '0')}`;
                      })()}
                    </span>
                  </span>
                </p>
                <ol className="flex flex-col gap-2">
                  {sslInfo.job.steps.map((step) => {
                    const labelKey = {
                      dns: 'sslStepDns',
                      proxy: 'sslStepProxy',
                      acme: 'sslStepAcme',
                      wait: 'sslStepWait',
                      install: 'sslStepInstall',
                      verify: 'sslStepVerify',
                    }[step.id] as
                      | 'sslStepDns'
                      | 'sslStepProxy'
                      | 'sslStepAcme'
                      | 'sslStepWait'
                      | 'sslStepInstall'
                      | 'sslStepVerify';
                    const statusKey = {
                      queued: 'sslStepQueued',
                      running: 'sslStepRunning',
                      done: 'sslStepDone',
                      error: 'sslStepError',
                      skipped: 'sslStepSkipped',
                    }[step.status] as
                      | 'sslStepQueued'
                      | 'sslStepRunning'
                      | 'sslStepDone'
                      | 'sslStepError'
                      | 'sslStepSkipped';
                    const color =
                      step.status === 'done'
                        ? 'var(--connected)'
                        : step.status === 'error'
                          ? 'var(--error)'
                          : step.status === 'running'
                            ? 'var(--connecting)'
                            : 'var(--muted)';
                    return (
                      <li key={step.id} className="flex flex-wrap items-center gap-2 text-sm">
                        <span
                          aria-hidden
                          className="inline-flex items-center justify-center shrink-0"
                          style={{
                            width: 22,
                            height: 22,
                            borderRadius: 999,
                            color: '#fff',
                            background:
                              step.status === 'done'
                                ? 'linear-gradient(135deg, #22C55E 0%, #16A34A 100%)'
                                : step.status === 'error'
                                  ? 'linear-gradient(135deg, #FF3344 0%, #D94B5B 100%)'
                                  : step.status === 'running'
                                    ? 'linear-gradient(135deg, #F59E0B 0%, #FBBF24 100%)'
                                    : 'linear-gradient(135deg, #2196F3 0%, #22D3EE 100%)',
                          }}
                        >
                          {step.status === 'running' ? <Loader2 size={13} className="spin" /> : <Lock size={12} />}
                        </span>
                        <span className="font-bold">{t(labelKey)}</span>
                        <span style={{ color }}>{t(statusKey)}</span>
                        {step.detail && (
                          <span className="mono text-xs" dir="ltr" style={{ color: 'var(--muted)' }}>
                            {step.detail}
                          </span>
                        )}
                      </li>
                    );
                  })}
                </ol>
                {sslInfo.job.log.length > 0 && (
                  <>
                    <div className="flex items-center gap-2">
                      <p className="text-xs font-bold flex-1">{t('sslJobLog')}</p>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => copyText(sslInfo.job!.log.join('\n'))}
                      >
                        <Copy size={14} />
                        {t('copy')}
                      </button>
                    </div>
                    <pre
                      className="mono text-xs p-3 rounded-xl overflow-x-auto whitespace-pre-wrap"
                      dir="ltr"
                      style={{ background: 'var(--surface)', border: '1px solid var(--border)', maxHeight: 220, overflowY: 'auto' }}
                    >
                      {sslInfo.job.log.join('\n')}
                    </pre>
                  </>
                )}
              </div>
            )}
            {ssl?.lastError && (
              <p className="text-sm leading-7" style={{ color: 'var(--error)' }} role="alert">
                {ssl.lastError}
              </p>
            )}
            {sslInfo?.live?.error && (
              <p className="text-sm" style={{ color: 'var(--connecting)' }}>
                {sslInfo.live.error}
              </p>
            )}
            {!status?.isStandalone && (
              <p className="text-sm" style={{ color: 'var(--connecting)' }}>
                {t('sslOnlyStandalone')}
              </p>
            )}
            <div className="grid sm:grid-cols-2 gap-4">
              <Field label={t('sslDomain')}>
                <input className="input mono" dir="ltr" placeholder="panel.example.com" value={sslDomain} onChange={(e) => setSslDomain(e.target.value)} />
              </Field>
              <Field label={t('sslMethod')}>
                <select className="input" value={sslMethod} onChange={(e) => setSslMethod(e.target.value as 'caddy' | 'cloudflare' | 'certbot')}>
                  <option value="caddy">{t('sslMethodCaddy')}</option>
                  <option value="cloudflare">{t('sslMethodCloudflare')}</option>
                  <option value="certbot">{t('sslMethodCertbot')}</option>
                </select>
              </Field>
            </div>
            <p className="text-xs leading-6" style={{ color: 'var(--muted)' }}>
              {t('sslMethodHint')}
            </p>
            {sslMethod === 'cloudflare' && (
              <>
                <Field label={t('sslCfToken')}>
                  <input className="input mono" dir="ltr" type="password" autoComplete="off" value={sslToken} onChange={(e) => setSslToken(e.target.value)} />
                </Field>
                <p className="text-xs" style={{ color: 'var(--muted)' }}>
                  {t('sslCfTokenHint')}
                </p>
              </>
            )}
            <Switch checked={sslDnsMismatch} onChange={setSslDnsMismatch} label={t('sslDnsMismatch')} />
            <div className="flex flex-wrap gap-2">
              <button type="button" className="btn btn-primary" onClick={setupSsl} disabled={sslBusy || !sslDomain.trim()}>
                {sslBusy && <Loader2 size={16} className="spin" />}
                <Lock size={16} />
                {t('sslSetup')}
              </button>
              <button type="button" className="btn" onClick={() => void refreshSsl(true)} disabled={sslBusy}>
                <RefreshCw size={16} />
                {t('sslCheckLive')}
              </button>
              {ssl?.domain && (
                <>
                  <button type="button" className="btn" onClick={() => void renewSsl()} disabled={sslBusy}>
                    {t('sslRenew')}
                  </button>
                  <button type="button" className="btn btn-danger" onClick={removeSsl} disabled={sslBusy}>
                    {t('sslRemove')}
                  </button>
                </>
              )}
            </div>
            <div
              className="rounded-[20px] p-4 flex flex-col gap-3"
              style={{
                background: 'var(--surface2)',
                border: '1px solid var(--border)',
                boxShadow: 'inset 0 1px 0 rgba(255,255,255,0.08)',
              }}
            >
              <p className="text-sm font-bold flex items-center gap-2">
                <span
                  className="inline-flex items-center justify-center shrink-0"
                  style={{
                    width: 32,
                    height: 32,
                    borderRadius: 10,
                    color: '#fff',
                    background: 'linear-gradient(135deg, #2196F3 0%, #22D3EE 100%)',
                    boxShadow: '0 6px 16px rgba(33,150,243,0.35), inset 0 1px 0 rgba(255,255,255,0.35)',
                  }}
                >
                  <Lock size={16} />
                </span>
                {t('basePathLabel')}:{' '}
                <span className="mono" dir="ltr">
                  {status?.panelBasePath || t('basePathNone')}
                </span>
              </p>
              <div className="grid sm:grid-cols-2 gap-4">
                <Field label={t('basePathCustom')}>
                  <div className="flex gap-2">
                    <input
                      className="input mono flex-1"
                      dir="ltr"
                      placeholder="my-panel"
                      value={secretPath}
                      onChange={(e) => setSecretPath(e.target.value)}
                    />
                    <button type="button" className="btn btn-sm" onClick={randomSecretPath}>
                      <Dices size={15} style={{ color: '#F59E0B' }} />
                      {t('basePathRandom')}
                    </button>
                  </div>
                </Field>
                <Field label={t('currentPassword')}>
                  <input
                    className="input mono"
                    dir="ltr"
                    type="password"
                    autoComplete="current-password"
                    value={secretPassword}
                    onChange={(e) => setSecretPassword(e.target.value)}
                  />
                </Field>
              </div>
              <p className="text-xs" style={{ color: 'var(--muted)' }}>
                {t('basePathPreview')}:{' '}
                <span className="mono font-bold" dir="ltr" style={{ color: 'var(--accent)' }}>
                  {secretPreviewUrl}
                </span>
              </p>
              <p className="text-xs leading-6" style={{ color: 'var(--muted)' }}>
                {t('basePathHint')}
              </p>
              {secretError && (
                <p className="text-sm font-semibold" style={{ color: 'var(--error)' }} role="alert">
                  {secretError}
                </p>
              )}
              <div className="flex flex-wrap gap-2">
                <button type="button" className="btn btn-primary" onClick={saveSecretPath} disabled={secretBusy}>
                  {secretBusy && <Loader2 size={16} className="spin" />}
                  <Lock size={16} />
                  {t('basePathSave')}
                </button>
                <button type="button" className="btn" onClick={() => copyText(secretPreviewUrl)}>
                  <Copy size={15} />
                  {t('copy')}
                </button>
              </div>
            </div>
          </div>
        );
      })()}

      {sectionTitle(<RotateCcw size={18} />, t('restartPanel'))}
      <div
        className="rounded-[20px] p-4 flex flex-col gap-3"
        style={{
          background: 'var(--surface2)',
          border: '1px solid var(--border)',
          boxShadow: 'inset 0 1px 0 rgba(255,255,255,0.08)',
        }}
      >
        <p className="text-xs leading-6" style={{ color: 'var(--muted)' }}>
          {t('restartPanelHint')}
        </p>
        <div className="flex flex-wrap gap-2">
          <button type="button" className="btn btn-danger" onClick={restartPanel} disabled={restartBusy}>
            {restartBusy && <Loader2 size={16} className="spin" />}
            <RotateCcw size={16} />
            {t('restartPanel')}
          </button>
        </div>
      </div>

      {moving && (
        <div
          className="fixed inset-0 z-[90] flex items-center justify-center p-6"
          style={{ background: 'rgba(4,9,20,0.72)', backdropFilter: 'blur(10px) saturate(1.4)' }}
          role="alertdialog"
          aria-live="polite"
        >
          <div
            className="rounded-[20px] p-6 flex flex-col items-center gap-3 text-center max-w-sm w-full"
            style={{
              background: 'var(--surface)',
              border: '1px solid var(--border)',
              boxShadow: '0 24px 60px rgba(0,0,0,0.45), inset 0 1px 0 rgba(255,255,255,0.10)',
            }}
          >
            <Loader2 size={34} className="spin" style={{ color: 'var(--accent)' }} />
            <p className="font-bold">{moving.title}</p>
            <p className="text-xs leading-6" style={{ color: 'var(--muted)' }}>
              {t('waitPanelUp')}
            </p>
            <p className="mono text-xs font-bold break-all" dir="ltr" style={{ color: 'var(--accent)' }}>
              {moving.url}
            </p>
          </div>
        </div>
      )}

      {sectionTitle(<ShieldCheck size={18} />, t('secSecurity'))}
      <SecuritySection askConfirm={askConfirm} />

      {sectionTitle(<KeyRound size={18} />, t('secApiTokens'))}
      <ApiTokensSection askConfirm={askConfirm} />

      {sectionTitle(<KeyRound size={18} />, t('secSales'))}
      <SalesSection />

      {sectionTitle(<History size={18} />, t('secAudit'))}
      {audit === null ? (
        <Loader2 size={18} className="spin" />
      ) : audit.length === 0 ? (
        <p className="text-sm" style={{ color: 'var(--muted)' }}>
          {t('auditEmpty')}
        </p>
      ) : (
        <ul className="text-sm flex flex-col gap-2" style={{ maxHeight: 220, overflowY: 'auto' }}>
          {audit.map((entry, i) => (
            <li key={`${entry.t}-${i}`} className="flex flex-wrap gap-x-3 gap-y-1 rounded-xl px-3 py-2" style={{ background: 'var(--surface2)' }}>
              <span style={{ color: 'var(--muted)' }}>{formatDate(entry.t, lang)}</span>
              <span className="font-bold mono" dir="ltr">{entry.action}</span>
              <span>{entry.detail}</span>
            </li>
          ))}
        </ul>
      )}
    </Modal>
  );
}

const INSTALL_COMMAND =
  'curl -fsSL https://raw.githubusercontent.com/armin7270/AnyTls-go-Manager/main/install.sh | bash';
const UPDATE_COMMAND =
  'rm -rf /tmp/anytls-update && git clone --depth 1 https://github.com/armin7270/AnyTls-go-Manager.git /tmp/anytls-update && bash /tmp/anytls-update/install.sh';
const ZIP_STEPS = 'unzip anytls-panel.zip && cd anytls-panel && chmod +x install.sh && ./install.sh';

function InstallGuideModal({ onClose }: { onClose: () => void }) {
  const { t, toast, copyText } = useUi();
  const downloadZip = async () => {
    try {
      await api.downloadZip();
    } catch (err) {
      toast(errorMessage(err, t), 'error');
    }
  };
  const commandBlock = (command: string) => (
    <div className="flex gap-2 items-stretch">
      <pre
        className="mono text-xs p-3 rounded-xl overflow-x-auto flex-1"
        dir="ltr"
        style={{ background: 'var(--surface2)', border: '1px solid var(--border)' }}
      >
        {command}
      </pre>
      <button type="button" className="btn btn-sm self-center" onClick={() => copyText(command)}>
        <Copy size={15} />
        {t('copy')}
      </button>
    </div>
  );

  return (
    <Modal title={t('installTitle')} onClose={onClose} wide>
      <p className="text-sm leading-7 mb-4">{t('installIntro')}</p>
      <h3 className="font-bold mb-2">{t('installCurlTitle')}</h3>
      {commandBlock(INSTALL_COMMAND)}
      <h3 className="font-bold mt-5 mb-2">{t('updateCommandTitle')}</h3>
      {commandBlock(UPDATE_COMMAND)}
      <h3 className="font-bold mt-5 mb-2">{t('installZipTitle')}</h3>
      <p className="text-sm mb-2" style={{ color: 'var(--muted)' }}>
        {t('installZipSteps')}
      </p>
      {commandBlock(ZIP_STEPS)}
      <button type="button" className="btn btn-primary w-full mt-4" onClick={() => void downloadZip()}>
        <Download size={16} />
        {t('downloadZip')}
      </button>
      <p className="text-sm mt-4 leading-7" style={{ color: 'var(--muted)' }}>
        {t('installDone')}
      </p>
    </Modal>
  );
}

/* ------------------------------------------------------------------ */
/* Dashboard: stats, toolbar, config list                              */
/* ------------------------------------------------------------------ */

function coreBadge(status: ServerStatus, t: TFunction): { label: string; cls: string } {
  const raw = (status.coreStatus || '').toLowerCase();
  if (!status.anytlsInstalled || raw.includes('not-installed') || raw.includes('not_installed'))
    return { label: t('coreNotInstalled'), cls: 'badge-red' };
  if (raw.includes('running')) return { label: t('coreRunning'), cls: 'badge-green' };
  if (raw.includes('partial')) return { label: t('corePartial'), cls: 'badge-amber' };
  if (raw.includes('stopped')) return { label: t('coreStopped'), cls: 'badge-red' };
  return { label: status.coreStatus || t('coreUnknown'), cls: '' };
}

function StatCard({
  icon,
  label,
  children,
}: {
  icon: ReactNode;
  label: string;
  children: ReactNode;
}) {
  return (
    <div className="card card-hover stat-card p-5 min-w-0">
      <div className="stat-head flex items-center gap-2 text-xs font-bold mb-2" style={{ color: 'var(--muted)' }}>
        <span className="icon-well stat-ic">{icon}</span>
        {label}
      </div>
      {children}
    </div>
  );
}

function MeterBar({ percent }: { percent: number }) {
  const clamped = Math.max(0, Math.min(100, percent));
  const tone = clamped >= 90 ? 'danger' : clamped >= 70 ? 'warn' : 'ok';
  return (
    <div className="progress mt-2" role="progressbar" aria-valuenow={Math.round(clamped)} aria-valuemin={0} aria-valuemax={100}>
      <div className={tone} style={{ width: `${clamped}%` }} />
    </div>
  );
}

// 1.2.43: a user is a profile (group), never a single config.
function profileKeyOf(c: AnyTlsConfig): string {
  return c.groupId || c.remark || c.id;
}
function distinctUsers(configs: AnyTlsConfig[], pred: (c: AnyTlsConfig) => boolean): number {
  return new Set(configs.filter(pred).map(profileKeyOf)).size;
}

function StatsSection({
  status,
  configs,
  binaryInstalled,
}: {
  status: ServerStatus | null;
  configs: AnyTlsConfig[];
  binaryInstalled: boolean;
}) {
  const { t, lang } = useUi();
  const totalTraffic = configs.reduce((sum, c) => sum + (c.trafficUsedBytes || 0), 0);
  const core = status ? coreBadge(status, t) : null;
  const accounting = status?.trafficAccounting;

  return (
    <section className="stats-grid" aria-label={t('navDashboard')}>
      <StatCard icon={<Users size={16} />} label={t('statUsers')}>
        <p className="text-2xl font-bold">
          {formatNumber(status?.activeUsersCount ?? distinctUsers(configs, (c) => c.status === 'active'), lang)}
          <span className="text-base" style={{ color: 'var(--muted)' }}>
            {' / '}
            {formatNumber(status?.totalUsersCount ?? distinctUsers(configs, () => true), lang)}
          </span>
        </p>
        {status && (
          <p className="text-xs mt-1" style={{ color: 'var(--muted)' }}>
            {t('uptime')}: <span className="mono" dir="ltr">{formatUptime(status.uptimeSeconds)}</span>
            {status.osInfo ? (
              <>
                {' · '}
                <span className="mono" dir="ltr">{status.osInfo}</span>
              </>
            ) : null}
          </p>
        )}
      </StatCard>

      <StatCard icon={<Gauge size={16} />} label={t('statTraffic')}>
        <p className="text-2xl font-bold mono" dir="ltr" style={{ textAlign: 'start' }}>
          {formatBytes(totalTraffic)}
        </p>
        {status && (
          <p className="text-xs mt-1 mono" dir="ltr" style={{ color: 'var(--muted)', textAlign: 'start' }}>
            ↓ {formatBps(status.netRxBps)} · ↑ {formatBps(status.netTxBps)}
          </p>
        )}
        <p className="text-xs mt-1" style={{ color: 'var(--muted)' }}>
          {t('onlineNow')}: {formatNumber(status?.onlineUsersCount ?? distinctUsers(configs, (c) => Boolean(c.online)), lang)}
        </p>
        <div className="flex flex-wrap gap-1.5 mt-2" aria-label={t('protocolStats')}>
          {[...new Set(configs.map((c) => c.protocol ?? 'anytls'))].map((p) => {
            const rows = configs.filter((c) => (c.protocol ?? 'anytls') === p);
            return <span key={p} className="badge badge-blue">{p}: {formatBytes(rows.reduce((a,c)=>a+(c.trafficUsedBytes||0),0))}</span>;
          })}
        </div>
      </StatCard>

      <StatCard icon={<Cpu size={16} />} label={`${t('statCpu')} / ${t('statRam')} / ${t('statDisk')}`}>
        {status ? (
          <div className="text-sm flex flex-col gap-1">
            <span>
              CPU:{' '}
              {status.cpuReady ? (
                <b className="mono" dir="ltr">{Math.round(status.cpuUsage)}%</b>
              ) : (
                <span style={{ color: 'var(--muted)' }}>{t('measuring')}</span>
              )}
            </span>
            {status.cpuReady && <MeterBar percent={status.cpuUsage} />}
            <span className="mono" dir="ltr" style={{ textAlign: 'start' }}>
              RAM {formatBytes(status.memoryUsedMB * 1024 ** 2)} / {formatBytes(status.memoryTotalMB * 1024 ** 2)}
            </span>
            {status.memoryTotalMB > 0 && (
              <MeterBar percent={(status.memoryUsedMB / status.memoryTotalMB) * 100} />
            )}
            <span className="mono" dir="ltr" style={{ textAlign: 'start' }}>
              Disk {status.diskUsedGB.toFixed(1)} / {status.diskTotalGB.toFixed(1)} GB
            </span>
            {status.diskTotalGB > 0 && (
              <MeterBar percent={(status.diskUsedGB / status.diskTotalGB) * 100} />
            )}
          </div>
        ) : (
          <Loader2 size={18} className="spin" />
        )}
      </StatCard>

      <StatCard icon={<Activity size={16} />} label={`${t('statCore')} · ${t('statAccounting')}`}>
        <div className="flex flex-wrap gap-2">
          {core && (
            <span className={`badge ${core.cls}`}>
              <span className="dot" />
              {core.label}
              {status?.anytlsVersion ? (
                <span className="mono" dir="ltr">AnyTLS {status.anytlsVersion}</span>
              ) : null}
            </span>
          )}
          {status?.hysteriaVersion && status.hysteriaVersion !== 'unknown' && (
            <span className="badge badge-blue">
              <span className="dot" />
              {t('hysteriaCore')}{' '}
              <span className="mono" dir="ltr">{status.hysteriaVersion}</span>
            </span>
          )}
          {accounting && (
            <span className={`badge ${accounting.enabled && accounting.method !== 'unavailable' ? 'badge-green' : 'badge-amber'}`}>
              <span className="dot" />
              {t('statAccounting')}: {accounting.enabled ? t('accountingOn') : t('accountingOff')}
              {accounting.method ? (
                <span className="mono" dir="ltr">({accounting.method})</span>
              ) : null}
            </span>
          )}
        </div>
        {accounting?.error && (
          <p className="text-xs mt-2" style={{ color: 'var(--connecting)' }}>
            {accounting.error}
          </p>
        )}
        {accounting?.lastSyncAt && (
          <p className="text-xs mt-1" style={{ color: 'var(--muted)' }}>
            {t('lastSync')}: {formatDate(accounting.lastSyncAt, lang)}
          </p>
        )}
        {!binaryInstalled && (
          <p className="text-xs mt-2 flex items-start gap-1" style={{ color: 'var(--error)' }}>
            <AlertTriangle size={14} style={{ flex: 'none', marginTop: 2 }} />
            {t('binaryMissing')}
          </p>
        )}
      </StatCard>
    </section>
  );
}

function WarningsBar({ status }: { status: ServerStatus | null }) {
  const { t, lang } = useUi();
  if (!status) return null;
  const { expiringSoon, trafficHigh } = status.warnings || { expiringSoon: [], trafficHigh: [] };
  if (!expiringSoon.length && !trafficHigh.length) return null;
  return (
    <section
      className="card p-4 flex flex-col gap-2"
      style={{ borderColor: 'var(--connecting)' }}
      aria-label={`${t('warnExpiring')} / ${t('warnTraffic')}`}
    >
      {expiringSoon.length > 0 && (
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <span className="badge badge-amber">
            <CalendarClock size={13} />
            {t('warnExpiring')}
          </span>
          {expiringSoon.map((w) => (
            <span key={w.id} className="badge">
              {t('warnExpiringItem', { remark: w.remark, days: formatNumber(w.daysRemaining, lang) })}
            </span>
          ))}
        </div>
      )}
      {trafficHigh.length > 0 && (
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <span className="badge badge-red">
            <Gauge size={13} />
            {t('warnTraffic')}
          </span>
          {trafficHigh.map((w) => (
            <span key={w.id} className="badge">
              {t('warnTrafficItem', { remark: w.remark, percent: formatNumber(Math.round(w.percent), lang) })}
            </span>
          ))}
        </div>
      )}
    </section>
  );
}

interface ConfigActions {
  onCopyLink: (config: AnyTlsConfig) => void;
  onQr: (config: AnyTlsConfig) => void;
  onShare: (config: AnyTlsConfig) => void;
  onRenew: (config: AnyTlsConfig) => void;
  onEdit: (config: AnyTlsConfig) => void;
  onLogs: (config: AnyTlsConfig) => void;
  onToggle: (config: AnyTlsConfig) => void;
  onDelete: (config: AnyTlsConfig) => void;
  onAddProtocol: (config: AnyTlsConfig, protocol?: ConfigProtocol | 'all') => void;
  onUnshare: (config: AnyTlsConfig) => void;
  onRefreshExternal: (config: AnyTlsConfig) => void;
  onRenewProfile: (profile: Profile) => void;
  onEditProfile: (profile: Profile) => void;
  onAddRealityRotation: (profile: Profile) => void;
  onDeleteProfile: (profile: Profile) => void;
}

function ActionButtons({ config, actions }: { config: AnyTlsConfig; actions: ConfigActions }) {
  const { t } = useUi();
  const isOn = config.status === 'active';
  const buttons: Array<{
    key: string;
    label: string;
    icon: ReactNode;
    onClick: () => void;
    cls?: string;
  }> = [
    { key: 'copy', label: t('copyLink'), icon: <Link2 size={16} />, onClick: () => actions.onCopyLink(config) },
    { key: 'qr', label: t('qrCode'), icon: <QrCode size={16} />, onClick: () => actions.onQr(config) },
    { key: 'share', label: t('shareSub'), icon: <Share2 size={16} />, onClick: () => actions.onShare(config) },
    { key: 'renew', label: t('renew'), icon: <CalendarClock size={16} />, onClick: () => actions.onRenew(config) },
    { key: 'edit', label: t('edit'), icon: <Pencil size={16} />, onClick: () => actions.onEdit(config) },
    { key: 'add-protocol', label: t('addSecondProtocol'), icon: <Plus size={16} />, onClick: () => actions.onAddProtocol(config) },
    { key: 'logs', label: t('viewLogs'), icon: <ScrollText size={16} />, onClick: () => actions.onLogs(config) },
    {
      key: 'toggle',
      label: isOn ? t('disable') : t('enable'),
      icon: <Power size={16} />,
      onClick: () => actions.onToggle(config),
      cls: isOn ? 'on' : '',
    },
    { key: 'delete', label: t('delete'), icon: <Trash2 size={16} />, onClick: () => actions.onDelete(config), cls: 'danger' },
  ];
  return (
    <div className="flex flex-wrap gap-1.5">
      {buttons.map((b) => (
        <button
          key={b.key}
          type="button"
          className={`icon-btn ${b.cls || ''}`}
          style={{ width: '2.1rem', height: '2.1rem' }}
          onClick={b.onClick}
          title={b.label}
          aria-label={`${b.label} — ${config.remark}`}
        >
          {b.icon}
        </button>
      ))}
    </div>
  );
}

function PasswordCell({ config }: { config: AnyTlsConfig }) {
  const { t, copyText } = useUi();
  const [visible, setVisible] = useState(false);
  return (
    <span className="inline-flex items-center gap-1">
      <span className="mono text-xs" dir="ltr">
        {visible ? config.password : '••••••••'}
      </span>
      <button
        type="button"
        className="icon-btn"
        style={{ width: '1.7rem', height: '1.7rem', border: 'none', background: 'transparent' }}
        onClick={() => setVisible((v) => !v)}
        aria-label={visible ? t('hidePassword') : t('showPassword')}
      >
        {visible ? <EyeOff size={14} /> : <Eye size={14} />}
      </button>
      <button
        type="button"
        className="icon-btn"
        style={{ width: '1.7rem', height: '1.7rem', border: 'none', background: 'transparent' }}
        onClick={() => copyText(config.password)}
        aria-label={t('copy')}
      >
        <Copy size={14} />
      </button>
    </span>
  );
}

const PROTOCOL_LABEL: Record<ConfigProtocol, string> = {
  anytls: 'AnyTLS',
  vless: 'VLESS Reality',
  'vless-ws': 'VLESS WebSocket',
  'vless-grpc': 'VLESS gRPC',
  vmess: 'VMess',
  trojan: 'Trojan',
  ss2022: 'Shadowsocks 2022',
  tuic: 'TUIC',
  shadowtls: 'ShadowTLS',
  ssh: 'SSH',
  hysteria2: 'Hysteria2',
  amneziawg: 'AmneziaWG',
  mtproto: 'MTProto',
  http: 'HTTP Proxy',
  socks: 'SOCKS-Mixed',
  dokodemo: 'Dokodemo-Door',
  tun: 'TUN',
};

function protocolDetail(config: AnyTlsConfig): string {
  if (config.protocol === 'hysteria2')
    return `UDP${config.portRangeEnd ? ` ${config.port}–${config.portRangeEnd}` : ''}${config.sni ? ` · ${config.sni}` : ''}`;
  if (config.protocol === 'ssh') return `TCP · ${config.sshUsername || ''}`;
  if (config.protocol === 'vless') return `TCP · Reality · ${config.sni || ''}`;
  if (config.protocol === 'vless-ws') return `TCP · WS · ${config.wsPath || ''}`;
  if (config.protocol === 'vless-grpc') return `TCP · gRPC · ${config.grpcServiceName || ''}`;
  if (config.protocol === 'vmess') return 'TCP · VMess AEAD';
  if (config.protocol === 'trojan') return `TCP · TLS · ${config.sni || ''}`;
  if (config.protocol === 'ss2022') return 'TCP+UDP · 2022-blake3-aes-128-gcm';
  if (config.protocol === 'tuic') return `UDP/QUIC · h3 · ${config.tuicCongestion || 'bbr'}${config.sni ? ` · ${config.sni}` : ''}`;
  if (config.protocol === 'shadowtls') return `TCP · v3 · ${config.sni || 'www.microsoft.com'}`;
  if (config.protocol === 'amneziawg') return `UDP · tipawg0${config.awgAddress ? ` · ${config.awgAddress}` : ''}`;
  if (config.protocol === 'mtproto') return 'TCP · Telegram MTProxy';
  if (config.protocol === 'http') return 'TCP · HTTP proxy';
  if (config.protocol === 'socks') return 'TCP+UDP · SOCKS5 mixed';
  if (config.protocol === 'dokodemo') return `Dokodemo · ${config.dokodemoAddress || ''}${config.dokodemoPort ? `:${config.dokodemoPort}` : ''}`;
  if (config.protocol === 'tun') return `TUN · ${config.tunAddress || ''}`;
  if (config.transport && config.transport !== 'tcp') return `TCP · ${config.transport}`;
  return `TCP · SNI ${effectiveSni(config.sni)}`;
}

function addProtocolLabelKey(proto: ConfigProtocol) {
  return proto === 'ssh'
    ? 'addSshProtocol'
    : proto === 'vless'
      ? 'addVlessProtocol'
      : proto === 'vless-ws'
        ? 'addVlessWsProtocol'
        : proto === 'vless-grpc'
          ? 'addVlessGrpcProtocol'
          : proto === 'vmess'
            ? 'addVmessProtocol'
            : proto === 'trojan'
              ? 'addTrojanProtocol'
              : proto === 'ss2022'
                ? 'addSs2022Protocol'
                : proto === 'tuic'
                  ? 'addTuicProtocol'
                  : proto === 'shadowtls'
                    ? 'addShadowtlsProtocol'
                    : proto === 'amneziawg'
                        ? 'addAmneziawgProtocol'
            : proto === 'hysteria2'
              ? 'addHysteriaProtocol'
              : 'addAnytlsProtocol';
}

/** One compact protocol row inside a profile card (1.1.7). */
function ProtocolRow({ config, actions }: { config: AnyTlsConfig; actions: ConfigActions }) {
  const { t } = useUi();
  const proto = protocolOf(config);
  const isOn = config.status === 'active';
  const buttons: Array<{ key: string; label: string; icon: ReactNode; onClick: () => void; cls?: string }> = [
    { key: 'copy', label: t('copyLink'), icon: <Link2 size={15} />, onClick: () => actions.onCopyLink(config) },
    { key: 'edit', label: t('edit'), icon: <Pencil size={15} />, onClick: () => actions.onEdit(config) },
    { key: 'logs', label: t('viewLogs'), icon: <ScrollText size={15} />, onClick: () => actions.onLogs(config) },
    {
      key: 'toggle',
      label: isOn ? t('disable') : t('enable'),
      icon: <Power size={15} />,
      onClick: () => actions.onToggle(config),
      cls: isOn ? 'on' : '',
    },
    ...(config.sharedInbound && proto !== 'amneziawg'
      ? [{ key: 'unshare', label: t('sharedUnshare'), icon: <Users size={15} />, onClick: () => actions.onUnshare(config) }]
      : []),
    ...(config.externalSubs?.length
      ? [{ key: 'ext-refresh', label: t('externalSubRefresh'), icon: <RefreshCw size={15} />, onClick: () => actions.onRefreshExternal(config) }]
      : []),
    { key: 'delete', label: t('delete'), icon: <Trash2 size={15} />, onClick: () => actions.onDelete(config), cls: 'danger' },
  ];
  return (
    <div className="protocol-row">
      <div className="flex items-center gap-1.5 min-w-0">
        <span className={`badge proto-badge proto-${proto}`}>{PROTOCOL_LABEL[proto]}</span>
        <span className="mono text-xs truncate min-w-0" dir="ltr" style={{ color: 'var(--muted)' }} title={protocolDetail(config)}>
          :{config.port} · {protocolDetail(config)}
        </span>
        <span className="flex-1" />
        <span className="mono text-xs whitespace-nowrap" dir="ltr" style={{ color: 'var(--muted)' }} title={t('trafficUsed')}>
          {formatBytes(config.trafficUsedBytes)}
        </span>
        <span
          className="proto-dot"
          role="img"
          aria-label={`${t(config.status === 'active' ? 'statusActive' : 'statusDisabled')} · ${config.processStatus || ''}`}
          title={`${t(config.status === 'active' ? 'statusActive' : 'statusDisabled')}${config.processStatus ? ` · ${config.processStatus}` : ''}`}
          style={{ background: config.processStatus === 'failed' ? 'var(--error)' : isOn ? 'var(--connected)' : 'var(--muted)' }}
        />
      </div>
      {(config.sharedInbound || Boolean(config.extraHosts?.length) || Boolean(config.externalSubs?.length) || (config.processStatus === 'failed' && config.processError)) && (
        <div className="flex items-center gap-1.5 flex-wrap">
          {config.sharedInbound && (
            <span className="badge badge-blue" title={config.sharedInbound.counting === 'per-peer' ? t('awgCountingNote') : t('sharedCountingNote')}>
              <Users size={12} className="inline ms-1" />
              {t('sharedInbound')} · {t('sharedInboundUsers', { count: config.sharedInbound.memberCount })} · {t('sharedTotal', { total: formatBytes(config.sharedInbound.totalUsedBytes) })}
            </span>
          )}
          {Boolean(config.extraHosts?.length) && <span className="badge" dir="ltr">+{config.extraHosts?.length} hosts</span>}
          {Boolean(config.externalSubs?.length) && (
            <span className="badge badge-blue">{t('externalSubEntries', { count: (config.externalSubs || []).reduce((a, x) => a + (x.entryCount || 0), 0) })}</span>
          )}
          {config.processStatus === 'failed' && config.processError && (
            <span className="text-xs mono break-all" dir="ltr" style={{ color: 'var(--error)', textAlign: 'start' }}>{config.processError}</span>
          )}
        </div>
      )}
      <div className="flex items-center gap-1">
        <span className="text-xs truncate" style={{ color: 'var(--muted)' }}>
          {t('expiresAt')}: <ExpiryText expireAt={config.expireAt} />
        </span>
        <span className="flex-1" />
        {buttons.map((b) => (
          <button key={b.key} type="button" className={`icon-btn ${b.cls || ''}`} style={{ width: '1.8rem', height: '1.8rem' }}
            onClick={b.onClick} title={`${b.label} — ${PROTOCOL_LABEL[proto]}`}
            aria-label={`${b.label} — ${config.remark} ${PROTOCOL_LABEL[proto]}`}>{b.icon}</button>
        ))}
      </div>
    </div>
  );
}


/** Edit a whole user/profile after creation (1.2.34): shared fields,
 * protocol set and location set in one place. Token/credentials/ports
 * of staying members are preserved server-side. */
/** Dropdown multi-select of inbounds with select-all / deselect-all (1.2.35). */
function InboundMultiSelect({
  inbounds,
  selected,
  onChange,
}: {
  inbounds: InboundView[];
  selected: string[];
  onChange: (ids: string[]) => void;
}) {
  const { t } = useUi();
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState('');
  const enabled = inbounds.filter((i) => i.enabled);
  const visible = inbounds.filter((i) => {
    const q = query.trim().toLowerCase();
    return !q || i.name.toLowerCase().includes(q) || i.protocol.includes(q) || String(i.port).includes(q) || i.outboundName.toLowerCase().includes(q);
  });
  const checkStyle = { width: '1rem', height: '1rem', accentColor: 'var(--accent)', marginInlineEnd: '0.35rem' } as const;
  return (
    <Field label={t('selectInbounds')}>
      <div className="relative">
        <button
          type="button"
          className="input flex items-center justify-between gap-2"
          onClick={() => setOpen((v) => !v)}
          aria-expanded={open}
          aria-haspopup="listbox"
        >
          <span>{t('inboundSelectedCount', { count: selected.length })}</span>
          <span aria-hidden="true">▾</span>
        </button>
        {open && (
          <div
            className="rounded-xl p-2 mt-1 flex flex-col gap-1"
            style={{ background: 'var(--surface2)', border: '1px solid var(--border)', maxHeight: '16rem', overflowY: 'auto' }}
            role="listbox"
            aria-multiselectable="true"
          >
            <input className="input" placeholder={t('searchInbounds')} value={query} onChange={(e) => setQuery(e.target.value)} aria-label={t('searchInbounds')} />
            <div className="flex gap-2 pb-1">
              <button type="button" className="btn btn-sm flex-1" onClick={() => onChange([...new Set([...selected, ...visible.filter((i) => i.enabled).map((i) => i.id)])])}>
                {t('selectAll')}
              </button>
              <button type="button" className="btn btn-sm flex-1" onClick={() => onChange([])}>
                {t('deselectAll')}
              </button>
            </div>
            {visible.map((ib) => {
              const checked = selected.includes(ib.id);
              return (
                <label
                  key={ib.id}
                  className="flex items-center gap-1 cursor-pointer text-sm rounded-lg px-2 py-1.5"
                  style={{ opacity: ib.enabled ? 1 : 0.55 }}
                >
                  <input
                    type="checkbox"
                    checked={checked}
                    disabled={!ib.enabled && !checked}
                    onChange={(e) => onChange(e.target.checked ? [...selected, ib.id] : selected.filter((x) => x !== ib.id))}
                    style={checkStyle}
                  />
                  <span className="font-semibold">{ib.name}</span>
                  <span className="mono text-xs" dir="ltr" style={{ color: 'var(--muted)' }}>
                    {ib.protocolLabel} · {ib.transport} · {ib.port ? `:${ib.port}` : ib.ports.length ? ib.ports.map((p) => `:${p}`).join(' ') : 'auto'} · {ib.outboundName}
                  </span>
                </label>
              );
            })}
          </div>
        )}
      </div>
      <span className="block text-xs leading-6 mt-1" style={{ color: 'var(--muted)' }}>{t('selectInboundsHint')}</span>
    </Field>
  );
}

function InboundFormModal({
  editing,
  onClose,
  onSaved,
}: {
  editing: InboundView | null;
  onClose: () => void;
  onSaved: () => Promise<void>;
}) {
  const { t, lang } = useUi();
  const [name, setName] = useState(editing?.name ?? '');
  const [protocol, setProtocol] = useState<ConfigProtocol>(editing?.protocol ?? 'vless');
  const [port, setPort] = useState(String(editing?.port ?? 0));
  const [outboundId, setOutboundId] = useState(editing?.outboundId ?? 'direct');
  const [outboundOptions, setOutboundOptions] = useState<OutboundEntry[]>([]);
  const [sni, setSni] = useState(editing?.sni ?? '');
  const [sniList, setSniList] = useState<string[]>(editing?.sniList?.length ? editing.sniList : editing?.sni ? [editing.sni] : []);
  const [sniRotationEnabled, setSniRotationEnabled] = useState(Boolean(editing?.sniRotationEnabled));
  const [sniRotationIntervalMin, setSniRotationIntervalMin] = useState(editing?.sniRotationIntervalMin ?? 60);
  const [wsPath, setWsPath] = useState(editing?.wsPath ?? '');
  const [grpcServiceName, setGrpcServiceName] = useState(editing?.grpcServiceName ?? '');
  const [insecure, setInsecure] = useState(editing?.insecure ?? true);
  const [enabled, setEnabled] = useState(editing?.enabled ?? true);
  const [isDefault, setIsDefault] = useState(editing?.isDefault ?? true);
  const [obfsEnabled, setObfsEnabled] = useState(editing?.obfsEnabled ?? true);
  const [portHopping, setPortHopping] = useState(Boolean(editing?.portHopping));
  const [tlsSource, setTlsSource] = useState<TlsSource>(editing?.tlsSource ?? 'auto');
  const [transport, setTransport] = useState<string>(editing?.transportType || editing?.transport || 'tcp');
  const [transportPath, setTransportPath] = useState(editing?.transportPath ?? '');
  const [transportHost, setTransportHost] = useState(editing?.transportHost ?? '');
  const [fallbackDest, setFallbackDest] = useState(editing?.fallbackDest ?? '');
  const [fallbackPort, setFallbackPort] = useState(String(editing?.fallbackPort ?? ''));
  const [fallbackAlpn, setFallbackAlpn] = useState(editing?.fallbackAlpn ?? '');
  const [fallbackPath, setFallbackPath] = useState(editing?.fallbackPath ?? '');
  const [dokodemoAddress, setDokodemoAddress] = useState(editing?.dokodemoAddress ?? '');
  const [dokodemoPort, setDokodemoPort] = useState(String(editing?.dokodemoPort ?? ''));
  const [dokodemoNetwork, setDokodemoNetwork] = useState(editing?.dokodemoNetwork ?? 'tcp,udp');
  const [tunAddress, setTunAddress] = useState(editing?.tunAddress ?? '172.19.0.1/30');
  const [tunMtu, setTunMtu] = useState(String(editing?.tunMtu ?? 9000));
  const [busy, setBusy] = useState(false);
  const [serverError, setServerError] = useState('');
  useEffect(() => {
    let alive = true;
    void api.getOutbounds().then((view) => {
      if (alive) setOutboundOptions(view.outbounds.filter((o) => o.enabled));
    }).catch(() => {});
    return () => { alive = false; };
  }, []);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setServerError('');
    try {
      const payload: Record<string, unknown> = {
        name: name.trim(), protocol, port: Number(port) || 0, outboundId,
        sni: sni.trim(), sniList, sniRotationEnabled, sniRotationIntervalMin,
        insecure, enabled, isDefault,
        wsPath: wsPath.trim() || undefined,
        grpcServiceName: grpcServiceName.trim() || undefined,
        obfsEnabled, portHopping, tlsSource,
        transport, transportType: transport,
        transportPath: transportPath.trim() || undefined,
        transportHost: transportHost.trim() || undefined,
        fallbackDest: fallbackDest.trim() || undefined,
        fallbackPort: Number(fallbackPort) || undefined,
        fallbackAlpn: fallbackAlpn.trim() || undefined,
        fallbackPath: fallbackPath.trim() || undefined,
        dokodemoAddress: dokodemoAddress.trim() || undefined,
        dokodemoPort: Number(dokodemoPort) || undefined,
        dokodemoNetwork,
        tunAddress: tunAddress.trim() || undefined,
        tunMtu: Number(tunMtu) || undefined,
      };
      if (editing) await api.editInbound(editing.id, payload);
      else await api.createInbound(payload);
      await onSaved();
      onClose();
    } catch (err) {
      setServerError(errorMessage(err, t));
    } finally {
      setBusy(false);
    }
  };
  const checkStyle = { width: '1rem', height: '1rem', accentColor: 'var(--accent)', marginInlineEnd: '0.35rem' } as const;
  return (
    <Modal title={editing ? t('editInbound') : t('newInbound')} onClose={onClose} wide>
      <form onSubmit={submit} className="flex flex-col gap-3">
        <Field label={t('inboundName')}>
          <input className="input" value={name} onChange={(e) => setName(e.target.value)} required maxLength={64} />
        </Field>
        <div className="form-grid-2">
          <Field label={t('fieldProtocol')}>
            <select className="input" value={protocol} onChange={(e) => setProtocol(e.target.value as ConfigProtocol)}>
              {ALL_PROTOCOLS.map((p) => <option key={p} value={p}>{PROTOCOL_LABEL[p]}</option>)}
            </select>
          </Field>
          <Field label={t('inboundPortAuto')}>
            <input className="input mono" dir="ltr" inputMode="numeric" value={port} onChange={(e) => setPort(e.target.value)} />
          </Field>
        </div>
        <span className="block text-xs leading-6" style={{ color: 'var(--muted)' }}>{t('inboundPortHint')}</span>
        <Field label={t('inboundOutbound')}>
          <select className="input" value={outboundId} onChange={(e) => setOutboundId(e.target.value)}>
            <option value="direct">{t('inboundDirect')}</option>
            {outboundOptions.filter((o) => o.type === 'tor' || o.type === 'psiphon').map((o) => (
              <option key={o.id} value={o.id}>
                {o.name}{o.country ? ` · ${countryLabel(o.country, lang)}` : ''} · {o.type === 'tor' ? 'Tor' : 'Psiphon'}
              </option>
            ))}
          </select>
        </Field>
        {protocol === 'vless' || protocol === 'anytls' || protocol === 'shadowtls' ? (
          <SniField
            sni={sni}
            setSni={setSni}
            sniList={sniList}
            setSniList={setSniList}
            reality={protocol === 'vless'}
            presets={protocol === 'vless' ? REALITY_SNI_PRESETS : SNI_PRESETS}
            rotationEnabled={sniRotationEnabled}
            setRotationEnabled={setSniRotationEnabled}
            rotationIntervalMin={sniRotationIntervalMin}
            setRotationIntervalMin={setSniRotationIntervalMin}
            minRotation={2}
            requiredSni={false}
            onRotateNow={editing ? async (ticked) => {
              const res = await api.rotateInboundSni(editing.id, { sniList: ticked });
              await onSaved();
              return res.rotatedTo;
            } : undefined}
          />
        ) : (
          <Field label="SNI / Host">
            <input className="input mono" dir="ltr" value={sni} onChange={(e) => setSni(e.target.value)} />
          </Field>
        )}
        {protocol === 'vless-ws' && (
          <Field label={t('wsPath')}>
            <input className="input mono" dir="ltr" value={wsPath} onChange={(e) => setWsPath(e.target.value)} placeholder="/tip-…" />
          </Field>
        )}
        {protocol === 'vless-grpc' && (
          <Field label={t('grpcService')}>
            <input className="input mono" dir="ltr" value={grpcServiceName} onChange={(e) => setGrpcServiceName(e.target.value)} />
          </Field>
        )}
        {(protocol === 'hysteria2' || protocol === 'trojan' || protocol === 'tuic') && (
          <Field label={t('tlsSource')}>
            <select className="input" value={tlsSource} onChange={(e) => setTlsSource(e.target.value as TlsSource)}>
              <option value="auto">auto</option>
              <option value="panel">panel</option>
              <option value="self-signed">self-signed</option>
            </select>
          </Field>
        )}
        {protocol === 'hysteria2' && (
          <div className="flex flex-wrap gap-4">
            <label className="flex items-center cursor-pointer text-sm font-semibold">
              <input type="checkbox" checked={obfsEnabled} onChange={(e) => setObfsEnabled(e.target.checked)} style={checkStyle} />
              Salamander obfs
            </label>
            <label className="flex items-center cursor-pointer text-sm font-semibold">
              <input type="checkbox" checked={portHopping} onChange={(e) => setPortHopping(e.target.checked)} style={checkStyle} />
              Port hopping
            </label>
          </div>
        )}
        {['vless', 'vless-ws', 'vless-grpc', 'vmess', 'trojan', 'ss2022'].includes(protocol) && (
          <div className="form-grid">
            <Field label={t('transport')}>
              <select className="input" value={transport} onChange={(e) => setTransport(e.target.value)}>
                {(['tcp', 'ws', 'grpc', 'mkcp', 'httpupgrade', 'xhttp'] as TransportType[]).map((tr) => (
                  <option key={tr} value={tr}>{tr === 'mkcp' ? 'mKCP' : tr === 'httpupgrade' ? 'HTTPUpgrade' : tr === 'xhttp' ? 'XHTTP' : tr.toUpperCase()}</option>
                ))}
              </select>
            </Field>
            {transport !== 'tcp' && (
              <>
                <Field label={t('transportPath')}>
                  <input className="input mono" dir="ltr" value={transportPath} onChange={(e) => setTransportPath(e.target.value)} placeholder="/tip-…" />
                </Field>
                <Field label={t('transportHost')}>
                  <input className="input mono" dir="ltr" value={transportHost} onChange={(e) => setTransportHost(e.target.value)} />
                </Field>
              </>
            )}
          </div>
        )}
        {['vless', 'trojan'].includes(protocol) && (
          <fieldset className="inner-card flex flex-col gap-3">
            <legend className="field-label px-1">{t('fallbackTitle')}</legend>
            <div className="form-grid">
              <Field label={t('fallbackDest')}>
                <input className="input mono" dir="ltr" value={fallbackDest} onChange={(e) => setFallbackDest(e.target.value)} placeholder="127.0.0.1" />
              </Field>
              <Field label={t('fallbackPort')}>
                <input className="input mono" dir="ltr" inputMode="numeric" value={fallbackPort} onChange={(e) => setFallbackPort(e.target.value)} placeholder="8080" />
              </Field>
              <Field label={t('fallbackAlpn')}>
                <input className="input mono" dir="ltr" value={fallbackAlpn} onChange={(e) => setFallbackAlpn(e.target.value)} placeholder="h2,http/1.1" />
              </Field>
              <Field label={t('fallbackPath')}>
                <input className="input mono" dir="ltr" value={fallbackPath} onChange={(e) => setFallbackPath(e.target.value)} placeholder="/fallback" />
              </Field>
            </div>
          </fieldset>
        )}
        {protocol === 'dokodemo' && (
          <div className="form-grid">
            <Field label={t('dokodemoAddress')}>
              <input className="input mono" dir="ltr" value={dokodemoAddress} onChange={(e) => setDokodemoAddress(e.target.value)} placeholder="1.1.1.1" />
            </Field>
            <Field label={t('dokodemoPort')}>
              <input className="input mono" dir="ltr" inputMode="numeric" value={dokodemoPort} onChange={(e) => setDokodemoPort(e.target.value)} placeholder="53" />
            </Field>
            <Field label={t('dokodemoNetwork')}>
              <select className="input" value={dokodemoNetwork} onChange={(e) => setDokodemoNetwork(e.target.value)}>
                <option value="tcp,udp">TCP+UDP</option>
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
              </select>
            </Field>
          </div>
        )}
        {protocol === 'tun' && (
          <div className="form-grid">
            <Field label={t('tunAddress')}>
              <input className="input mono" dir="ltr" value={tunAddress} onChange={(e) => setTunAddress(e.target.value)} />
            </Field>
            <Field label={t('tunMtu')}>
              <input className="input mono" dir="ltr" inputMode="numeric" value={tunMtu} onChange={(e) => setTunMtu(e.target.value)} />
            </Field>
          </div>
        )}
        <div className="flex flex-wrap gap-4">
          <label className="flex items-center cursor-pointer text-sm font-semibold">
            <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} style={checkStyle} />
            {t('inboundEnabled')}
          </label>
          <label className="flex items-center cursor-pointer text-sm font-semibold">
            <input type="checkbox" checked={isDefault} onChange={(e) => setIsDefault(e.target.checked)} style={checkStyle} />
            {t('inboundDefault')}
          </label>
          <label className="flex items-center cursor-pointer text-sm font-semibold">
            <input type="checkbox" checked={insecure} onChange={(e) => setInsecure(e.target.checked)} style={checkStyle} />
            insecure
          </label>
        </div>
        {serverError && <p className="text-sm font-semibold" style={{ color: 'var(--error)' }} role="alert">{serverError}</p>}
        <div className="form-actions flex gap-2">
          <button type="button" className="btn flex-1" onClick={onClose} disabled={busy}>{t('cancel')}</button>
          <button type="submit" className="btn btn-primary flex-1" disabled={busy}>
            {busy && <Loader2 size={16} className="spin" />}
            {t('save')}
          </button>
        </div>
      </form>
    </Modal>
  );
}

/** Inbounds section (1.2.35): every inbound is created/edited here. */
function InboundsSection({ onReload }: { onReload: () => Promise<void> }) {
  const { t, toast } = useUi();
  const [inbounds, setInbounds] = useState<InboundView[]>([]);
  const [loading, setLoading] = useState(true);
  const [editing, setEditing] = useState<InboundView | null>(null);
  const [creating, setCreating] = useState(false);
  const [expanded, setExpanded] = useState<string>('');
  const [query, setQuery] = useState('');
  const [clientQuery, setClientQuery] = useState('');
  const visibleInbounds = inbounds.filter((ib) => {
    const q = query.trim().toLowerCase();
    return !q || ib.name.toLowerCase().includes(q) || ib.protocol.includes(q) || ib.protocolLabel.toLowerCase().includes(q) || String(ib.port).includes(q) || ib.outboundName.toLowerCase().includes(q);
  });
  const load = useCallback(async () => {
    try {
      const res = await api.getInbounds();
      setInbounds(res.inbounds);
    } catch {
      /* keep last */
    } finally {
      setLoading(false);
    }
  }, []);
  useEffect(() => { void load(); }, [load]);
  const refresh = async () => { await load(); await onReload(); };
  const act = async (fn: () => Promise<unknown>) => {
    try {
      await fn();
      await refresh();
    } catch (err) {
      toast(errorMessage(err, t), 'error');
    }
  };
  const remove = async (ib: InboundView) => {
    if (!window.confirm(t('inboundDeleteConfirm'))) return;
    try {
      await api.deleteInbound(ib.id, false);
      await refresh();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        if (window.confirm(t('inboundDetachConfirm'))) {
          await act(() => api.deleteInbound(ib.id, true));
        }
      } else {
        toast(errorMessage(err, t), 'error');
      }
    }
  };
  return (
    <section className="flex flex-col gap-3">
      <div className="card page-head">
        <div className="min-w-0 flex-1">
          <h1>{t('inboundsTitle')}</h1>
          <p className="subtitle">{t('inboundsSubtitle')}</p>
        </div>
        <button type="button" className="btn btn-primary" onClick={() => setCreating(true)}>
          <Plus size={17} />
          {t('newInbound')}
        </button>
      </div>
      <input className="input" placeholder={t('searchInbounds')} value={query} onChange={(e) => setQuery(e.target.value)} aria-label={t('searchInbounds')} />
      {loading && <p className="text-sm" style={{ color: 'var(--muted)' }}>…</p>}
      {visibleInbounds.map((ib) => (
        <div key={ib.id} className="card p-4 flex flex-col gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <span className={`dot ${ib.status === 'running' ? 'dot-green' : ''}`} aria-hidden="true" />
            <strong className="text-base">{ib.name}</strong>
            <span className="badge badge-blue mono" dir="ltr">{ib.protocolLabel}</span>
            <span className="badge mono" dir="ltr">{ib.transport}</span>
            <span className="badge mono" dir="ltr">
              {ib.port ? `:${ib.port}` : ib.ports.length ? ib.ports.map((p) => `:${p}`).join(' ') : 'auto'}
            </span>
            <span className="badge">{ib.outboundName}</span>
            {ib.legacy && <span className="badge">{t('inboundLegacy')}</span>}
            {!ib.enabled && <span className="badge">{t('inboundEnabled')}: ✕</span>}
            <span className="flex-1" />
            <span className="text-xs mono" dir="ltr" style={{ color: 'var(--muted)' }}>
              {ib.userCount} {t('inboundUsers')} · {ib.onlineCount} {t('inboundOnline')} · {formatBytes(ib.trafficUsedBytes)}
            </span>
          </div>
          <div className="flex flex-wrap gap-2">
            <button type="button" className="btn btn-sm" onClick={() => setEditing(ib)}>
              <Pencil size={14} /> {t('editInbound')}
            </button>
            <button type="button" className="btn btn-sm" onClick={() => void act(() => api.toggleInbound(ib.id))}>
              <Power size={14} /> {ib.enabled ? '✕' : '✓'} {t('inboundEnabled')}
            </button>
            <button type="button" className="btn btn-sm" onClick={() => void act(() => api.cloneInbound(ib.id))}>
              <Copy size={14} /> {t('inboundClone')}
            </button>
            <button type="button" className="btn btn-sm" onClick={() => void act(() => api.resetInboundTraffic(ib.id))}>
              <RotateCcw size={14} /> {t('inboundResetTraffic')}
            </button>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setExpanded(expanded === ib.id ? '' : ib.id)}
              aria-expanded={expanded === ib.id}
            >
              <Users size={14} /> {t('inboundClients')} ({ib.clientCount})
            </button>
            <button type="button" className="btn btn-sm" onClick={() => void remove(ib)}>
              <Trash2 size={14} /> {t('delete')}
            </button>
          </div>
          {expanded === ib.id && (
            <div className="flex flex-col gap-1">
              <input className="input" placeholder={t('searchClients')} value={clientQuery} onChange={(e) => setClientQuery(e.target.value)} aria-label={t('searchClients')} />
              {(ib.clients || []).length === 0 && (
                <p className="text-sm" style={{ color: 'var(--muted)' }}>{t('inboundNoUsers')}</p>
              )}
              {(ib.clients || []).filter((c) => !clientQuery.trim() || c.remark.toLowerCase().includes(clientQuery.trim().toLowerCase()) || String(c.port).includes(clientQuery.trim())).map((c) => (
                <div key={c.configId} className="flex flex-wrap items-center gap-2 text-sm rounded-lg px-2 py-1.5" style={{ background: 'var(--surface2)' }}>
                  <span className={`dot ${c.online ? 'dot-green' : ''}`} aria-hidden="true" />
                  <strong>{c.remark}</strong>
                  <span className="mono text-xs" dir="ltr" style={{ color: 'var(--muted)' }}>
                    :{c.port} · {formatBytes(c.trafficUsedBytes)}{c.trafficLimitGB ? ` / ${c.trafficLimitGB}GB` : ''} · {c.expireAt ? c.expireAt.slice(0, 10) : '∞'} · IP {c.recentIpCount}{c.ipLimit ? `/${c.ipLimit}` : ''}{c.overIpLimit ? ' ⚠' : ''}
                  </span>
                  <span className="flex-1" />
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => void act(() => api.resetConfigTraffic(c.configId))}
                  >
                    <RotateCcw size={13} /> {t('resetTraffic')}
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      ))}
      {(creating || editing) && (
        <InboundFormModal
          editing={editing}
          onClose={() => { setCreating(false); setEditing(null); }}
          onSaved={refresh}
        />
      )}
    </section>
  );
}

function ProfileEditModal({
  profile,
  onClose,
  onSaved,
}: {
  profile: Profile;
  onClose: () => void;
  onSaved: () => Promise<void>;
}) {
  const { t, lang } = useUi();
  const primary = profile.primary;
  const [remark, setRemark] = useState(profile.remark);
  const [trafficGB, setTrafficGB] = useState(String(primary.trafficLimitGB ?? 0));
  const [days, setDays] = useState(String(primary.expireDays ?? 0));
  const [expireDate, setExpireDate] = useState(primary.expireAt ? primary.expireAt.slice(0, 10) : '');
  const [deviceLimit, setDeviceLimit] = useState(String(primary.deviceLimit ?? 0));
  const [userGroup, setUserGroup] = useState(profile.userGroup || '');
  const [notes, setNotes] = useState(profile.notes || '');
  const [tags, setTags] = useState(profile.tags.join(', '));
  const [externalRef, setExternalRef] = useState(primary.externalRef || '');
  const [enabled, setEnabled] = useState(profile.status === 'active');
  const [protocols, setProtocols] = useState<ConfigProtocol[]>(
    [...new Set(profile.members.filter((m) => !m.locationTwin).map((m) => protocolOf(m)))],
  );
  const [locationIds, setLocationIds] = useState<string[]>(
    [...new Set(profile.members.filter((m) => m.locationTwin && m.outboundId).map((m) => m.outboundId as string))],
  );
  const [locationOptions, setLocationOptions] = useState<OutboundEntry[]>([]);
  const [inboundOptions, setInboundOptions] = useState<InboundView[]>([]);
  const [inboundIds, setInboundIds] = useState<string[]>(
    [...new Set(profile.members.map((m) => m.inboundTemplateId).filter((x): x is string => Boolean(x)))],
  );
  const [ipLimit, setIpLimit] = useState(String(primary.ipLimit ?? 0));
  const [autoRenew, setAutoRenew] = useState(Boolean(primary.autoRenew));
  const [autoRenewDays, setAutoRenewDays] = useState(String(primary.autoRenewDays ?? 30));
  const [autoRenewTraffic, setAutoRenewTraffic] = useState(String(primary.autoRenewTrafficGB ?? 0));
  const [hardIpLimit, setHardIpLimit] = useState(Boolean(primary.hardIpLimit));
  const [hardDeviceLimit, setHardDeviceLimit] = useState(Boolean(primary.hardDeviceLimit));
  const [busy, setBusy] = useState(false);
  const [serverError, setServerError] = useState('');
  useEffect(() => {
    let alive = true;
    void api.getOutbounds().then((view) => {
      if (alive) setLocationOptions(view.outbounds.filter((o) => o.enabled && (o.type === 'tor' || o.type === 'psiphon')));
    }).catch(() => {});
    void api.getInbounds().then((res) => {
      if (alive) setInboundOptions(res.inbounds);
    }).catch(() => {});
    return () => { alive = false; };
  }, []);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (inboundOptions.length && !inboundIds.length) { setServerError(t('selectInbounds')); return; }
    if (!inboundOptions.length && !protocols.length) { setServerError(t('editProfileProtocols')); return; }
    setBusy(true);
    setServerError('');
    try {
      await api.editProfile(primary.id, {
        remark: remark.trim(),
        trafficLimitGB: Number(trafficGB) || 0,
        expireDays: Number(days) || 0,
        ...(expireDate ? { expireAt: new Date(`${expireDate}T23:59:59`).toISOString() } : {}),
        deviceLimit: Number(deviceLimit) || 0,
        userGroup: userGroup.trim(),
        notes,
        tags: tags.split(',').map((x) => x.trim()).filter(Boolean),
        externalRef: externalRef.trim(),
        enabled,
        ipLimit: Number(ipLimit) || 0,
        autoRenew,
        autoRenewDays: Number(autoRenewDays) || 0,
        autoRenewTrafficGB: Number(autoRenewTraffic) || 0,
        hardIpLimit,
        hardDeviceLimit,
        ...(inboundOptions.length
          ? { inboundIds }
          : { protocols, locationOutboundIds: locationIds }),
      });
      await onSaved();
      onClose();
    } catch (err) {
      setServerError(errorMessage(err, t));
    } finally {
      setBusy(false);
    }
  };
  const chip = (checked: boolean) => `badge cursor-pointer ${checked ? 'badge-blue' : ''}`;
  const chipStyle = { padding: '0.45rem 0.7rem' } as const;
  const checkStyle = { width: '1rem', height: '1rem', accentColor: 'var(--accent)', marginInlineEnd: '0.35rem' } as const;
  return (
    <Modal title={t('editProfileTitle')} onClose={onClose} wide>
      <form onSubmit={submit} className="flex flex-col gap-3">
        <p className="text-xs leading-6" style={{ color: 'var(--muted)' }}>{t('editProfileHint')}</p>
        <Field label={t('fieldRemark')}>
          <input className="input" value={remark} onChange={(e) => setRemark(e.target.value)} required maxLength={64} />
        </Field>
        <div className="form-grid-2">
          <Field label={t('fieldTraffic')}>
            <input className="input mono" dir="ltr" inputMode="decimal" value={trafficGB} onChange={(e) => setTrafficGB(e.target.value)} />
          </Field>
          <Field label={t('fieldDays')}>
            <input className="input mono" dir="ltr" inputMode="numeric" value={days} onChange={(e) => setDays(e.target.value)} />
          </Field>
          <Field label={t('editProfileExpireDate')}>
            <input className="input mono" dir="ltr" type="date" value={expireDate} onChange={(e) => setExpireDate(e.target.value)} />
          </Field>
          <Field label={t('fieldDeviceLimit')}>
            <input className="input mono" dir="ltr" inputMode="numeric" value={deviceLimit} onChange={(e) => setDeviceLimit(e.target.value)} />
          </Field>
          <Field label={t('fieldUserGroup')}>
            <input className="input" value={userGroup} onChange={(e) => setUserGroup(e.target.value)} maxLength={32} />
          </Field>
          <Field label={t('editProfileExternalRef')}>
            <input className="input mono" dir="ltr" value={externalRef} onChange={(e) => setExternalRef(e.target.value)} maxLength={128} />
          </Field>
        </div>
        <Field label={t('fieldNotes')}>
          <input className="input" value={notes} onChange={(e) => setNotes(e.target.value)} maxLength={500} />
        </Field>
        <Field label={t('fieldTags')}>
          <input className="input" value={tags} onChange={(e) => setTags(e.target.value)} />
        </Field>
        <label className="flex items-center gap-2 cursor-pointer text-sm font-semibold">
          <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} style={checkStyle} />
          {t('editProfileEnabled')}
        </label>
        <Field label={t('fieldIpLimit')}>
          <input className="input mono" dir="ltr" inputMode="numeric" value={ipLimit} onChange={(e) => setIpLimit(e.target.value)} />
        </Field>
        <div className="inner-card flex flex-col gap-2">
          <Switch checked={autoRenew} onChange={setAutoRenew} label={t('autoRenew')} />
          {autoRenew && (
            <div className="form-grid">
              <Field label={t('autoRenewDays')}>
                <input className="input mono" dir="ltr" inputMode="numeric" value={autoRenewDays} onChange={(e) => setAutoRenewDays(e.target.value)} />
              </Field>
              <Field label={t('autoRenewTraffic')}>
                <input className="input mono" dir="ltr" inputMode="decimal" value={autoRenewTraffic} onChange={(e) => setAutoRenewTraffic(e.target.value)} />
              </Field>
            </div>
          )}
          <Switch checked={hardIpLimit} onChange={setHardIpLimit} label={t('hardIpLimit')} />
          <Switch checked={hardDeviceLimit} onChange={setHardDeviceLimit} label={t('hardDeviceLimit')} />
        </div>
        {inboundOptions.length > 0 && (
          <InboundMultiSelect inbounds={inboundOptions} selected={inboundIds} onChange={setInboundIds} />
        )}
        {inboundOptions.length === 0 && (
        <Field label={t('editProfileProtocols')}>
          <div className="flex flex-wrap gap-1.5">
            {ALL_PROTOCOLS.map((proto) => {
              const checked = protocols.includes(proto);
              return (
                <label key={proto} className={chip(checked)} style={chipStyle}>
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={(e) => setProtocols((prev) => e.target.checked ? [...prev, proto] : prev.filter((x) => x !== proto))}
                    style={checkStyle}
                  />
                  {PROTOCOL_LABEL[proto]}
                </label>
              );
            })}
          </div>
        </Field>
        )}
        {inboundOptions.length === 0 && locationOptions.length > 0 && (
          <Field label={t('locationRotation')}>
            <div className="flex flex-wrap gap-1.5">
              {locationOptions.map((o) => {
                const checked = locationIds.includes(o.id);
                return (
                  <label key={o.id} className={chip(checked)} style={chipStyle}>
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={(e) => setLocationIds((prev) => e.target.checked ? [...prev, o.id] : prev.filter((x) => x !== o.id))}
                      style={checkStyle}
                    />
                    {o.name}{o.country ? ` · ${countryLabel(o.country, lang)}` : ''} · {o.type === 'tor' ? 'Tor' : 'Psiphon'}
                  </label>
                );
              })}
            </div>
            <span className="block text-xs leading-6 mt-1" style={{ color: 'var(--muted)' }}>{t('locationRotationHint')}</span>
          </Field>
        )}
        {serverError && (
          <p className="text-sm font-semibold" style={{ color: 'var(--error)' }} role="alert">{serverError}</p>
        )}
        <div className="flex gap-2">
          <button type="button" className="btn flex-1" onClick={onClose} disabled={busy}>{t('cancel')}</button>
          <button type="submit" className="btn btn-primary flex-1" disabled={busy}>
            {busy && <Loader2 size={16} className="spin" />}
            {t('save')}
          </button>
        </div>
      </form>
    </Modal>
  );
}

/** One card per user/profile; protocols live inside it as rows (1.1.7). */
function ProfileCard({
  profile,
  selected,
  onSelectProfile,
  actions,
}: {
  profile: Profile;
  selected: boolean;
  onSelectProfile: (profile: Profile, checked: boolean) => void;
  actions: ConfigActions;
}) {
  const { t, lang } = useUi();
  const primary = profile.primary;
  const [expanded, setExpanded] = useState(false);
  return (
    <article className={`card profile-card flex flex-col gap-2.5 ${selected ? 'card-selected' : ''}`}>
      <div className="flex items-start gap-3">
        <span className="icon-well" aria-hidden="true">
          <ShieldCheck size={21} />
        </span>
        <div className="min-w-0 flex-1">
          <h3 className="font-bold truncate" style={{ fontSize: '1.05rem' }}>
            {profile.remark}
          </h3>
          <p className="text-xs mt-0.5 flex flex-wrap gap-1.5 items-center" style={{ color: 'var(--muted)' }}>
            <span className="badge badge-blue">
              {t('profileProtocols', { count: formatNumber(profile.members.length, lang) })}
            </span>
            {profile.userGroup && <span className="badge badge-blue">{profile.userGroup}</span>}
            {profile.online && <span className="badge badge-green"><span className="dot" />{t('onlineNow')}</span>}
            {(primary.deviceLimit || (primary.recentIpCount ?? 0) > 0) && (
              <span
                className={primary.overDeviceLimit ? 'badge badge-red' : 'badge'}
                title={`${t('deviceOverLimit')} · ${t('deviceSeenIps')}: ${(primary.recentIpsMasked || []).join(', ') || '—'}`}
              >
                <Smartphone size={12} className="inline ms-1" />
                {t('deviceUsage')}: {formatNumber(primary.recentIpCount ?? 0, lang)}
                {primary.deviceLimit ? ` / ${formatNumber(primary.deviceLimit, lang)}` : ''}
              </span>
            )}
            {profile.waitingFirstUse && <span className="badge badge-amber">{t('waitingFirstUse')}</span>}
            <span>
              {t('profileRunning', {
                running: formatNumber(profile.runningCount, lang),
                count: formatNumber(profile.members.length, lang),
              })}
            </span>
          </p>
          <label className="flex items-center gap-1.5 mt-1 cursor-pointer w-fit">
            <input
              type="checkbox"
              checked={selected}
              onChange={(e) => onSelectProfile(profile, e.target.checked)}
              aria-label={`${t('selectProfile')} — ${profile.remark}`}
              style={{ width: '1.05rem', height: '1.05rem', accentColor: 'var(--accent)' }}
            />
            <span className="text-xs font-semibold" style={{ color: 'var(--muted)' }}>{t('selectProfile')}</span>
          </label>
        </div>
        <StatusBadge status={profile.status} />
      </div>

      {(profile.tags.length > 0 || profile.notes) && (
        <div className="flex flex-wrap gap-1.5 items-center">
          {profile.tags.map((tag) => (
            <span key={tag} className="badge badge-blue">{tag}</span>
          ))}
          {profile.notes && (
            <span className="text-xs" style={{ color: 'var(--muted)' }}>{profile.notes}</span>
          )}
        </div>
      )}

      <div>
        <p className="text-xs font-semibold mb-1" style={{ color: 'var(--muted)' }}>
          {t('profileTotalTraffic')}
        </p>
        <TrafficBar usedBytes={profile.totalUsedBytes} limitGB={profile.totalLimitGB} />
        <p className="text-xs mt-1.5" style={{ color: 'var(--muted)' }}>
          {t('profileNearestExpiry')}: <ExpiryText expireAt={profile.nearestExpireAt} />
        </p>
      </div>

      <button
        type="button"
        className="btn btn-sm w-full"
        aria-expanded={expanded}
        onClick={() => setExpanded((v) => !v)}
      >
        {expanded ? t('hideProfileConfigs') : t('showProfileConfigs', { count: formatNumber(profile.members.length, lang) })}
        <span aria-hidden="true" style={{ display: 'inline-block', transform: expanded ? 'rotate(180deg)' : undefined, transition: 'transform 150ms' }}>▾</span>
      </button>
      {expanded && (
      <div className="protocol-list">
        {profile.members.map((config) => (
          <ProtocolRow key={config.id} config={config} actions={actions} />
        ))}
      </div>
      )}

      {profile.members.filter((m) => protocolOf(m) === 'vless').length < 3 && (
        <button
          type="button"
          className="btn btn-sm w-full"
          onClick={() => actions.onAddRealityRotation(profile)}
        >
          <Plus size={15} />
          {t('addRealityRotation')}
        </button>
      )}
      {profile.missingProtocols.length > 0 && (
        <div>
          <p className="text-xs font-semibold mb-1.5" style={{ color: 'var(--muted)' }}>
            {t('addProtocolToProfile')}
          </p>
          <div className="flex flex-wrap gap-1.5">
            <button
              type="button"
              className="btn btn-sm btn-primary"
              onClick={() => actions.onAddProtocol(primary, 'all')}
            >
              <Plus size={15} />
              {t('addAllProtocols')}
            </button>
            {profile.missingProtocols.map((proto) => (
              <button
                key={proto}
                type="button"
                className="btn btn-sm"
                onClick={() => actions.onAddProtocol(primary, proto)}
              >
                <Plus size={15} />
                {['mtproto', 'http', 'socks', 'dokodemo', 'tun'].includes(proto) ? PROTOCOL_LABEL[proto] : t(addProtocolLabelKey(proto))}
              </button>
            ))}
          </div>
        </div>
      )}

      <div
        className="flex flex-wrap gap-1.5"
        style={{ borderTop: '1px solid var(--border)', paddingTop: '0.65rem' }}
      >
        <button type="button" className="btn btn-sm btn-primary" onClick={() => actions.onShare(primary)}>
          <Share2 size={15} />
          {t('shareSub')}
        </button>
        <button type="button" className="btn btn-sm" onClick={() => actions.onQr(primary)}>
          <QrCode size={15} />
          {t('qrCode')}
        </button>
        <button type="button" className="btn btn-sm" onClick={() => actions.onEditProfile(profile)}>
          <Pencil size={15} />
          {t('editProfile')}
        </button>
        <button type="button" className="btn btn-sm" onClick={() => actions.onRenewProfile(profile)}>
          <CalendarClock size={15} />
          {t('renewProfile')}
        </button>
        <span className="flex-1" />
        <button
          type="button"
          className="btn btn-sm btn-danger"
          onClick={() => actions.onDeleteProfile(profile)}
        >
          <Trash2 size={15} />
          {t('deleteProfile')}
        </button>
      </div>
    </article>
  );
}

type SortKey = 'newest' | 'name' | 'port' | 'expiry' | 'usage';
type ModalState =
  | { kind: 'create' }
  | { kind: 'edit'; config: AnyTlsConfig }
  | { kind: 'editProfile'; profile: Profile }
  | { kind: 'bulkCreate' }
  | { kind: 'qr'; config: AnyTlsConfig }
  | { kind: 'renew'; config: AnyTlsConfig }
  | { kind: 'bulkRenew' }
  | { kind: 'logs'; config: AnyTlsConfig }
  | { kind: 'settings' }
  | { kind: 'install' }
  | null;


/* ------------------------------------------------------------------ */
/* Live logs + one-click diagnostic report                             */
/* ------------------------------------------------------------------ */

function formatLogEntries(entries: LiveLogEntry[]): string {
  return entries
    .map((e) => `[${e.t}] [${e.level}] [${e.sourceLabel}] ${e.message}`)
    .join('\n');
}

function downloadTextFile(text: string, filename: string): void {
  const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 4000);
}

async function shareOrDownload(title: string, text: string, filename: string): Promise<boolean> {
  const nav = navigator as Navigator & {
    share?: (data: { title: string; text: string }) => Promise<void>;
  };
  if (typeof nav.share === 'function') {
    try {
      await nav.share({ title, text });
      return true;
    } catch (err: any) {
      if (err && err.name === 'AbortError') return true; // user cancelled
    }
  }
  downloadTextFile(text, filename);
  return false;
}


/* ------------------------------------------------------------------ */
/* TLS center (1.2.0): panel certificate + Reality destinations +      */
/* AnyTLS SNIs + per-config TLS/SNI selections, in one place.          */
/* ------------------------------------------------------------------ */

function TlsCatalogCard({
  title,
  entries,
  domains,
  setDomains,
}: {
  title: string;
  entries: TlsCenterView['realityDests'];
  domains: string[];
  setDomains: (value: string[]) => void;
}) {
  const { t, lang, toast } = useUi();
  const [draft, setDraft] = useState('');
  const usedCount = (domain: string) =>
    entries.find((e) => e.domain === domain)?.usedBy.length || 0;
  const add = () => {
    const d = draft.trim().toLowerCase();
    if (!HOSTNAME_RE.test(d)) return toast(t('tlsInvalidDomain'), 'error');
    if (domains.includes(d)) return toast(t('tlsDuplicateDomain'), 'error');
    if (domains.length >= 24) return toast(t('tlsCatalogFull'), 'error');
    setDomains([...domains, d]);
    setDraft('');
  };
  return (
    <section className="card p-4 flex flex-col gap-3 min-w-0">
      <h2 className="text-base font-bold flex items-center gap-2 min-w-0">
        <ShieldCheck size={18} style={{ color: 'var(--accent)', flex: 'none' }} />
        <span className="min-w-0">{title}</span>
        <span className="badge badge-blue mono" dir="ltr">{formatNumber(domains.length, lang)}</span>
      </h2>
      <ul className="flex flex-col gap-1.5 min-w-0">
        {domains.map((d) => (
          <li
            key={d}
            className="flex flex-wrap items-center gap-x-2 gap-y-1 rounded-xl px-3 py-2 min-w-0"
            style={{ background: 'var(--surface2)', border: '1px solid var(--border)' }}
          >
            <span className="mono font-bold text-sm break-all min-w-0" dir="ltr" style={{ textAlign: 'start' }}>
              {d}
            </span>
            <span
              className={`badge ${usedCount(d) > 0 ? 'badge-green' : ''}`}
              style={{ marginInlineStart: 'auto' }}
            >
              {usedCount(d) > 0
                ? t('tlsUsedBy', { count: formatNumber(usedCount(d), lang) })
                : t('tlsNotUsed')}
            </span>
            <button
              type="button"
              className="icon-btn"
              aria-label={`${t('tlsRemove')}: ${d}`}
              title={t('tlsRemove')}
              onClick={() => {
                if (domains.length <= 1) return toast(t('tlsCatalogEmpty'), 'error');
                setDomains(domains.filter((x) => x !== d));
              }}
            >
              <X size={15} />
            </button>
          </li>
        ))}
      </ul>
      <div className="flex gap-2 min-w-0">
        <input
          className="input mono min-w-0"
          dir="ltr"
          placeholder={t('tlsDomainPlaceholder')}
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter') {
              e.preventDefault();
              add();
            }
          }}
          aria-label={t('tlsAddDomain')}
        />
        <button type="button" className="btn btn-sm shrink-0" onClick={add}>
          <Plus size={15} />
          {t('tlsAddDomain')}
        </button>
      </div>
    </section>
  );
}

function TlsCenterSection({ onOpenSettings }: { onOpenSettings: () => void }) {
  const { t, lang, toast } = useUi();
  const [view, setView] = useState<TlsCenterView | null>(null);
  const [realityDests, setRealityDests] = useState<string[]>([]);
  const [anytlsSnis, setAnytlsSnis] = useState<string[]>([]);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [saving, setSaving] = useState(false);

  const apply = useCallback((next: TlsCenterView) => {
    setView(next);
    setRealityDests(next.realityDests.map((e) => e.domain));
    setAnytlsSnis(next.anytlsSnis.map((e) => e.domain));
  }, []);

  const load = useCallback(async () => {
    setBusy(true);
    try {
      apply(await api.getTlsCenter());
      setError('');
    } catch (err) {
      setError(errorMessage(err, t) || t('tlsLoadFailed'));
    } finally {
      setBusy(false);
    }
  }, [apply, t]);

  useEffect(() => {
    void load();
  }, [load]);

  const dirty =
    view !== null &&
    (JSON.stringify(realityDests) !== JSON.stringify(view.realityDests.map((e) => e.domain)) ||
      JSON.stringify(anytlsSnis) !== JSON.stringify(view.anytlsSnis.map((e) => e.domain)));

  const save = async () => {
    setSaving(true);
    try {
      apply(await api.updateTlsCenter({ realityDests, anytlsSnis }));
      toast(t('tlsSaved'));
    } catch (err) {
      toast(errorMessage(err, t), 'error');
    } finally {
      setSaving(false);
    }
  };

  const cert = view?.panelCert;
  const sourceLabel = (source?: TlsSource) =>
    source === 'panel'
      ? t('tlsSourcePanel')
      : source === 'self-signed'
        ? t('tlsSourceSelfSigned')
        : t('tlsSourceAuto');
  const certModeLabel = (mode?: string) =>
    mode === 'domain'
      ? t('tlsCertModeDomain')
      : mode === 'pinSHA256'
        ? t('tlsCertModePin')
        : t('tlsCertModeNone');

  return (
    <div className="flex flex-col gap-4 min-w-0">
      <section className="card page-head">
        <div className="min-w-0 flex-1">
          <h1>{t('tlsCenterTitle')}</h1>
          <p className="subtitle">{t('tlsCenterSubtitle')}</p>
        </div>
        <button type="button" className="btn" onClick={() => void load()} disabled={busy}>
          <RefreshCw size={16} className={busy ? 'spin' : ''} />
          {t('refresh')}
        </button>
      </section>

      {error && (
        <div className="card p-4 flex flex-wrap items-center gap-3" style={{ borderColor: 'var(--error)' }} role="alert">
          <AlertTriangle size={18} style={{ color: 'var(--error)' }} />
          <p className="text-sm font-semibold flex-1 min-w-0">{error}</p>
          <button type="button" className="btn btn-sm" onClick={() => void load()}>
            {t('retry')}
          </button>
        </div>
      )}

      {!view && !error && (
        <section className="card p-6 flex items-center gap-3">
          <Loader2 size={18} className="spin" />
          <span className="text-sm font-semibold">{t('loading')}</span>
        </section>
      )}

      {view && cert && (
        <>
          <section className="card p-4 flex flex-col gap-3 min-w-0">
            <h2 className="text-base font-bold flex flex-wrap items-center gap-2 min-w-0">
              <Lock size={18} style={{ color: 'var(--accent)', flex: 'none' }} />
              <span>{t('tlsPanelCert')}</span>
              <span className={`badge ${cert.active ? 'badge-green' : 'badge-red'}`}>
                {cert.active ? t('tlsCertActive') : t('tlsCertNone')}
              </span>
            </h2>
            {cert.domain ? (
              <div className="grid sm:grid-cols-2 gap-x-4 gap-y-2 text-sm min-w-0">
                <p className="min-w-0">
                  <span style={{ color: 'var(--muted)' }}>{t('sslDomain')}: </span>
                  <span className="mono font-bold break-all" dir="ltr">{cert.domain}</span>
                </p>
                <p className="min-w-0">
                  <span style={{ color: 'var(--muted)' }}>{t('sslIssuer')}: </span>
                  <span className="break-all">{cert.issuer || '—'}</span>
                </p>
                <p className="min-w-0">
                  <span style={{ color: 'var(--muted)' }}>{t('sslIssued')}: </span>
                  {formatDate(cert.issuedAt, lang)}
                </p>
                <p className="min-w-0">
                  <span style={{ color: 'var(--muted)' }}>{t('sslExpires')}: </span>
                  {formatDate(cert.expiresAt, lang)}
                  {cert.daysLeft !== null && (
                    <span className="badge badge-blue" style={{ marginInlineStart: 6 }}>
                      {t('sslDaysLeft', { days: formatNumber(cert.daysLeft, lang) })}
                    </span>
                  )}
                </p>
                <p className="min-w-0">
                  <span style={{ color: 'var(--muted)' }}>{t('tlsAcmeMethod')}: </span>
                  <span className="mono break-all" dir="ltr">{cert.provider}</span>
                  <span className="block text-xs mt-0.5" style={{ color: 'var(--muted)' }}>
                    {cert.acmeMethod}
                  </span>
                </p>
                <p className="min-w-0">
                  <span style={{ color: 'var(--muted)' }}>{t('sslCertDomains')}: </span>
                  <span className="mono break-all" dir="ltr">
                    {cert.certDomains.length ? cert.certDomains.join(', ') : cert.domain}
                  </span>
                </p>
              </div>
            ) : (
              <p className="text-sm leading-7" style={{ color: 'var(--muted)' }}>
                {t('tlsCertNoneHint')}
              </p>
            )}
            <div>
              <button type="button" className="btn btn-sm" onClick={onOpenSettings}>
                <Settings size={15} />
                {t('tlsOpenSettings')}
              </button>
            </div>
          </section>

          <div className="grid lg:grid-cols-2 gap-4 min-w-0">
            <TlsCatalogCard
              title={t('tlsRealityDests')}
              entries={view.realityDests}
              domains={realityDests}
              setDomains={setRealityDests}
            />
            <TlsCatalogCard
              title={t('tlsAnytlsSnis')}
              entries={view.anytlsSnis}
              domains={anytlsSnis}
              setDomains={setAnytlsSnis}
            />
          </div>
          <p className="text-xs leading-6" style={{ color: 'var(--muted)' }}>
            {t('tlsCatalogHint')}
          </p>
          {dirty && (
            <button
              type="button"
              className="btn btn-primary w-full"
              onClick={() => void save()}
              disabled={saving}
            >
              {saving && <Loader2 size={16} className="spin" />}
              {t('save')}
            </button>
          )}

          <section className="card p-4 flex flex-col gap-3 min-w-0">
            <h2 className="text-base font-bold flex items-center gap-2 min-w-0">
              <List size={18} style={{ color: 'var(--accent)', flex: 'none' }} />
              <span className="min-w-0">{t('tlsSelections')}</span>
            </h2>
            {view.selections.length === 0 ? (
              <p className="text-sm" style={{ color: 'var(--muted)' }}>
                {t('tlsSelectionsEmpty')}
              </p>
            ) : (
              <ul className="flex flex-col gap-1.5 min-w-0">
                {view.selections.map((sel) => (
                  <li
                    key={sel.id}
                    className="flex flex-wrap items-center gap-x-2 gap-y-1 rounded-xl px-3 py-2 min-w-0"
                    style={{ background: 'var(--surface2)', border: '1px solid var(--border)' }}
                  >
                    <span className="font-bold text-sm break-all min-w-0">{sel.remark}</span>
                    <span className={`badge proto-badge proto-${sel.protocol}`}>
                      {PROTOCOL_LABEL[sel.protocol]}
                    </span>
                    <span className="mono text-xs" dir="ltr" style={{ color: 'var(--muted)' }}>
                      :{sel.port}
                    </span>
                    <span className="mono text-sm break-all min-w-0" dir="ltr" style={{ textAlign: 'start' }}>
                      {(sel.sniList && sel.sniList.length > 1
                        ? sel.sniList.join(' · ')
                        : sel.serverName) || '—'}
                    </span>
                    {sel.tlsSource && (
                      <span
                        className={`badge ${sel.certMode === 'domain' ? 'badge-green' : sel.certMode === 'pinSHA256' ? 'badge-blue' : 'badge-red'}`}
                        style={{ marginInlineStart: 'auto' }}
                      >
                        {sourceLabel(sel.tlsSource)} · {certModeLabel(sel.certMode)}
                      </span>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </section>
        </>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Outbounds + routing (1.2.5): chained SOCKS/HTTP, WARP/WireGuard,   */
/* domain/IP/protocol rules, default outbound, honest engine matrix.  */
/* Secrets are write-only: empty keeps the stored value.              */
/* ------------------------------------------------------------------ */

interface OutboundDraft extends OutboundEntry {
  password: string;
  privateKey: string;
  authKey: string;
  reservedText: string;
  advertiseRoutesText: string;
}
interface RoutingRuleDraft extends RoutingRule {
  domainsText: string;
  ipsText: string;
}

const ROUTING_PROTOCOL_OPTIONS: RoutingProtocol[] = [
  'http', 'tls', 'quic', 'dns', 'bittorrent', 'ssh', 'rdp', 'ntp', 'stun',
];

const PSIPHON_REGIONS = ['AT','AU','BE','BR','CA','CH','CZ','DE','DK','ES','FR','GB','ID','IE','IN','IT','JP','LT','NL','NO','PL','RO','RS','SE','SG','US'];
function countryOptions(lang: string): Array<{ code: string; label: string }> {
  let codes: string[] = [];
  try {
    codes = ((Intl as any).supportedValuesOf?.('region') as string[] | undefined) || [];
  } catch { codes = []; }
  if (!codes.length) codes = ['NL', 'DE', 'US', 'GB', 'FR', 'SE', 'CH', 'CA', 'JP', 'SG', 'AU', 'FI', 'NO', 'AT', 'ES', 'IT'];
  let names: Intl.DisplayNames | null = null;
  try { names = new Intl.DisplayNames([lang === 'fa' ? 'fa' : 'en'], { type: 'region' }); } catch { names = null; }
  return codes
    .filter((c) => /^[A-Z]{2}$/.test(c))
    .map((code) => ({ code, label: `${names?.of(code) || code} (${code})` }))
    .sort((a, b) => a.label.localeCompare(b.label, lang === 'fa' ? 'fa' : 'en'));
}
function countryLabel(code: string | undefined, lang: string): string {
  if (!code) return '';
  try {
    const names = new Intl.DisplayNames([lang === 'fa' ? 'fa' : 'en'], { type: 'region' });
    return `${names.of(code) || code} (${code})`;
  } catch { return code; }
}

function OutboundsSection() {
  const { t, lang, toast } = useUi();
  const [view, setView] = useState<OutboundView | null>(null);
  const [outbounds, setOutbounds] = useState<OutboundDraft[]>([]);
  const [defaultId, setDefaultId] = useState('direct');
  const [rules, setRules] = useState<RoutingRuleDraft[]>([]);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [saving, setSaving] = useState(false);
  const [psiphonBase, setPsiphonBase] = useState('');
  const [testingId, setTestingId] = useState('');
  const countries = useMemo(() => countryOptions(lang), [lang]);

  const apply = useCallback((next: OutboundView) => {
    setView(next);
    setPsiphonBase('');
    setOutbounds(
      next.outbounds.map((o) => ({
        ...o,
        password: '',
        privateKey: '',
        authKey: '',
        reservedText: o.reserved ? o.reserved.join(',') : '',
        advertiseRoutesText: (o.advertiseRoutes || []).join('\n'),
      })),
    );
    setDefaultId(next.defaultOutboundId);
    setRules(
      next.rules.map((r) => ({
        ...r,
        domainsText: r.domains.join('\n'),
        ipsText: r.ips.join('\n'),
      })),
    );
  }, []);

  const load = useCallback(async () => {
    setBusy(true);
    try {
      apply(await api.getOutbounds());
      setError('');
    } catch (err) {
      setError(errorMessage(err, t) || t('obLoadFailed'));
    } finally {
      setBusy(false);
    }
  }, [apply, t]);

  useEffect(() => {
    void load();
  }, [load]);

  // Live sidecar status refresh without clobbering drafts.
  useEffect(() => {
    const timer = setInterval(() => {
      void api.getOutbounds().then((next) => setView(next)).catch(() => {});
    }, 15000);
    return () => clearInterval(timer);
  }, []);

  const payload = useCallback(() => ({
    outbounds: outbounds.map((o) => ({
      id: o.id,
      name: o.type === 'direct' ? 'Direct' : o.name,
      type: o.type,
      enabled: o.type === 'direct' ? true : o.enabled,
      host: o.host || '',
      port: o.port || '',
      username: o.username || '',
      password: o.password,
      privateKey: o.privateKey,
      peerPublicKey: o.peerPublicKey || '',
      endpointHost: o.endpointHost || '',
      endpointPort: o.endpointPort || '',
      localAddress: o.localAddress || '',
      localAddress6: o.localAddress6 || '',
      reserved: o.reservedText.trim(),
      mtu: o.mtu || '',
      authKey: o.authKey,
      hostname: o.hostname || '',
      controlUrl: o.controlUrl || '',
      exitNode: o.exitNode || '',
      acceptRoutes: Boolean(o.acceptRoutes),
      advertiseExitNode: Boolean(o.advertiseExitNode),
      advertiseRoutes: o.advertiseRoutesText.split(/[\n,]/).map((x) => x.trim()).filter(Boolean),
      country: o.country || '',
    })),
    defaultOutboundId: defaultId,
    psiphonBaseConfig: psiphonBase,
    rules: rules.map((r) => ({
      id: r.id,
      name: r.name,
      enabled: r.enabled,
      outboundId: r.outboundId,
      domains: r.domainsText.split(/[\n,]/).map((d) => d.trim()).filter(Boolean),
      ips: r.ipsText.split(/[\n,]/).map((d) => d.trim()).filter(Boolean),
      protocols: r.protocols,
      network: r.network,
    })),
  }), [outbounds, defaultId, rules, psiphonBase]);

  const dirty = useMemo(() => {
    if (!view) return false;
    const current = JSON.stringify(payload());
    const saved = JSON.stringify({
      outbounds: view.outbounds.map((o) => ({
        id: o.id, name: o.type === 'direct' ? 'Direct' : o.name, type: o.type,
        enabled: o.type === 'direct' ? true : o.enabled,
        host: o.host || '', port: o.port || '', username: o.username || '',
        password: '', privateKey: '',
        peerPublicKey: o.peerPublicKey || '', endpointHost: o.endpointHost || '',
        endpointPort: o.endpointPort || '', localAddress: o.localAddress || '',
        localAddress6: o.localAddress6 || '',
        reserved: o.reserved ? o.reserved.join(',') : '', mtu: o.mtu || '',
        authKey: '', hostname: o.hostname || '', controlUrl: o.controlUrl || '',
        exitNode: o.exitNode || '', acceptRoutes: Boolean(o.acceptRoutes),
        advertiseExitNode: Boolean(o.advertiseExitNode),
        advertiseRoutes: o.advertiseRoutes || [],
        country: o.country || '',
      })),
      defaultOutboundId: view.defaultOutboundId,
      psiphonBaseConfig: '',
      rules: view.rules,
    });
    return current !== saved;
  }, [view, payload]);

  const save = async () => {
    setSaving(true);
    try {
      const next = await api.updateOutbounds(payload());
      apply(next);
      toast(t('obSaved', { count: formatNumber(next.restarted || 0, lang) }));
    } catch (err) {
      toast(errorMessage(err, t), 'error');
    } finally {
      setSaving(false);
    }
  };

  const testOutbound = async (id: string) => {
    setTestingId(id);
    try {
      const next = await api.testOutbound(id);
      setView(next);
    } catch (err) {
      toast(errorMessage(err, t), 'error');
    } finally {
      setTestingId('');
    }
  };

  const patchOutbound = (id: string, patch: Partial<OutboundDraft>) =>
    setOutbounds((prev) => prev.map((o) => (o.id === id ? { ...o, ...patch } : o)));
  const patchRule = (id: string, patch: Partial<RoutingRuleDraft>) =>
    setRules((prev) => prev.map((r) => (r.id === id ? { ...r, ...patch } : r)));

  const addOutbound = (type: 'socks' | 'http' | 'warp' | 'tailscale' | 'tor' | 'psiphon') => {
    const id = 'ob-' + Math.random().toString(36).slice(2, 10);
    const base: OutboundDraft = {
      id, name: '', type, enabled: true, hasPassword: false, hasPrivateKey: false, hasAuthKey: false,
      password: '', privateKey: '', authKey: '', reservedText: '', advertiseRoutesText: '',
      hostname: '', controlUrl: '', exitNode: '', acceptRoutes: true,
      advertiseExitNode: false, advertiseRoutes: [],
    };
    if (type === 'tor' || type === 'psiphon') {
      Object.assign(base, { name: type === 'tor' ? 'Tor NL' : 'Psiphon NL', country: 'NL' });
    } else if (type === 'tailscale') {
      Object.assign(base, { name: 'Tailscale' });
    } else if (type === 'warp') {
      Object.assign(base, {
        name: 'WARP', endpointHost: 'engage.cloudflareclient.com', endpointPort: 2408,
        localAddress: '172.16.0.2/32', mtu: 1280,
      });
    } else {
      Object.assign(base, { name: type === 'socks' ? 'SOCKS' : 'HTTP', host: '', port: type === 'socks' ? 1080 : 8080 });
    }
    setOutbounds((prev) => [...prev, base]);
  };

  const removeOutbound = (id: string) => {
    if (defaultId === id || rules.some((r) => r.outboundId === id)) {
      toast(t('obDeleteInUse'), 'error');
      return;
    }
    setOutbounds((prev) => prev.filter((o) => o.id !== id));
  };

  const addRule = () => {
    setRules((prev) => [
      ...prev,
      {
        id: 'rule-' + Math.random().toString(36).slice(2, 10),
        name: '', enabled: true, outboundId: defaultId,
        domains: [], ips: [], protocols: [], network: 'any',
        domainsText: '', ipsText: '',
      },
    ]);
  };

  const moveRule = (index: number, delta: number) => {
    setRules((prev) => {
      const next = [...prev];
      const target = index + delta;
      if (target < 0 || target >= next.length) return prev;
      [next[index], next[target]] = [next[target], next[index]];
      return next;
    });
  };

  const typeLabel = (type: OutboundType) =>
    type === 'direct' ? t('obTypeDirect')
      : type === 'socks' ? t('obTypeSocks')
        : type === 'http' ? t('obTypeHttp')
          : type === 'tailscale' ? t('obTypeTailscale')
            : type === 'tor' ? t('obTypeTor')
              : type === 'psiphon' ? t('obTypePsiphon')
                : t('obTypeWarp');
  const outboundName = (o: OutboundDraft) => (o.type === 'direct' ? t('obDirectName') : o.name || typeLabel(o.type));

  return (
    <div className="flex flex-col gap-4 min-w-0">
      <section className="card page-head">
        <div className="min-w-0 flex-1">
          <h1>{t('obTitle')}</h1>
          <p className="subtitle">{t('obSubtitle')}</p>
        </div>
        <button type="button" className="btn" onClick={() => void load()} disabled={busy}>
          <RefreshCw size={16} className={busy ? 'spin' : ''} />
          {t('refresh')}
        </button>
      </section>

      {error && (
        <div className="card p-4 flex flex-wrap items-center gap-3" style={{ borderColor: 'var(--error)' }} role="alert">
          <AlertTriangle size={18} style={{ color: 'var(--error)' }} />
          <p className="text-sm font-semibold flex-1 min-w-0">{error}</p>
          <button type="button" className="btn btn-sm" onClick={() => void load()}>
            {t('retry')}
          </button>
        </div>
      )}

      {!view && !error && (
        <section className="card p-6 flex items-center gap-3">
          <Loader2 size={18} className="spin" />
          <span className="text-sm font-semibold">{t('loading')}</span>
        </section>
      )}

      {view && (
        <>
          <p className="text-xs leading-6" style={{ color: 'var(--muted)' }}>{t('obHint')}</p>
          {(view.warnings || []).map((w) => (
            <p key={w} className="text-sm font-semibold rounded-xl p-3" style={{ background: 'var(--surface2)', border: '1px solid var(--connecting)' }} role="alert">
              {t('obUdpWarning')}
            </p>
          ))}

          <section className="card p-4 flex flex-col gap-3 min-w-0">
            <h2 className="text-base font-bold flex flex-wrap items-center gap-2 min-w-0">
              <Route size={18} style={{ color: 'var(--accent)', flex: 'none' }} />
              <span>{t('obList')}</span>
              <span className="badge badge-blue mono" dir="ltr">{formatNumber(outbounds.length, lang)}</span>
            </h2>
            <div className="grid md:grid-cols-2 gap-3 min-w-0">
              <Field label={t('obDefault')}>
                <select
                  className="input"
                  value={defaultId}
                  onChange={(e) => setDefaultId(e.target.value)}
                >
                  {outbounds.filter((o) => o.enabled).map((o) => (
                    <option key={o.id} value={o.id}>{outboundName(o)}</option>
                  ))}
                </select>
              </Field>
            </div>
            {outbounds.map((o) => (
              <div
                key={o.id}
                className="rounded-2xl p-3 flex flex-col gap-3 min-w-0"
                style={{ background: 'var(--surface2)', border: '1px solid var(--border)' }}
              >
                <div className="flex flex-wrap items-center gap-2 min-w-0">
                  <span className="badge badge-blue">{typeLabel(o.type)}</span>
                  {defaultId === o.id && <span className="badge badge-green">{t('obDefaultBadge')}</span>}
                  {(o.type === 'tor' || o.type === 'psiphon') && (() => {
                    const rt = view.runtime?.[o.id];
                    const state = rt?.state || 'down';
                    const label = state === 'ready' ? t('obStateReady') : state === 'starting' ? t('obStateStarting') : state === 'degraded' ? t('obStateDegraded') : t('obStateDown');
                    return (
                      <span className={`badge ${state === 'ready' ? 'badge-green' : state === 'down' ? 'badge-red' : 'badge-blue'}`}>
                        {label}{o.type === 'tor' && rt?.bootstrapPercent != null && state === 'starting' ? ` ${formatNumber(rt.bootstrapPercent, lang)}%` : ''}
                      </span>
                    );
                  })()}
                  <span className="font-bold text-sm break-all min-w-0">{outboundName(o)}</span>
                  <span className="flex-1" />
                  {o.type !== 'direct' && (
                    <>
                      <label className="flex items-center gap-2 cursor-pointer text-sm font-semibold">
                        <input
                          type="checkbox"
                          checked={o.enabled}
                          onChange={(e) => {
                            if (!e.target.checked && defaultId === o.id) setDefaultId('direct');
                            patchOutbound(o.id, { enabled: e.target.checked });
                          }}
                          style={{ width: '1.05rem', height: '1.05rem', accentColor: 'var(--accent)' }}
                        />
                        {t('obEnabled')}
                      </label>
                      <button
                        type="button"
                        className="icon-btn"
                        aria-label={`${t('obDelete')}: ${outboundName(o)}`}
                        title={t('obDelete')}
                        onClick={() => removeOutbound(o.id)}
                      >
                        <Trash2 size={15} />
                      </button>
                    </>
                  )}
                </div>
                {o.type !== 'direct' && (
                  <div className="grid sm:grid-cols-2 gap-3 min-w-0">
                    <Field label={t('obName')}>
                      <input className="input" value={o.name} onChange={(e) => patchOutbound(o.id, { name: e.target.value })} />
                    </Field>
                    {(o.type === 'socks' || o.type === 'http') && (
                      <>
                        <Field label={t('obHost')}>
                          <input className="input mono" dir="ltr" value={o.host || ''} onChange={(e) => patchOutbound(o.id, { host: e.target.value })} placeholder="proxy.example.com" />
                        </Field>
                        <Field label={t('obPort')}>
                          <input className="input mono" dir="ltr" inputMode="numeric" value={o.port || ''} onChange={(e) => patchOutbound(o.id, { port: Number(e.target.value) || undefined })} />
                        </Field>
                        <Field label={t('obUsername')}>
                          <input className="input mono" dir="ltr" autoComplete="off" value={o.username || ''} onChange={(e) => patchOutbound(o.id, { username: e.target.value })} />
                        </Field>
                        <Field label={t('obPassword')}>
                          <input
                            className="input mono" dir="ltr" type="password" autoComplete="new-password"
                            value={o.password}
                            placeholder={o.hasPassword ? t('obSecretKeep') : ''}
                            onChange={(e) => patchOutbound(o.id, { password: e.target.value })}
                          />
                        </Field>
                        {o.type === 'http' && (
                          <p className="text-xs leading-6 sm:col-span-2" style={{ color: 'var(--muted)' }}>{t('obHttpUdpHint')}</p>
                        )}
                      </>
                    )}
                    {o.type === 'warp' && (
                      <>
                        <Field label={t('obWarpPrivateKey')}>
                          <input
                            className="input mono" dir="ltr" type="password" autoComplete="new-password"
                            value={o.privateKey}
                            placeholder={o.hasPrivateKey ? t('obSecretKeep') : ''}
                            onChange={(e) => patchOutbound(o.id, { privateKey: e.target.value })}
                          />
                        </Field>
                        <Field label={t('obWarpPeerKey')}>
                          <input className="input mono" dir="ltr" autoComplete="off" value={o.peerPublicKey || ''} onChange={(e) => patchOutbound(o.id, { peerPublicKey: e.target.value })} />
                        </Field>
                        <Field label={t('obWarpEndpointHost')}>
                          <input className="input mono" dir="ltr" value={o.endpointHost || ''} onChange={(e) => patchOutbound(o.id, { endpointHost: e.target.value })} />
                        </Field>
                        <Field label={t('obWarpEndpointPort')}>
                          <input className="input mono" dir="ltr" inputMode="numeric" value={o.endpointPort || ''} onChange={(e) => patchOutbound(o.id, { endpointPort: Number(e.target.value) || undefined })} />
                        </Field>
                        <Field label={t('obWarpLocalAddress')}>
                          <input className="input mono" dir="ltr" value={o.localAddress || ''} onChange={(e) => patchOutbound(o.id, { localAddress: e.target.value })} placeholder="172.16.0.2/32" />
                        </Field>
                        <Field label={t('obWarpLocalAddress6')}>
                          <input className="input mono" dir="ltr" value={o.localAddress6 || ''} onChange={(e) => patchOutbound(o.id, { localAddress6: e.target.value })} placeholder="2606:4700:110::2/128" />
                        </Field>
                        <Field label={t('obWarpReserved')}>
                          <input className="input mono" dir="ltr" value={o.reservedText} onChange={(e) => patchOutbound(o.id, { reservedText: e.target.value })} placeholder="1,2,3" />
                        </Field>
                        <Field label={t('obWarpMtu')}>
                          <input className="input mono" dir="ltr" inputMode="numeric" value={o.mtu || ''} onChange={(e) => patchOutbound(o.id, { mtu: Number(e.target.value) || undefined })} />
                        </Field>
                        <p className="text-xs leading-6 sm:col-span-2" style={{ color: 'var(--muted)' }}>{t('obWarpHint')}</p>
                      </>
                    )}
                    {o.type === 'tailscale' && (
                      <>
                        <Field label={t('obTsAuthKey')}>
                          <input
                            className="input mono" dir="ltr" type="password" autoComplete="new-password"
                            value={o.authKey}
                            placeholder={o.hasAuthKey ? t('obSecretKeep') : 'tskey-…'}
                            onChange={(e) => patchOutbound(o.id, { authKey: e.target.value })}
                          />
                          <span className="block text-xs leading-6 mt-1" style={{ color: 'var(--muted)' }}>{t('obTsAuthKeyHint')}</span>
                        </Field>
                        <Field label={t('obTsHostname')}>
                          <input className="input mono" dir="ltr" value={o.hostname || ''} onChange={(e) => patchOutbound(o.id, { hostname: e.target.value })} placeholder="tipui-nl" />
                        </Field>
                        <Field label={t('obTsControlUrl')}>
                          <input className="input mono" dir="ltr" value={o.controlUrl || ''} onChange={(e) => patchOutbound(o.id, { controlUrl: e.target.value })} placeholder="https://headscale.example.com" />
                        </Field>
                        <Field label={t('obTsExitNode')}>
                          <input className="input mono" dir="ltr" value={o.exitNode || ''} onChange={(e) => patchOutbound(o.id, { exitNode: e.target.value })} placeholder="exit-node / 100.x.y.z" />
                        </Field>
                        <Field label={t('obTsAdvertiseRoutes')}>
                          <textarea className="input mono" dir="ltr" rows={2} value={o.advertiseRoutesText} onChange={(e) => patchOutbound(o.id, { advertiseRoutesText: e.target.value })} placeholder={'192.168.1.0/24'} />
                        </Field>
                        <div className="flex flex-col gap-2">
                          <label className="flex items-center gap-2 cursor-pointer text-sm font-semibold">
                            <input type="checkbox" checked={Boolean(o.acceptRoutes)} onChange={(e) => patchOutbound(o.id, { acceptRoutes: e.target.checked })} style={{ width: '1.05rem', height: '1.05rem', accentColor: 'var(--accent)' }} />
                            {t('obTsAcceptRoutes')}
                          </label>
                          <label className="flex items-center gap-2 cursor-pointer text-sm font-semibold">
                            <input type="checkbox" checked={Boolean(o.advertiseExitNode)} onChange={(e) => patchOutbound(o.id, { advertiseExitNode: e.target.checked })} style={{ width: '1.05rem', height: '1.05rem', accentColor: 'var(--accent)' }} />
                            {t('obTsAdvertiseExit')}
                          </label>
                        </div>
                        <p className="text-xs leading-6 sm:col-span-2" style={{ color: 'var(--muted)' }}>{t('obTsHint')}</p>
                      </>
                    )}
                    {(o.type === 'tor' || o.type === 'psiphon') && (
                      <>
                        <Field label={t('obCountry')}>
                          <select className="input" value={o.country || 'NL'} onChange={(e) => patchOutbound(o.id, { country: e.target.value })}>
                            {(o.type === 'psiphon' ? countries.filter((c) => PSIPHON_REGIONS.includes(c.code)) : countries).map((c) => (
                              <option key={c.code} value={c.code}>{c.label}</option>
                            ))}
                          </select>
                        </Field>
                        <div className="flex flex-col gap-2 min-w-0">
                          <span className="field-label">{t('obExitReal')}</span>
                          {(() => {
                            const rt = view.runtime?.[o.id];
                            const binaryOk = o.type === 'tor' ? view.binaries?.tor : view.binaries?.psiphon;
                            return (
                              <>
                                <span className="text-sm font-semibold break-all" dir="auto">
                                  {rt?.exitIp
                                    ? <><span className="mono" dir="ltr">{rt.exitIp}</span>{rt.exitCountry ? ` · ${countryLabel(rt.exitCountry, lang)}` : ''}{rt.latencyMs != null ? ` · ${formatNumber(rt.latencyMs, lang)}ms` : ''}</>
                                    : (rt?.reason || t('obStateDown'))}
                                </span>
                                {rt?.exitIp && rt.reason && (
                                  <span className="text-xs leading-6" style={{ color: 'var(--muted)' }}>{rt.reason}</span>
                                )}
                                {!binaryOk && (
                                  <span className="text-xs leading-6 font-semibold" style={{ color: 'var(--error)' }}>{t('obBinaryMissing')}</span>
                                )}
                                {o.type === 'psiphon' && !view.hasPsiphonBaseConfig && !psiphonBase && (
                                  <span className="text-xs leading-6" style={{ color: 'var(--muted)' }}>{t('obPsiphonBaseMissing')}</span>
                                )}
                                <button type="button" className="btn btn-sm w-fit" disabled={testingId === o.id || dirty} onClick={() => void testOutbound(o.id)}>
                                  {testingId === o.id && <Loader2 size={15} className="spin" />}
                                  {testingId === o.id ? t('obTesting') : t('obTest')}
                                </button>
                              </>
                            );
                          })()}
                        </div>
                        <p className="text-xs leading-6 sm:col-span-2" style={{ color: 'var(--muted)' }}>{t('obLocationHint')}</p>
                      </>
                    )}
                  </div>
                )}
              </div>
            ))}
            <div className="flex flex-wrap gap-2">
              <button type="button" className="btn btn-sm" onClick={() => addOutbound('socks')}>
                <Plus size={15} />{t('obAddSocks')}
              </button>
              <button type="button" className="btn btn-sm" onClick={() => addOutbound('http')}>
                <Plus size={15} />{t('obAddHttp')}
              </button>
              <button type="button" className="btn btn-sm" onClick={() => addOutbound('warp')}>
                <Plus size={15} />{t('obAddWarp')}
              </button>
              <button type="button" className="btn btn-sm" onClick={() => addOutbound('tailscale')}>
                <Plus size={15} />{t('obAddTailscale')}
              </button>
              <button type="button" className="btn btn-sm" onClick={() => addOutbound('tor')}>
                <Plus size={15} />{t('obAddTor')}
              </button>
              <button type="button" className="btn btn-sm" onClick={() => addOutbound('psiphon')}>
                <Plus size={15} />{t('obAddPsiphon')}
              </button>
            </div>
            {outbounds.some((o) => o.type === 'psiphon') && (
              <Field label={t('obPsiphonBase')}>
                <textarea
                  className="input mono" dir="ltr" rows={4} autoComplete="off"
                  value={psiphonBase}
                  placeholder={view.hasPsiphonBaseConfig ? `${t('obPsiphonBaseSaved')} — ${t('obSecretKeep')}` : '{"PropagationChannelId":"…"}'}
                  onChange={(e) => setPsiphonBase(e.target.value)}
                />
                <span className="block text-xs leading-6 mt-1" style={{ color: 'var(--muted)' }}>{t('obPsiphonBaseHint')}</span>
              </Field>
            )}
          </section>

          <section className="card p-4 flex flex-col gap-3 min-w-0">
            <h2 className="text-base font-bold flex flex-wrap items-center gap-2 min-w-0">
              <List size={18} style={{ color: 'var(--accent)', flex: 'none' }} />
              <span>{t('obRules')}</span>
              <span className="badge badge-blue mono" dir="ltr">{formatNumber(rules.length, lang)}</span>
            </h2>
            {rules.length === 0 && (
              <p className="text-sm" style={{ color: 'var(--muted)' }}>{t('obRulesEmpty')}</p>
            )}
            {rules.map((r, index) => (
              <div
                key={r.id}
                className="rounded-2xl p-3 flex flex-col gap-3 min-w-0"
                style={{ background: 'var(--surface2)', border: '1px solid var(--border)' }}
              >
                <div className="flex flex-wrap items-center gap-2 min-w-0">
                  <span className="badge badge-blue mono" dir="ltr">{formatNumber(index + 1, lang)}</span>
                  <span className="font-bold text-sm break-all min-w-0">{r.name || t('obRuleName')}</span>
                  <span className="flex-1" />
                  <button type="button" className="icon-btn" aria-label={t('obMoveUp')} title={t('obMoveUp')} disabled={index === 0} onClick={() => moveRule(index, -1)}>
                    <ArrowUp size={15} />
                  </button>
                  <button type="button" className="icon-btn" aria-label={t('obMoveDown')} title={t('obMoveDown')} disabled={index === rules.length - 1} onClick={() => moveRule(index, 1)}>
                    <ArrowDown size={15} />
                  </button>
                  <label className="flex items-center gap-2 cursor-pointer text-sm font-semibold">
                    <input
                      type="checkbox" checked={r.enabled}
                      onChange={(e) => patchRule(r.id, { enabled: e.target.checked })}
                      style={{ width: '1.05rem', height: '1.05rem', accentColor: 'var(--accent)' }}
                    />
                    {t('obEnabled')}
                  </label>
                  <button
                    type="button" className="icon-btn"
                    aria-label={`${t('obDeleteRule')}: ${r.name}`}
                    title={t('obDeleteRule')}
                    onClick={() => setRules((prev) => prev.filter((x) => x.id !== r.id))}
                  >
                    <Trash2 size={15} />
                  </button>
                </div>
                <div className="grid sm:grid-cols-2 gap-3 min-w-0">
                  <Field label={t('obRuleName')}>
                    <input className="input" value={r.name} onChange={(e) => patchRule(r.id, { name: e.target.value })} />
                  </Field>
                  <Field label={t('obRuleTarget')}>
                    <select className="input" value={r.outboundId} onChange={(e) => patchRule(r.id, { outboundId: e.target.value })}>
                      {outbounds.map((o) => (
                        <option key={o.id} value={o.id} disabled={!o.enabled}>{outboundName(o)}</option>
                      ))}
                    </select>
                  </Field>
                  <Field label={t('obRuleDomains')}>
                    <textarea
                      className="input mono" dir="ltr" rows={3} value={r.domainsText}
                      placeholder={'example.com\n*.video.example'}
                      onChange={(e) => patchRule(r.id, { domainsText: e.target.value })}
                    />
                  </Field>
                  <Field label={t('obRuleIps')}>
                    <textarea
                      className="input mono" dir="ltr" rows={3} value={r.ipsText}
                      placeholder={'203.0.113.0/24\n2001:db8::/32'}
                      onChange={(e) => patchRule(r.id, { ipsText: e.target.value })}
                    />
                  </Field>
                  <Field label={t('obRuleNetwork')}>
                    <select
                      className="input" value={r.network}
                      onChange={(e) => patchRule(r.id, { network: e.target.value as RoutingRule['network'] })}
                    >
                      <option value="any">{t('obNetworkAny')}</option>
                      <option value="tcp">TCP</option>
                      <option value="udp">UDP</option>
                    </select>
                  </Field>
                  <div>
                    <span className="field-label">{t('obRuleProtocols')}</span>
                    <div className="flex flex-wrap gap-1.5">
                      {ROUTING_PROTOCOL_OPTIONS.map((p) => {
                        const active = r.protocols.includes(p);
                        return (
                          <button
                            key={p}
                            type="button"
                            className={`badge ${active ? 'badge-blue' : ''}`}
                            aria-pressed={active}
                            onClick={() =>
                              patchRule(r.id, {
                                protocols: active
                                  ? r.protocols.filter((x) => x !== p)
                                  : [...r.protocols, p],
                              })
                            }
                          >
                            <span className="mono" dir="ltr">{p}</span>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                </div>
              </div>
            ))}
            <div>
              <button type="button" className="btn btn-sm" onClick={addRule}>
                <Plus size={15} />{t('obAddRule')}
              </button>
            </div>
          </section>

          {dirty && (
            <button type="button" className="btn btn-primary w-full" onClick={() => void save()} disabled={saving}>
              {saving && <Loader2 size={16} className="spin" />}
              {t('obSave')}
            </button>
          )}

          <section className="card p-4 flex flex-col gap-3 min-w-0">
            <h2 className="text-base font-bold flex items-center gap-2 min-w-0">
              <ShieldCheck size={18} style={{ color: 'var(--accent)', flex: 'none' }} />
              <span className="min-w-0">{t('obEngines')}</span>
            </h2>
            <ul className="flex flex-col gap-1.5 min-w-0">
              {view.engines.map((e) => (
                <li
                  key={`${e.protocol}-${e.shared ? 'shared' : 'single'}`}
                  className="flex flex-wrap items-center gap-x-2 gap-y-1 rounded-xl px-3 py-2 min-w-0"
                  style={{ background: 'var(--surface2)', border: '1px solid var(--border)' }}
                >
                  <span className={`badge proto-badge proto-${e.protocol}`}>{PROTOCOL_LABEL[e.protocol]}</span>
                  {e.shared && <span className="badge badge-blue">{t('obEngineShared')}</span>}
                  <span className="mono text-xs" dir="ltr" style={{ color: 'var(--muted)' }}>{e.engine}</span>
                  <span className="flex flex-wrap gap-1.5" style={{ marginInlineStart: 'auto' }}>
                    {e.directOnly ? (
                      <span className="badge badge-red">{t('obEngineDirectOnly')}</span>
                    ) : (
                      <>
                        <span className={`badge ${e.chain ? 'badge-green' : 'badge-red'}`}>{t('obEngineChain')}</span>
                        <span className={`badge ${e.warp ? 'badge-green' : 'badge-red'}`}>{t('obEngineWarp')}</span>
                        <span className={`badge ${e.tailscale ? 'badge-green' : 'badge-red'}`}>{t('obEngineTailscale')}</span>
                        <span className={`badge ${e.tor && e.psiphon ? 'badge-green' : 'badge-red'}`}>{t('obEngineTorPsiphon')}</span>
                        <span className={`badge ${e.domainRouting && e.ipRouting ? 'badge-green' : 'badge-red'}`}>{t('obEngineDomainIp')}</span>
                        <span className={`badge ${e.protocolRouting.length ? 'badge-green' : 'badge-red'}`}>
                          {t('obEngineProtocol')}{e.protocolRouting.length ? `: ${e.protocolRouting.join('/')}` : ''}
                        </span>
                      </>
                    )}
                  </span>
                </li>
              ))}
            </ul>
            <p className="text-xs leading-6" style={{ color: 'var(--muted)' }}>{t('obEngineNote')}</p>
          </section>
        </>
      )}
    </div>
  );
}

function KernelIcon({ size = 18 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M12 3l7 3v5c0 4.5-3 8.5-7 10-4-1.5-7-5.5-7-10V6l7-3z" />
      <path d="M8.5 12.5l2.5 2.5 4.5-5" />
    </svg>
  );
}

function KernelSection({ onChanged }: { onChanged: () => Promise<void> }) {
  const { t, lang, toast, copyText } = useUi();
  const [view, setView] = useState<AmneziaWgView | null>(null);
  const [port, setPort] = useState('51821');
  const [subnet, setSubnet] = useState('10.67.0.0/24');
  const [dns, setDns] = useState('1.1.1.1, 1.0.0.1');
  const [mtu, setMtu] = useState('1420');
  const [currentPassword, setCurrentPassword] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const apply = useCallback((next: AmneziaWgView) => {
    setView(next);
    setPort(String(next.port));
    setSubnet(next.subnet);
    setDns(next.dns.join(', '));
    setMtu(String(next.mtu));
  }, []);
  const load = useCallback(async () => {
    setBusy(true);
    try {
      apply(await api.getAmneziaWg());
      setError('');
    } catch (err) {
      setError(errorMessage(err, t));
    } finally {
      setBusy(false);
    }
  }, [apply, t]);
  useEffect(() => { void load(); }, [load]);

  const save = async () => {
    setBusy(true);
    try {
      const payload = {
        port: Number(port),
        subnet: subnet.trim(),
        dns: dns.split(/[,\n]/).map((x) => x.trim()).filter(Boolean),
        mtu: Number(mtu),
      };
      const next = await api.updateAmneziaWg(payload);
      apply(next);
      toast(t('awgSaved'));
      await onChanged();
    } catch (err) {
      toast(errorMessage(err, t), 'error');
    } finally {
      setBusy(false);
    }
  };
  const rotate = async () => {
    if (!currentPassword) return toast(t('currentPassword'), 'error');
    setBusy(true);
    try {
      apply(await api.rotateAmneziaWgKey(currentPassword));
      setCurrentPassword('');
      toast(t('awgRotated'));
      await onChanged();
    } catch (err) {
      toast(errorMessage(err, t), 'error');
    } finally {
      setBusy(false);
    }
  };

  const obfuscation = view?.obfuscation;
  const obfuscationText = obfuscation
    ? `Jc=${obfuscation.jc} Jmin=${obfuscation.jmin} Jmax=${obfuscation.jmax} S1=${obfuscation.s1} S2=${obfuscation.s2} H1=${obfuscation.h1} H2=${obfuscation.h2} H3=${obfuscation.h3} H4=${obfuscation.h4}`
    : '';

  return (
    <div className="flex flex-col gap-4 min-w-0">
      <section className="card page-head">
        <div className="min-w-0 flex-1">
          <h1 className="flex items-center gap-2"><KernelIcon />{t('awgSectionTitle')}</h1>
          <p className="subtitle">{t('awgSectionHint')}</p>
        </div>
        <button type="button" className="btn" onClick={() => void load()} disabled={busy}>
          <RefreshCw size={16} className={busy ? 'spin' : ''} />
          {t('refresh')}
        </button>
      </section>
      {error && (
        <div className="card p-4 flex flex-wrap items-center gap-3" style={{ borderColor: 'var(--error)' }} role="alert">
          <AlertTriangle size={18} style={{ color: 'var(--error)' }} />
          <p className="text-sm font-semibold flex-1 min-w-0">{error}</p>
          <button type="button" className="btn btn-sm" onClick={() => void load()}>{t('retry')}</button>
        </div>
      )}
      {!view && !error && (
        <section className="card p-6 flex items-center gap-3">
          <Loader2 size={18} className="spin" />
          <span className="text-sm font-semibold">{t('loading')}</span>
        </section>
      )}
      {view && (
        <section className="card p-4 flex flex-col gap-4 min-w-0">
          <div className="flex flex-wrap gap-2">
            <span className={`badge ${view.installed ? 'badge-green' : 'badge-red'}`}>{view.installed ? t('awgInstalled') : t('awgNotInstalled')}</span>
            <span className={`badge ${view.moduleLoaded ? 'badge-green' : 'badge-red'}`}>{view.moduleLoaded ? t('awgModuleLoaded') : t('awgModuleMissing')}</span>
            <span className={`badge ${view.interfaceUp ? 'badge-green' : 'badge-amber'}`}>{view.interfaceUp ? t('awgInterfaceUp') : t('awgInterfaceDown')}</span>
            <span className="badge badge-blue mono" dir="ltr">{view.interfaceName} · {view.serverAddress} · UDP {view.port}</span>
            <span className="badge">{t('awgPeers')}: <span className="mono" dir="ltr">{formatNumber(view.activePeerCount, lang)}/{formatNumber(view.peerCount, lang)}</span></span>
          </div>
          <p className="text-xs leading-6" style={{ color: 'var(--connecting)' }}>
            {t('protocolAmneziawgNote')} {t('awgCountingNote')}
          </p>
          <div className="grid sm:grid-cols-2 gap-3 min-w-0">
            <Field label={t('wgPort')}>
              <input className="input mono" dir="ltr" inputMode="numeric" value={port} onChange={(e) => setPort(e.target.value)} />
            </Field>
            <Field label={t('wgSubnet')}>
              <input className="input mono" dir="ltr" value={subnet} onChange={(e) => setSubnet(e.target.value)} placeholder={'10.67.0.0/24'} />
            </Field>
            <Field label={t('wgDns')}>
              <input className="input mono" dir="ltr" value={dns} onChange={(e) => setDns(e.target.value)} placeholder="1.1.1.1, 1.0.0.1" />
            </Field>
            <Field label={t('wgMtu')}>
              <input className="input mono" dir="ltr" inputMode="numeric" value={mtu} onChange={(e) => setMtu(e.target.value)} />
            </Field>
          </div>
          {view.serverPublicKey && (
            <Field label={t('wgServerPublicKey')}>
              <span className="flex gap-2">
                <input className="input mono text-xs" dir="ltr" readOnly value={view.serverPublicKey} />
                <button type="button" className="btn btn-sm" onClick={() => copyText(view.serverPublicKey || '')}>
                  <Copy size={15} />{t('copy')}
                </button>
              </span>
            </Field>
          )}
          <Field label={t('awgObfuscation')}>
              {obfuscation ? (
                <span className="flex gap-2 min-w-0">
                  <input className="input mono text-xs min-w-0" dir="ltr" readOnly value={obfuscationText} />
                  <button type="button" className="btn btn-sm" onClick={() => copyText(obfuscationText)}>
                    <Copy size={15} />{t('copy')}
                  </button>
                </span>
              ) : (
                <span className="block text-xs leading-6" style={{ color: 'var(--muted)' }}>{t('awgNoObfuscation')}</span>
              )}
            <span className="block text-xs leading-6 mt-1" style={{ color: 'var(--muted)' }}>{t('awgObfuscationHint')}</span>
          </Field>
          <button type="button" className="btn btn-primary w-full" onClick={() => void save()} disabled={busy}>
            {busy && <Loader2 size={16} className="spin" />}
            {t('awgSave')}
          </button>
          <div className="rounded-2xl p-3 flex flex-col gap-3" style={{ background: 'var(--surface2)', border: '1px solid var(--border)' }}>
            <p className="text-sm font-bold">{t('awgRotateKey')}</p>
            <p className="text-xs leading-6" style={{ color: 'var(--muted)' }}>{t('awgRotateHint')}</p>
            <Field label={t('currentPassword')}>
              <input className="input mono" dir="ltr" type="password" autoComplete="current-password" value={currentPassword} onChange={(e) => setCurrentPassword(e.target.value)} />
            </Field>
            <button type="button" className="btn btn-danger w-full" onClick={() => void rotate()} disabled={busy || !currentPassword}>
              <KeyRound size={16} />
              {t('awgRotateKey')}
            </button>
          </div>
        </section>
      )}
    </div>
  );
}

function AmneziaWgSection({ onChanged }: { onChanged: () => Promise<void> }) {
  return <KernelSection onChanged={onChanged} />;
}

function LiveLogsSection() {
  const { t, lang, toast, copyText } = useUi();
  const [entries, setEntries] = useState<LiveLogEntry[]>([]);
  const [sources, setSources] = useState<Array<{ id: string; label: string }>>([]);
  const [level, setLevel] = useState('all');
  const [source, setSource] = useState('all');
  const [paused, setPaused] = useState(false);
  const [error, setError] = useState('');
  const [diagBusy, setDiagBusy] = useState(false);
  const [diagReport, setDiagReport] = useState('');
  const lastIdRef = useRef(0);
  const clearedBeforeRef = useRef(0);
  const scrollRef = useRef<HTMLDivElement>(null);
  const pausedRef = useRef(false);
  pausedRef.current = paused;

  const load = useCallback(
    async (reset: boolean) => {
      try {
        const res = await api.getLogs({
          since: reset ? 0 : lastIdRef.current,
          level,
          source,
          limit: 300,
        });
        setSources(res.sources);
        lastIdRef.current = Math.max(lastIdRef.current, res.lastId);
        setEntries((prev) => {
          const base = reset ? [] : prev;
          const seen = new Set(base.map((e) => e.id));
          const merged = [...base, ...res.entries.filter((e) => !seen.has(e.id) && e.id > clearedBeforeRef.current)];
          return merged.slice(-1000);
        });
        setError('');
      } catch (err) {
        setError(errorMessage(err, t));
      }
    },
    [level, source, t],
  );

  useEffect(() => {
    lastIdRef.current = 0;
    void load(true);
  }, [load]);

  useEffect(() => {
    const timer = setInterval(() => {
      if (!pausedRef.current && !document.hidden) void load(false);
    }, 2000);
    return () => clearInterval(timer);
  }, [load]);

  useEffect(() => {
    const el = scrollRef.current;
    if (el && !paused) el.scrollTop = el.scrollHeight;
  }, [entries, paused]);

  const logText = formatLogEntries(entries);
  const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');

  const shareLogs = async () => {
    const shared = await shareOrDownload(t('liveLogsTitle'), logText, `anytls-logs-${stamp}.log`);
    if (!shared) toast(t('shareFailed'), 'info');
  };

  const diagnostic = async (mode: 'copy' | 'share' | 'save' | 'preview') => {
    setDiagBusy(true);
    try {
      const res = await api.getDiagnostics(lang);
      setDiagReport(res.report);
      if (mode === 'copy') {
        await copyText(res.report);
      } else if (mode === 'save') {
        const url = URL.createObjectURL(new Blob([res.report], { type: 'text/plain;charset=utf-8' }));
        const a = document.createElement('a');
        a.href = url;
        a.download = `tipui-diagnostic-for-ana-${stamp}.txt`;
        a.click();
        URL.revokeObjectURL(url);
      } else if (mode === 'share') {
        const shared = await shareOrDownload(t('diagnosticTitle'), res.report, `tipui-diagnostic-for-ana-${stamp}.txt`);
        if (!shared) toast(t('shareFailed'), 'info');
      }
    } catch (err) {
      toast(errorMessage(err, t), 'error');
    } finally {
      setDiagBusy(false);
    }
  };

  const levelColor = (lv: string) =>
    lv === 'error' ? 'var(--error)' : lv === 'warn' ? 'var(--connecting, #f59e0b)' : 'var(--muted)';

  return (
    <>
      <section className="card page-head">
        <div className="min-w-0 flex-1">
          <h1>{t('liveLogsTitle')}</h1>
          <p className="subtitle">{t('liveLogsSubtitle')}</p>
        </div>
        <span className={`badge ${paused ? 'badge-amber' : 'badge-green'}`}>
          <span className="dot" />
          {paused ? t('logPaused') : t('logLive')}
        </span>
      </section>

      <section className="card p-4 flex flex-wrap items-center gap-3">
        <div className="min-w-0 flex-1" style={{ minWidth: 200 }}>
          <p className="font-bold flex items-center gap-2">
            <ShieldCheck size={17} style={{ color: 'var(--accent)' }} />
            {t('diagnosticTitle')}
          </p>
          <p className="text-sm mt-1" style={{ color: 'var(--muted)' }}>{t('diagnosticHint')}</p>
        </div>
        <button type="button" className="btn btn-primary" disabled={diagBusy} onClick={() => void diagnostic('copy')}>
          {diagBusy ? <Loader2 size={16} className="spin" /> : <Copy size={16} />}
          {t('diagnosticCopy')}
        </button>
        <button type="button" className="btn" disabled={diagBusy} onClick={() => void diagnostic('save')}>
          <Download size={16} />
          {t('diagnosticSave')}
        </button>
        <button type="button" className="btn" disabled={diagBusy} onClick={() => void diagnostic('preview')}>
          <Eye size={16} />
          {t('diagnosticPreview')}
        </button>
        <button type="button" className="btn" disabled={diagBusy} onClick={() => void diagnostic('share')}>
          <Share2 size={16} />
          {t('diagnosticShare')}
        </button>
        {diagReport ? (
          <pre dir="ltr" className="w-full text-xs overflow-auto rounded-xl p-3" style={{ maxHeight: 420, whiteSpace: 'pre-wrap', textAlign: 'left', background: 'var(--surface-2, rgba(127,127,127,.12))' }}>{diagReport}</pre>
        ) : null}
      </section>

      <section className="card p-4 flex flex-col gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <select className="input" style={{ width: 'auto' }} value={level} onChange={(e) => setLevel(e.target.value)} aria-label={t('logLevelAll')}>
            <option value="all">{t('logLevelAll')}</option>
            <option value="info">{t('logLevelInfo')}</option>
            <option value="warn">{t('logLevelWarn')}</option>
            <option value="error">{t('logLevelError')}</option>
          </select>
          <select className="input" style={{ width: 'auto', maxWidth: '100%' }} value={source} onChange={(e) => setSource(e.target.value)} aria-label={t('logSourceAll')}>
            <option value="all">{t('logSourceAll')}</option>
            {sources.map((src) => (
              <option key={src.id} value={src.id}>{src.label}</option>
            ))}
          </select>
          <div className="flex-1" />
          <button type="button" className="btn btn-sm" onClick={() => setPaused((v) => !v)}>
            {paused ? <Play size={15} /> : <Pause size={15} />}
            {paused ? t('logResume') : t('logPause')}
          </button>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => {
              clearedBeforeRef.current = lastIdRef.current;
              setEntries([]);
            }}
          >
            <Trash2 size={15} />
            {t('logClearView')}
          </button>
        </div>

        {error && (
          <p className="text-sm font-semibold" style={{ color: 'var(--error)' }} role="alert">{error}</p>
        )}

        <div
          ref={scrollRef}
          className="mono text-xs rounded-xl overflow-auto p-3 live-log-box"
          dir="ltr"
          style={{
            background: 'var(--surface2)',
            border: '1px solid var(--border)',
            minHeight: 240,
            textAlign: 'start',
          }}
        >
          {entries.length === 0 ? (
            <p style={{ color: 'var(--muted)' }}>{t('logEmpty')}</p>
          ) : (
            entries.map((e) => (
              <div key={e.id} className="whitespace-pre-wrap break-all" style={{ lineHeight: 1.7 }}>
                <span style={{ color: 'var(--muted)' }}>{e.t.slice(11, 19)}</span>{' '}
                <span style={{ color: levelColor(e.level), fontWeight: 700 }}>[{e.level}]</span>{' '}
                <span style={{ color: 'var(--accent)' }}>[{e.sourceLabel}]</span>{' '}
                <span>{e.message}</span>
              </div>
            ))
          )}
        </div>

        <div className="flex flex-wrap gap-2">
          <button type="button" className="btn btn-primary flex-1" style={{ minWidth: 140 }} disabled={!entries.length} onClick={() => void copyText(logText)}>
            <Copy size={16} />
            {t('logCopy')}
          </button>
          <button type="button" className="btn flex-1" style={{ minWidth: 140 }} disabled={!entries.length} onClick={() => void shareLogs()}>
            <Share2 size={16} />
            {t('logShare')}
          </button>
          <button
            type="button"
            className="btn flex-1"
            style={{ minWidth: 140 }}
            disabled={!entries.length}
            onClick={() => downloadTextFile(logText, `anytls-logs-${stamp}.log`)}
          >
            <Download size={16} />
            {t('logDownload')}
          </button>
        </div>
      </section>
    </>
  );
}

function AntiLeakGuide() {
  const { t } = useUi();
  const steps = ['tipClientStep1', 'tipClientStep2', 'tipClientStep3', 'tipClientStep4', 'tipClientStep5', 'tipClientStep6'] as const;
  return (
    <div className="w-full rounded-xl p-3 text-start" style={{ background: 'var(--surface2)', border: '1px solid var(--border)' }}>
      <p className="font-bold text-sm flex items-center gap-2">
        <ShieldCheck size={16} style={{ color: 'var(--accent)' }} />
        {t('antiLeakTitle')}
      </p>
      <p className="text-xs mt-1" style={{ color: 'var(--muted)', lineHeight: 1.8 }}>{t('antiLeakNote')}</p>
      <ol className="text-xs mt-2 flex flex-col gap-1.5" style={{ lineHeight: 1.8, paddingInlineStart: '1.1rem', listStyle: 'decimal' }}>
        {steps.map((key) => (
          <li key={key}>{t(key)}</li>
        ))}
      </ol>
    </div>
  );
}

function PlansSection({
  configs,
  onReload,
  askConfirm,
}: {
  configs: AnyTlsConfig[];
  onReload: () => Promise<void>;
  askConfirm: (state: ConfirmState) => void;
}) {
  const { t, toast, lang } = useUi();
  const [plans, setPlans] = useState<SavedPlan[] | null>(null);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [name, setName] = useState('');
  const [trafficGB, setTrafficGB] = useState('50');
  const [days, setDays] = useState('30');
  const [deviceLimit, setDeviceLimit] = useState('0');
  const [userGroup, setUserGroup] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const [applyPlanId, setApplyPlanId] = useState<string | null>(null);
  const [targetGroup, setTargetGroup] = useState('');
  const [targetIds, setTargetIds] = useState<Set<string>>(new Set());
  const [preview, setPreview] = useState<PlanApplyChange[] | null>(null);

  const [csvText, setCsvText] = useState('');
  const [csvFileName, setCsvFileName] = useState('');
  const [csvPreview, setCsvPreview] = useState<CsvImportResponse | null>(null);
  const [csvResult, setCsvResult] = useState<CsvImportResponse | null>(null);
  const csvFileRef = useRef<HTMLInputElement>(null);

  const refresh = useCallback(async () => {
    try {
      setPlans((await api.getPlans()).plans);
    } catch {
      setPlans([]);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const profiles = useMemo(() => groupProfiles(configs), [configs]);
  const groups = useMemo(
    () => [...new Set(configs.map((c) => c.userGroup || '').filter(Boolean))].sort(),
    [configs],
  );

  const resetForm = () => {
    setEditingId(null);
    setName('');
    setTrafficGB('50');
    setDays('30');
    setDeviceLimit('0');
    setUserGroup('');
  };

  const savePlan = async () => {
    setError('');
    if (!name.trim()) return setError(t('planName'));
    const payload = {
      name: name.trim(),
      trafficLimitGB: Math.max(0, Number(trafficGB) || 0),
      expireDays: Math.max(0, Math.floor(Number(days) || 0)),
      deviceLimit: Math.max(0, Math.min(100, Math.floor(Number(deviceLimit) || 0))),
      userGroup: userGroup.trim(),
    };
    setBusy(true);
    try {
      const res = editingId ? await api.updatePlan(editingId, payload) : await api.createPlan(payload);
      setPlans(res.plans);
      resetForm();
      toast(t('save'));
    } catch (err) {
      setError(errorMessage(err, t));
    } finally {
      setBusy(false);
    }
  };

  const editPlan = (plan: SavedPlan) => {
    setEditingId(plan.id);
    setName(plan.name);
    setTrafficGB(String(plan.trafficLimitGB));
    setDays(String(plan.expireDays));
    setDeviceLimit(String(plan.deviceLimit));
    setUserGroup(plan.userGroup);
  };

  const deletePlan = (plan: SavedPlan) => {
    askConfirm({
      title: t('delete'),
      message: `${plan.name} — ${t('planDeleteConfirm')}`,
      confirmLabel: t('delete'),
      danger: true,
      onConfirm: async () => {
        try {
          setPlans((await api.deletePlan(plan.id)).plans);
          if (applyPlanId === plan.id) {
            setApplyPlanId(null);
            setPreview(null);
          }
        } catch (err) {
          setError(errorMessage(err, t));
        }
      },
    });
  };

  const runApply = async (plan: SavedPlan, previewOnly: boolean) => {
    setError('');
    if (!targetGroup && targetIds.size === 0) return setError(t('planApply'));
    setBusy(true);
    try {
      const res = await api.applyPlan(plan.id, {
        configIds: [...targetIds],
        userGroup: targetGroup || undefined,
        preview: previewOnly,
      });
      setPreview(res.changes);
      if (!previewOnly) {
        toast(t('planApplied'));
        await onReload();
      }
    } catch (err) {
      setError(errorMessage(err, t));
    } finally {
      setBusy(false);
    }
  };

  const onCsvFile = async (file: File) => {
    setError('');
    setCsvPreview(null);
    setCsvResult(null);
    setCsvFileName(file.name);
    setCsvText(await file.text());
  };

  const runCsv = async (previewOnly: boolean) => {
    setError('');
    if (!csvText.trim()) return setError(t('csvSelectFile'));
    setBusy(true);
    try {
      const res = await api.importUsersCsv(csvText, previewOnly);
      if (previewOnly) {
        setCsvPreview(res);
        setCsvResult(null);
      } else {
        setCsvResult(res);
        setCsvPreview(null);
        toast(t('csvCreated', { count: formatNumber(res.created?.length ?? 0, lang) }));
        await onReload();
      }
    } catch (err) {
      setError(errorMessage(err, t));
    } finally {
      setBusy(false);
    }
  };

  const csvErrors = (result: CsvImportResponse | null) =>
    result && result.errors.length > 0 ? (
      <div className="flex flex-col gap-1">
        <p className="text-sm font-bold" style={{ color: 'var(--error)' }}>
          {t('csvRowErrors')} ({formatNumber(result.errors.length, lang)})
        </p>
        <ul className="text-sm flex flex-col gap-1" style={{ maxHeight: 180, overflowY: 'auto' }}>
          {result.errors.map((entry, i) => (
            <li key={i} className="rounded-xl px-3 py-2" style={{ background: 'var(--surface)' }}>
              {t('csvRow')} {formatNumber(entry.row, lang)}: {entry.error}
            </li>
          ))}
        </ul>
      </div>
    ) : null;

  const planSummary = (plan: SavedPlan) =>
    `${plan.trafficLimitGB > 0 ? `${formatNumber(plan.trafficLimitGB, lang)} ${t('gb')}` : t('unlimited')} · ${
      plan.expireDays > 0 ? `${formatNumber(plan.expireDays, lang)} ${t('days')}` : t('unlimited')
    } · ${t('deviceUsage')}: ${plan.deviceLimit > 0 ? formatNumber(plan.deviceLimit, lang) : t('unlimited')}${
      plan.userGroup ? ` · ${plan.userGroup}` : ''
    }`;

  return (
    <div className="flex flex-col gap-4">
      <section className="card page-head">
        <div className="min-w-0 flex-1">
          <h1>{t('plansTitle')}</h1>
          <p className="subtitle">{t('plansSubtitle')}</p>
        </div>
        <span className="badge badge-blue">
          <ClipboardList size={14} className="inline ms-1" />
          {formatNumber(plans?.length ?? 0, lang)}
        </span>
      </section>

      <section className="card p-4 flex flex-col gap-3">
        <p className="font-bold flex items-center gap-2">
          <ClipboardList size={17} />
          {editingId ? t('planEdit') : t('planCreate')}
        </p>
        <div className="grid sm:grid-cols-2 gap-4">
          <Field label={t('planName')}>
            <input className="input" value={name} onChange={(e) => setName(e.target.value)} maxLength={48} />
          </Field>
          <Field label={t('fieldUserGroup')}>
            <input className="input" value={userGroup} onChange={(e) => setUserGroup(e.target.value)} maxLength={32} />
            <span className="block text-xs leading-6 mt-1" style={{ color: 'var(--muted)' }}>
              {t('planGroupClearNote')}
            </span>
          </Field>
          <Field label={t('fieldTraffic')}>
            <input className="input mono" dir="ltr" inputMode="decimal" value={trafficGB} onChange={(e) => setTrafficGB(e.target.value)} />
          </Field>
          <Field label={t('fieldDays')}>
            <input className="input mono" dir="ltr" inputMode="numeric" value={days} onChange={(e) => setDays(e.target.value)} />
          </Field>
          <Field label={t('fieldDeviceLimit')}>
            <input className="input mono" dir="ltr" inputMode="numeric" value={deviceLimit} onChange={(e) => setDeviceLimit(e.target.value)} />
          </Field>
        </div>
        <div className="flex flex-wrap gap-2">
          <button type="button" className="btn btn-primary" onClick={() => void savePlan()} disabled={busy}>
            {busy && <Loader2 size={16} className="spin" />}
            <Plus size={16} />
            {editingId ? t('save') : t('planCreate')}
          </button>
          {editingId && (
            <button type="button" className="btn" onClick={resetForm} disabled={busy}>
              {t('cancel')}
            </button>
          )}
        </div>
      </section>

      {plans === null ? (
        <div className="card p-8 flex justify-center">
          <Loader2 size={24} className="spin" />
        </div>
      ) : plans.length === 0 ? (
        <p className="card p-6 text-sm" style={{ color: 'var(--muted)' }}>
          {t('planEmpty')}
        </p>
      ) : (
        plans.map((plan) => (
          <section key={plan.id} className="card p-4 flex flex-col gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <p className="font-bold">{plan.name}</p>
              <span className="badge badge-blue">{planSummary(plan)}</span>
              <span className="flex-1" />
              <button
                type="button"
                className="btn btn-sm btn-primary"
                onClick={() => {
                  setApplyPlanId(applyPlanId === plan.id ? null : plan.id);
                  setPreview(null);
                }}
              >
                <Check size={14} />
                {t('planApply')}
              </button>
              <button type="button" className="btn btn-sm" onClick={() => editPlan(plan)}>
                <Pencil size={14} />
                {t('edit')}
              </button>
              <button type="button" className="btn btn-sm btn-danger" onClick={() => deletePlan(plan)}>
                <Trash2 size={14} />
                {t('delete')}
              </button>
            </div>

            {applyPlanId === plan.id && (
              <div
                className="rounded-[16px] p-3 flex flex-col gap-3"
                style={{ background: 'var(--surface2)', border: '1px solid var(--border)' }}
              >
                <div className="grid sm:grid-cols-2 gap-4">
                  <Field label={t('planApplyTargetGroup')}>
                    <select
                      className="input"
                      value={targetGroup}
                      onChange={(e) => {
                        setTargetGroup(e.target.value);
                        setPreview(null);
                      }}
                    >
                      <option value="">{t('planApplyNoGroup')}</option>
                      {groups.map((group) => (
                        <option key={group} value={group}>
                          {group}
                        </option>
                      ))}
                    </select>
                  </Field>
                  <div>
                    <p className="text-sm font-semibold mb-1">{t('planApplyTargetUsers')}</p>
                    <div
                      className="flex flex-col gap-1 rounded-xl px-3 py-2"
                      style={{ background: 'var(--surface)', border: '1px solid var(--border)', maxHeight: 160, overflowY: 'auto' }}
                    >
                      {profiles.map((profile) => (
                        <label key={profile.key} className="flex items-center gap-2 cursor-pointer text-sm">
                          <input
                            type="checkbox"
                            checked={targetIds.has(profile.primary.id)}
                            onChange={(e) => {
                              setPreview(null);
                              setTargetIds((prev) => {
                                const next = new Set(prev);
                                if (e.target.checked) next.add(profile.primary.id);
                                else next.delete(profile.primary.id);
                                return next;
                              });
                            }}
                            style={{ width: '1.05rem', height: '1.05rem', accentColor: 'var(--accent)' }}
                          />
                          <span className="truncate">
                            {profile.remark}
                            {profile.userGroup ? ` · ${profile.userGroup}` : ''}
                          </span>
                        </label>
                      ))}
                    </div>
                  </div>
                </div>
                <div className="flex flex-wrap gap-2">
                  <button type="button" className="btn" onClick={() => void runApply(plan, true)} disabled={busy}>
                    {busy && <Loader2 size={16} className="spin" />}
                    <Eye size={16} />
                    {t('planPreview')}
                  </button>
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={() => void runApply(plan, false)}
                    disabled={busy || !preview}
                  >
                    <Check size={16} />
                    {t('planApplyConfirm')}
                  </button>
                </div>
                {preview && (
                  <div className="flex flex-col gap-1">
                    <p className="text-sm font-bold">
                      {t('planPreviewTitle')} — {t('planChangeCount', { count: formatNumber(preview.length, lang) })}
                    </p>
                    <ul className="text-sm flex flex-col gap-1" style={{ maxHeight: 220, overflowY: 'auto' }}>
                      {preview.map((change) => (
                        <li
                          key={change.configId}
                          className="rounded-xl px-3 py-2"
                          style={{ background: 'var(--surface)' }}
                        >
                          <span className="font-bold">{change.remark}</span>{' '}
                          <span className="badge">{change.protocol}</span>{' '}
                          <span style={{ color: 'var(--muted)' }}>
                            {formatNumber(change.before.trafficLimitGB, lang)}→{formatNumber(change.after.trafficLimitGB, lang)} {t('gb')} ·{' '}
                            {formatNumber(change.before.expireDays, lang)}→{formatNumber(change.after.expireDays, lang)} {t('days')} ·{' '}
                            {t('deviceUsage')}: {formatNumber(change.before.deviceLimit, lang)}→{formatNumber(change.after.deviceLimit, lang)} ·{' '}
                            {change.before.userGroup || '—'}→{change.after.userGroup || '—'}
                          </span>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            )}
          </section>
        ))
      )}

      <section className="card p-4 flex flex-col gap-3">
        <p className="font-bold flex items-center gap-2">
          <Table size={17} />
          {t('csvTitle')}
        </p>
        <p className="text-xs leading-6" style={{ color: 'var(--muted)' }}>
          {t('csvHint')}
        </p>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            className="btn"
            onClick={() => void api.exportUsersCsv().catch((err) => setError(errorMessage(err, t)))}
          >
            <Download size={16} />
            {t('csvExport')}
          </button>
          <button type="button" className="btn" onClick={() => csvFileRef.current?.click()}>
            <Upload size={16} />
            {t('csvSelectFile')}
          </button>
          <input
            ref={csvFileRef}
            type="file"
            accept=".csv,text/csv"
            className="hidden"
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) void onCsvFile(file);
              e.target.value = '';
            }}
          />
          {csvFileName && (
            <span className="badge mono" dir="ltr">
              {csvFileName}
            </span>
          )}
        </div>
        {csvText && (
          <div className="flex flex-wrap gap-2">
            <button type="button" className="btn" onClick={() => void runCsv(true)} disabled={busy}>
              {busy && <Loader2 size={16} className="spin" />}
              <Eye size={16} />
              {t('csvImportPreview')}
            </button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => void runCsv(false)}
              disabled={busy || !csvPreview}
            >
              <Upload size={16} />
              {t('csvImportConfirm')}
            </button>
          </div>
        )}
        {csvPreview && (
          <div className="flex flex-col gap-2">
            <p className="text-sm font-bold" style={{ color: 'var(--connected)' }}>
              {t('csvWouldCreate', { count: formatNumber(csvPreview.wouldCreate ?? 0, lang) })}
            </p>
            {(csvPreview.rows?.length ?? 0) > 0 && (
              <ul className="text-sm flex flex-col gap-1" style={{ maxHeight: 180, overflowY: 'auto' }}>
                {csvPreview.rows?.map((row) => (
                  <li key={row.row} className="rounded-xl px-3 py-2" style={{ background: 'var(--surface2)' }}>
                    {t('csvRow')} {formatNumber(row.row, lang)}: <span className="font-bold">{row.remark}</span>{' '}
                    <span className="badge">{row.protocol}</span>{' '}
                    <span style={{ color: 'var(--muted)' }}>
                      {formatNumber(row.trafficLimitGB, lang)} {t('gb')} · {formatNumber(row.expireDays, lang)} {t('days')}
                      {row.userGroup ? ` · ${row.userGroup}` : ''}
                    </span>
                  </li>
                ))}
              </ul>
            )}
            {csvErrors(csvPreview)}
          </div>
        )}
        {csvResult && (
          <div className="flex flex-col gap-2">
            <p className="text-sm font-bold" style={{ color: 'var(--connected)' }}>
              {t('csvCreated', { count: formatNumber(csvResult.created?.length ?? 0, lang) })}
            </p>
            {csvErrors(csvResult)}
          </div>
        )}
      </section>

      {error && (
        <p className="text-sm font-semibold" style={{ color: 'var(--error)' }} role="alert">
          {error}
        </p>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* 1.2.36 Sanaei-parity sections (tolerant of a still-landing backend) */
/* ------------------------------------------------------------------ */

function ExtraBadge() {
  const { t } = useUi();
  return <span className="extra-badge">{t('extrasLabel')}</span>;
}

function SectionHead({ title, sub, extra }: { title: string; sub: string; extra?: boolean }) {
  return (
    <div className="card page-head">
      <div className="min-w-0 flex-1">
        <h1>
          {title} {extra && <ExtraBadge />}
        </h1>
        <p className="subtitle">{sub}</p>
      </div>
    </div>
  );
}

const GEO_CATALOG: Array<{ kind: 'geosite' | 'geoip'; name: string }> = [
  ...['iran', 'google', 'youtube', 'telegram', 'instagram', 'whatsapp', 'twitter', 'facebook', 'netflix', 'spotify', 'github', 'microsoft', 'apple', 'amazon', 'cloudflare', 'openai', 'category-ads-all', 'category-ir', 'private', 'cn', 'ru', 'geolocation-!cn', 'tld-ir', 'aparat', 'digikala', 'snapp', 'bank-ir', 'gov-ir'].map((name) => ({ kind: 'geosite' as const, name })),
  ...['ir', 'private', 'cn', 'ru', 'us', 'de', 'nl', 'gb', 'fr', 'jp', 'tr', 'ae', 'cloudflare', 'google', 'telegram', 'facebook', 'netflix'].map((name) => ({ kind: 'geoip' as const, name })),
];

function outboundPayloadOf(view: { outbounds: OutboundEntry[]; defaultOutboundId: string; rules: RoutingRule[] }) {
  return {
    outbounds: view.outbounds.map((o) => ({
      id: o.id, name: o.type === 'direct' ? 'Direct' : o.name, type: o.type,
      enabled: o.type === 'direct' ? true : o.enabled,
      host: o.host || '', port: o.port || '', username: o.username || '',
      password: '', privateKey: '', peerPublicKey: o.peerPublicKey || '',
      endpointHost: o.endpointHost || '', endpointPort: o.endpointPort || '',
      localAddress: o.localAddress || '', localAddress6: o.localAddress6 || '',
      reserved: o.reserved ? o.reserved.join(',') : '', mtu: o.mtu || '',
      authKey: '', hostname: o.hostname || '', controlUrl: o.controlUrl || '',
      exitNode: o.exitNode || '', acceptRoutes: Boolean(o.acceptRoutes),
      advertiseExitNode: Boolean(o.advertiseExitNode),
      advertiseRoutes: o.advertiseRoutes || [], country: o.country || '',
    })),
    defaultOutboundId: view.defaultOutboundId,
    rules: view.rules,
  };
}

function RoutingExtrasSection() {
  const { t, toast, copyText } = useUi();
  const [outbounds, setOutbounds] = useState<OutboundEntry[]>([]);
  const [balancers, setBalancers] = useState<BalancerEntry[]>([]);
  const [pending, setPending] = useState(false);
  const [busy, setBusy] = useState(false);
  const [geoQuery, setGeoQuery] = useState('');
  const [geoRemote, setGeoRemote] = useState<Array<{ kind: 'geosite' | 'geoip'; name: string }>>([]);
  const [preset, setPreset] = useState<'nordvpn' | 'pia'>('nordvpn');
  const [presetHost, setPresetHost] = useState('amsterdam.nl.socks.nordhold.net');
  const [presetUser, setPresetUser] = useState('');
  const [presetPass, setPresetPass] = useState('');

  useEffect(() => {
    let alive = true;
    void (async () => {
      try {
        const view = await api.getOutbounds();
        if (!alive) return;
        setOutbounds(view.outbounds.filter((o) => o.type !== 'direct'));
        if (view.balancers?.length) setBalancers(view.balancers);
      } catch { /* keep empty */ }
      try {
        const res = await api.getBalancers();
        if (alive && res.balancers?.length) setBalancers(res.balancers);
      } catch { if (alive) setPending(true); }
      try {
        const geo = await api.getGeoCatalog();
        if (alive && geo.entries?.length) setGeoRemote(geo.entries);
      } catch { /* local catalog below */ }
    })();
    return () => { alive = false; };
  }, []);

  const saveBalancers = async (next: BalancerEntry[]) => {
    setBalancers(next);
    setBusy(true);
    try {
      await api.updateBalancers(next);
      setPending(false);
      toast(t('savedOk'));
    } catch {
      try {
        const view = await api.getOutbounds();
        await api.updateOutbounds({ ...outboundPayloadOf(view), balancers: next });
        setPending(false);
        toast(t('savedOk'));
      } catch {
        setPending(true);
        toast(t('backendPending'), 'info');
      }
    } finally { setBusy(false); }
  };

  const addBalancer = () => {
    const entry: BalancerEntry = {
      id: `bal-${Date.now().toString(36)}`,
      name: `${t('balancerTitle')} ${balancers.length + 1}`,
      strategy: 'load',
      outboundIds: outbounds.slice(0, 2).map((o) => o.id),
      enabled: true,
    };
    void saveBalancers([...balancers, entry]);
  };

  const patchBalancer = (id: string, patch: Partial<BalancerEntry>) =>
    setBalancers((prev) => prev.map((b) => (b.id === id ? { ...b, ...patch } : b)));

  const addPreset = async () => {
    setBusy(true);
    try {
      const view = await api.getOutbounds();
      const payload = outboundPayloadOf(view);
      const id = `${preset}-${Date.now().toString(36)}`;
      payload.outbounds.push({
        id, name: preset === 'nordvpn' ? 'NordVPN SOCKS' : 'PIA SOCKS', type: 'socks',
        enabled: true, host: presetHost.trim(), port: 1080, username: presetUser.trim(),
        password: presetPass, privateKey: '', peerPublicKey: '', endpointHost: '',
        endpointPort: '', localAddress: '', localAddress6: '', reserved: '', mtu: '',
        authKey: '', hostname: '', controlUrl: '', exitNode: '', acceptRoutes: false,
        advertiseExitNode: false, advertiseRoutes: [], country: '',
      } as (typeof payload.outbounds)[number]);
      const next = await api.updateOutbounds(payload);
      setOutbounds(next.outbounds.filter((o) => o.type !== 'direct'));
      setPresetPass('');
      toast(t('savedOk'));
    } catch (err) {
      toast(errorMessage(err, t), 'error');
    } finally { setBusy(false); }
  };

  const geoAll = [...geoRemote, ...GEO_CATALOG.filter((g) => !geoRemote.some((r) => r.kind === g.kind && r.name === g.name))];
  const geoVisible = geoAll.filter((g) => !geoQuery.trim() || g.name.toLowerCase().includes(geoQuery.trim().toLowerCase())).slice(0, 60);

  return (
    <section className="flex flex-col gap-4">
      <SectionHead title={t('navRouting')} sub={t('balancerSub')} />
      {pending && <p className="card p-4 text-sm font-semibold" role="status">{t('backendPending')}</p>}

      <div className="card p-5 flex flex-col gap-4">
        <h2 className="section-title"><Scale size={19} /> {t('balancerTitle')}</h2>
        {balancers.length === 0 && <p className="text-sm" style={{ color: 'var(--muted)' }}>{t('balancerEmpty')}</p>}
        {balancers.map((b) => (
          <div key={b.id} className="inner-card flex flex-col gap-3">
            <div className="form-grid">
              <Field label={t('balancerName')}>
                <input className="input" value={b.name} onChange={(e) => patchBalancer(b.id, { name: e.target.value })} />
              </Field>
              <Field label={t('balancerStrategy')}>
                <select className="input" value={b.strategy} onChange={(e) => patchBalancer(b.id, { strategy: e.target.value as BalancerStrategy })}>
                  <option value="load">{t('strategyLoad')}</option>
                  <option value="fallback">{t('strategyFallback')}</option>
                  <option value="leastPing">leastPing</option>
                  <option value="leastLoad">leastLoad</option>
                  <option value="random">random</option>
                  <option value="roundRobin">roundRobin</option>
                </select>
              </Field>
            </div>
            <span className="field-label">{t('balancerOutbounds')}</span>
            <div className="flex flex-wrap gap-1.5">
              {outbounds.map((o) => {
                const checked = b.outboundIds.includes(o.id);
                return (
                  <label key={o.id} className={`badge cursor-pointer ${checked ? 'badge-blue' : ''}`} style={{ padding: '0.5rem 0.75rem', minHeight: 44 }}>
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={(e) => patchBalancer(b.id, { outboundIds: e.target.checked ? [...b.outboundIds, o.id] : b.outboundIds.filter((x) => x !== o.id) })}
                      style={{ width: '1rem', height: '1rem', accentColor: 'var(--accent)', marginInlineEnd: '0.35rem' }}
                    />
                    {o.name} · {o.type}
                  </label>
                );
              })}
            </div>
            <div className="flex flex-wrap gap-2">
              <button type="button" className="btn btn-sm btn-primary" disabled={busy} onClick={() => void saveBalancers(balancers)}>{t('save')}</button>
              <button type="button" className="btn btn-sm btn-danger" disabled={busy} onClick={() => void saveBalancers(balancers.filter((x) => x.id !== b.id))}>
                <Trash2 size={14} /> {t('delete')}
              </button>
            </div>
          </div>
        ))}
        <button type="button" className="btn btn-primary w-fit" disabled={busy} onClick={addBalancer}>
          <Plus size={16} /> {t('balancerAdd')}
        </button>
      </div>

      <div className="card p-5 flex flex-col gap-4">
        <h2 className="section-title"><Globe size={19} /> {t('presetTitle')}</h2>
        <p className="text-sm" style={{ color: 'var(--muted)' }}>{t('presetSub')}</p>
        <div className="form-grid">
          <Field label="NordVPN / PIA">
            <select
              className="input"
              value={preset}
              onChange={(e) => {
                const v = e.target.value as 'nordvpn' | 'pia';
                setPreset(v);
                setPresetHost(v === 'nordvpn' ? 'amsterdam.nl.socks.nordhold.net' : 'proxy-nl.privateinternetaccess.com');
              }}
            >
              <option value="nordvpn">NordVPN</option>
              <option value="pia">PIA (Private Internet Access)</option>
            </select>
          </Field>
          <Field label={t('presetHost')}>
            <input className="input mono" dir="ltr" value={presetHost} onChange={(e) => setPresetHost(e.target.value)} />
          </Field>
          <Field label={t('presetUsername')}>
            <input className="input mono" dir="ltr" autoComplete="off" value={presetUser} onChange={(e) => setPresetUser(e.target.value)} />
          </Field>
          <Field label={t('presetPassword')}>
            <input className="input mono" dir="ltr" type="password" autoComplete="new-password" value={presetPass} onChange={(e) => setPresetPass(e.target.value)} />
          </Field>
        </div>
        <button type="button" className="btn btn-orange w-fit" disabled={busy || !presetHost.trim()} onClick={() => void addPreset()}>
          <Plus size={16} /> {t('presetAdd')}
        </button>
      </div>

      <div className="card p-5 flex flex-col gap-4">
        <h2 className="section-title"><Search size={19} /> {t('geoTitle')}</h2>
        <p className="text-sm" style={{ color: 'var(--muted)' }}>{t('geoSub')}</p>
        <input className="input" placeholder={t('geoSearch')} value={geoQuery} onChange={(e) => setGeoQuery(e.target.value)} aria-label={t('geoTitle')} />
        <div className="flex flex-wrap gap-1.5">
          {geoVisible.map((g) => (
            <button key={`${g.kind}:${g.name}`} type="button" className="badge geo-chip mono" dir="ltr" onClick={() => void copyText(`${g.kind}:${g.name}`)} title={t('copy')}>
              {g.kind}:{g.name}
            </button>
          ))}
        </div>
      </div>
    </section>
  );
}

const TEMPLATE_VARS = ['{remark}', '{protocol}', '{port}', '{host}', '{traffic}', '{expire}', '{daysLeft}', '{userGroup}', '{index}'];
const TEMPLATE_SAMPLE: Record<string, string> = {
  '{remark}': 'khodam.mobile', '{protocol}': 'VLESS-Reality', '{port}': '443',
  '{host}': 'data.tipstopnetwork.ir', '{traffic}': '42GB/100GB', '{expire}': '2027-01-20',
  '{daysLeft}': '30', '{userGroup}': 'vip', '{index}': '1',
};

function TemplateSection() {
  const { t, toast } = useUi();
  const [template, setTemplate] = useState('{remark} · {protocol} · {traffic} · {daysLeft}d');
  const [pending, setPending] = useState(false);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    let alive = true;
    api.getSubscriptionTemplate()
      .then((res) => { if (alive && res.template) setTemplate(res.template); })
      .catch(() => { if (alive) setPending(true); });
    return () => { alive = false; };
  }, []);
  const preview = TEMPLATE_VARS.reduce((acc, v) => acc.replaceAll(v, TEMPLATE_SAMPLE[v]), template);
  const save = async () => {
    setBusy(true);
    try {
      await api.updateSubscriptionTemplate(template);
      setPending(false);
      toast(t('templateSaved'));
    } catch {
      setPending(true);
      toast(t('backendPending'), 'info');
    } finally { setBusy(false); }
  };
  return (
    <section className="flex flex-col gap-4">
      <SectionHead title={t('templateTitle')} sub={t('templateSub')} />
      {pending && <p className="card p-4 text-sm font-semibold" role="status">{t('backendPending')}</p>}
      <div className="card p-5 flex flex-col gap-4">
        <Field label={t('templateTitle')}>
          <textarea className="input mono" dir="ltr" rows={3} value={template} onChange={(e) => setTemplate(e.target.value)} />
        </Field>
        <span className="field-label">{t('templateVariables')}</span>
        <div className="flex flex-wrap gap-1.5">
          {TEMPLATE_VARS.map((v) => (
            <button key={v} type="button" className="badge geo-chip mono" dir="ltr" onClick={() => setTemplate((prev) => `${prev} ${v}`)}>{v}</button>
          ))}
        </div>
        <div className="inner-card">
          <span className="field-label">{t('templatePreview')}</span>
          <p className="font-bold break-all">{preview}</p>
          <p className="mono text-xs mt-2 break-all" dir="ltr" style={{ color: 'var(--muted)', textAlign: 'start' }}>
            vless://…@data.tipstopnetwork.ir:443#{encodeURIComponent(preview)}
          </p>
        </div>
        <button type="button" className="btn btn-primary w-fit" disabled={busy} onClick={() => void save()}>
          {busy && <Loader2 size={16} className="spin" />} {t('save')}
        </button>
      </div>
    </section>
  );
}

function BotPwaSection() {
  const { t, toast, lang, setLang } = useUi();
  const [tgEnabled, setTgEnabled] = useState(false);
  const [tgHasToken, setTgHasToken] = useState(false);
  const [tgToken, setTgToken] = useState('');
  const [tgChat, setTgChat] = useState('');
  const [dcEnabled, setDcEnabled] = useState(false);
  const [dcHasToken, setDcHasToken] = useState(false);
  const [dcToken, setDcToken] = useState('');
  const [dcChannel, setDcChannel] = useState('');
  const [pwaEnabled, setPwaEnabled] = useState(true);
  const [pwaName, setPwaName] = useState('TipsTopNetwork TipUI');
  const [pwaShort, setPwaShort] = useState('TipUI');
  const [pwaColor, setPwaColor] = useState('#0a1f44');
  const [pending, setPending] = useState(false);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let alive = true;
    api.getBotSettings().then((res) => {
      if (!alive) return;
      setTgEnabled(Boolean(res.telegram?.enabled));
      setTgHasToken(Boolean(res.telegram?.hasToken));
      setTgChat(res.telegram?.chatId || res.telegram?.adminIds || '');
      setDcEnabled(Boolean(res.discord?.enabled));
      setDcHasToken(Boolean(res.discord?.hasToken));
      setDcChannel(res.discord?.channelId || '');
    }).catch(() => { if (alive) setPending(true); });
    api.getPwaSettings().then((res) => {
      if (!alive) return;
      setPwaEnabled(res.enabled !== false);
      if (res.name) setPwaName(res.name);
      if (res.shortName) setPwaShort(res.shortName);
      if (res.themeColor) setPwaColor(res.themeColor);
    }).catch(() => { if (alive) setPending(true); });
    return () => { alive = false; };
  }, []);

  const save = async () => {
    setBusy(true);
    let ok = true;
    try {
      await api.updateBotSettings({
        telegram: { enabled: tgEnabled, chatId: tgChat.trim(), ...(tgToken.trim() ? { token: tgToken.trim() } : {}) },
        discord: { enabled: dcEnabled, channelId: dcChannel.trim(), ...(dcToken.trim() ? { token: dcToken.trim() } : {}) },
      });
      if (tgToken.trim()) setTgHasToken(true);
      if (dcToken.trim()) setDcHasToken(true);
      setTgToken(''); setDcToken('');
    } catch { ok = false; }
    try {
      await api.updatePwaSettings({ enabled: pwaEnabled, name: pwaName, shortName: pwaShort, themeColor: pwaColor, language: lang });
    } catch { ok = false; }
    setBusy(false);
    setPending(!ok);
    toast(ok ? t('savedOk') : t('backendPending'), ok ? 'success' : 'info');
  };

  return (
    <section className="flex flex-col gap-4">
      <SectionHead title={t('navBotPwa')} sub={t('botSub')} />
      {pending && <p className="card p-4 text-sm font-semibold" role="status">{t('backendPending')}</p>}
      <div className="grid2">
        <div className="card p-5 flex flex-col gap-3">
          <h2 className="section-title"><Send size={19} /> {t('telegramBot')}</h2>
          <Switch checked={tgEnabled} onChange={setTgEnabled} label={t('telegramBot')} />
          <Field label={t('botToken')}>
            <input className="input mono" dir="ltr" type="password" autoComplete="new-password" value={tgToken} onChange={(e) => setTgToken(e.target.value)} placeholder={tgHasToken ? t('botTokenSet') : '123456:ABC…'} />
          </Field>
          <Field label={t('botChatId')}>
            <input className="input mono" dir="ltr" value={tgChat} onChange={(e) => setTgChat(e.target.value)} />
          </Field>
        </div>
        <div className="card p-5 flex flex-col gap-3">
          <h2 className="section-title"><Globe size={19} /> {t('discordBot')}</h2>
          <Switch checked={dcEnabled} onChange={setDcEnabled} label={t('discordBot')} />
          <Field label={t('botToken')}>
            <input className="input mono" dir="ltr" type="password" autoComplete="new-password" value={dcToken} onChange={(e) => setDcToken(e.target.value)} placeholder={dcHasToken ? t('botTokenSet') : '••••••••'} />
          </Field>
          <Field label={t('discordChannel')}>
            <input className="input mono" dir="ltr" value={dcChannel} onChange={(e) => setDcChannel(e.target.value)} />
          </Field>
        </div>
      </div>
      <div className="card p-5 flex flex-col gap-4">
        <h2 className="section-title"><Smartphone size={19} /> {t('pwaTitle')}</h2>
        <p className="text-sm" style={{ color: 'var(--muted)' }}>{t('pwaSub')}</p>
        <Switch checked={pwaEnabled} onChange={setPwaEnabled} label={t('pwaEnabled')} />
        <div className="form-grid">
          <Field label={t('pwaName')}>
            <input className="input" value={pwaName} onChange={(e) => setPwaName(e.target.value)} />
          </Field>
          <Field label={t('pwaShortName')}>
            <input className="input" value={pwaShort} onChange={(e) => setPwaShort(e.target.value)} />
          </Field>
          <Field label={t('pwaThemeColor')}>
            <span className="flex items-center gap-2">
              <input type="color" value={pwaColor} onChange={(e) => setPwaColor(e.target.value)} aria-label={t('pwaThemeColor')} style={{ width: 52, height: 46, border: 'none', background: 'transparent', cursor: 'pointer' }} />
              <input className="input mono" dir="ltr" value={pwaColor} onChange={(e) => setPwaColor(e.target.value)} />
            </span>
          </Field>
          <Field label={t('panelLanguage')}>
            <select className="input" value={lang} onChange={(e) => setLang(e.target.value as Lang)}>
              {LANGS.map((l) => <option key={l.code} value={l.code}>{l.label}</option>)}
            </select>
          </Field>
        </div>
        <button type="button" className="btn btn-primary w-fit" disabled={busy} onClick={() => void save()}>
          {busy && <Loader2 size={16} className="spin" />} {t('save')}
        </button>
      </div>
    </section>
  );
}

function NodesSection() {
  const { t, toast, lang } = useUi();
  const [nodes, setNodes] = useState<NodeView[]>([]);
  const [pending, setPending] = useState(false);
  const [busy, setBusy] = useState(false);
  const [name, setName] = useState('');
  const [address, setAddress] = useState('');
  const [token, setToken] = useState('');

  const load = useCallback(async () => {
    try {
      const res = await api.getNodes();
      setNodes(res.nodes || []);
      setPending(false);
    } catch { setPending(true); }
  }, []);
  useEffect(() => { void load(); }, [load]);

  const add = async () => {
    setBusy(true);
    try {
      await api.createNode({ name: name.trim(), address: address.trim(), token: token.trim() });
      setName(''); setAddress(''); setToken('');
      toast(t('savedOk'));
      await load();
    } catch {
      setPending(true);
      toast(t('backendPending'), 'info');
    } finally { setBusy(false); }
  };

  const health = async (node: NodeView) => {
    try {
      const res = await api.checkNodeHealth(node.id);
      setNodes((prev) => prev.map((n) => (n.id === node.id ? { ...n, ...res.node } : n)));
    } catch (err) { toast(errorMessage(err, t), 'error'); }
  };

  return (
    <section className="flex flex-col gap-4">
      <SectionHead title={t('nodesTitle')} sub={t('nodesSub')} />
      {pending && <p className="card p-4 text-sm font-semibold" role="status">{t('backendPending')}</p>}
      <div className="card p-5 flex flex-col gap-4">
        <div className="form-grid">
          <Field label={t('nodeName')}>
            <input className="input" value={name} onChange={(e) => setName(e.target.value)} />
          </Field>
          <Field label={t('nodeAddress')}>
            <input className="input mono" dir="ltr" placeholder="https://panel.example.com" value={address} onChange={(e) => setAddress(e.target.value)} />
          </Field>
          <Field label={t('nodeToken')}>
            <input className="input mono" dir="ltr" type="password" autoComplete="new-password" value={token} onChange={(e) => setToken(e.target.value)} />
          </Field>
        </div>
        <button type="button" className="btn btn-primary w-fit" disabled={busy || !address.trim() || !token.trim()} onClick={() => void add()}>
          <Plus size={16} /> {t('nodeAdd')}
        </button>
      </div>
      {nodes.length === 0 && !pending && (
        <p className="card p-5 text-sm" style={{ color: 'var(--muted)' }}>{t('nodeEmpty')}</p>
      )}
      <div className="grid2">
        {nodes.map((node) => {
          const online = node.healthy === true || node.status === 'online';
          const offline = node.healthy === false || node.status === 'offline';
          return (
            <div key={node.id} className="card p-5 flex flex-col gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className={`dot ${online ? 'dot-green' : offline ? 'dot-red' : ''}`} aria-hidden="true" />
                <strong>{node.name || node.address}</strong>
                <span className={`badge ${online ? 'badge-green' : offline ? 'badge-red' : ''}`}>
                  {online ? t('nodeOnline') : offline ? t('nodeOffline') : t('nodeUnknown')}
                </span>
                {typeof node.latencyMs === 'number' && <span className="badge mono" dir="ltr">{formatNumber(node.latencyMs, lang)} ms</span>}
              </div>
              <p className="mono text-xs break-all" dir="ltr" style={{ color: 'var(--muted)', textAlign: 'start' }}>{node.address}</p>
              <p className="text-xs" style={{ color: 'var(--muted)' }}>
                {node.version ? <span className="mono" dir="ltr">v{node.version} · </span> : null}
                {typeof node.userCount === 'number' ? `${formatNumber(node.userCount, lang)} ${t('inboundUsers')} · ` : ''}
                {node.lastCheckAt ? formatDate(node.lastCheckAt, lang) : ''}
                {node.error ? ` · ${node.error}` : ''}
              </p>
              <div className="flex flex-wrap gap-2">
                <button type="button" className="btn btn-sm" onClick={() => void health(node)}>
                  <Activity size={14} /> {t('nodeHealth')}
                </button>
                <button
                  type="button"
                  className="btn btn-sm btn-danger"
                  onClick={() => void api.deleteNode(node.id).then(load).catch((err) => toast(errorMessage(err, t), 'error'))}
                >
                  <Trash2 size={14} /> {t('delete')}
                </button>
              </div>
            </div>
          );
        })}
      </div>
    </section>
  );
}

function Donut({ percent, label, sub, color }: { percent: number; label: string; sub: string; color: string }) {
  const r = 52; const c = 2 * Math.PI * r; const pct = Math.max(0, Math.min(100, percent || 0));
  return (
    <div className="donut-box">
      <svg viewBox="0 0 128 128" className="donut" role="img" aria-label={`${label} ${Math.round(pct)}%`}>
        <circle cx="64" cy="64" r={r} className="donut-track" />
        <circle cx="64" cy="64" r={r} className="donut-arc" stroke={color}
          strokeDasharray={`${(pct / 100) * c} ${c}`} transform="rotate(-90 64 64)" />
        <text x="64" y="70" textAnchor="middle" className="donut-num">{Math.round(pct)}%</text>
      </svg>
      <p className="donut-label">{label}</p>
      <p className="donut-sub mono" dir="ltr">{sub}</p>
    </div>
  );
}

function StitchDashboard({ configs, status, onGo }: {
  configs: AnyTlsConfig[]; status: ServerStatus | null;
  onGo: (id: 'inbounds' | 'configs' | 'outbounds' | 'logs') => void;
}) {
  const { t, lang } = useUi();
  const [inboundCount, setInboundCount] = useState<number | null>(null);
  const [locations, setLocations] = useState<Array<{ name: string; ready: boolean }>>([]);
  const [activity, setActivity] = useState<AuditEntry[]>([]);
  useEffect(() => {
    let alive = true;
    api.getInbounds().then((r) => { if (alive) setInboundCount(r.inbounds.filter((i: any) => i.enabled !== false).length); }).catch(() => undefined);
    api.getOutbounds().then((r) => {
      if (!alive) return;
      setLocations(r.outbounds.filter((o) => o.type === 'tor' || o.type === 'psiphon').map((o) => ({
        name: o.name, ready: r.runtime?.[o.id]?.state === 'ready',
      })));
    }).catch(() => undefined);
    api.getAudit().then((r) => { if (alive) setActivity((r.auditLog || []).slice(-5).reverse()); }).catch(() => undefined);
    return () => { alive = false; };
  }, []);
  const activeUsers = status?.activeUsersCount ?? distinctUsers(configs, (c) => c.status === 'active');
  const onlineUsers = status?.onlineUsersCount ?? distinctUsers(configs, (c) => Boolean(c.online));
  const activeConfigs = status ? status.activeConfigsCount : configs.filter((c) => c.status === 'active').length;
  const buckets = useMemo(() => {
    const now = Date.now(); const out = new Array(7).fill(0) as number[];
    for (const cfg of configs) {
      const pts = (cfg.trafficHistory || []).filter((p: any) => Number.isFinite(p.usedBytes) && now - new Date(p.t).getTime() < 24 * 3600e3)
        .sort((a: any, b: any) => +new Date(a.t) - +new Date(b.t));
      for (let i = 1; i < pts.length; i++) {
        const delta = Math.max(0, pts[i].usedBytes - pts[i - 1].usedBytes);
        const ageH = (now - new Date(pts[i].t).getTime()) / 3600e3;
        out[Math.min(6, Math.floor(ageH / (24 / 7)))] += delta;
      }
    }
    return out.reverse();
  }, [configs]);
  const maxBucket = Math.max(...buckets, 0);
  const totalTraffic = configs.reduce((a, c) => a + (c.trafficUsedBytes || 0), 0);
  const ramPct = status && status.memoryTotalMB > 0 ? (status.memoryUsedMB / status.memoryTotalMB) * 100 : 0;
  const cards = [
    { label: t('statActiveUsers'), value: activeUsers, sub: t('validSubs'), icon: <Users size={20} />, cls: 'chip-blue', go: 'configs' as const },
    { label: t('statOnlineUsers'), value: onlineUsers, sub: t('connectedNow'), icon: <Activity size={20} />, cls: 'chip-green', go: 'configs' as const },
    { label: t('statActiveConfigs'), value: activeConfigs, sub: t('issuedConfigs'), icon: <LayoutGrid size={20} />, cls: 'chip-orange', go: 'configs' as const },
    { label: t('statInbounds'), value: inboundCount ?? '—', sub: t('activePorts'), icon: <Download size={20} />, cls: 'chip-blue', go: 'inbounds' as const },
  ];
  return (
    <div className="stitch-dash">
      <section className="stitch-stats" aria-label={t('dashTitle')}>
        {cards.map((c) => (
          <button type="button" key={c.label} className="card stitch-stat" onClick={() => onGo(c.go)}>
            <span className={`stitch-chip ${c.cls}`}>{c.icon}</span>
            <span className="stitch-stat-label">{c.label}</span>
            <b className="stitch-stat-value">{typeof c.value === 'number' ? formatNumber(c.value, lang) : c.value}</b>
            <span className="stitch-stat-sub">{c.sub}</span>
          </button>
        ))}
      </section>
      <section className="stitch-row">
        <div className="card stitch-panel">
          <h3>{t('resourcesTitle')}</h3>
          <div className="donut-row">
            <Donut percent={status?.cpuReady ? status.cpuUsage : 0} label={`${t('statCpu')} (CPU)`}
              sub={status?.osInfo || ''} color="#0057c0" />
            <Donut percent={ramPct} label={`${t('statRam')} (RAM)`}
              sub={status ? `${formatBytes(status.memoryUsedMB * 1024 ** 2)} / ${formatBytes(status.memoryTotalMB * 1024 ** 2)}` : ''} color="#22d3ee" />
          </div>
          {status && <p className="stitch-foot mono" dir="ltr">Disk {status.diskUsedGB.toFixed(1)} / {status.diskTotalGB.toFixed(1)} GB · ↓ {formatBps(status.netRxBps)} · ↑ {formatBps(status.netTxBps)}</p>}
        </div>
        <div className="card stitch-panel">
          <div className="stitch-panel-head">
            <h3>{t('traffic24Title')}</h3>
            <span className="stitch-legend"><span className="dot" style={{ background: '#0057c0' }} /> {t('totalLabel')}: <b className="mono" dir="ltr">{formatBytes(totalTraffic)}</b></span>
          </div>
          {maxBucket > 0 ? (
            <div className="traffic-bars" role="img" aria-label={t('traffic24Title')}>
              {buckets.map((v, i) => (
                <span key={i} className="traffic-col">
                  <span className={`traffic-bar ${i === buckets.indexOf(maxBucket) ? 'peak' : ''}`} style={{ height: `${Math.max(4, (v / maxBucket) * 100)}%` }} title={formatBytes(v)} />
                  <small className="mono" dir="ltr">{String(Math.round((6 - i) * (24 / 7))).padStart(2, '0')}</small>
                </span>
              ))}
            </div>
          ) : <p className="stitch-empty">{t('noTrafficData')}</p>}
        </div>
      </section>
      <section className="stitch-row">
        <div className="card stitch-panel">
          <h3>{t('locationsStatus')}</h3>
          <div className="loc-chips">
            {locations.length ? locations.map((l) => (
              <button type="button" key={l.name} className="loc-chip" onClick={() => onGo('outbounds')}>
                <span className={`dot ${l.ready ? 'dot-green' : 'dot-red'}`} aria-hidden="true" />
                <span dir="ltr">{l.name}</span> · {l.ready ? t('readyLabel') : t('notReadyLabel')}
              </button>
            )) : <p className="stitch-empty">{t('notReadyLabel')}</p>}
          </div>
        </div>
        <div className="card stitch-panel">
          <h3>{t('recentActivity')}</h3>
          {activity.length ? (
            <ul className="activity-list">
              {activity.map((a, i) => (
                <li key={i}><span>{a.detail || a.action}</span><time>{formatDate(a.t, lang)}</time></li>
              ))}
            </ul>
          ) : <p className="stitch-empty">{t('noActivity')}</p>}
          <button type="button" className="btn btn-sm" onClick={() => onGo('logs')}>{t('navLogs')}</button>
        </div>
      </section>
    </div>
  );
}

function Dashboard({
  username,
  configs,
  status,
  serverIp,
  publicHost,
  binaryInstalled,
  tlsCenter,
  loading,
  loadError,
  onReload,
  onLogout,
}: {
  username: string;
  configs: AnyTlsConfig[];
  status: ServerStatus | null;
  serverIp: string;
  publicHost: string;
  binaryInstalled: boolean;
  tlsCenter?: TlsCenter;
  loading: boolean;
  loadError: string;
  onReload: () => Promise<void>;
  onLogout: () => void;
}) {
  const { t, lang, toast, copyText } = useUi();
  const [search, setSearch] = useState('');
  const [filter, setFilter] = useState<'all' | AnyTlsConfig['status']>('all');
  const [sort, setSort] = useState<SortKey>('newest');
  const [view, setView] = useState<'cards' | 'table'>('cards');
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [modal, setModal] = useState<ModalState>(null);
  const [confirm, setConfirm] = useState<ConfirmState | null>(null);
  const [menuOpen, setMenuOpen] = useState(false);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [navSection, setNavSection] = useState<'dashboard' | 'configs' | 'inbounds' | 'logs' | 'tls' | 'outbounds' | 'routing' | 'template' | 'botpwa' | 'nodes' | 'amneziawg' | 'plans' | 'settings'>('dashboard');
  const goSection = (id: 'dashboard' | 'configs' | 'inbounds' | 'logs' | 'tls' | 'outbounds' | 'routing' | 'template' | 'botpwa' | 'nodes' | 'amneziawg' | 'plans' | 'settings') => {
    setDrawerOpen(false);
    setNavSection(id);
    if (id !== 'configs') {
      window.scrollTo({ top: 0, behavior: 'smooth' });
      return;
    }
    // Wait a tick so the dashboard view is mounted again after logs.
    setTimeout(() => {
      document.getElementById(id)?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }, 60);
  };
  const menuRef = useRef<HTMLDivElement>(null);

  const host = (publicHost || status?.publicHost || serverIp || status?.serverIp || '').trim();
  const panelVersion = status?.panelVersion
    ? status.panelVersion.startsWith('v')
      ? status.panelVersion
      : `v${status.panelVersion}`
    : 'v1.2.15';
  const isStandalone = status?.isStandalone ?? false;

  useEffect(() => {
    if (!drawerOpen) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setDrawerOpen(false); };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [drawerOpen]);

  useEffect(() => {
    if (!menuOpen) return;
    const onDoc = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) setMenuOpen(false);
    };
    document.addEventListener('mousedown', onDoc);
    return () => document.removeEventListener('mousedown', onDoc);
  }, [menuOpen]);

  // Auto update check when the panel opens (server-side 6h cache).
  const [updateInfo, setUpdateInfo] = useState<UpdateCheckResponse | null>(null);
  useEffect(() => {
    let alive = true;
    api
      .checkUpdate(false)
      .then((res) => {
        if (alive) setUpdateInfo(res);
      })
      .catch(() => undefined);
    return () => {
      alive = false;
    };
  }, []);

  // Drop selections for configs that no longer exist.
  useEffect(() => {
    setSelected((prev) => {
      const ids = new Set(configs.map((c) => c.id));
      const next = new Set([...prev].filter((id) => ids.has(id)));
      return next.size === prev.size ? prev : next;
    });
  }, [configs]);

  const visibleProfiles = useMemo(
    () => sortProfiles(filterProfiles(groupProfiles(configs), search, filter), sort),
    [configs, search, filter, sort],
  );
  const visibleMemberIds = useMemo(
    () => visibleProfiles.flatMap((profile) => profile.members.map((m) => m.id)),
    [visibleProfiles],
  );

  const refresh = async () => {
    setRefreshing(true);
    try {
      await onReload();
    } finally {
      setRefreshing(false);
    }
  };

  const toggleSelect = (id: string, checked: boolean) =>
    setSelected((prev) => {
      const next = new Set(prev);
      if (checked) next.add(id);
      else next.delete(id);
      return next;
    });

  const allVisibleSelected =
    visibleMemberIds.length > 0 && visibleMemberIds.every((id) => selected.has(id));
  const toggleSelectAll = () =>
    setSelected((prev) => {
      const next = new Set(prev);
      if (allVisibleSelected) visibleMemberIds.forEach((id) => next.delete(id));
      else visibleMemberIds.forEach((id) => next.add(id));
      return next;
    });
  const toggleSelectProfile = (profile: Profile, checked: boolean) =>
    setSelected((prev) => {
      const next = new Set(prev);
      profile.members.forEach((m) => (checked ? next.add(m.id) : next.delete(m.id)));
      return next;
    });

  const runBulk = async (action: 'enable' | 'disable' | 'delete', renew?: RenewOptions) => {
    try {
      await api.bulkAction([...selected], action, renew);
      toast(t('bulkDone'));
      setSelected(new Set());
      await onReload();
    } catch (err) {
      toast(errorMessage(err, t), 'error');
    }
  };

  const actions: ConfigActions = {
    onCopyLink: (config) => {
      if (config.protocol === 'amneziawg') {
        void api.getSub(config.subToken)
          .then((info) => copyText(info.amneziawg?.conf || ''))
          .catch((err) => toast(errorMessage(err, t), 'error'));
        return;
      }
      void copyText(generateAnyTlsLink(config, host));
    },
    onQr: (config) => setModal({ kind: 'qr', config }),
    onShare: (config) => setModal({ kind: 'qr', config }),
    onRenew: (config) => setModal({ kind: 'renew', config }),
    onEdit: (config) => setModal({ kind: 'edit', config }),
    onAddProtocol: async (config, protocol) => {
      try {
        await api.addProtocol(config.id, protocol);
        toast(t('addSecondProtocolDone'));
        await onReload();
      } catch (err) {
        toast(errorMessage(err, t), 'error');
      }
    },
    onLogs: (config) => setModal({ kind: 'logs', config }),
    onToggle: async (config) => {
      try {
        const res = await api.toggleConfig(config.id);
        toast(res.status === 'active' ? t('toggledOn') : t('toggledOff'));
        if (res.processError) toast(res.processError, 'error');
        await onReload();
      } catch (err) {
        toast(errorMessage(err, t), 'error');
      }
    },
    onDelete: (config) =>
      setConfirm({
        title: t('deleteConfirmTitle'),
        message: t('deleteConfirmText', { remark: config.remark }),
        confirmLabel: t('delete'),
        danger: true,
        onConfirm: async () => {
          try {
            await api.deleteConfig(config.id);
            toast(t('deleted'));
            await onReload();
          } catch (err) {
            toast(errorMessage(err, t), 'error');
          }
        },
      }),
    onAddRealityRotation: async (profile) => {
      try {
        await api.addProtocol(profile.primary.id, 'vless', { rotation: true });
        toast(t('realityRotationDone'));
        await onReload();
      } catch (err) {
        toast(errorMessage(err, t), 'error');
      }
    },
    onUnshare: (config) =>
      setConfirm({
        title: t('sharedUnshare'),
        message: `${config.remark} — ${config.sharedInbound?.counting === 'per-peer' ? t('awgCountingNote') : t('sharedCountingNote')}`,
        confirmLabel: t('sharedUnshare'),
        onConfirm: async () => {
          try {
            await api.unshareConfig(config.id);
            toast(t('sharedUnshareDone'));
            await onReload();
          } catch (err) {
            toast(errorMessage(err, t), 'error');
          }
        },
      }),
    onRefreshExternal: async (config) => {
      try {
        const res = await api.refreshExternalSubs(config.id);
        const failed = (res.config.externalSubs || []).find((x) => x.lastError);
        if (failed?.lastError) toast(t('externalSubError', { error: failed.lastError }), 'error');
        else toast(t('externalSubEntries', { count: (res.config.externalSubs || []).reduce((a, x) => a + (x.entryCount || 0), 0) }));
        await onReload();
      } catch (err) {
        toast(errorMessage(err, t), 'error');
      }
    },
    onEditProfile: (profile) => setModal({ kind: 'editProfile', profile }),
    onRenewProfile: (profile) => {
      setSelected(new Set(profile.members.map((m) => m.id)));
      setModal({ kind: 'bulkRenew' });
    },
    onDeleteProfile: (profile) =>
      setConfirm({
        title: t('deleteProfile'),
        message: t('deleteProfileConfirm', {
          remark: profile.remark,
          count: formatNumber(profile.members.length, lang),
        }),
        confirmLabel: t('deleteProfile'),
        danger: true,
        onConfirm: async () => {
          try {
            await api.bulkAction(profile.members.map((m) => m.id), 'delete');
            toast(t('deleted'));
            await onReload();
          } catch (err) {
            toast(errorMessage(err, t), 'error');
          }
        },
      }),
  };

  const downloadZip = async () => {
    try {
      await api.downloadZip();
    } catch (err) {
      toast(errorMessage(err, t), 'error');
    }
  };

  return (
    <div className="app-shell">
      {drawerOpen && (
        <button type="button" className="drawer-backdrop" aria-label={t('close')} onClick={() => setDrawerOpen(false)} />
      )}
      <aside className={`sidebar card${drawerOpen ? ' drawer-open' : ''}`} aria-label={t('menu')}>
        <div className="drawer-head">
          <BrandLockup version={panelVersion} />
          <button type="button" className="icon-btn drawer-close" onClick={() => setDrawerOpen(false)} aria-label={t('close')}>
            <X size={18} />
          </button>
        </div>
        <nav className="stitch-nav" aria-label={t('menu')}>
          {([
            ['dashboard', t('navDashboard'), <LayoutGrid key="i" size={19} />],
            ['inbounds', t('navInbounds'), <Download key="i" size={19} />],
            ['configs', t('navUsers'), <Users key="i" size={19} />],
            ['outbounds', t('navLocations'), <Globe key="i" size={19} />],
            ['logs', t('navLogs'), <ScrollText key="i" size={19} />],
            ['settings', t('settings'), <Settings key="i" size={19} />],
          ] as const).map(([id, label, icon]) => (
            <button key={id} type="button" className={`side-nav-item ${navSection === id || (id === 'settings' && ['tls','routing','template','botpwa','nodes','amneziawg','plans'].includes(navSection)) ? 'active' : ''}`} onClick={() => goSection(id)} aria-current={navSection === id ? 'page' : undefined}>
              <span className="nav-icon">{icon}</span>
              <span className="nav-label">{label}</span>
            </button>
          ))}
        </nav>
        <div className="flex-1" />
        {(serverIp || status?.serverIp) && (
          <button type="button" className="btn btn-sm w-full" onClick={() => copyText(serverIp || status?.serverIp || '')} title={t('serverIp')}>
            <Server size={15} />
            <span className="mono" dir="ltr">{serverIp || status?.serverIp}</span>
            <Copy size={13} />
          </button>
        )}
        <div className="serverchip">
          <b><span className="dot dot-green" aria-hidden="true" /> {host || t('serverIp')}</b>
          <p>
            <span className="mono" dir="ltr">{serverIp || status?.serverIp || host}</span>
            {status ? <> · {t('uptime')} <span className="mono" dir="ltr">{formatUptime(status.uptimeSeconds)}</span></> : null}
          </p>
        </div>
        <p className="text-xs text-center mt-2 side-version" style={{ color: 'var(--muted)' }}>
          {t('versionLabel')} <span className="mono" dir="ltr">{panelVersion}</span>
          {' · '}
          <span className="mono" dir="ltr">{username}</span>
        </p>
      </aside>

      <div className="min-w-0">
      <header className="topbar">
        <div className="topbar-inner">
          <button
            type="button"
            className="icon-btn drawer-toggle"
            onClick={() => setDrawerOpen(true)}
            aria-haspopup="menu"
            aria-expanded={drawerOpen}
            aria-label={t('menu')}
          >
            <Menu size={20} />
          </button>
          <span className="brand-mobile">
            <BrandLockup version={panelVersion} />
          </span>
          <div className="top-title min-w-0">
            <h1>{navSection === 'dashboard' ? t('dashTitle') : navSection === 'configs' ? t('configsTitle') : navSection === 'inbounds' ? t('navInbounds') : navSection === 'outbounds' ? t('navLocations') : navSection === 'logs' ? t('navLogs') : t('settings')}</h1>
            <p className="sub">{navSection === 'dashboard' ? t('dashSub') : t('configsSubtitle')}</p>
          </div>
          <div className="flex-1" />
          <LangThemeButtons />
          <div className="relative" ref={menuRef}>
            <button
              type="button"
              className="icon-btn"
              onClick={() => setMenuOpen((v) => !v)}
              aria-haspopup="menu"
              aria-expanded={menuOpen}
              aria-label={t('menu')}
            >
              <User size={18} />
            </button>
            {menuOpen && (
              <div className="menu-panel" role="menu">
                <p className="px-3 py-2 text-xs font-bold mono" dir="ltr" style={{ color: 'var(--muted)', textAlign: 'start' }}>
                  {username}
                </p>
                <button type="button" className="menu-item" onClick={() => { setMenuOpen(false); setModal({ kind: 'settings' }); }}>
                  <Settings size={16} />
                  {t('settings')}
                </button>
                {!isStandalone && (
                  <button type="button" className="menu-item" onClick={() => { setMenuOpen(false); setModal({ kind: 'install' }); }}>
                    <Download size={16} />
                    {t('installGuide')}
                  </button>
                )}
                <button type="button" className="menu-item" onClick={() => { setMenuOpen(false); void downloadZip(); }}>
                  <FileDown size={16} />
                  {t('downloadZip')}
                </button>
                <button type="button" className="menu-item" onClick={() => { setMenuOpen(false); onLogout(); }}>
                  <LogOut size={16} />
                  {t('logout')}
                </button>
              </div>
            )}
          </div>
        </div>
      </header>

      <main className="page-wrap" id="dashboard">
        {navSection === 'inbounds' ? (
          <InboundsSection onReload={onReload} />
        ) : navSection === 'logs' ? (
          <LiveLogsSection />
        ) : navSection === 'tls' ? (
          <TlsCenterSection onOpenSettings={() => setModal({ kind: 'settings' })} />
        ) : navSection === 'outbounds' ? (
          <OutboundsSection />
        ) : navSection === 'amneziawg' ? (
          <AmneziaWgSection onChanged={onReload} />
        ) : navSection === 'routing' ? (
          <RoutingExtrasSection />
        ) : navSection === 'template' ? (
          <TemplateSection />
        ) : navSection === 'botpwa' ? (
          <BotPwaSection />
        ) : navSection === 'nodes' ? (
          <NodesSection />
        ) : navSection === 'plans' ? (
          <PlansSection configs={configs} onReload={onReload} askConfirm={setConfirm} />
        ) : navSection === 'settings' ? (
          <section className="flex flex-col gap-4">
            <SectionHead title={t('settings')} sub={t('settingsHubSub')} />
            <div className="settings-hub">
              <button type="button" className="card hub-item" onClick={() => setModal({ kind: 'settings' })}><Settings size={20} /><span>{t('settings')}</span></button>
              <button type="button" className="card hub-item" onClick={() => goSection('tls')}><ShieldCheck size={20} /><span>{t('navTls')}</span></button>
              <button type="button" className="card hub-item" onClick={() => goSection('routing')}><Scale size={20} /><span>{t('navRouting')}</span></button>
              <button type="button" className="card hub-item" onClick={() => goSection('template')}><ClipboardList size={20} /><span>{t('navTemplate')}</span></button>
              <button type="button" className="card hub-item" onClick={() => goSection('botpwa')}><Send size={20} /><span>{t('navBotPwa')}</span></button>
              <button type="button" className="card hub-item" onClick={() => goSection('nodes')}><Server size={20} /><span>{t('navNodes')}</span></button>
              <button type="button" className="card hub-item" onClick={() => goSection('amneziawg')}><KernelIcon /><span>{t('navAmneziawg')}</span></button>
              <button type="button" className="card hub-item" onClick={() => goSection('plans')}><ClipboardList size={20} /><span>{t('navPlans')}</span></button>
              <button type="button" className="card hub-item" onClick={() => setModal({ kind: 'create' })}><Plus size={20} /><span>{t('newConfig')}</span></button>
              {!isStandalone && <button type="button" className="card hub-item" onClick={() => setModal({ kind: 'install' })}><Download size={20} /><span>{t('installGuide')}</span></button>}
            </div>
          </section>
        ) : navSection === 'dashboard' ? (
          <>
            <StitchDashboard configs={configs} status={status} onGo={goSection} />
            <WarningsBar status={status} />
          </>
        ) : (
          <>
        <section className="card page-head">
          <div className="min-w-0 flex-1">
            <h1>{t('configsTitle')}</h1>
            <p className="subtitle">{t('configsSubtitle')}</p>
          </div>
          <span className="badge badge-blue">
            <span className="dot" />
            <span className="mono" dir="ltr">{panelVersion}</span>
          </span>
          <button type="button" className="btn" onClick={() => setModal({ kind: 'bulkCreate' })}>
            <Users size={16} />
            {t('bulkCreate')}
          </button>
          <button type="button" className="btn btn-primary" onClick={() => setModal({ kind: 'create' })}>
            <Plus size={17} />
            {t('newConfig')}
          </button>
        </section>
        <div className="dot-wave" aria-hidden="true" />
        {updateInfo?.updateAvailable && (
          <div className="card p-4 flex flex-wrap items-center gap-3" style={{ borderColor: 'var(--connecting)' }} role="status">
            <RefreshCw size={18} style={{ color: 'var(--connecting)' }} />
            <p className="text-sm font-semibold flex-1">
              {t('updateBanner')}{' '}
              <span className="mono" dir="ltr">
                {updateInfo.panelVersion} → {updateInfo.panelLatest}
              </span>
            </p>
            <button type="button" className="btn btn-sm btn-primary" onClick={() => setModal({ kind: 'settings' })}>
              {t('applyUpdate')}
            </button>
          </div>
        )}
        {loadError && (
          <div className="card p-4 flex flex-wrap items-center gap-3" style={{ borderColor: 'var(--error)' }} role="alert">
            <AlertTriangle size={18} style={{ color: 'var(--error)' }} />
            <p className="text-sm font-semibold flex-1">{loadError}</p>
            <button type="button" className="btn btn-sm" onClick={() => void refresh()}>
              <RefreshCw size={15} />
              {t('retry')}
            </button>
          </div>
        )}

        <WarningsBar status={status} />

        {/* Toolbar */}
        <section className="card p-4 flex flex-wrap items-center gap-3" id="configs" style={{ scrollMarginTop: 96 }}>
          <span className="relative flex-1" style={{ minWidth: 180 }}>
            <Search
              size={16}
              style={{ position: 'absolute', insetInlineStart: 10, top: '50%', transform: 'translateY(-50%)', color: 'var(--muted)' }}
            />
            <input
              className="input"
              style={{ paddingInlineStart: '2.2rem' }}
              placeholder={t('searchPlaceholder')}
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              aria-label={t('search')}
            />
          </span>
          <select
            className="input"
            style={{ width: 'auto' }}
            value={filter}
            onChange={(e) => setFilter(e.target.value as typeof filter)}
            aria-label={t('filterAll')}
          >
            <option value="all">{t('filterAll')}</option>
            <option value="active">{t('statusActive')}</option>
            <option value="disabled">{t('statusDisabled')}</option>
            <option value="expired">{t('statusExpired')}</option>
          </select>
          <select
            className="input"
            style={{ width: 'auto' }}
            value={sort}
            onChange={(e) => setSort(e.target.value as SortKey)}
            aria-label={t('sortNewest')}
          >
            <option value="newest">{t('sortNewest')}</option>
            <option value="name">{t('sortName')}</option>
            <option value="port">{t('sortPort')}</option>
            <option value="expiry">{t('sortExpiry')}</option>
            <option value="usage">{t('sortUsage')}</option>
          </select>
          <div className="flex gap-1.5">
            <button
              type="button"
              className={`icon-btn ${view === 'cards' ? 'on' : ''}`}
              onClick={() => setView('cards')}
              title={t('viewCards')}
              aria-label={t('viewCards')}
              aria-pressed={view === 'cards'}
            >
              <LayoutGrid size={17} />
            </button>
            <button
              type="button"
              className={`icon-btn ${view === 'table' ? 'on' : ''}`}
              onClick={() => setView('table')}
              title={t('viewTable')}
              aria-label={t('viewTable')}
              aria-pressed={view === 'table'}
            >
              <Table size={17} />
            </button>
            <button
              type="button"
              className="icon-btn"
              onClick={() => void refresh()}
              title={t('refresh')}
              aria-label={t('refresh')}
              disabled={refreshing}
            >
              <RefreshCw size={17} className={refreshing ? 'spin' : ''} />
            </button>
          </div>
        </section>

        {/* Bulk action bar */}
        {selected.size > 0 && (
          <section
            className="card p-3 flex flex-wrap items-center gap-2"
            style={{ borderColor: 'var(--accent)' }}
          >
            <span className="text-sm font-bold">
              {t('selectedCount', { count: formatNumber(selected.size, lang) })}
            </span>
            <div className="flex-1" />
            <button type="button" className="btn btn-sm" onClick={() => void runBulk('enable')}>
              <Power size={15} />
              {t('bulkEnable')}
            </button>
            <button type="button" className="btn btn-sm" onClick={() => void runBulk('disable')}>
              <Power size={15} />
              {t('bulkDisable')}
            </button>
            <button type="button" className="btn btn-sm" onClick={() => setModal({ kind: 'bulkRenew' })}>
              <CalendarClock size={15} />
              {t('bulkRenew')}
            </button>
            <button
              type="button"
              className="btn btn-sm btn-danger"
              onClick={() =>
                setConfirm({
                  title: t('bulkDelete'),
                  message: t('bulkDeleteConfirm', { count: formatNumber(selected.size, lang) }),
                  confirmLabel: t('delete'),
                  danger: true,
                  onConfirm: () => runBulk('delete'),
                })
              }
            >
              <Trash2 size={15} />
              {t('bulkDelete')}
            </button>
            <button type="button" className="btn btn-sm btn-ghost" onClick={() => setSelected(new Set())}>
              <X size={15} />
              {t('clearSelection')}
            </button>
          </section>
        )}

        {/* List */}
        {loading && configs.length === 0 ? (
          <div className="card p-10 flex flex-col items-center gap-3" style={{ color: 'var(--muted)' }}>
            <Loader2 size={28} className="spin" />
            <p className="text-sm font-semibold">{t('loading')}</p>
          </div>
        ) : visibleProfiles.length === 0 ? (
          <div className="card p-10 flex flex-col items-center gap-2 text-center">
            <List size={30} style={{ color: 'var(--muted)' }} />
            <p className="font-bold">{configs.length === 0 ? t('emptyTitle') : t('emptySearch')}</p>
            {configs.length === 0 && (
              <>
                <p className="text-sm" style={{ color: 'var(--muted)' }}>
                  {t('emptyText')}
                </p>
                <button type="button" className="btn btn-primary mt-2" onClick={() => setModal({ kind: 'create' })}>
                  <Plus size={16} />
                  {t('newConfig')}
                </button>
              </>
            )}
          </div>
        ) : view === 'cards' ? (
          <>
            <label className="flex items-center gap-2 text-sm font-semibold cursor-pointer w-fit">
              <input
                type="checkbox"
                checked={allVisibleSelected}
                onChange={toggleSelectAll}
                style={{ width: '1.05rem', height: '1.05rem', accentColor: 'var(--accent)' }}
              />
              {t('selectAll')}
            </label>
            <section className="config-grid">
              {visibleProfiles.map((profile) => (
                <ProfileCard
                  key={profile.key}
                  profile={profile}
                  selected={profile.members.every((m) => selected.has(m.id))}
                  onSelectProfile={toggleSelectProfile}
                  actions={actions}
                />
              ))}
            </section>
          </>
        ) : (
          <section className="card overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th>
                    <input
                      type="checkbox"
                      checked={allVisibleSelected}
                      onChange={toggleSelectAll}
                      aria-label={t('selectAll')}
                      style={{ width: '1.05rem', height: '1.05rem', accentColor: 'var(--accent)' }}
                    />
                  </th>
                  <th>{t('colRemark')}</th>
                  <th>{t('colStatus')}</th>
                  <th>{t('colProcess')}</th>
                  <th>{t('colPort')}</th>
                  <th style={{ minWidth: 170 }}>{t('colTraffic')}</th>
                  <th>{t('colExpiry')}</th>
                  <th>{t('colActions')}</th>
                </tr>
              </thead>
              <tbody>
                {visibleProfiles.flatMap((profile) => [
                  <tr key={`${profile.key}-head`} className="profile-table-head">
                    <td>
                      <input
                        type="checkbox"
                        checked={profile.members.every((m) => selected.has(m.id))}
                        onChange={(e) => toggleSelectProfile(profile, e.target.checked)}
                        aria-label={`${t('selectProfile')} — ${profile.remark}`}
                        style={{ width: '1.05rem', height: '1.05rem', accentColor: 'var(--accent)' }}
                      />
                    </td>
                    <td colSpan={2}>
                      <span className="font-bold">{profile.remark}</span>{' '}
                      <span className="badge badge-blue">
                        {t('profileProtocols', { count: formatNumber(profile.members.length, lang) })}
                      </span>
                    </td>
                    <td>
                      <StatusBadge status={profile.status} />
                    </td>
                    <td className="text-xs" style={{ color: 'var(--muted)' }}>
                      {t('profileRunning', {
                        running: formatNumber(profile.runningCount, lang),
                        count: formatNumber(profile.members.length, lang),
                      })}
                    </td>
                    <td>
                      <TrafficBar usedBytes={profile.totalUsedBytes} limitGB={profile.totalLimitGB} />
                    </td>
                    <td className="text-xs">
                      <ExpiryText expireAt={profile.nearestExpireAt} />
                    </td>
                    <td>
                      <span className="flex gap-1">
                        <button type="button" className="icon-btn" style={{ width: '1.95rem', height: '1.95rem' }} onClick={() => actions.onShare(profile.primary)} title={t('shareSub')} aria-label={`${t('shareSub')} — ${profile.remark}`}>
                          <Share2 size={15} />
                        </button>
                        <button type="button" className="icon-btn" style={{ width: '1.95rem', height: '1.95rem' }} onClick={() => actions.onEditProfile(profile)} title={t('editProfile')} aria-label={`${t('editProfile')} — ${profile.remark}`}>
                          <Pencil size={15} />
                        </button>
                        <button type="button" className="icon-btn danger" style={{ width: '1.95rem', height: '1.95rem' }} onClick={() => actions.onDeleteProfile(profile)} title={t('deleteProfile')} aria-label={`${t('deleteProfile')} — ${profile.remark}`}>
                          <Trash2 size={15} />
                        </button>
                      </span>
                    </td>
                  </tr>,
                  ...profile.members.map((config) => (
                    <tr key={config.id}>
                      <td>
                        <input
                          type="checkbox"
                          checked={selected.has(config.id)}
                          onChange={(e) => toggleSelect(config.id, e.target.checked)}
                          aria-label={`${t('selectAll')} — ${config.remark} ${PROTOCOL_LABEL[protocolOf(config)]}`}
                          style={{ width: '1.05rem', height: '1.05rem', accentColor: 'var(--accent)' }}
                        />
                      </td>
                      <td>
                        <span className={`badge proto-badge proto-${protocolOf(config)}`}>
                          {PROTOCOL_LABEL[protocolOf(config)]}
                        </span>
                      </td>
                      <td>
                        <StatusBadge status={config.status} />
                      </td>
                      <td>
                        <ProcessBadge config={config} onClick={() => actions.onLogs(config)} />
                      </td>
                      <td className="mono" dir="ltr">
                        {config.port}
                        <span style={{ color: 'var(--muted)' }}> · {protocolDetail(config)}</span>
                      </td>
                      <td>
                        <TrafficBar usedBytes={config.trafficUsedBytes} limitGB={config.trafficLimitGB} />
                      </td>
                      <td className="text-xs">
                        <ExpiryText expireAt={config.expireAt} />
                      </td>
                      <td>
                        <ActionButtons config={config} actions={actions} />
                      </td>
                    </tr>
                  )),
                ])}
              </tbody>
            </table>
          </section>
        )}
          </>
        )}
      </main>
      </div>


      <nav className="bottom-nav" aria-label={t('menu')}>
        {([
          ['dashboard', t('navDashboard'), <LayoutGrid key="i" size={19} />],
          ['inbounds', t('navInbounds'), <Download key="i" size={19} />],
          ['configs', t('navUsers'), <Users key="i" size={19} />],
          ['outbounds', t('navLocations'), <Globe key="i" size={19} />],
          ['logs', t('navLogs'), <ScrollText key="i" size={19} />],
          ['settings', t('settings'), <Settings key="i" size={19} />],
        ] as const).map(([id, label, icon]) => (
          <button
            key={id}
            type="button"
            className={`bottom-nav-item ${navSection === id ? 'active' : ''}`}
            onClick={() => goSection(id)}
            aria-current={navSection === id ? 'page' : undefined}
          >
            {icon}
            <span>{label}</span>
          </button>
        ))}
      </nav>

      {/* Modals */}
      {modal?.kind === 'create' && (
        <ConfigFormModal editing={null} configs={configs} ssl={status?.ssl} tlsCenter={tlsCenter} onClose={() => setModal(null)} onSaved={onReload} />
      )}
      {modal?.kind === 'edit' && (
        <ConfigFormModal editing={modal.config} configs={configs} ssl={status?.ssl} tlsCenter={tlsCenter} onClose={() => setModal(null)} onSaved={onReload} />
      )}
      {modal?.kind === 'editProfile' && (
        <ProfileEditModal profile={modal.profile} onClose={() => setModal(null)} onSaved={onReload} />
      )}
      {modal?.kind === 'bulkCreate' && (
        <BulkCreateModal ssl={status?.ssl} tlsCenter={tlsCenter} onClose={() => setModal(null)} onSaved={onReload} />
      )}
      {modal?.kind === 'qr' && (
        <QrShareModal
          config={configs.find((c) => c.id === modal.config.id) ?? modal.config}
          host={host}
          sslDomain={status?.ssl?.status === 'active' ? status.ssl.domain : undefined}
          sslStatus={status?.ssl?.status}
          onClose={() => setModal(null)}
          onRotated={onReload}
          askConfirm={setConfirm}
        />
      )}
      {modal?.kind === 'renew' && (
        <RenewModal
          title={t('renewTitle', { remark: modal.config.remark })}
          onClose={() => setModal(null)}
          onSubmit={async (options) => {
            await api.renewConfig(modal.config.id, options);
            toast(t('renewed'));
            await onReload();
          }}
        />
      )}
      {modal?.kind === 'bulkRenew' && (
        <RenewModal
          title={t('renewBulkTitle', { count: formatNumber(selected.size, lang) })}
          onClose={() => setModal(null)}
          onSubmit={async (options) => {
            await api.bulkAction([...selected], 'renew', options);
            toast(t('renewed'));
            setSelected(new Set());
            await onReload();
          }}
        />
      )}
      {modal?.kind === 'logs' && (
        <ProcessLogsModal config={modal.config} onClose={() => setModal(null)} />
      )}
      {modal?.kind === 'settings' && (
        <SettingsModal
          status={status}
          publicHost={publicHost}
          onClose={() => setModal(null)}
          onSaved={onReload}
          askConfirm={setConfirm}
        />
      )}
      {modal?.kind === 'install' && <InstallGuideModal onClose={() => setModal(null)} />}
      {confirm && <ConfirmDialog state={confirm} onClose={() => setConfirm(null)} />}
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Panel app: auth gate + data loading                                 */
/* ------------------------------------------------------------------ */

type AuthState = 'loading' | 'login' | 'mustChange' | 'ready';

function PanelApp() {
  const { t } = useUi();
  const [auth, setAuth] = useState<AuthState>('loading');
  const [username, setUsername] = useState(getStoredUsername());
  const [configs, setConfigs] = useState<AnyTlsConfig[]>([]);
  const [status, setStatus] = useState<ServerStatus | null>(null);
  const [serverIp, setServerIp] = useState('');
  const [publicHost, setPublicHost] = useState('');
  const [binaryInstalled, setBinaryInstalled] = useState(true);
  const [tlsCenter, setTlsCenter] = useState<TlsCenter | undefined>(undefined);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState('');

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const [configsRes, statusRes] = await Promise.all([
        api.getConfigs(),
        api.getServerStatus().catch(() => null),
      ]);
      setConfigs(configsRes.configs || []);
      setServerIp(configsRes.serverIp || statusRes?.serverIp || '');
      setPublicHost(configsRes.publicHost || statusRes?.publicHost || '');
      setBinaryInstalled(configsRes.binaryInstalled ?? statusRes?.anytlsInstalled ?? true);
      if (configsRes.tlsCenter) setTlsCenter(configsRes.tlsCenter);
      if (statusRes) setStatus(statusRes);
      setLoadError('');
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setAuth('login');
      } else {
        setLoadError(errorMessage(err, t));
      }
    } finally {
      setLoading(false);
    }
  }, [t]);

  // Initial auth check.
  useEffect(() => {
    let alive = true;
    (async () => {
      if (!getStoredToken()) {
        if (alive) setAuth('login');
        return;
      }
      try {
        const me = await api.me();
        if (!alive) return;
        if (!me.isLoggedIn) {
          setAuth('login');
          return;
        }
        setUsername(me.username || getStoredUsername());
        setAuth(me.mustChangePassword ? 'mustChange' : 'ready');
      } catch {
        if (alive) setAuth('login');
      }
    })();
    return () => {
      alive = false;
    };
  }, []);

  useEffect(() => {
    if (auth === 'ready') void loadData();
  }, [auth, loadData]);


  // 1.2.43 light polling: status 30s, configs 60s (1GB servers).
  useEffect(() => {
    if (auth !== 'ready') return;
    const statusTimer = setInterval(() => {
      if (document.hidden) return;
      api
        .getServerStatus()
        .then(setStatus)
        .catch(() => undefined);
    }, 30000);
    const configsTimer = setInterval(() => {
      if (document.hidden) return;
      api
        .getConfigs()
        .then((res) => {
          setConfigs(res.configs || []);
          setServerIp(res.serverIp || '');
          setPublicHost(res.publicHost || '');
          setBinaryInstalled(res.binaryInstalled ?? true);
          if (res.tlsCenter) setTlsCenter(res.tlsCenter);
        })
        .catch(() => undefined);
    }, 60000);
    return () => {
      clearInterval(statusTimer);
      clearInterval(configsTimer);
    };
  }, [auth]);

  const logout = useCallback(async () => {
    await api.logout().catch(() => undefined);
    setConfigs([]);
    setStatus(null);
    setAuth('login');
  }, []);

  if (auth === 'loading') {
    return (
      <main className="min-h-dvh flex flex-col items-center justify-center gap-4">
        <Logo size={72} />
        <Loader2 size={26} className="spin" style={{ color: 'var(--accent)' }} />
        <p className="text-sm font-semibold" style={{ color: 'var(--muted)' }}>
          {t('loading')}
        </p>
      </main>
    );
  }

  if (auth === 'login') {
    return (
      <LoginView
        onLoggedIn={(name, mustChange) => {
          setUsername(name);
          setAuth(mustChange ? 'mustChange' : 'ready');
        }}
      />
    );
  }

  if (auth === 'mustChange') {
    return <ForcedPasswordChange onDone={() => setAuth('ready')} onLogout={() => void logout()} />;
  }

  return (
    <Dashboard
      username={username}
      configs={configs}
      status={status}
      serverIp={serverIp}
      publicHost={publicHost}
      binaryInstalled={binaryInstalled}
      tlsCenter={tlsCenter}
      loading={loading}
      loadError={loadError}
      onReload={loadData}
      onLogout={() => void logout()}
    />
  );
}

/* ------------------------------------------------------------------ */
/* Public subscription page (/sub/:token)                              */
/* ------------------------------------------------------------------ */

function SubPage({ token }: { token: string }) {
  const { t, lang, toast, copyText } = useUi();
  const [info, setInfo] = useState<SubInfo | null>(null);
  const [error, setError] = useState<'invalid' | 'network' | ''>('');
  const [qrDataUrl, setQrDataUrl] = useState('');

  const load = useCallback(async () => {
    try {
      setInfo(await api.getSub(token));
      setError('');
    } catch (err) {
      setError(err instanceof ApiError && err.status === 0 ? 'network' : 'invalid');
    }
  }, [token]);

  useEffect(() => {
    void load();
    // Gentle auto-refresh so usage/time stay live while the page is open.
    const id = window.setInterval(() => void load(), 60000);
    return () => window.clearInterval(id);
  }, [load]);

  const qrPayload = info?.amneziawg?.conf || info?.link || '';
  useEffect(() => {
    if (!qrPayload) return;
    let alive = true;
    QRCode.toDataURL(qrPayload, { width: 512, margin: 2 })
      .then((url) => {
        if (alive) setQrDataUrl(url);
      })
      .catch(() => setQrDataUrl(''));
    return () => {
      alive = false;
    };
  }, [qrPayload]);

  const copyFormat = async (format: 'singbox' | 'clash' | 'raw' | 'base64' | 'singbox-router' | 'clash-router') => {
    try {
      const text = await api.getSubFormat(token, format);
      await copyText(text);
    } catch (err) {
      toast(errorMessage(err, t), 'error');
    }
  };

  const statusLabel = !info
    ? ''
    : info.status === 'active'
      ? t('statusActive')
      : info.status === 'traffic-exhausted'
        ? t('subStatusTraffic')
        : info.status === 'disabled'
          ? t('statusDisabled')
          : t('statusExpired');
  const percent = info?.trafficPercent ?? null;
  const ringR = 52;
  const ringC = 2 * Math.PI * ringR;
  const ringFilled = percent === null ? 0 : (Math.min(100, percent) / 100) * ringC;

  const apps: Array<{
    name: string;
    stepsKey: 'appTipProSteps' | 'appSingBoxSteps' | 'appNekoBoxSteps' | 'appClashSteps';
    download: string;
    copyLabel: string;
    onCopy: () => void;
  }> = info
    ? [
        {
          name: 'TipPro',
          stepsKey: 'appTipProSteps',
          download: 'https://github.com/armin7270/TipClient/releases',
          copyLabel: t('copyDirectLink'),
          onCopy: () => void copyText(info.link),
        },
        {
          name: 'sing-box',
          stepsKey: 'appSingBoxSteps',
          download: 'https://github.com/SagerNet/sing-box/releases',
          copyLabel: t('subCopySingBox'),
          onCopy: () => void copyFormat('singbox'),
        },
        {
          name: 'NekoBox',
          stepsKey: 'appNekoBoxSteps',
          download: 'https://github.com/MatsuriDayo/NekoBoxForAndroid/releases',
          copyLabel: t('copyDirectLink'),
          onCopy: () => void copyText(info.link),
        },
        {
          name: 'Clash Meta',
          stepsKey: 'appClashSteps',
          download: 'https://github.com/MetaCubeX/ClashMetaForAndroid/releases',
          copyLabel: t('subCopyClash'),
          onCopy: () => void copyFormat('clash'),
        },
      ]
    : [];

  return (
    <main className="auth-wrap" style={{ justifyContent: 'flex-start' }}>
      <div className="w-full flex items-center justify-between" style={{ maxWidth: '44rem' }}>
        <BrandLockup />
        <LangThemeButtons />
      </div>
      <div className="dot-wave w-full" style={{ maxWidth: '44rem' }} aria-hidden="true" />

      <div className="card auth-card flex flex-col items-center gap-4" style={{ maxWidth: '44rem', width: '100%' }}>
        <h1 className="text-lg font-bold self-start">{t('subTitle')}</h1>

        {error && !info && (
          <div className="flex flex-col items-center gap-3 py-4 text-center">
            <ShieldAlert size={32} style={{ color: 'var(--error)' }} />
            <p className="font-semibold">{error === 'network' ? t('networkError') : t('subInvalid')}</p>
            {error === 'network' && (
              <button type="button" className="btn" onClick={() => void load()}>
                <RefreshCw size={16} />
                {t('retry')}
              </button>
            )}
          </div>
        )}

        {!info && !error && (
          <div className="flex flex-col items-center gap-3 py-8" style={{ color: 'var(--muted)' }}>
            <Loader2 size={28} className="spin" />
            <p className="text-sm font-semibold">{t('loading')}</p>
          </div>
        )}

        {info && (
          <>
            <div className="w-full flex items-center justify-between gap-2">
              <span className="font-bold text-base truncate">{info.remark}</span>
              <span
                className={`badge ${info.status === 'active' ? 'badge-green' : info.status === 'disabled' ? '' : 'badge-red'}`}
              >
                <span className="dot" />
                {statusLabel}
              </span>
            </div>

            {info.sharedInbound && (
              <p className="w-full text-sm leading-7 rounded-2xl p-3" style={{ background: 'var(--surface2)', border: '1px solid var(--border)', color: 'var(--text)' }}>
                {t('sharedInbound')} · {t('sharedInboundUsers', { count: info.sharedInbound.memberCount })} · {t('sharedTotal', { total: formatBytes(info.sharedInbound.totalUsedBytes) })} — {info.sharedInbound.counting === 'per-peer' ? t('awgCountingNote') : t('sharedCountingNote')}
              </p>
            )}
            {Boolean(info.externalSubs?.length) && (
              <p className="w-full text-sm leading-7" style={{ color: 'var(--muted)' }}>
                {t('externalSubEntries', { count: (info.externalSubs || []).reduce((a, x) => a + x.entryCount, 0) })}
              </p>
            )}
            <div className="w-full grid gap-4" style={{ gridTemplateColumns: 'repeat(auto-fit,minmax(240px,1fr))' }}>
              <div
                className="rounded-2xl p-4 flex items-center gap-4"
                style={{ background: 'var(--surface2)', border: '1px solid var(--border)' }}
              >
                <span className="relative inline-flex shrink-0" role="img" aria-label={t('subTraffic')}>
                  <svg width="124" height="124" viewBox="0 0 124 124" aria-hidden="true">
                    <circle cx="62" cy="62" r={ringR} fill="none" stroke="var(--border)" strokeWidth="10" />
                    <circle
                      cx="62"
                      cy="62"
                      r={ringR}
                      fill="none"
                      stroke={percent !== null && percent >= 90 ? 'var(--error)' : 'var(--accent)'}
                      strokeWidth="10"
                      strokeLinecap="round"
                      strokeDasharray={`${ringFilled} ${ringC}`}
                      transform="rotate(-90 62 62)"
                    />
                  </svg>
                  <span
                    className="absolute inset-0 flex flex-col items-center justify-center font-bold"
                    style={{ color: 'var(--text)' }}
                  >
                    {percent === null ? (
                      <InfinityIcon size={26} style={{ color: 'var(--accent)' }} />
                    ) : (
                      <span className="mono" dir="ltr">
                        {formatNumber(Math.round(percent), lang)}%
                      </span>
                    )}
                    <span className="text-xs font-semibold" style={{ color: 'var(--muted)' }}>
                      {t('subUsed')}
                    </span>
                  </span>
                </span>
                <dl className="text-sm flex flex-col gap-2 min-w-0">
                  <div>
                    <dt className="text-xs font-bold" style={{ color: 'var(--muted)' }}>
                      {t('subUsed')}
                    </dt>
                    <dd className="mono font-bold" dir="ltr" style={{ textAlign: 'start' }}>
                      {formatBytes(info.trafficUsedBytes)}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-xs font-bold" style={{ color: 'var(--muted)' }}>
                      {t('subRemaining')}
                    </dt>
                    <dd className="mono font-bold" dir="ltr" style={{ textAlign: 'start' }}>
                      {info.trafficRemainingBytes === null ? t('unlimited') : formatBytes(info.trafficRemainingBytes)}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-xs font-bold" style={{ color: 'var(--muted)' }}>
                      {t('subLimit')}
                    </dt>
                    <dd className="mono" dir="ltr" style={{ textAlign: 'start' }}>
                      {info.trafficLimitBytes === null ? t('unlimited') : formatBytes(info.trafficLimitBytes)}
                    </dd>
                  </div>
                </dl>
              </div>

              <div
                className="rounded-2xl p-4 flex flex-col gap-3"
                style={{ background: 'var(--surface2)', border: '1px solid var(--border)' }}
              >
                <div>
                  <span className="field-label">{t('subExpiry')}</span>
                  <p className="font-bold">
                    {info.daysRemaining === null
                      ? t('noExpiry')
                      : info.daysRemaining <= 0
                        ? t('expiredAgo')
                        : t('daysLeft', { days: formatNumber(info.daysRemaining, lang) })}
                  </p>
                  {info.expireAt && (
                    <p className="text-xs mt-0.5" style={{ color: 'var(--muted)' }}>
                      {formatDate(info.expireAt, lang)}
                    </p>
                  )}
                </div>
                <div>
                  <span className="field-label">{t('subHost')}</span>
                  <p className="mono text-xs break-all" dir="ltr" style={{ textAlign: 'start' }}>
                    {info.host}
                    <span className="block" style={{ color: 'var(--muted)' }}>
                      {info.members && info.members.length > 1
                        ? info.members
                            .map((m) => `${m.protocol === 'hysteria2' ? 'Hysteria2/UDP' : m.protocol === 'ssh' ? 'SSH/TCP' : m.protocol === 'vless' ? 'VLESS Reality/TCP' : m.protocol === 'vless-ws' ? 'VLESS WS/TCP' : m.protocol === 'vless-grpc' ? 'VLESS gRPC/TCP' : m.protocol === 'vmess' ? 'VMess/TCP' : m.protocol === 'tuic' ? 'TUIC/UDP' : m.protocol === 'shadowtls' ? 'ShadowTLS/TCP' : m.protocol === 'amneziawg' ? 'AmneziaWG/UDP' : m.protocol === 'trojan' ? 'Trojan/TCP' : m.protocol === 'ss2022' ? 'SS2022/TCP+UDP' : 'AnyTLS/TCP'} :${m.port}`)
                            .join(' · ')
                        : `${info.protocol === 'hysteria2' ? 'Hysteria2 · UDP' : info.protocol === 'ssh' ? 'SSH · TCP' : info.protocol === 'vless' ? 'VLESS Reality · TCP' : info.protocol === 'vless-ws' ? 'VLESS WS · TCP' : info.protocol === 'vless-grpc' ? 'VLESS gRPC · TCP' : info.protocol === 'vmess' ? 'VMess · TCP' : info.protocol === 'tuic' ? 'TUIC · UDP' : info.protocol === 'shadowtls' ? 'ShadowTLS · TCP' : info.protocol === 'amneziawg' ? 'AmneziaWG · UDP' : info.protocol === 'trojan' ? 'Trojan · TCP' : info.protocol === 'ss2022' ? 'SS2022 · TCP+UDP' : 'AnyTLS · TCP'} :${info.port}`}
                    </span>
                    {info.sni && !(info.members && info.members.length > 1) ? (
                      <span className="block" style={{ color: 'var(--muted)' }}>
                        {info.sni}
                      </span>
                    ) : null}
                  </p>
                </div>
                <div className="flex items-center justify-between gap-2 mt-auto">
                  <p className="text-xs" style={{ color: 'var(--muted)' }}>
                    {t('subUpdatedAt')}: {formatDate(info.updatedAt, lang)}
                    <span className="block">{t('subAutoRefresh')}</span>
                  </p>
                  <button type="button" className="btn btn-sm shrink-0" onClick={() => void load()}>
                    <RefreshCw size={15} />
                    {t('subRefresh')}
                  </button>
                </div>
              </div>
            </div>

            <div className="w-full">
              <span className="field-label">{t('subTraffic')}</span>
              <TrafficBar usedBytes={info.trafficUsedBytes} limitGB={info.trafficLimitGB} />
            </div>

            {qrDataUrl && (
              <img
                src={qrDataUrl}
                alt={`QR ${info.remark}`}
                width={210}
                height={210}
                className="rounded-2xl"
                style={{ background: '#fff', padding: 8 }}
              />
            )}

            {info.members && info.members.length > 1 && (
              <div className="w-full">
                <h2 className="text-base font-bold self-start mb-2">{t('subMembers')}</h2>
                <div className="flex flex-col gap-2">
                  {info.members.map((m) => (
                    <div
                      key={`${m.protocol}-${m.port}`}
                      className="rounded-xl p-3 flex flex-wrap items-center justify-between gap-2"
                      style={{ background: 'var(--surface2)', border: '1px solid var(--border)' }}
                    >
                      <span className="font-bold mono" dir="ltr">
                        {m.protocol === 'hysteria2' ? 'Hysteria2 · UDP' : m.protocol === 'ssh' ? 'SSH · TCP' : m.protocol === 'vless' ? 'VLESS Reality · TCP' : m.protocol === 'vless-ws' ? 'VLESS WS · TCP' : m.protocol === 'vless-grpc' ? 'VLESS gRPC · TCP' : m.protocol === 'vmess' ? 'VMess · TCP' : m.protocol === 'tuic' ? 'TUIC · UDP' : m.protocol === 'shadowtls' ? 'ShadowTLS · TCP' : m.protocol === 'amneziawg' ? 'AmneziaWG · UDP' : m.protocol === 'trojan' ? 'Trojan · TCP' : m.protocol === 'ss2022' ? 'SS2022 · TCP+UDP' : 'AnyTLS · TCP'} :{m.port}
                      </span>
                      <span className="text-xs" style={{ color: 'var(--muted)' }}>
                        {formatBytes(m.trafficUsedBytes)}
                        {m.awgAddress ? ` · ${m.awgAddress}` : ''}
                        {m.certMode ? ` · ${m.certMode === 'pinSHA256' ? t('certPin') : t('certDomain')}` : ''}
                      </span>
                      <span className={`badge ${m.status === 'active' ? 'badge-green' : 'badge-red'}`} style={{ whiteSpace: 'nowrap', flexShrink: 0 }}>
                        {m.status === 'active' ? t('statusActive') : m.status}
                      </span>
                    </div>
                  ))}
                </div>
                <p className="text-xs mt-2" style={{ color: 'var(--muted)' }}>{t('groupSubNote')}</p>
                {info.members.some((m) => m.protocol === 'tuic') && (
                  <p className="text-xs mt-2 leading-6" style={{ color: 'var(--connecting)' }}>{t('protocolTuicNote')}</p>
                )}
              </div>
            )}
            <h2 className="text-base font-bold self-start">{t('subConnectTitle')}</h2>
            <a className="btn btn-primary w-full" href={hiddifySubscriptionImportLink(window.location.origin, token, info.remark)}>
              <Share2 size={16} />
              {t('addToTipPro')}
            </a>
            <p className="text-xs leading-relaxed self-start" style={{ color: 'var(--muted)' }}>
              {t('directAddHint')}
            </p>
            <button type="button" className="btn w-full" onClick={() => copyText(info.link)}>
              <Link2 size={16} />
              {t('copyDirectLink')}
            </button>
            {info.amneziawg?.conf && (
              <>
                <p className="text-xs leading-relaxed self-start" style={{ color: 'var(--muted)' }}>
                  {t('awgQrNote')} {t('awgCountingNote')}{info.amneziawg.address ? ` · ${info.amneziawg.address}` : ''}
                </p>
                <a className="btn w-full" href={`${window.location.origin}/api/sub/${token}?format=amneziawg-conf`} download>
                  <Download size={16} />
                  {t('awgConfDownload')}
                </a>
                <button type="button" className="btn w-full" onClick={() => copyText(info.amneziawg?.conf || '')}>
                  <Copy size={16} />
                  AmneziaWG .conf
                </button>
              </>
            )}
            <a
              className="btn w-full"
              href={hiddifySubscriptionImportLink(window.location.origin, token, info.remark)}
            >
              <Share2 size={16} />
              {t('addSubscriptionToTipPro')}
            </a>
            <button
              type="button"
              className="btn w-full"
              onClick={() => copyText(`${window.location.origin}/sub/${token}`)}
            >
              <Copy size={16} />
              {t('copySubLink')}
            </button>
            {subscriptionFetchWarning(window.location.origin) && (
              <p className="text-xs leading-relaxed font-semibold self-start" style={{ color: 'var(--connecting)' }} role="alert">
                {t('subHttpsWarning')}
              </p>
            )}
            <p className="text-xs leading-relaxed self-start" style={{ color: 'var(--muted)' }}>
              {t('subTimeoutHint')}
            </p>

            <h2 className="text-base font-bold self-start">{t('subFormatsTitle')}</h2>
            <p className="text-xs leading-relaxed self-start" style={{ color: 'var(--muted)' }}>{t('subFormatsHint')}</p>
            <div className="w-full grid gap-2" style={{ gridTemplateColumns: 'repeat(auto-fit,minmax(180px,1fr))' }}>
              <button type="button" className="btn" onClick={() => copyText(`${window.location.origin}/api/sub/${token}/router`)}>
                <Link2 size={16} />{t('subCopyRouterLink')}
              </button>
              <button type="button" className="btn" onClick={() => void copyFormat('raw')}>
                <Copy size={16} />{t('subCopyRaw')}
              </button>
              <button type="button" className="btn" onClick={() => void copyFormat('base64')}>
                <Copy size={16} />{t('subCopyBase64')}
              </button>
              <button type="button" className="btn" onClick={() => void copyFormat('singbox-router')}>
                <Copy size={16} />{t('subCopyRouterSingBox')}
              </button>
              <button type="button" className="btn" onClick={() => void copyFormat('clash-router')}>
                <Copy size={16} />{t('subCopyRouterClash')}
              </button>
            </div>

            <h2 className="text-base font-bold self-start">{t('subAppsTitle')}</h2>
            <div className="w-full grid gap-3" style={{ gridTemplateColumns: 'repeat(auto-fit,minmax(240px,1fr))' }}>
              {apps.map((app) => (
                <section
                  key={app.name}
                  className="rounded-2xl p-4 flex flex-col gap-2 text-start"
                  style={{ background: 'var(--surface2)', border: '1px solid var(--border)' }}
                >
                  <h3 className="font-bold" dir="ltr" style={{ textAlign: 'start' }}>
                    {app.name}
                  </h3>
                  <p className="text-xs leading-relaxed" style={{ color: 'var(--muted)', lineHeight: 1.9 }}>
                    {t(app.stepsKey)}
                  </p>
                  <div className="flex gap-2 mt-auto">
                    <button type="button" className="btn btn-sm flex-1" onClick={app.onCopy}>
                      <Copy size={15} />
                      {app.copyLabel}
                    </button>
                    <a className="btn btn-sm flex-1" href={app.download} target="_blank" rel="noreferrer">
                      <Download size={15} />
                      {t('subDownload')}
                    </a>
                  </div>
                </section>
              ))}
            </div>
            <p
              className="w-full text-xs leading-relaxed rounded-xl p-3 text-start"
              style={{ background: 'var(--surface2)', border: '1px solid var(--border)', color: 'var(--muted)', lineHeight: 1.9 }}
            >
              {t('appV2rayNote')}
            </p>
            <section
              className="w-full rounded-xl p-3 text-start"
              style={{ background: 'var(--surface2)', border: '1px solid var(--border)' }}
            >
              <p className="font-bold text-sm flex items-center gap-2">
                <Activity size={16} style={{ color: 'var(--accent)' }} />
                {t('fluctTitle')}
              </p>
              <p className="text-xs mt-1" style={{ color: 'var(--muted)', lineHeight: 1.9 }}>
                {t('fluctSteps')}
              </p>
            </section>
            <AntiLeakGuide />
          </>
        )}
      </div>
    </main>
  );
}


/* ------------------------------------------------------------------ */
/* Root                                                                */
/* ------------------------------------------------------------------ */

export default function App() {
  const subMatch = window.location.pathname.match(/^\/sub\/([^/]+)\/?$/);
  return (
    <UiProvider>
      {subMatch ? <SubPage token={decodeURIComponent(subMatch[1])} /> : <PanelApp />}
    </UiProvider>
  );
}
