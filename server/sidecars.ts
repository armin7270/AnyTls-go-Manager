// Location outbound sidecars (1.2.13): Tor + Psiphon, clean-room.
//
// Each enabled+used Tor/Psiphon outbound gets ONE local SOCKS5 sidecar
// bound to 127.0.0.1 only, spawned and supervised by the panel:
// reconcile on boot / outbound save / config start, restart with
// backoff, masked ring-buffer logs, and an honest runtime status
// (starting/ready/degraded/down + real exit IP/country/latency).
// There is NEVER a silent fallback to direct: when a sidecar is down
// the cores point at its dead local SOCKS port and traffic fails
// visibly instead of leaking out of the server's own IP.

import fs from 'fs';
import net from 'net';
import path from 'path';
import { spawn, ChildProcess } from 'child_process';
import zlib from 'zlib';

import {
  OutboundDef,
  OutboundSettings,
  OutboundRuntimeStatus,
  buildPsiphonConfig,
  buildTorrc,
  isLocationOutboundType,
  normalizeCountryCode,
  normalizeOutboundSettings,
  parsePsiphonNotice,
  parseTorBootstrap,
  torControlPort,
} from './core';

export interface SidecarManagerOptions {
  dataDir: string;
  torBinary: () => string | null;
  psiphonBinary: () => string | null;
  log: (level: 'info' | 'warn' | 'error', message: string) => void;
  mask: (text: string) => string;
  /** Exit-IP probe target reached THROUGH the SOCKS (tests override). */
  exitCheck?: { host: string; port: number; path: string } | Array<{ host: string; port: number; path: string }>;
}

interface SidecarState {
  def: OutboundDef;
  signature: string;
  child?: ChildProcess;
  status: OutboundRuntimeStatus;
  logs: string[];
  attempts: number;
  restartTimer?: NodeJS.Timeout;
  checkTimer?: NodeJS.Timeout;
  checking: boolean;
  seeding?: boolean;
  stopping: boolean;
  transient: boolean;
  bootstrapPercent: number | null;
  nextRestartAt: number;
  dir?: string;
  connectedRegion: string | null;
  availableRegions: string[];
  /** Consecutive failed exit probes (Tor hysteresis, 1.2.20). */
  probeFailures: number;
  /** Last meaningful Psiphon diagnostic line (1.2.20). */
  lastNotice: string;
  candidateCount: number | null;
}

const LOG_RING_MAX = 80;
const BACKOFF_MS = [2000, 5000, 10000, 30000, 60000];

function signatureOf(def: OutboundDef, hasBase: boolean): string {
  return [def.type, def.country, def.localPort, def.enabled, hasBase].join('|');
}

/** SOCKS5 CONNECT + plain HTTP GET; returns status/body/latency. */
export function socks5HttpGet(
  socksPort: number,
  host: string,
  destPort: number,
  requestPath: string,
  timeoutMs = 15000,
): Promise<{ status: number; body: string; latencyMs: number }> {
  const started = Date.now();
  return new Promise((resolve, reject) => {
    const socket = net.connect(socksPort, '127.0.0.1');
    let stage = 0;
    let buffer = Buffer.alloc(0);
    const chunks: Buffer[] = [];
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error('exit check timed out'));
    }, timeoutMs);
    const fail = (err: Error) => {
      clearTimeout(timer);
      socket.destroy();
      reject(err);
    };
    socket.on('error', fail);
    socket.on('connect', () => socket.write(Buffer.from([0x05, 0x01, 0x00])));
    socket.on('data', (data: Buffer) => {
      if (stage === 2) {
        chunks.push(data);
        return;
      }
      buffer = Buffer.concat([buffer, data]);
      if (stage === 0) {
        if (buffer.length < 2) return;
        if (buffer[0] !== 0x05 || buffer[1] !== 0x00) return fail(new Error('SOCKS5 handshake rejected'));
        buffer = buffer.subarray(2);
        stage = 1;
        const hostBuf = Buffer.from(host, 'utf8');
        const req = Buffer.alloc(7 + hostBuf.length);
        req[0] = 0x05; req[1] = 0x01; req[2] = 0x00; req[3] = 0x03;
        req[4] = hostBuf.length;
        hostBuf.copy(req, 5);
        req.writeUInt16BE(destPort, 5 + hostBuf.length);
        socket.write(req);
      }
      if (stage === 1) {
        if (buffer.length < 4) return;
        if (buffer[0] !== 0x05 || buffer[1] !== 0x00) {
          return fail(new Error(`SOCKS5 connect failed (reply ${buffer[1]})`));
        }
        const atyp = buffer[3];
        const addrLen = atyp === 0x01 ? 4 : atyp === 0x04 ? 16 : atyp === 0x03 ? 1 + (buffer[4] || 0) : 0;
        if (!addrLen || buffer.length < 4 + addrLen + 2) return;
        const rest = buffer.subarray(4 + addrLen + 2);
        if (rest.length) chunks.push(rest);
        buffer = Buffer.alloc(0);
        stage = 2;
        socket.write(
          `GET ${requestPath} HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: TipUI-exit-check\r\nConnection: close\r\n\r\n`,
        );
      }
    });
    socket.on('end', () => {
      clearTimeout(timer);
      if (stage !== 2) return reject(new Error('SOCKS5 connection closed early'));
      const raw = Buffer.concat(chunks).toString('utf8');
      const split = raw.indexOf('\r\n\r\n');
      const head = split >= 0 ? raw.slice(0, split) : '';
      let body = split >= 0 ? raw.slice(split + 4) : raw;
      const status = Number(/HTTP\/\d\.\d\s+(\d{3})/.exec(head)?.[1] || 0);
      if (/transfer-encoding:\s*chunked/i.test(head)) {
        let out = '';
        let rest = body;
        for (;;) {
          const eol = rest.indexOf('\r\n');
          if (eol < 0) break;
          const size = parseInt(rest.slice(0, eol), 16);
          if (!Number.isFinite(size) || size <= 0) break;
          out += rest.slice(eol + 2, eol + 2 + size);
          rest = rest.slice(eol + 2 + size + 2);
        }
        body = out || body;
      }
      resolve({ status, body, latencyMs: Date.now() - started });
    });
  });
}

/** uid/gid of the debian-tor system user, when it exists. */
export function debianTorIds(passwdText?: string): { uid: number; gid: number } | null {
  try {
    const text = passwdText ?? fs.readFileSync('/etc/passwd', 'utf8');
    for (const line of text.split('\n')) {
      const parts = line.split(':');
      if (parts[0] === 'debian-tor') {
        const uid = Number(parts[2]);
        const gid = Number(parts[3]);
        if (Number.isInteger(uid) && Number.isInteger(gid)) return { uid, gid };
      }
    }
  } catch { /* no passwd (tests) */ }
  return null;
}

/** Tor instance dir. When dropping to debian-tor the panel data dir is
 *  root-owned mode 700 (install.sh), so debian-tor cannot even traverse
 *  it and tor dies instantly with code 1. Use a dedicated tree outside
 *  the panel data dir in that case. */
export function torInstanceDir(dataDir: string, id: string, dropUid: boolean): string {
  return dropUid
    ? path.join('/var/lib/anytls-panel/tor', id)
    : path.join(dataDir, 'tor', id);
}

export class LocationSidecars {
  private states = new Map<string, SidecarState>();
  private settings: OutboundSettings | null = null;
  private usedIds = new Set<string>();

  constructor(private opts: SidecarManagerOptions) {}

  binaries(): { tor: boolean; psiphon: boolean } {
    return { tor: Boolean(this.opts.torBinary()), psiphon: Boolean(this.opts.psiphonBinary()) };
  }

  runtime(): Record<string, OutboundRuntimeStatus> {
    const out: Record<string, OutboundRuntimeStatus> = {};
    for (const [id, st] of this.states) {
      out[id] = {
        ...st.status,
        bootstrapPercent: st.def.type === 'tor' ? st.bootstrapPercent : undefined,
        availableRegions: st.def.type === 'psiphon' && st.availableRegions.length
          ? [...st.availableRegions] : undefined,
        logTail: st.logs.slice(-20),
      };
    }
    return out;
  }

  /** Ids that must run: default, enabled rule targets, config picks. */
  static usedOutboundIds(
    settings: OutboundSettings,
    configOutboundIds: Array<string | undefined>,
  ): Set<string> {
    const s = normalizeOutboundSettings(settings);
    const used = new Set<string>([s.defaultOutboundId]);
    for (const r of s.rules) if (r.enabled) used.add(r.outboundId);
    for (const id of configOutboundIds) if (id) used.add(id);
    return used;
  }

  reconcile(settings: OutboundSettings, usedIds: Set<string>): void {
    this.settings = normalizeOutboundSettings(settings);
    this.usedIds = new Set(usedIds);
    const defs = this.settings.outbounds.filter((o) => isLocationOutboundType(o.type));
    const seen = new Set<string>();
    for (const def of defs) {
      seen.add(def.id);
      const sig = signatureOf(def, Boolean(this.settings.psiphonBaseConfig));
      let st = this.states.get(def.id);
      if (!st) {
        st = {
          def, signature: sig, status: { state: 'down' }, logs: [],
          attempts: 0, checking: false, seeding: false, stopping: false, transient: false, nextRestartAt: 0,
          bootstrapPercent: null, connectedRegion: null, availableRegions: [],
          probeFailures: 0, lastNotice: '', candidateCount: null,
        };
        this.states.set(def.id, st);
      }
      const changed = st.signature !== sig;
      st.def = def;
      st.signature = sig;
      // 1.2.16: an enabled location outbound always runs. The old
      // used-only rule confused users: a freshly created Tor/Psiphon
      // exit stayed down until wired to a config/rule/default, and
      // the test result was overwritten by the next reconcile.
      const shouldRun = def.enabled;
      if (!def.enabled) {
        this.stop(st, 'disabled');
        st.status = { state: 'down', reason: 'Outbound is disabled' };
        continue;
      }
      if (changed && st.child) this.stop(st, 'settings changed');
      if (changed) st.nextRestartAt = 0;
      if (!st.child && Date.now() >= st.nextRestartAt) this.start(st);
    }
    for (const [id, st] of [...this.states]) {
      if (!seen.has(id)) {
        this.stop(st, 'removed');
        this.states.delete(id);
      }
    }
  }

  /** Test one outbound: starts it transiently when unused, probes the
   *  real exit through its SOCKS, then stops it again if still unused. */
  async test(id: string, waitMs = 90000): Promise<OutboundRuntimeStatus | null> {
    if (!this.settings) return null;
    const def = this.settings.outbounds.find((o) => o.id === id);
    if (!def || !isLocationOutboundType(def.type)) return null;
    let st = this.states.get(id);
    if (!st) {
      this.reconcile(this.settings, this.usedIds);
      st = this.states.get(id);
    }
    if (!st) return null;
    if (!def.enabled) {
      st.status = { state: 'down', reason: 'Outbound is disabled' };
      return this.runtime()[id];
    }
    const wasTransient = st.transient;
    st.transient = true;
    st.nextRestartAt = 0;
    if (!st.child) this.start(st);
    const deadline = Date.now() + waitMs;
    // Probe until ready/degraded-with-exit or the wait budget ends.
    for (;;) {
      await this.check(st);
      if (st.status.state === 'ready' || st.status.exitIp) break;
      if (st.status.state === 'down' && !st.child) break;
      if (Date.now() >= deadline) break;
      await new Promise((r) => setTimeout(r, 1500));
    }
    st.transient = wasTransient;
    // Enabled sidecars keep running after a test (1.2.16), so the
    // measured exit IP/country stays visible and the exit is ready
    // the moment a config picks it.
    return this.runtime()[id];
  }

  stopAll(): void {
    for (const st of this.states.values()) this.stop(st, 'panel stopping');
  }

  private pushLog(st: SidecarState, line: string): void {
    const clean = this.opts.mask(line).slice(0, 500);
    if (!clean.trim()) return;
    st.logs.push(clean);
    if (st.logs.length > LOG_RING_MAX) st.logs.splice(0, st.logs.length - LOG_RING_MAX);
  }

  private stop(st: SidecarState, why: string): void {
    if (st.restartTimer) { clearTimeout(st.restartTimer); st.restartTimer = undefined; }
    if (st.checkTimer) { clearTimeout(st.checkTimer); st.checkTimer = undefined; }
    if (st.child) {
      st.stopping = true;
      const child = st.child;
      st.child = undefined;
      try { child.kill('SIGTERM'); } catch { /* already gone */ }
      setTimeout(() => { try { child.kill('SIGKILL'); } catch { /* gone */ } }, 3000).unref?.();
      this.pushLog(st, `sidecar stopped (${why})`);
      this.opts.log('info', `[${st.def.type}] ${st.def.name} sidecar stopped (${why})`);
    }
    st.bootstrapPercent = null;
    st.connectedRegion = null;
  }


  /** 1.2.57: Psiphon core's own remote-list fetch fails on some
   * egresses (Railway: TLS handshake error, zero candidates), so the
   * panel downloads the signed list itself, extracts the embedded
   * server entries and passes them via -serverList. Cached 6h. */
  private async seedPsiphonServerList(dir: string): Promise<string | null> {
    const file = path.join(dir, 'server-list.txt');
    try {
      const st = fs.statSync(file);
      if (Date.now() - st.mtimeMs < 6 * 3600e3 && st.size > 10000) return file;
    } catch { /* download below */ }
    try {
      const res = await fetch('https://s3.amazonaws.com/psiphon/web/mjr4-p23r-puwl/server_list_compressed', {
        signal: AbortSignal.timeout(30000),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const buf = Buffer.from(await res.arrayBuffer());
      const parsed = JSON.parse(zlib.inflateSync(buf).toString('utf8')) as { data?: string };
      if (!parsed.data || parsed.data.length < 10000) throw new Error('empty server list');
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      fs.writeFileSync(file, parsed.data, { mode: 0o600 });
      return file;
    } catch {
      try { if (fs.statSync(file).size > 10000) return file; } catch { /* none */ }
      return null;
    }
  }

  private start(st: SidecarState): void {
    const def = st.def;
    const settings = this.settings as OutboundSettings;
    const binary = def.type === 'tor' ? this.opts.torBinary() : this.opts.psiphonBinary();
    if (!binary) {
      st.status = {
        state: 'down',
        reason: def.type === 'tor'
          ? 'Tor binary is not installed on this server (run the panel update / install.sh)'
          : 'Psiphon binary is not installed on this server (run the panel update / install.sh)',
        lastCheckAt: new Date().toISOString(),
      };
      return;
    }
    // Psiphon needs no pasted base config: buildPsiphonConfig
    // supplies the built-in automatic one when none is stored.
    const localPort = def.localPort as number;
    const torIds = def.type === 'tor' && typeof process.getuid === 'function' && process.getuid() === 0
      ? debianTorIds() : null;
    const dir = def.type === 'tor'
      ? torInstanceDir(this.opts.dataDir, def.id, Boolean(torIds))
      : path.join(this.opts.dataDir, def.type, def.id);
    st.dir = dir;
    // Orphan from a crashed panel: our own pid file + cmdline pointing
    // at this instance's config means it is ours to stop (foreign
    // processes are never touched).
    try {
      const pidFile = path.join(dir, 'sidecar.pid');
      const stalePid = Number(fs.readFileSync(pidFile, 'utf8').trim());
      if (Number.isInteger(stalePid) && stalePid > 1 && stalePid !== process.pid) {
        const cmdline = fs.readFileSync(`/proc/${stalePid}/cmdline`, 'utf8');
        if (cmdline.includes(dir)) {
          process.kill(stalePid, 'SIGTERM');
          st.status = { state: 'starting', reason: 'Stopping orphaned sidecar from a previous panel run' };
          setTimeout(() => { if (!st.child) this.start(st); }, 700).unref?.();
          return;
        }
      }
    } catch { /* no stale pid */ }
    try {
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      try { fs.chmodSync(dir, 0o700); } catch { /* best effort */ }
      let args: string[];
      let uid: number | undefined;
      let gid: number | undefined;
      if (def.type === 'tor') {
        const torrcPath = path.join(dir, 'torrc');
        const cookie = path.join(dir, 'control_auth_cookie');
        fs.writeFileSync(torrcPath, buildTorrc({
          country: def.country || 'US', localPort,
          controlPort: torControlPort(localPort), dataDir: dir, cookieAuthFile: cookie,
        }), { mode: 0o600 });
        try { fs.chmodSync(torrcPath, 0o600); } catch { /* best effort */ }
        args = ['-f', torrcPath];
        if (torIds) {
          uid = torIds.uid; gid = torIds.gid;
          // Dedicated tree: parents traversable, instance dir private
          // to debian-tor. Existing files from a previous run (state,
          // cookie, cached descriptors) may be root-owned: fix them.
          try {
            fs.chmodSync(path.dirname(path.dirname(dir)), 0o711);
            fs.chmodSync(path.dirname(dir), 0o711);
            const fixTree = (p: string): void => {
              try { fs.chownSync(p, uid as number, gid as number); } catch { /* best effort */ }
              try {
                for (const e of fs.readdirSync(p, { withFileTypes: true })) {
                  const child = path.join(p, e.name);
                  if (e.isDirectory()) fixTree(child);
                  else { try { fs.chownSync(child, uid as number, gid as number); } catch { /* best effort */ } }
                }
              } catch { /* not a dir */ }
            };
            fixTree(dir);
          } catch { /* spawn will surface real permission errors */ }
        }
      } else {
        const cfg = buildPsiphonConfig(
          settings.psiphonBaseConfig, def.country || 'US', localPort, dir,
        );
        if (!cfg) {
          st.status = { state: 'down', reason: 'Psiphon base config is not valid JSON', lastCheckAt: new Date().toISOString() };
          return;
        }
        const cfgPath = path.join(dir, 'psiphon.config');
        fs.writeFileSync(cfgPath, JSON.stringify(cfg, null, 2), { mode: 0o600 });
        try { fs.chmodSync(cfgPath, 0o600); } catch { /* best effort */ }
        args = ['-config', cfgPath];
        const listFile = path.join(dir, 'server-list.txt');
        let listFresh = false;
        try { const ls = fs.statSync(listFile); listFresh = Date.now() - ls.mtimeMs < 6 * 3600e3 && ls.size > 10000; } catch { /* seed */ }
        if (listFresh) args.push('-serverList', listFile);
        else if (!st.seeding) {
          st.seeding = true;
          void this.seedPsiphonServerList(dir).then((f) => {
            st.seeding = false;
            if (f && st.child) { this.stop(st, 'server list seeded'); setTimeout(() => { if (!st.child) this.start(st); }, 700).unref?.(); }
          });
          try { if (fs.statSync(listFile).size > 10000) args.push('-serverList', listFile); } catch { /* first boot */ }
        }
      }
      st.stopping = false;
      st.bootstrapPercent = def.type === 'tor' ? 0 : null;
      st.connectedRegion = null;
      st.status = { state: 'starting', reason: def.type === 'tor' ? 'Tor bootstrapping' : 'Psiphon connecting' };
      const child = spawn(binary, args, {
        stdio: ['ignore', 'pipe', 'pipe'],
        detached: false,
        ...(uid !== undefined ? { uid, gid } : {}),
      });
      st.child = child;
      try {
        if (child.pid) fs.writeFileSync(path.join(dir, 'sidecar.pid'), String(child.pid), { mode: 0o600 });
      } catch { /* best effort */ }
      this.pushLog(st, `sidecar started (SOCKS5 127.0.0.1:${localPort}, exit ${def.country})`);
      this.opts.log('info', `[${def.type}] ${def.name} sidecar started on 127.0.0.1:${localPort} (exit ${def.country})`);
      const ingest = (data: Buffer) => {
        for (const raw of data.toString().split(/\r?\n/)) {
          const line = raw.trim();
          if (!line) continue;
          if (def.type === 'psiphon') {
            const notice = parsePsiphonNotice(line);
            if (notice) {
              if (notice.type === 'AvailableEgressRegions' && notice.regions) {
                st.availableRegions = notice.regions;
              }
              if (notice.type === 'ConnectedServerRegion' && notice.region) {
                st.connectedRegion = notice.region;
                this.scheduleCheck(st, 500);
              }
              if (notice.candidateCount !== undefined) st.candidateCount = notice.candidateCount;
              if (notice.message && notice.type !== 'Info') {
                st.lastNotice = `${notice.type}: ${notice.message}`;
              } else if (notice.message && /failed|no capable|shutdown|exiting|timeout/i.test(notice.message)) {
                st.lastNotice = notice.message;
              }
              this.pushLog(st, `notice ${notice.type}${notice.region ? ` region=${notice.region}` : ''}${notice.candidateCount !== undefined ? ` candidates=${notice.candidateCount}` : ''}${notice.message ? ` ${notice.message}` : ''}`);
              continue;
            }
          } else {
            const pct = parseTorBootstrap(line);
            if (pct !== null) {
              st.bootstrapPercent = pct;
              if (pct >= 100) this.scheduleCheck(st, 500);
            }
          }
          this.pushLog(st, line);
        }
      };
      child.stdout?.on('data', ingest);
      child.stderr?.on('data', ingest);
      child.on('error', (err: Error) => {
        this.pushLog(st, `spawn error: ${err.message}`);
        st.status = { state: 'down', reason: `Sidecar failed to start: ${err.message}`, lastCheckAt: new Date().toISOString() };
      });
      child.on('exit', (code, signal) => {
        if (st.child === child) st.child = undefined;
        if (st.stopping) return;
        const lastLine = [...st.logs].reverse().find((l) =>
          !l.startsWith('sidecar started') && !l.startsWith('sidecar stopped')) || '';
        this.pushLog(st, `sidecar exited (code ${code ?? 'null'}, signal ${signal ?? 'none'})`);
        st.status = {
          state: 'down',
          reason: `Sidecar exited (code ${code ?? 'null'})${lastLine ? `: ${lastLine}` : ''}; restarting with backoff. Traffic to this exit fails meanwhile, never direct.`,
          lastCheckAt: new Date().toISOString(),
        };
        this.opts.log('warn', `[${def.type}] ${def.name} sidecar exited (code ${code ?? 'null'})${lastLine ? `: ${lastLine}` : ''}; backoff restart scheduled`);
        const delay = BACKOFF_MS[Math.min(st.attempts, BACKOFF_MS.length - 1)];
        st.attempts += 1;
        st.nextRestartAt = Date.now() + delay;
        st.restartTimer = setTimeout(() => {
          st.restartTimer = undefined;
          if (this.settings && def.enabled) {
            this.start(st);
          }
        }, delay);
        st.restartTimer.unref?.();
      });
      this.scheduleCheck(st, 3000);
    } catch (err: any) {
      st.status = { state: 'down', reason: `Sidecar setup failed: ${err.message}`, lastCheckAt: new Date().toISOString() };
      this.pushLog(st, st.status.reason as string);
    }
  }

  private scheduleCheck(st: SidecarState, delayMs: number): void {
    if (st.checkTimer) clearTimeout(st.checkTimer);
    st.checkTimer = setTimeout(() => {
      st.checkTimer = undefined;
      void this.check(st).then(() => {
        if (st.child) this.scheduleCheck(st, st.status.state === 'ready' ? 120000 : 20000);
      });
    }, delayMs);
    st.checkTimer.unref?.();
  }

  /** Tor control-port bootstrap query (cookie auth); best effort. */
  private async torControlBootstrap(st: SidecarState): Promise<number | null> {
    const dir = st.dir || path.join(this.opts.dataDir, 'tor', st.def.id);
    let cookieHex = '';
    try {
      cookieHex = fs.readFileSync(path.join(dir, 'control_auth_cookie')).toString('hex');
    } catch { return null; }
    const port = torControlPort(st.def.localPort as number); // 1.2.25: was +1000, torrc listens on +500 since 1.2.21
    return new Promise((resolve) => {
      const socket = net.connect(port, '127.0.0.1');
      let buf = '';
      const timer = setTimeout(() => { socket.destroy(); resolve(null); }, 4000);
      socket.on('error', () => { clearTimeout(timer); resolve(null); });
      socket.on('connect', () => {
        socket.write(`AUTHENTICATE ${cookieHex}\r\nGETINFO status/bootstrap-phase\r\nQUIT\r\n`);
      });
      socket.on('data', (d: Buffer) => { buf += d.toString(); });
      socket.on('end', () => {
        clearTimeout(timer);
        resolve(parseTorBootstrap(buf));
      });
    });
  }

  /** Ask Tor for fresh circuits after repeated probe failures. */
  private async torNewnym(st: SidecarState): Promise<void> {
    const dir = st.dir || path.join(this.opts.dataDir, 'tor', st.def.id);
    let cookieHex = '';
    try {
      cookieHex = fs.readFileSync(path.join(dir, 'control_auth_cookie')).toString('hex');
    } catch { return; }
    const port = torControlPort(st.def.localPort as number); // 1.2.25: was +1000, torrc listens on +500 since 1.2.21
    await new Promise<void>((resolve) => {
      const socket = net.connect(port, '127.0.0.1');
      const timer = setTimeout(() => { socket.destroy(); resolve(); }, 4000);
      socket.on('error', () => { clearTimeout(timer); resolve(); });
      socket.on('connect', () => {
        socket.write(`AUTHENTICATE ${cookieHex}\r\nSIGNAL NEWNYM\r\nQUIT\r\n`);
      });
      socket.on('end', () => { clearTimeout(timer); resolve(); });
      this.pushLog(st, 'requested fresh Tor circuits (NEWNYM) after repeated exit-check failures');
    });
  }

  /** Real exit probe through the sidecar SOCKS. Never direct. */
  async check(st: SidecarState): Promise<void> {
    if (st.checking || !st.child) return;
    st.checking = true;
    const def = st.def;
    try {
      if (def.type === 'tor' && (st.bootstrapPercent ?? 0) < 100) {
        const pct = await this.torControlBootstrap(st);
        if (pct !== null) st.bootstrapPercent = pct;
        if ((st.bootstrapPercent ?? 0) < 100) {
          st.status = {
            state: 'starting',
            reason: `Tor bootstrapping (${st.bootstrapPercent ?? 0}%)`,
            lastCheckAt: new Date().toISOString(),
          };
          return;
        }
      }
      const probes = this.opts.exitCheck
        ? (Array.isArray(this.opts.exitCheck) ? this.opts.exitCheck : [this.opts.exitCheck])
        : [
            { host: 'ip-api.com', port: 80, path: '/json/?fields=status,countryCode,query' },
            { host: 'ipwho.is', port: 80, path: '/' },
          ];
      // Tor circuits are slow: a 15s probe timed out on a live US
      // exit (1.2.19 diagnostic) and marked it degraded. Give Tor
      // 45s and a second probe host before believing a failure.
      const timeoutMs = def.type === 'tor' ? 45000 : 25000;
      let res: Awaited<ReturnType<typeof socks5HttpGet>> | null = null;
      let exitIp: string | null = null;
      let exitCountry: string | null = null;
      let probeErr: Error | null = null;
      for (const probe of probes) {
        try {
          const candidate = await socks5HttpGet(def.localPort as number, probe.host, probe.port, probe.path, timeoutMs);
          let ip: string | null = null;
          let country: string | null = null;
          try {
            const json = JSON.parse(candidate.body);
            if (typeof json.query === 'string') ip = json.query;
            if (!ip && typeof json.ip === 'string') ip = json.ip;
            country = normalizeCountryCode(json.countryCode ?? json.country_code);
          } catch { /* no IP below */ }
          if (ip) {
            res = candidate;
            exitIp = ip;
            exitCountry = country;
            break;
          }
          // 1.2.25: a rate-limited (HTTP 429) or IP-less answer from
          // the first probe host used to end the check even though a
          // fallback host exists (live 1.2.24 diagnostic: Tor FR
          // ready, last probe HTTP 429). Try the next host; only a
          // failure on every host counts as an exit failure.
          probeErr = new Error(
            candidate.status === 429
              ? `exit-check provider rate-limited the probe (HTTP 429 from ${probe.host})`
              : `exit check returned no IP (HTTP ${candidate.status} from ${probe.host})`,
          );
        } catch (e: any) { probeErr = e; }
      }
      if (!res || !exitIp) throw probeErr || new Error('exit check failed');
      st.attempts = 0;
      st.probeFailures = 0;
      const wanted = normalizeCountryCode(def.country);
      const regionNote = def.type === 'psiphon' && st.connectedRegion && wanted &&
        st.connectedRegion !== wanted
        ? `Psiphon connected region is ${st.connectedRegion}, not ${wanted}. `
        : '';
      if (exitCountry && wanted && exitCountry !== wanted) {
        st.status = {
          state: 'degraded',
          reason: `${regionNote}Exit country is ${exitCountry}, not the requested ${wanted} (${def.type === 'tor' ? 'Tor exit country is not guaranteed' : 'region may be unavailable'})`,
          exitIp, exitCountry, latencyMs: res.latencyMs,
          lastCheckAt: new Date().toISOString(),
        };
      } else {
        st.status = {
          state: 'ready',
          exitIp, exitCountry, latencyMs: res.latencyMs,
          lastCheckAt: new Date().toISOString(),
        };
      }
    } catch (err: any) {
      const connected = def.type === 'tor'
        ? (st.bootstrapPercent ?? 0) >= 100
        : Boolean(st.connectedRegion);
      st.probeFailures += 1;
      // Hysteresis (1.2.20): one slow Tor probe must not flip a
      // measured-good exit to degraded. Keep ready for 2 failures,
      // then ask Tor for a fresh circuit (NEWNYM) and go degraded.
      if (connected && st.status.state === 'ready' && st.status.exitIp && st.probeFailures < 3) {
        st.status = {
          ...st.status,
          reason: `Last exit check failed (${err.message}, ${st.probeFailures}/3); keeping last measured exit ${st.status.exitIp}/${st.status.exitCountry || '?'}.`,
          lastCheckAt: new Date().toISOString(),
        };
        return;
      }
      if (def.type === 'tor' && connected && st.probeFailures >= 3) {
        st.probeFailures = 0;
        void this.torNewnym(st);
      }
      const psiphonWhy = st.candidateCount === 0
        ? `Psiphon has no candidate servers for region ${def.country} yet${st.availableRegions.length ? ` (available: ${st.availableRegions.join(', ')})` : ''}; still trying, it no longer exits on a timer.`
        : st.lastNotice
          ? `Psiphon connecting: ${st.lastNotice}`
          : 'Psiphon connecting (no ConnectedServerRegion yet)';
      st.status = {
        state: connected ? 'degraded' : 'starting',
        reason: connected
          ? `Exit check failed through the sidecar: ${err.message}. Traffic to this exit fails, never direct.`
          : def.type === 'tor'
            ? `Tor bootstrapping (${st.bootstrapPercent ?? 0}%)`
            : psiphonWhy,
        exitIp: st.status.exitIp ?? null,
        exitCountry: st.status.exitCountry ?? null,
        latencyMs: null,
        lastCheckAt: new Date().toISOString(),
      };
    } finally {
      st.checking = false;
    }
  }
}
