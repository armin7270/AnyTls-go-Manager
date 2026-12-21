// Profile grouping (1.1.7): one card per user/profile in the panel list,
// with every protocol (AnyTLS / Hysteria2 / SSH / VLESS Reality / future)
// as a compact row inside that card instead of a separate card per protocol.
// Pure logic over the existing config rows — no data migration: grouping
// mirrors the server rule (explicit groupId, else same remark for legacy).

import type { AnyTlsConfig, ConfigProtocol, ConfigStatus } from '../types';

export const ALL_PROTOCOLS: ConfigProtocol[] = ['anytls', 'vless', 'vless-ws', 'vless-grpc', 'vmess', 'trojan', 'ss2022', 'ssh', 'hysteria2', 'tuic', 'shadowtls', 'amneziawg'];

/** Display order inside a profile: TCP first (AnyTLS default), then UDP. */
export function protocolRank(p: ConfigProtocol | undefined): number {
  return p === 'vless' ? 1 : p === 'vless-ws' ? 2 : p === 'vless-grpc' ? 3 : p === 'vmess' ? 4 : p === 'trojan' ? 5 : p === 'ss2022' ? 6 : p === 'ssh' ? 7 : p === 'hysteria2' ? 8 : p === 'tuic' ? 9 : p === 'shadowtls' ? 10 : p === 'amneziawg' ? 11 : p === 'mtproto' ? 12 : p === 'http' ? 13 : p === 'socks' ? 14 : p === 'dokodemo' ? 15 : p === 'tun' ? 16 : 0;
}

export function protocolOf(c: Pick<AnyTlsConfig, 'protocol'>): ConfigProtocol {
  return c.protocol ?? 'anytls';
}

/** Same group key rule as server/core.ts configGroupKey. */
export function profileKeyOf(c: Pick<AnyTlsConfig, 'groupId' | 'remark'>): string {
  const gid = typeof c.groupId === 'string' ? c.groupId.trim() : '';
  return gid ? `g:${gid}` : `r:${String(c.remark || '').trim().toLowerCase()}`;
}

export interface Profile {
  key: string;
  remark: string;
  members: AnyTlsConfig[];
  /** First member by protocol rank (AnyTLS when present) — subscription anchor. */
  primary: AnyTlsConfig;
  protocols: ConfigProtocol[];
  missingProtocols: ConfigProtocol[];
  totalUsedBytes: number;
  /** Sum of member limits; 0 when any member is unlimited. */
  totalLimitGB: number;
  /** Aggregate: active if any member active, else expired if any, else disabled. */
  status: ConfigStatus;
  runningCount: number;
  /** Nearest member expiry (ISO) or null when nobody expires. */
  nearestExpireAt: string | null;
  newestCreatedAt: string;
  tags: string[];
  notes: string;
  userGroup: string;
  online: boolean;
  waitingFirstUse: boolean;
}

export function groupProfiles(configs: AnyTlsConfig[]): Profile[] {
  const byKey = new Map<string, AnyTlsConfig[]>();
  for (const c of configs) {
    const key = profileKeyOf(c);
    const list = byKey.get(key);
    if (list) list.push(c);
    else byKey.set(key, [c]);
  }
  const profiles: Profile[] = [];
  for (const [key, raw] of byKey) {
    const members = [...raw].sort(
      (a, b) =>
        protocolRank(protocolOf(a)) - protocolRank(protocolOf(b)) ||
        a.port - b.port ||
        a.id.localeCompare(b.id),
    );
    const primary = members[0];
    const protocols = members.map(protocolOf);
    const expiries = members
      .map((m) => m.expireAt)
      .filter((v): v is string => Boolean(v))
      .sort();
    profiles.push({
      key,
      remark: primary.remark,
      members,
      primary,
      protocols,
      missingProtocols: ALL_PROTOCOLS.filter((p) => !protocols.includes(p)),
      totalUsedBytes: members.reduce((sum, m) => sum + (m.trafficUsedBytes || 0), 0),
      totalLimitGB: members.some((m) => !m.trafficLimitGB)
        ? 0
        : members.reduce((sum, m) => sum + m.trafficLimitGB, 0),
      status: members.some((m) => m.status === 'active')
        ? 'active'
        : members.some((m) => m.status === 'expired')
          ? 'expired'
          : 'disabled',
      runningCount: members.filter((m) => m.processStatus === 'running').length,
      nearestExpireAt: expiries[0] ?? null,
      newestCreatedAt: members
        .map((m) => m.createdAt)
        .sort()
        .at(-1) as string,
      tags: [...new Set(members.flatMap((m) => m.tags || []))],
      notes: members.map((m) => m.notes).find(Boolean) || '',
      userGroup: members.map((m) => m.userGroup).find(Boolean) || '',
      online: members.some((m) => m.online),
      waitingFirstUse: members.some((m) => m.expireOnFirstUse && !m.firstUsedAt && !m.expireAt),
    });
  }
  return profiles;
}

export type ProfileSortKey = 'newest' | 'name' | 'port' | 'expiry' | 'usage';

/** Search/filter at profile level: a profile matches when any member does. */
export function filterProfiles(
  profiles: Profile[],
  search: string,
  filter: 'all' | ConfigStatus,
): Profile[] {
  const q = search.trim().toLowerCase();
  return profiles.filter((profile) => {
    if (filter !== 'all' && !profile.members.some((m) => m.status === filter)) return false;
    if (!q) return true;
    return profile.members.some(
      (c) =>
        c.remark.toLowerCase().includes(q) ||
        protocolOf(c).includes(q) ||
        String(c.port).includes(q) ||
        (c.tags || []).some((tag) => tag.toLowerCase().includes(q)) ||
        (c.notes || '').toLowerCase().includes(q) ||
        (c.userGroup || '').toLowerCase().includes(q),
    );
  });
}

export function sortProfiles(profiles: Profile[], sort: ProfileSortKey): Profile[] {
  const sorted = [...profiles];
  switch (sort) {
    case 'name':
      sorted.sort((a, b) => a.remark.localeCompare(b.remark));
      break;
    case 'port':
      sorted.sort(
        (a, b) =>
          Math.min(...a.members.map((m) => m.port)) - Math.min(...b.members.map((m) => m.port)),
      );
      break;
    case 'expiry':
      sorted.sort((a, b) => {
        const da = a.nearestExpireAt ? new Date(a.nearestExpireAt).getTime() : Number.MAX_SAFE_INTEGER;
        const db = b.nearestExpireAt ? new Date(b.nearestExpireAt).getTime() : Number.MAX_SAFE_INTEGER;
        return da - db;
      });
      break;
    case 'usage':
      sorted.sort((a, b) => b.totalUsedBytes - a.totalUsedBytes);
      break;
    default:
      sorted.sort(
        (a, b) => new Date(b.newestCreatedAt).getTime() - new Date(a.newestCreatedAt).getTime(),
      );
  }
  return sorted;
}
