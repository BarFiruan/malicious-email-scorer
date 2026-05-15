/**
 * Open-result cache JSON codec (extraction layer, pure — no CacheService).
 *
 * `Code.ts` reads/writes bytes via `CacheService`; this module only validates shape and
 * enforces the ~100 KB entry ceiling before put.
 */

import type { AnchorLink, EmailEnrichment, RiskResult } from '../types';

/** Bump when `CachedOpenResult` shape changes — invalidates prior cache keys. */
export const OPEN_RESULT_CACHE_PREFIX = 'open_v5_';
/** Short TTL: fast tab switches without persisting message content long-term. */
export const OPEN_RESULT_CACHE_TTL_SEC = 360;
/** Headroom under CacheService ~100 KB per-entry hard limit. */
export const OPEN_RESULT_CACHE_MAX_JSON_BYTES = 95_000;

/**
 * Minimal card replay payload — no bodies, no raw auth blob (see STORAGE rules in .cursorrules).
 */
export interface CachedOpenResult {
  messageId: string;
  cachedAt: number;
  senderDomain: string;
  /** Normalized From mailbox for blocklist replay on cache hit (short TTL user cache). */
  fromAddressNorm: string;
  fromDomainNorm: string;
  replyAddressNorm: string;
  replyDomainNorm: string;
  /** Before `applyThreatFilters`; reader reapplies current prefs and blocklist. */
  riskUnfiltered: RiskResult;
  fromDisplay: string;
  replyToDisplay: string;
  fromLocalRedactedLine: string;
  subject: string;
  attCount: number;
  authSummary: string | null;
  authHint: string | null;
  anchors: AnchorLink[];
  /** Snapshot of external checks so reopen skips UrlFetch. */
  enrichment?: EmailEnrichment;
}

function isRiskResultShape(x: unknown): x is RiskResult {
  if (!x || typeof x !== 'object') {
    return false;
  }
  const r = x as Record<string, unknown>;
  return (
    (r.level === 'safe' || r.level === 'suspicious' || r.level === 'high') &&
    typeof r.score === 'number' &&
    Array.isArray(r.emailReasons) &&
    Array.isArray(r.urlReasons)
  );
}

function isEnrichmentShape(x: unknown): boolean {
  if (!x || typeof x !== 'object') {
    return false;
  }
  const e = x as Record<string, unknown>;
  return (
    typeof e.fromDomainMx === 'string' &&
    typeof e.safeBrowsing === 'string' &&
    (e.virusTotalUrls === undefined || typeof e.virusTotalUrls === 'string') &&
    (e.rdapFromDomain === undefined || typeof e.rdapFromDomain === 'string') &&
    (e.virusTotalIp === undefined || typeof e.virusTotalIp === 'string')
  );
}

/** Returns null on miss, corrupt JSON, or shape mismatch — caller treats as cache miss. */
export function parseCachedOpenResultJson(raw: string | null, messageId: string): CachedOpenResult | null {
  if (!raw) {
    return null;
  }
  try {
    const o = JSON.parse(raw) as unknown;
    if (!o || typeof o !== 'object') {
      return null;
    }
    const x = o as Record<string, unknown>;
    if (
      x.messageId !== messageId ||
      typeof x.cachedAt !== 'number' ||
      typeof x.senderDomain !== 'string' ||
      typeof x.fromAddressNorm !== 'string' ||
      typeof x.fromDomainNorm !== 'string' ||
      typeof x.replyAddressNorm !== 'string' ||
      typeof x.replyDomainNorm !== 'string' ||
      !isRiskResultShape(x.riskUnfiltered) ||
      typeof x.fromDisplay !== 'string' ||
      typeof x.replyToDisplay !== 'string' ||
      typeof x.fromLocalRedactedLine !== 'string' ||
      typeof x.subject !== 'string' ||
      typeof x.attCount !== 'number' ||
      (x.authSummary !== null && typeof x.authSummary !== 'string') ||
      (x.authHint !== null && typeof x.authHint !== 'string') ||
      !Array.isArray(x.anchors) ||
      (x.enrichment !== undefined && !isEnrichmentShape(x.enrichment))
    ) {
      return null;
    }
    return o as CachedOpenResult;
  } catch {
    return null;
  }
}

/** Returns null when JSON would exceed CacheService entry size — avoids throw on put. */
export function serializeCachedOpenResult(data: CachedOpenResult, messageId: string): string | null {
  if (data.messageId !== messageId) {
    return null;
  }
  const s = JSON.stringify(data);
  if (s.length > OPEN_RESULT_CACHE_MAX_JSON_BYTES) {
    return null;
  }
  return s;
}
