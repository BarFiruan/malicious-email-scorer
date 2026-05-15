/**
 * Per-user prefs in `PropertiesService.getUserProperties()` (signal toggles, Phase A+ schema).
 * Each Gmail user has their own JSON blob; nothing here is shared across accounts.
 */

import { stripDotsEdges } from './core/policy/senderListNormalize';
import { THREAT_TOGGLE_CODE_SET } from './core/threatCatalog';

/** Same storage key as v1 so existing installs keep their data; JSON `version` discriminates shape. */
export const MES_PREFS_KEY = 'MES_PREFS_V1';

/** Legacy on-disk shape (version 1). */
export interface MesPrefsV1 {
  version: 1;
  disabledThreatCodes?: string[];
}

/** One scan row for Phase D; stored empty until that phase. */
export interface MesScanHistoryEventStub {
  ts: number;
  messageId: string;
  fromKey: string;
  domain: string;
  score: number;
  level: string;
}

/**
 * v2 JSON blob — full stub for later phases (camelCase).
 * Phase B+ will populate lists and overrides; Phase A only persists `disabledThreatCodes` + defaults.
 */
export interface MesPrefsV2 {
  version: 2;
  disabledThreatCodes?: string[];
  /** Phase B — normalized blocklist entries (lowercase). */
  blocklistEntries?: string[];
  /** Optional score thresholds (0–100); used only when `riskBandPreset` is null/invalid. */
  riskScoreMediumOverride?: number | null;
  riskScoreHighOverride?: number | null;
  /** Verdict band profile; when set, overrides numeric threshold fields. */
  riskBandPreset?: string | null;
  /** Phase D — last N scans (newest retained); duplicate messageId ignored on append. */
  scanHistoryEvents?: MesScanHistoryEventStub[];
}

/** UserProperties value limit is 9 KiB; keep headroom for JSON overhead. */
const MAX_JSON_BYTES = 8500;
const MAX_BLOCKLIST = 20;
const MAX_ENTRY_CHARS = 80;
const MAX_HISTORY_EVENTS = 15;

/**
 * Injected UserProperties store — `Code.ts` binds on each handler so this module avoids
 * calling `PropertiesService` in production (Vitest uses the fallback when unbound).
 */
let mesUserPropertyStore: GoogleAppsScript.Properties.Properties | null = null;

/** Call from `Code.ts` before `loadMesPrefs` / `saveMesPrefs` in any trigger or action handler. */
export function bindMesUserPropertyStore(store: GoogleAppsScript.Properties.Properties): void {
  mesUserPropertyStore = store;
}

function props(): GoogleAppsScript.Properties.Properties | null {
  if (mesUserPropertyStore) {
    return mesUserPropertyStore;
  }
  if (typeof PropertiesService === 'undefined') {
    return null;
  }
  return PropertiesService.getUserProperties();
}

function filterToggleCodes(codes: unknown): string[] {
  if (!Array.isArray(codes)) {
    return [];
  }
  return codes.filter((c) => typeof c === 'string' && THREAT_TOGGLE_CODE_SET.has(c));
}

function sanitizeStringList(x: unknown, max: number): string[] {
  if (!Array.isArray(x)) {
    return [];
  }
  const out: string[] = [];
  for (const s of x) {
    if (typeof s !== 'string') {
      continue;
    }
    const t = stripDotsEdges(s);
    if (t.length === 0) {
      continue;
    }
    out.push(t.slice(0, MAX_ENTRY_CHARS));
    if (out.length >= max) {
      break;
    }
  }
  return out;
}

function normalizeRiskOverride(x: unknown): number | null {
  if (x === null || x === undefined) {
    return null;
  }
  if (typeof x !== 'number' || !Number.isFinite(x)) {
    return null;
  }
  return Math.min(100, Math.max(0, Math.round(x)));
}

function clampRiskPair(medium: number | null, high: number | null): { medium: number | null; high: number | null } {
  let mm = medium;
  let hh = high;
  if (mm !== null && hh !== null && mm > hh) {
    hh = mm;
  }
  return { medium: mm, high: hh };
}

function normalizeRiskBandPreset(x: unknown): string | null {
  if (x === null || x === undefined) {
    return null;
  }
  if (typeof x !== 'string') {
    return null;
  }
  const t = x.trim().toLowerCase();
  if (t === 'lenient' || t === 'standard' || t === 'strict' || t === 'maximum') {
    return t;
  }
  return null;
}

function sanitizeHistory(x: unknown): MesScanHistoryEventStub[] {
  if (!Array.isArray(x)) {
    return [];
  }
  const out: MesScanHistoryEventStub[] = [];
  for (const row of x) {
    if (!row || typeof row !== 'object') {
      continue;
    }
    const r = row as Record<string, unknown>;
    if (
      typeof r.ts !== 'number' ||
      typeof r.messageId !== 'string' ||
      typeof r.fromKey !== 'string' ||
      typeof r.domain !== 'string' ||
      typeof r.score !== 'number' ||
      typeof r.level !== 'string'
    ) {
      continue;
    }
    out.push({
      ts: r.ts,
      messageId: r.messageId.slice(0, 128),
      fromKey: r.fromKey.slice(0, 160),
      domain: r.domain.slice(0, MAX_ENTRY_CHARS),
      score: r.score,
      level: r.level.slice(0, 16),
    });
    if (out.length >= MAX_HISTORY_EVENTS) {
      break;
    }
  }
  return out;
}

export function defaultMesPrefsV2(): MesPrefsV2 {
  return {
    version: 2,
    disabledThreatCodes: [],
    blocklistEntries: [],
    riskScoreMediumOverride: null,
    riskScoreHighOverride: null,
    riskBandPreset: 'standard',
    scanHistoryEvents: [],
  };
}

function migrateV1ToV2(o: MesPrefsV1): MesPrefsV2 {
  const base = defaultMesPrefsV2();
  return {
    ...base,
    disabledThreatCodes: filterToggleCodes(o.disabledThreatCodes),
  };
}

function normalizeV2(o: Record<string, unknown>): MesPrefsV2 {
  const rawM = normalizeRiskOverride(o.riskScoreMediumOverride);
  const rawH = normalizeRiskOverride(o.riskScoreHighOverride);
  const pair = clampRiskPair(rawM, rawH);
  return {
    version: 2,
    disabledThreatCodes: filterToggleCodes(o.disabledThreatCodes),
    blocklistEntries: sanitizeStringList(o.blocklistEntries, MAX_BLOCKLIST),
    riskScoreMediumOverride: pair.medium,
    riskScoreHighOverride: pair.high,
    riskBandPreset: normalizeRiskBandPreset(o.riskBandPreset),
    scanHistoryEvents: sanitizeHistory(o.scanHistoryEvents),
  };
}

/** Shrink lists (in place) until JSON fits Apps Script UserProperties 9 KiB value limit. */
function trimPrefsToMaxJsonSize(p: MesPrefsV2): MesPrefsV2 {
  let cur = { ...p };
  for (let attempt = 0; attempt < 500; attempt++) {
    const s = JSON.stringify(cur);
    if (s.length <= MAX_JSON_BYTES) {
      return cur;
    }
    if (cur.scanHistoryEvents?.length) {
      cur = { ...cur, scanHistoryEvents: cur.scanHistoryEvents.slice(0, Math.max(0, cur.scanHistoryEvents.length - 1)) };
      continue;
    }
    if (cur.blocklistEntries?.length) {
      cur = { ...cur, blocklistEntries: cur.blocklistEntries.slice(0, Math.max(0, cur.blocklistEntries.length - 1)) };
      continue;
    }
    if ((cur.disabledThreatCodes?.length ?? 0) > 0) {
      cur = { ...cur, disabledThreatCodes: cur.disabledThreatCodes!.slice(0, cur.disabledThreatCodes!.length - 1) };
      continue;
    }
    return defaultMesPrefsV2();
  }
  return defaultMesPrefsV2();
}

export function loadMesPrefs(): MesPrefsV2 {
  const p = props();
  if (!p) {
    return defaultMesPrefsV2();
  }
  let raw: string | null = null;
  try {
    raw = p.getProperty(MES_PREFS_KEY);
  } catch {
    return defaultMesPrefsV2();
  }
  if (!raw?.trim()) {
    return defaultMesPrefsV2();
  }
  try {
    const o = JSON.parse(raw) as Record<string, unknown>;
    const ver = o.version;
    if (ver === 2) {
      return normalizeV2(o);
    }
    if (ver === 1 || ver === undefined) {
      return migrateV1ToV2({ version: 1, disabledThreatCodes: o.disabledThreatCodes as string[] | undefined });
    }
    return migrateV1ToV2({ version: 1, disabledThreatCodes: o.disabledThreatCodes as string[] | undefined });
  } catch {
    return defaultMesPrefsV2();
  }
}

export function saveMesPrefs(partial: Partial<MesPrefsV2>): MesPrefsV2 {
  const cur = loadMesPrefs();
  const next: MesPrefsV2 = {
    version: 2,
    disabledThreatCodes: partial.disabledThreatCodes ?? cur.disabledThreatCodes ?? [],
    blocklistEntries: partial.blocklistEntries ?? cur.blocklistEntries ?? [],
    riskScoreMediumOverride:
      partial.riskScoreMediumOverride !== undefined ? partial.riskScoreMediumOverride : cur.riskScoreMediumOverride ?? null,
    riskScoreHighOverride:
      partial.riskScoreHighOverride !== undefined ? partial.riskScoreHighOverride : cur.riskScoreHighOverride ?? null,
    riskBandPreset: partial.riskBandPreset !== undefined ? partial.riskBandPreset : cur.riskBandPreset ?? null,
    scanHistoryEvents: partial.scanHistoryEvents ?? cur.scanHistoryEvents ?? [],
  };
  next.disabledThreatCodes = filterToggleCodes(next.disabledThreatCodes);
  next.blocklistEntries = sanitizeStringList(next.blocklistEntries, MAX_BLOCKLIST);
  next.scanHistoryEvents = sanitizeHistory(next.scanHistoryEvents).slice(0, MAX_HISTORY_EVENTS);
  {
    const m = normalizeRiskOverride(next.riskScoreMediumOverride);
    const h = normalizeRiskOverride(next.riskScoreHighOverride);
    const pair = clampRiskPair(m, h);
    next.riskScoreMediumOverride = pair.medium;
    next.riskScoreHighOverride = pair.high;
  }
  next.riskBandPreset = normalizeRiskBandPreset(next.riskBandPreset);

  const toStore = trimPrefsToMaxJsonSize(next);
  const store = props();
  if (store) {
    try {
      store.setProperty(MES_PREFS_KEY, JSON.stringify(toStore));
    } catch {
      /* quota / size — keep in-memory prefs but do not fail the add-on */
    }
  }
  return toStore;
}

export function getDisabledThreatSet(): ReadonlySet<string> {
  return new Set(loadMesPrefs().disabledThreatCodes ?? []);
}

/** Add normalized mailbox entries; dedupes and caps at MAX_BLOCKLIST. */
export function addBlocklistEntries(entries: readonly string[]): MesPrefsV2 {
  const cur = loadMesPrefs();
  const seen = new Set(cur.blocklistEntries ?? []);
  for (const raw of entries) {
    const t = stripDotsEdges(raw);
    if (t.length > 0) {
      seen.add(t.slice(0, MAX_ENTRY_CHARS));
    }
  }
  return saveMesPrefs({ blocklistEntries: [...seen].slice(0, MAX_BLOCKLIST) });
}

/** Remove one normalized entry (no-op if not present). */
export function removeBlocklistEntry(entry: string): MesPrefsV2 {
  const norm = stripDotsEdges(entry);
  const cur = loadMesPrefs();
  return saveMesPrefs({
    blocklistEntries: (cur.blocklistEntries ?? []).filter((x) => x !== norm),
  });
}

/**
 * Append a scan row only when this `messageId` is not already stored (Phase D).
 * Keeps the newest `MAX_HISTORY_EVENTS` rows; no age-based expiry.
 */
export function appendScanHistoryIfNew(row: MesScanHistoryEventStub): MesPrefsV2 {
  const cur = loadMesPrefs();
  const events = cur.scanHistoryEvents ?? [];
  if (events.some((e) => e.messageId === row.messageId)) {
    return cur;
  }
  const next = [...events, row];
  const trimmed =
    next.length > MAX_HISTORY_EVENTS ? next.slice(next.length - MAX_HISTORY_EVENTS) : next;
  return saveMesPrefs({ scanHistoryEvents: trimmed });
}
