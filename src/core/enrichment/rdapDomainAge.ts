/**
 * RDAP registration date parsing for From-domain age (Phase E3, pure — no UrlFetchApp).
 *
 * Phishing often uses newly registered domains. We query authoritative RDAP bases for
 * common TLDs to avoid rdap.org redirects that break Apps Script urlFetch whitelists.
 */

/** Domains registered within this many days trigger `FROM_DOMAIN_YOUNG_RDAP`. */
export const RDAP_YOUNG_DOMAIN_MAX_AGE_DAYS = 90;

export type RdapFromDomainVerdict =
  | 'young'
  | 'established'
  | 'skipped_freemail'
  | 'skipped_invalid'
  | 'skipped_user_disabled'
  | 'skipped_budget'
  | 'skipped_no_registration_date'
  | 'unknown';

export interface RdapFromDomainLookupResult {
  rdapFromDomain: RdapFromDomainVerdict;
  rdapFromDomainDetail?: string;
}

// eventAction values seen across registries for domain creation time.
const REGISTRATION_EVENT_ACTIONS = new Set([
  'registration',
  'registered',
  'domain registration',
  'create',
]);

/**
 * Picks a direct RDAP URL for common TLDs; falls back to IANA rdap.org (may redirect).
 */
export function buildRdapDomainUrl(domain: string): string | null {
  const d = domain.trim().toLowerCase();
  if (!d || d.length > 253 || !d.includes('.')) {
    return null;
  }
  const labels = d.split('.').filter(Boolean);
  if (labels.length < 2) {
    return null;
  }
  const tld = labels[labels.length - 1];
  const enc = encodeURIComponent(d);

  if (tld === 'com' || tld === 'net') {
    return `https://rdap.verisign.com/com/v1/domain/${enc}`;
  }
  if (tld === 'org') {
    return `https://rdap.publicinterestregistry.org/rdap/org/domain/${enc}`;
  }
  if (tld === 'google') {
    return `https://rdap.nic.google/domain/${enc}`;
  }
  return `https://rdap.org/domain/${enc}`;
}

/** Reads earliest registration-like `events[].eventDate` from an RDAP domain object. */
export function parseRdapRegistrationIso(jsonText: string): string | null {
  let o: unknown;
  try {
    o = JSON.parse(jsonText);
  } catch {
    return null;
  }
  if (!o || typeof o !== 'object') {
    return null;
  }
  const events = (o as { events?: unknown }).events;
  if (!Array.isArray(events)) {
    return null;
  }
  let best: string | null = null;
  let bestMs = Infinity;
  for (const ev of events) {
    if (!ev || typeof ev !== 'object') {
      continue;
    }
    const row = ev as { eventAction?: string; eventDate?: string };
    const action = (row.eventAction ?? '').trim().toLowerCase();
    if (!REGISTRATION_EVENT_ACTIONS.has(action)) {
      continue;
    }
    const iso = row.eventDate?.trim();
    if (!iso) {
      continue;
    }
    const ms = Date.parse(iso);
    if (Number.isNaN(ms) || ms >= bestMs) {
      continue;
    }
    bestMs = ms;
    best = iso;
  }
  return best;
}

export function domainAgeDaysFromIso(iso: string, nowMs: number = Date.now()): number | null {
  const ms = Date.parse(iso);
  if (Number.isNaN(ms) || ms > nowMs) {
    return null;
  }
  return Math.floor((nowMs - ms) / 86_400_000);
}

export function classifyFromDomainAge(
  registrationIso: string | null,
  domain: string,
  maxYoungDays: number = RDAP_YOUNG_DOMAIN_MAX_AGE_DAYS,
  nowMs?: number
): RdapFromDomainLookupResult {
  if (!registrationIso) {
    return { rdapFromDomain: 'skipped_no_registration_date' };
  }
  const ageDays = domainAgeDaysFromIso(registrationIso, nowMs);
  if (ageDays === null) {
    return { rdapFromDomain: 'unknown' };
  }
  if (ageDays <= maxYoungDays) {
    return {
      rdapFromDomain: 'young',
      rdapFromDomainDetail: `RDAP: “${domain}” registered ${ageDays} day(s) ago (within ${maxYoungDays} days).`,
    };
  }
  return { rdapFromDomain: 'established' };
}
