/**
 * External enrichment orchestrator (scoring step, pure — no UrlFetchApp / PropertiesService).
 *
 * `Code.ts` injects `EnrichmentRuntime` so this file stays Vitest-runnable. Provider order is
 * fixed so cheap/batched checks run before per-URL VT loops; each step stops when the HTTP
 * budget is exhausted (`enrichmentBudget.ts`).
 */

import { SAFE_BROWSING_MAX_URLS } from '../config/enrichmentConfig';
import { FREEMAIL_FROM_DOMAINS } from '../config/emailScoringConfig';
import { buildDnsGoogleMxUrl, parseMxDnsGoogleJson } from './dnsGoogleMx';
import {
  buildEnrichmentContext,
  shouldRunFromDomainMxLookup,
  shouldRunRdapFromDomainLookup,
  shouldRunSafeBrowsingLookup,
  shouldRunVirusTotalIpLookup,
  shouldRunVirusTotalLookup,
  type EnrichmentRunOptions,
} from './enrichmentContext';
import { enrichmentBudgetCanFetch, enrichmentBudgetConsume, type EnrichmentBudget } from './enrichmentBudget';
import type { EnrichmentHttpRequest, EnrichmentRuntime } from './enrichmentRuntime';
import { uniquePublicIpv4FromAnchors } from './publicIpv4Hosts';
import { buildRdapDomainUrl, classifyFromDomainAge, parseRdapRegistrationIso } from './rdapDomainAge';
import {
  buildVtIpReportUrl,
  parseVtIpReportResponse,
  VIRUSTOTAL_MAX_IPS_PER_OPEN,
  type VirusTotalIpLookupResult,
} from './virusTotalIp';
import {
  buildVtUrlSubmitPayload,
  parseVtUrlSubmitResponse,
  VIRUSTOTAL_API_SUBMIT_URL,
  VIRUSTOTAL_MAX_URLS_PER_OPEN,
  type VirusTotalUrlLookupResult,
} from './virusTotalUrl';
import type { AnchorLink, EmailEnrichment, EmailInput } from '../types';

export interface EnrichmentRunParams extends EnrichmentRunOptions {
  runtime: EnrichmentRuntime;
}

/** One budget slot per HTTP round trip — orchestrator never calls `fetchHttp` directly. */
function fetchWithBudget(
  runtime: EnrichmentRuntime,
  budget: EnrichmentBudget,
  url: string,
  opts?: EnrichmentHttpRequest
): string | null {
  if (!enrichmentBudgetCanFetch(budget) || !enrichmentBudgetConsume(budget)) {
    return null;
  }
  return runtime.fetchHttp(url, opts);
}

// Reject label soup before DNS/RDAP — invalid hosts would waste budget and add noise.
function isPlausibleMailDomain(d: string): boolean {
  if (!d || d.length > 253) {
    return false;
  }
  return /^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$/i.test(d);
}

type FromDomainSkip = 'ok' | 'skipped_invalid' | 'skipped_freemail';

function fromDomainEligibility(input: EmailInput): { kind: FromDomainSkip; domain: string } {
  const d = (input.from.domain ?? '').trim().toLowerCase();
  if (!d || !isPlausibleMailDomain(d)) {
    return { kind: 'skipped_invalid', domain: d };
  }
  if (FREEMAIL_FROM_DOMAINS.has(d)) {
    return { kind: 'skipped_freemail', domain: d };
  }
  return { kind: 'ok', domain: d };
}

function lookupFromDomainMx(
  input: EmailInput,
  runtime: EnrichmentRuntime,
  budget: EnrichmentBudget,
  runLookup: boolean
): EmailEnrichment['fromDomainMx'] {
  if (!runLookup) {
    return 'skipped_user_disabled';
  }
  const elig = fromDomainEligibility(input);
  if (elig.kind === 'skipped_invalid') {
    return 'skipped_invalid';
  }
  if (elig.kind === 'skipped_freemail') {
    return 'skipped_freemail';
  }
  if (!enrichmentBudgetCanFetch(budget)) {
    return 'skipped_budget';
  }
  const raw = fetchWithBudget(runtime, budget, buildDnsGoogleMxUrl(elig.domain));
  if (!raw) {
    return 'unknown';
  }
  return parseMxDnsGoogleJson(raw);
}

function uniqueHttpsUrls(anchors: ReadonlyArray<AnchorLink>, cap: number): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const a of anchors) {
    const u = a.href.trim();
    if (!/^https:\/\//i.test(u)) {
      continue;
    }
    if (seen.has(u)) {
      continue;
    }
    seen.add(u);
    out.push(u);
    if (out.length >= cap) {
      break;
    }
  }
  return out;
}

function lookupSafeBrowsing(
  input: EmailInput,
  runtime: EnrichmentRuntime,
  budget: EnrichmentBudget,
  runLookup: boolean
): Pick<EmailEnrichment, 'safeBrowsing' | 'safeBrowsingDetail'> {
  if (!runLookup) {
    return { safeBrowsing: 'skipped_user_disabled' };
  }
  const key = runtime.getScriptProperty('SAFE_BROWSING_API_KEY')?.trim();
  if (!key) {
    return { safeBrowsing: 'skipped_no_key' };
  }
  const urls = uniqueHttpsUrls(input.anchors, SAFE_BROWSING_MAX_URLS);
  if (!urls.length) {
    return { safeBrowsing: 'skipped_no_https_urls' };
  }
  if (!enrichmentBudgetCanFetch(budget)) {
    return { safeBrowsing: 'skipped_budget' };
  }

  const body = JSON.stringify({
    client: { clientId: 'malicious-email-scorer', clientVersion: '0.1' },
    threatInfo: {
      threatTypes: [
        'MALWARE',
        'SOCIAL_ENGINEERING',
        'UNWANTED_SOFTWARE',
        'POTENTIALLY_HARMFUL_APPLICATION',
      ],
      platformTypes: ['ANY_PLATFORM'],
      threatEntryTypes: ['URL'],
      threatEntries: urls.map((url) => ({ url })),
    },
  });

  // Single POST for up to SAFE_BROWSING_MAX_URLS entries — never one fetch per anchor (Rule 4).
  const url = `https://safebrowsing.googleapis.com/v4/threatMatches/find?key=${encodeURIComponent(key)}`;
  const text = fetchWithBudget(runtime, budget, url, {
    method: 'post',
    contentType: 'application/json',
    payload: body,
  });
  if (!text) {
    return { safeBrowsing: 'unknown' };
  }

  let o: unknown;
  try {
    o = JSON.parse(text);
  } catch {
    return { safeBrowsing: 'unknown' };
  }
  const matches = (o as { matches?: unknown }).matches;
  if (Array.isArray(matches) && matches.length > 0) {
    const first = matches[0] as { threatType?: string; threat?: { url?: string } };
    const typ = first.threatType ?? 'THREAT';
    const hit = first.threat?.url ?? urls[0];
    return { safeBrowsing: 'threat_detected', safeBrowsingDetail: `Safe Browsing: ${typ} — ${hit}` };
  }
  return { safeBrowsing: 'clean' };
}

function lookupVirusTotal(
  input: EmailInput,
  runtime: EnrichmentRuntime,
  budget: EnrichmentBudget,
  runLookup: boolean
): Pick<EmailEnrichment, 'virusTotalUrls' | 'virusTotalDetail'> {
  if (!runLookup) {
    return { virusTotalUrls: 'skipped_user_disabled' };
  }
  const key = runtime.getScriptProperty('VIRUSTOTAL_API_KEY')?.trim();
  if (!key) {
    return { virusTotalUrls: 'skipped_no_key' };
  }
  const urls = uniqueHttpsUrls(input.anchors, VIRUSTOTAL_MAX_URLS_PER_OPEN);
  if (!urls.length) {
    return { virusTotalUrls: 'skipped_no_https_urls' };
  }
  if (!enrichmentBudgetCanFetch(budget)) {
    return { virusTotalUrls: 'skipped_budget' };
  }

  const vtHeaders = { 'x-apikey': key };
  let lastClean: VirusTotalUrlLookupResult = { virusTotalUrls: 'clean' };

  // VT has no batch URL API in v3 — loop is capped by VIRUSTOTAL_MAX_URLS_PER_OPEN and budget.
  for (const httpsUrl of urls) {
    if (!enrichmentBudgetCanFetch(budget)) {
      return { virusTotalUrls: 'skipped_budget' };
    }
    const text = fetchWithBudget(runtime, budget, VIRUSTOTAL_API_SUBMIT_URL, {
      method: 'post',
      contentType: 'application/x-www-form-urlencoded',
      payload: buildVtUrlSubmitPayload(httpsUrl),
      headers: vtHeaders,
    });
    if (!text) {
      return { virusTotalUrls: 'unknown' };
    }
    const parsed = parseVtUrlSubmitResponse(text, httpsUrl);
    if (parsed.virusTotalUrls === 'malicious' || parsed.virusTotalUrls === 'unknown') {
      return parsed;
    }
    lastClean = parsed;
  }

  return lastClean;
}

function lookupRdapFromDomain(
  input: EmailInput,
  runtime: EnrichmentRuntime,
  budget: EnrichmentBudget,
  runLookup: boolean
): Pick<EmailEnrichment, 'rdapFromDomain' | 'rdapFromDomainDetail'> {
  if (!runLookup) {
    return { rdapFromDomain: 'skipped_user_disabled' };
  }
  const elig = fromDomainEligibility(input);
  if (elig.kind === 'skipped_invalid') {
    return { rdapFromDomain: 'skipped_invalid' };
  }
  if (elig.kind === 'skipped_freemail') {
    return { rdapFromDomain: 'skipped_freemail' };
  }
  const rdapUrl = buildRdapDomainUrl(elig.domain);
  if (!rdapUrl) {
    return { rdapFromDomain: 'skipped_invalid' };
  }
  if (!enrichmentBudgetCanFetch(budget)) {
    return { rdapFromDomain: 'skipped_budget' };
  }
  const text = fetchWithBudget(runtime, budget, rdapUrl);
  if (!text) {
    return { rdapFromDomain: 'unknown' };
  }
  return classifyFromDomainAge(parseRdapRegistrationIso(text), elig.domain);
}

function lookupVirusTotalIp(
  input: EmailInput,
  runtime: EnrichmentRuntime,
  budget: EnrichmentBudget,
  runLookup: boolean
): Pick<EmailEnrichment, 'virusTotalIp' | 'virusTotalIpDetail'> {
  if (!runLookup) {
    return { virusTotalIp: 'skipped_user_disabled' };
  }
  const key = runtime.getScriptProperty('VIRUSTOTAL_API_KEY')?.trim();
  if (!key) {
    return { virusTotalIp: 'skipped_no_key' };
  }
  const ips = uniquePublicIpv4FromAnchors(input.anchors, VIRUSTOTAL_MAX_IPS_PER_OPEN);
  if (!ips.length) {
    return { virusTotalIp: 'skipped_no_public_ips' };
  }
  if (!enrichmentBudgetCanFetch(budget)) {
    return { virusTotalIp: 'skipped_budget' };
  }

  const vtHeaders = { 'x-apikey': key };
  let lastClean: VirusTotalIpLookupResult = { virusTotalIp: 'clean' };

  for (const ip of ips) {
    if (!enrichmentBudgetCanFetch(budget)) {
      return { virusTotalIp: 'skipped_budget' };
    }
    const text = fetchWithBudget(runtime, budget, buildVtIpReportUrl(ip), { headers: vtHeaders });
    if (!text) {
      return { virusTotalIp: 'unknown' };
    }
    const parsed = parseVtIpReportResponse(text, ip);
    if (parsed.virusTotalIp === 'malicious' || parsed.virusTotalIp === 'unknown') {
      return parsed;
    }
    lastClean = parsed;
  }

  return lastClean;
}

/**
 * Returns partial enrichment on any provider failure; does not throw (caller may still wrap).
 */
export function runExternalEnrichment(input: EmailInput, params: EnrichmentRunParams): EmailEnrichment {
  const ctx = buildEnrichmentContext(input, params);
  const { runtime } = params;

  // ── Provider order: DNS → Safe Browsing (batch) → VT URL → RDAP → VT IP ─────
  return {
    fromDomainMx: lookupFromDomainMx(ctx.input, runtime, ctx.budget, shouldRunFromDomainMxLookup(ctx.disabledThreatCodes)),
    ...lookupSafeBrowsing(ctx.input, runtime, ctx.budget, shouldRunSafeBrowsingLookup(ctx.disabledThreatCodes)),
    ...lookupVirusTotal(ctx.input, runtime, ctx.budget, shouldRunVirusTotalLookup(ctx.disabledThreatCodes)),
    ...lookupRdapFromDomain(ctx.input, runtime, ctx.budget, shouldRunRdapFromDomainLookup(ctx.disabledThreatCodes)),
    ...lookupVirusTotalIp(ctx.input, runtime, ctx.budget, shouldRunVirusTotalIpLookup(ctx.disabledThreatCodes)),
    httpCallsUsed: ctx.budget.spent,
    httpCallsMax: ctx.budget.maxCalls,
  };
}

/** All-`unknown` shape so `scoreExternalEnrichment` skips external rules without crashing. */
export function emptyEnrichmentFallback(): EmailEnrichment {
  return {
    fromDomainMx: 'unknown',
    safeBrowsing: 'unknown',
    virusTotalUrls: 'unknown',
    rdapFromDomain: 'unknown',
    virusTotalIp: 'unknown',
    httpCallsUsed: 0,
    httpCallsMax: 0,
  };
}
