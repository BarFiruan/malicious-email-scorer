/**
 * VirusTotal v3 URL report parsing (Phase E2, pure — no UrlFetchApp).
 *
 * Uses POST /api/v3/urls (form `url=`) which returns `last_analysis_stats` when the
 * URL was scanned before; stops at first malicious hit when the orchestrator loops anchors.
 */

import { parseVtLastAnalysisStats } from './virusTotalAnalysis';

export const VIRUSTOTAL_API_SUBMIT_URL = 'https://www.virustotal.com/api/v3/urls';

/** Max distinct https links checked per open (each may cost one HTTP call). */
export const VIRUSTOTAL_MAX_URLS_PER_OPEN = 3;

export type VirusTotalUrlVerdict =
  | 'clean'
  | 'malicious'
  | 'skipped_no_key'
  | 'skipped_no_https_urls'
  | 'skipped_user_disabled'
  | 'skipped_budget'
  | 'unknown';

export interface VirusTotalUrlLookupResult {
  virusTotalUrls: VirusTotalUrlVerdict;
  virusTotalDetail?: string;
}

export function parseVtUrlSubmitResponse(jsonText: string, checkedUrl: string): VirusTotalUrlLookupResult {
  const parsed = parseVtLastAnalysisStats(jsonText, checkedUrl);
  if (parsed.verdict === 'malicious') {
    return { virusTotalUrls: 'malicious', virusTotalDetail: parsed.detail };
  }
  if (parsed.verdict === 'clean') {
    return { virusTotalUrls: 'clean' };
  }
  return { virusTotalUrls: 'unknown' };
}

export function buildVtUrlSubmitPayload(httpsUrl: string): string {
  return `url=${encodeURIComponent(httpsUrl)}`;
}
