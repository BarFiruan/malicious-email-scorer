/**
 * VirusTotal v3 IP address reports (Phase E4, pure — no UrlFetchApp).
 */

import { parseVtLastAnalysisStats } from './virusTotalAnalysis';

/** Max distinct public IPv4 hosts checked per open (each costs one HTTP call). */
export const VIRUSTOTAL_MAX_IPS_PER_OPEN = 2;

export type VirusTotalIpVerdict =
  | 'clean'
  | 'malicious'
  | 'skipped_no_key'
  | 'skipped_no_public_ips'
  | 'skipped_user_disabled'
  | 'skipped_budget'
  | 'unknown';

export interface VirusTotalIpLookupResult {
  virusTotalIp: VirusTotalIpVerdict;
  virusTotalIpDetail?: string;
}

export function buildVtIpReportUrl(ipv4: string): string {
  return `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(ipv4)}`;
}

export function parseVtIpReportResponse(jsonText: string, ipv4: string): VirusTotalIpLookupResult {
  const parsed = parseVtLastAnalysisStats(jsonText, ipv4);
  if (parsed.verdict === 'malicious') {
    return { virusTotalIp: 'malicious', virusTotalIpDetail: parsed.detail };
  }
  if (parsed.verdict === 'clean') {
    return { virusTotalIp: 'clean' };
  }
  return { virusTotalIp: 'unknown' };
}
