/**
 * Shared VirusTotal v3 `last_analysis_stats` parsing (URLs and IP addresses).
 */

export type VtAnalysisVerdict = 'malicious' | 'clean' | 'unknown';

export interface VtAnalysisParseResult {
  verdict: VtAnalysisVerdict;
  detail?: string;
}

/** Malicious if `last_analysis_stats.malicious > 0` (suspicious-only is not scored). */
export function parseVtLastAnalysisStats(jsonText: string, subjectLabel: string): VtAnalysisParseResult {
  let o: unknown;
  try {
    o = JSON.parse(jsonText);
  } catch {
    return { verdict: 'unknown' };
  }
  if (!o || typeof o !== 'object') {
    return { verdict: 'unknown' };
  }
  const stats = (o as { data?: { attributes?: { last_analysis_stats?: Record<string, number> } } }).data
    ?.attributes?.last_analysis_stats;
  if (!stats || typeof stats !== 'object') {
    return { verdict: 'unknown' };
  }
  const malicious = typeof stats.malicious === 'number' ? stats.malicious : 0;
  if (malicious > 0) {
    const suspicious = typeof stats.suspicious === 'number' ? stats.suspicious : 0;
    const detail = `VirusTotal: ${malicious} engine(s) flagged malicious${
      suspicious > 0 ? `, ${suspicious} suspicious` : ''
    } — ${subjectLabel}`;
    return { verdict: 'malicious', detail };
  }
  return { verdict: 'clean' };
}
