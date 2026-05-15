/**
 * Interpret Google Public DNS JSON (`https://dns.google/resolve`) for `type=MX` queries.
 * @see https://developers.google.com/speed/public-dns/docs/doh/json
 */

const MX_RR_TYPE = 15;

export function buildDnsGoogleMxUrl(domain: string): string {
  const q = encodeURIComponent(domain.trim().toLowerCase());
  return `https://dns.google/resolve?name=${q}&type=MX`;
}

/** DNS response `Status` (NOERROR=0, NXDOMAIN=3, …). */
export function parseMxDnsGoogleJson(jsonText: string): 'present' | 'absent' | 'nxdomain' | 'unknown' {
  let o: unknown;
  try {
    o = JSON.parse(jsonText);
  } catch {
    return 'unknown';
  }
  if (!o || typeof o !== 'object') {
    return 'unknown';
  }
  const status = (o as { Status?: number }).Status;
  if (typeof status !== 'number') {
    return 'unknown';
  }
  if (status === 3) {
    return 'nxdomain';
  }
  if (status !== 0) {
    return 'unknown';
  }
  const answers = (o as { Answer?: unknown[] }).Answer;
  if (!Array.isArray(answers) || answers.length === 0) {
    return 'absent';
  }
  for (const row of answers) {
    if (row && typeof row === 'object' && (row as { type?: number }).type === MX_RR_TYPE) {
      return 'present';
    }
  }
  return 'absent';
}
