import { EMAIL_RULE_WEIGHTS } from '../config/emailScoringConfig';
import type { EmailInput, ScoreReason } from '../types';

/** Turn optional DNS / Safe Browsing enrichment into weighted email-level reasons. */
export function scoreExternalEnrichment(input: EmailInput): ScoreReason[] {
  const e = input.enrichment;
  if (!e) {
    return [];
  }
  const out: ScoreReason[] = [];

  if (e.fromDomainMx === 'nxdomain') {
    out.push({
      code: 'FROM_DOMAIN_DNS_NX',
      message: `From domain “${input.from.domain}” has no DNS zone (NXDOMAIN) — address may be forged or typo-squatted.`,
      weight: EMAIL_RULE_WEIGHTS.FROM_DOMAIN_DNS_NX,
    });
  } else if (e.fromDomainMx === 'absent') {
    out.push({
      code: 'FROM_DOMAIN_NO_MX',
      message: `From domain “${input.from.domain}” has no MX records (unusual for mail-capable hosts).`,
      weight: EMAIL_RULE_WEIGHTS.FROM_DOMAIN_NO_MX,
    });
  }

  if (e.safeBrowsing === 'threat_detected') {
    out.push({
      code: 'SAFE_BROWSING_URL_THREAT',
      message: e.safeBrowsingDetail ?? 'At least one link matched Google Safe Browsing threat lists.',
      weight: EMAIL_RULE_WEIGHTS.SAFE_BROWSING_URL_THREAT,
    });
  }

  if (e.virusTotalUrls === 'malicious') {
    out.push({
      code: 'VT_URL_MALICIOUS',
      message: e.virusTotalDetail ?? 'At least one link was flagged malicious by VirusTotal.',
      weight: EMAIL_RULE_WEIGHTS.VT_URL_MALICIOUS,
    });
  }

  if (e.rdapFromDomain === 'young') {
    out.push({
      code: 'FROM_DOMAIN_YOUNG_RDAP',
      message:
        e.rdapFromDomainDetail ??
        `From domain “${input.from.domain}” was registered recently (RDAP).`,
      weight: EMAIL_RULE_WEIGHTS.FROM_DOMAIN_YOUNG_RDAP,
    });
  }

  if (e.virusTotalIp === 'malicious') {
    out.push({
      code: 'VT_IP_MALICIOUS',
      message: e.virusTotalIpDetail ?? 'A link host IPv4 address was flagged malicious by VirusTotal.',
      weight: EMAIL_RULE_WEIGHTS.VT_IP_MALICIOUS,
    });
  }

  return out;
}
