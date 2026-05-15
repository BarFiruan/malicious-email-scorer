import { describe, expect, it } from 'vitest';
import { scoreExternalEnrichment } from '../src/core/scoring/scoreExternalEnrichment';
import type { EmailInput } from '../src/core/types';

const baseInput = (): EmailInput => ({
  subject: '',
  fromRaw: '',
  replyToRaw: '',
  from: {
    raw: '',
    displayName: null,
    address: 'a@phish.test',
    localPart: 'a',
    domain: 'phish.test',
  },
  replyTo: null,
  bodyText: '',
  bodyHtml: '',
  anchors: [],
  attachments: [],
  authenticationResultsRaw: null,
});

describe('scoreExternalEnrichment', () => {
  it('returns empty when enrichment is absent', () => {
    expect(scoreExternalEnrichment(baseInput())).toEqual([]);
  });

  it('flags NXDOMAIN From domain', () => {
    const r = scoreExternalEnrichment({
      ...baseInput(),
      enrichment: {
        fromDomainMx: 'nxdomain',
        safeBrowsing: 'skipped_no_key',
        virusTotalUrls: 'skipped_no_key',
        rdapFromDomain: 'skipped_freemail',
        virusTotalIp: 'skipped_no_public_ips',
      },
    });
    expect(r.some((x) => x.code === 'FROM_DOMAIN_DNS_NX')).toBe(true);
  });

  it('flags Safe Browsing hit', () => {
    const r = scoreExternalEnrichment({
      ...baseInput(),
      enrichment: {
        fromDomainMx: 'skipped_freemail',
        safeBrowsing: 'threat_detected',
        safeBrowsingDetail: 'Safe Browsing: MALWARE — https://evil.example/',
        virusTotalUrls: 'skipped_no_key',
        rdapFromDomain: 'established',
        virusTotalIp: 'skipped_no_public_ips',
      },
    });
    expect(r.some((x) => x.code === 'SAFE_BROWSING_URL_THREAT')).toBe(true);
  });

  it('flags young From domain from RDAP', () => {
    const r = scoreExternalEnrichment({
      ...baseInput(),
      enrichment: {
        fromDomainMx: 'present',
        safeBrowsing: 'skipped_no_key',
        virusTotalUrls: 'skipped_no_key',
        rdapFromDomain: 'young',
        rdapFromDomainDetail: 'RDAP: “phish.test” registered 12 day(s) ago (within 90 days).',
        virusTotalIp: 'skipped_no_public_ips',
      },
    });
    expect(r.some((x) => x.code === 'FROM_DOMAIN_YOUNG_RDAP')).toBe(true);
  });

  it('flags VirusTotal malicious URL', () => {
    const r = scoreExternalEnrichment({
      ...baseInput(),
      enrichment: {
        fromDomainMx: 'skipped_freemail',
        safeBrowsing: 'skipped_no_key',
        virusTotalUrls: 'malicious',
        virusTotalDetail: 'VirusTotal: 2 engine(s) flagged malicious — https://evil.example/',
        rdapFromDomain: 'established',
        virusTotalIp: 'skipped_no_public_ips',
      },
    });
    expect(r.some((x) => x.code === 'VT_URL_MALICIOUS')).toBe(true);
  });

  it('flags VirusTotal malicious public IP', () => {
    const r = scoreExternalEnrichment({
      ...baseInput(),
      enrichment: {
        fromDomainMx: 'skipped_freemail',
        safeBrowsing: 'skipped_no_key',
        virusTotalUrls: 'skipped_no_key',
        rdapFromDomain: 'established',
        virusTotalIp: 'malicious',
        virusTotalIpDetail: 'VirusTotal: 4 engine(s) flagged malicious — 203.0.113.9',
      },
    });
    expect(r.some((x) => x.code === 'VT_IP_MALICIOUS')).toBe(true);
  });
});
