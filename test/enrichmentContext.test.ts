import { describe, expect, it } from 'vitest';
import {
  shouldRunFromDomainMxLookup,
  shouldRunSafeBrowsingLookup,
  shouldRunRdapFromDomainLookup,
  shouldRunVirusTotalIpLookup,
  shouldRunVirusTotalLookup,
} from '../src/core/enrichment/enrichmentContext';

describe('enrichment provider toggles', () => {
  it('runs DNS when at least one MX-related signal is enabled', () => {
    expect(shouldRunFromDomainMxLookup(new Set())).toBe(true);
    expect(shouldRunFromDomainMxLookup(new Set(['FROM_DOMAIN_DNS_NX']))).toBe(true);
    expect(shouldRunFromDomainMxLookup(new Set(['FROM_DOMAIN_NO_MX']))).toBe(true);
  });

  it('skips DNS when both MX-related signals are disabled', () => {
    expect(
      shouldRunFromDomainMxLookup(new Set(['FROM_DOMAIN_DNS_NX', 'FROM_DOMAIN_NO_MX']))
    ).toBe(false);
  });

  it('respects Safe Browsing toggle', () => {
    expect(shouldRunSafeBrowsingLookup(new Set())).toBe(true);
    expect(shouldRunSafeBrowsingLookup(new Set(['SAFE_BROWSING_URL_THREAT']))).toBe(false);
  });

  it('respects VirusTotal toggle', () => {
    expect(shouldRunVirusTotalLookup(new Set())).toBe(true);
    expect(shouldRunVirusTotalLookup(new Set(['VT_URL_MALICIOUS']))).toBe(false);
  });

  it('respects RDAP young-domain toggle', () => {
    expect(shouldRunRdapFromDomainLookup(new Set())).toBe(true);
    expect(shouldRunRdapFromDomainLookup(new Set(['FROM_DOMAIN_YOUNG_RDAP']))).toBe(false);
  });

  it('respects VirusTotal IP toggle', () => {
    expect(shouldRunVirusTotalIpLookup(new Set())).toBe(true);
    expect(shouldRunVirusTotalIpLookup(new Set(['VT_IP_MALICIOUS']))).toBe(false);
  });
});
