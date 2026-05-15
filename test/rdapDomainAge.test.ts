import { describe, expect, it } from 'vitest';
import {
  buildRdapDomainUrl,
  classifyFromDomainAge,
  domainAgeDaysFromIso,
  parseRdapRegistrationIso,
  RDAP_YOUNG_DOMAIN_MAX_AGE_DAYS,
} from '../src/core/enrichment/rdapDomainAge';

describe('rdapDomainAge', () => {
  it('builds Verisign RDAP URL for .com', () => {
    expect(buildRdapDomainUrl('Example.COM')).toContain('rdap.verisign.com');
    expect(buildRdapDomainUrl('Example.COM')).toContain('example.com');
  });

  it('parses registration eventDate from RDAP JSON', () => {
    const json = JSON.stringify({
      events: [
        { eventAction: 'registration', eventDate: '2025-01-10T12:00:00Z' },
        { eventAction: 'last changed', eventDate: '2025-02-01T00:00:00Z' },
      ],
    });
    expect(parseRdapRegistrationIso(json)).toBe('2025-01-10T12:00:00Z');
  });

  it('classifies young domains within max age days', () => {
    const now = Date.parse('2025-04-01T00:00:00Z');
    const iso = '2025-03-15T00:00:00Z';
    expect(domainAgeDaysFromIso(iso, now)).toBe(17);
    const r = classifyFromDomainAge(iso, 'new-phish.test', RDAP_YOUNG_DOMAIN_MAX_AGE_DAYS, now);
    expect(r.rdapFromDomain).toBe('young');
    expect(r.rdapFromDomainDetail).toContain('17 day');
  });

  it('classifies established domains older than max age', () => {
    const now = Date.parse('2025-04-01T00:00:00Z');
    const iso = '2020-01-01T00:00:00Z';
    expect(classifyFromDomainAge(iso, 'old.test', RDAP_YOUNG_DOMAIN_MAX_AGE_DAYS, now).rdapFromDomain).toBe(
      'established'
    );
  });
});
