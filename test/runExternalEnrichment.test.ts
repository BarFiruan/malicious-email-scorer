import { describe, expect, it, vi, beforeEach, afterEach } from 'vitest';
import { createEnrichmentBudget } from '../src/core/enrichment/enrichmentBudget';
import {
  emptyEnrichmentFallback,
  runExternalEnrichment,
} from '../src/core/enrichment/runExternalEnrichment';
import type { EmailInput } from '../src/core/types';

const baseInput = (): EmailInput => ({
  subject: '',
  fromRaw: '',
  replyToRaw: '',
  from: {
    raw: '',
    displayName: null,
    address: 'a@corp.example',
    localPart: 'a',
    domain: 'corp.example',
  },
  replyTo: null,
  bodyText: '',
  bodyHtml: '',
  anchors: [{ href: 'https://corp.example/login', text: 'login' }],
  attachments: [],
  authenticationResultsRaw: null,
});

describe('runExternalEnrichment', () => {
  const fetchMock = vi.fn();

  const runtime = {
    fetchHttp: fetchMock,
    getScriptProperty: (k: string) => {
      if (k === 'SAFE_BROWSING_API_KEY') {
        return 'test-key';
      }
      if (k === 'VIRUSTOTAL_API_KEY') {
        return 'vt-test-key';
      }
      return null;
    },
  };

  beforeEach(() => {
    fetchMock.mockClear();
    fetchMock.mockReturnValue(
      JSON.stringify({ Status: 0, Answer: [{ type: 15, data: '10 mail.corp.example' }] })
    );
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('skips DNS fetch when both MX signals are disabled', () => {
    const e = runExternalEnrichment(baseInput(), {
      disabledThreatCodes: new Set(['FROM_DOMAIN_DNS_NX', 'FROM_DOMAIN_NO_MX']),
      budget: createEnrichmentBudget(5),
      runtime,
    });
    expect(e.fromDomainMx).toBe('skipped_user_disabled');
    expect(fetchMock).not.toHaveBeenCalledWith(expect.stringContaining('dns.google'), expect.anything());
  });

  it('returns skipped_budget when HTTP budget is zero', () => {
    const e = runExternalEnrichment(baseInput(), {
      budget: createEnrichmentBudget(0),
      runtime,
    });
    expect(e.fromDomainMx).toBe('skipped_budget');
    expect(e.safeBrowsing).toBe('skipped_budget');
    expect(e.virusTotalUrls).toBe('skipped_budget');
    expect(e.rdapFromDomain).toBe('skipped_budget');
    expect(e.virusTotalIp).toBe('skipped_no_public_ips');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('skips VT URL when toggle is off', () => {
    const e = runExternalEnrichment(baseInput(), {
      disabledThreatCodes: new Set(['VT_URL_MALICIOUS']),
      budget: createEnrichmentBudget(5),
      runtime,
    });
    expect(e.virusTotalUrls).toBe('skipped_user_disabled');
  });

  it('skips VT IP when toggle is off', () => {
    const input: EmailInput = {
      ...baseInput(),
      anchors: [{ href: 'http://203.0.113.9/pay', text: 'pay' }],
    };
    const e = runExternalEnrichment(input, {
      disabledThreatCodes: new Set(['VT_IP_MALICIOUS']),
      budget: createEnrichmentBudget(5),
      runtime,
    });
    expect(e.virusTotalIp).toBe('skipped_user_disabled');
    expect(fetchMock).not.toHaveBeenCalledWith(expect.stringMatching(/ip_addresses/), expect.anything());
  });
});

describe('emptyEnrichmentFallback', () => {
  it('returns unknown verdicts', () => {
    const e = emptyEnrichmentFallback();
    expect(e.fromDomainMx).toBe('unknown');
    expect(e.safeBrowsing).toBe('unknown');
  });
});
