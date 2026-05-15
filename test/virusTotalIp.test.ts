import { describe, expect, it } from 'vitest';
import { buildVtIpReportUrl, parseVtIpReportResponse } from '../src/core/enrichment/virusTotalIp';

describe('virusTotalIp', () => {
  it('builds VT IP report URL', () => {
    expect(buildVtIpReportUrl('203.0.113.7')).toContain('ip_addresses');
    expect(buildVtIpReportUrl('203.0.113.7')).toContain('203.0.113.7');
  });

  it('parses malicious IP report', () => {
    const json = JSON.stringify({
      data: { attributes: { last_analysis_stats: { malicious: 2, suspicious: 0 } } },
    });
    const r = parseVtIpReportResponse(json, '203.0.113.7');
    expect(r.virusTotalIp).toBe('malicious');
    expect(r.virusTotalIpDetail).toContain('203.0.113.7');
  });
});
