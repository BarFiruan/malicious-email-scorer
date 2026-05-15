import { describe, expect, it } from 'vitest';
import { buildDnsGoogleMxUrl, parseMxDnsGoogleJson } from '../src/core/enrichment/dnsGoogleMx';

describe('dnsGoogleMx', () => {
  it('buildDnsGoogleMxUrl encodes the query name', () => {
    expect(buildDnsGoogleMxUrl('Example.COM')).toContain('name=example.com');
    expect(buildDnsGoogleMxUrl('a b')).toContain('name=a%20b');
  });

  it('parseMxDnsGoogleJson detects NXDOMAIN', () => {
    expect(parseMxDnsGoogleJson(JSON.stringify({ Status: 3 }))).toBe('nxdomain');
  });

  it('parseMxDnsGoogleJson detects MX present', () => {
    const j = JSON.stringify({
      Status: 0,
      Answer: [{ name: 'x.', type: 15, data: '10 mail.example.com.' }],
    });
    expect(parseMxDnsGoogleJson(j)).toBe('present');
  });

  it('parseMxDnsGoogleJson NOERROR without MX answers → absent', () => {
    expect(parseMxDnsGoogleJson(JSON.stringify({ Status: 0, Answer: [] }))).toBe('absent');
    expect(parseMxDnsGoogleJson(JSON.stringify({ Status: 0 }))).toBe('absent');
  });

  it('parseMxDnsGoogleJson non-zero non-NX status → unknown', () => {
    expect(parseMxDnsGoogleJson(JSON.stringify({ Status: 2 }))).toBe('unknown');
  });

  it('parseMxDnsGoogleJson invalid JSON → unknown', () => {
    expect(parseMxDnsGoogleJson('not json')).toBe('unknown');
  });
});
