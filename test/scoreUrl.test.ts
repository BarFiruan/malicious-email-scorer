import { describe, expect, it } from 'vitest';
import { URL_RULE_WEIGHTS } from '../src/core/config/scoringConfig';
import type { UrlScoreResult } from '../src/core/types';
import { scoreUrl } from '../src/core/scoring/scoreUrl';

function codes(result: UrlScoreResult): string[] {
  return result.reasons.filter((r) => r.weight > 0).map((r) => r.code);
}

describe('scoreUrl', () => {
  it('clean https + empty text → no fired rules', () => {
    const r = scoreUrl('https://example.com/foo', '');
    expect(r.score).toBe(0);
    expect(r.reasons.filter((x) => x.weight > 0)).toHaveLength(0);
  });

  it('flags NOT_HTTPS for http:', () => {
    const r = scoreUrl('http://example.com/', '');
    expect(codes(r)).toContain('NOT_HTTPS');
    expect(r.score).toBe(URL_RULE_WEIGHTS.NOT_HTTPS);
  });

  it('flags RAW_IP_HOST for public IPv4', () => {
    const r = scoreUrl('https://203.0.113.7/path', '');
    expect(codes(r)).toContain('RAW_IP_HOST');
    expect(codes(r)).not.toContain('PRIVATE_OR_LOOPBACK_IP');
    expect(r.score).toBeGreaterThanOrEqual(URL_RULE_WEIGHTS.RAW_IP_HOST);
  });

  it('flags PRIVATE_OR_LOOPBACK_IP for RFC1918 / loopback', () => {
    const r = scoreUrl('https://192.168.0.44/x', '');
    expect(codes(r)).toContain('PRIVATE_OR_LOOPBACK_IP');
    expect(codes(r)).not.toContain('RAW_IP_HOST');
  });

  it('flags URL_USERINFO_TRICK', () => {
    const r = scoreUrl('https://user:secret@example.com/', '');
    expect(codes(r)).toContain('URL_USERINFO_TRICK');
    expect(r.score).toBeGreaterThanOrEqual(URL_RULE_WEIGHTS.URL_USERINFO_TRICK);
  });

  it('flags PUNYCODE_OR_IDN for xn-- host', () => {
    const r = scoreUrl('https://xn--80a0aad.com/', '');
    expect(codes(r)).toContain('PUNYCODE_OR_IDN');
  });

  it('flags DEEP_SUBDOMAIN when enough labels', () => {
    const r = scoreUrl('https://a.b.c.d.example.com/', '');
    expect(codes(r)).toContain('DEEP_SUBDOMAIN');
  });

  it('does not flag DEEP_SUBDOMAIN for only five hostname labels', () => {
    const r = scoreUrl('https://t1.t2.t3.example.com/', '');
    expect(codes(r)).not.toContain('DEEP_SUBDOMAIN');
  });

  it('flags SUSPICIOUS_TLD', () => {
    const r = scoreUrl('https://files.example.zip/download', '');
    expect(codes(r)).toContain('SUSPICIOUS_TLD');
  });

  it('flags DOMAIN_TEXT_MISMATCH when visible text names another domain', () => {
    const r = scoreUrl('https://tracking.vendor.com/r/abc', 'Visit premarket.check for details');
    expect(codes(r)).toContain('DOMAIN_TEXT_MISMATCH');
    expect(r.score).toBeGreaterThanOrEqual(URL_RULE_WEIGHTS.DOMAIN_TEXT_MISMATCH);
  });

  it('unwraps Google redirect then scores inner host (no mismatch if text matches inner)', () => {
    const inner = 'https://payments.example.com/pay';
    const wrapped = 'https://www.google.com/url?q=' + encodeURIComponent(inner);
    const r = scoreUrl(wrapped, 'payments.example.com');
    expect(codes(r)).not.toContain('DOMAIN_TEXT_MISMATCH');
  });

  it('returns URL_UNPARSEABLE when host is empty after https://', () => {
    const r = scoreUrl('https://', '');
    expect(codes(r)).toContain('URL_UNPARSEABLE');
    expect(r.score).toBe(URL_RULE_WEIGHTS.URL_UNPARSEABLE);
  });
});
