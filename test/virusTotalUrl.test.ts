import { describe, expect, it } from 'vitest';
import { parseVtUrlSubmitResponse } from '../src/core/enrichment/virusTotalUrl';

describe('parseVtUrlSubmitResponse', () => {
  it('returns malicious when last_analysis_stats.malicious > 0', () => {
    const json = JSON.stringify({
      data: { attributes: { last_analysis_stats: { malicious: 3, suspicious: 1 } } },
    });
    const r = parseVtUrlSubmitResponse(json, 'https://evil.example/');
    expect(r.virusTotalUrls).toBe('malicious');
    expect(r.virusTotalDetail).toContain('3 engine');
    expect(r.virusTotalDetail).toContain('https://evil.example/');
  });

  it('returns clean when malicious is zero', () => {
    const json = JSON.stringify({
      data: { attributes: { last_analysis_stats: { malicious: 0, suspicious: 2 } } },
    });
    expect(parseVtUrlSubmitResponse(json, 'https://ok.example/').virusTotalUrls).toBe('clean');
  });

  it('returns unknown on bad JSON', () => {
    expect(parseVtUrlSubmitResponse('not json', 'https://x.example/').virusTotalUrls).toBe('unknown');
  });
});
