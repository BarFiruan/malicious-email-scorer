import { describe, expect, it } from 'vitest';
import { isPublicIpv4Host, uniquePublicIpv4FromAnchors } from '../src/core/enrichment/publicIpv4Hosts';

describe('publicIpv4Hosts', () => {
  it('rejects private and loopback hosts', () => {
    expect(isPublicIpv4Host('10.0.0.1')).toBe(false);
    expect(isPublicIpv4Host('127.0.0.1')).toBe(false);
    expect(isPublicIpv4Host('192.168.1.1')).toBe(false);
  });

  it('accepts public IPv4 hosts', () => {
    expect(isPublicIpv4Host('8.8.8.8')).toBe(true);
  });

  it('collects public IPs from http(s) anchors', () => {
    const ips = uniquePublicIpv4FromAnchors(
      [
        { href: 'http://203.0.113.7/login', text: 'x' },
        { href: 'https://203.0.113.7/other', text: 'dup' },
        { href: 'http://10.0.0.1/internal', text: 'private' },
      ],
      5
    );
    expect(ips).toEqual(['203.0.113.7']);
  });
});
