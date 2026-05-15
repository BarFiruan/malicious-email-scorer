/**
 * Collect public IPv4 literals from anchor hrefs (Phase E4, pure).
 *
 * Private/loopback IPs are excluded — they are already scored structurally in `scoreUrl`.
 */

import type { AnchorLink } from '../types';
import { parseHttpUrlLenient, sanitizeUrlString } from '../scoring/parseHttpUrlLenient';
import { unwrapRedirect } from '../scoring/unwrapRedirect';

const IPV4_HOST = /^(?:\d{1,3}\.){3}\d{1,3}$/;

function isPrivateOrLoopbackIpv4(host: string): boolean {
  if (!IPV4_HOST.test(host)) {
    return false;
  }
  const parts = host.split('.').map((x) => Number(x));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return false;
  }
  const [a, b] = parts;
  if (a === 10 || a === 127) {
    return true;
  }
  if (a === 192 && b === 168) {
    return true;
  }
  if (a === 172 && b >= 16 && b <= 31) {
    return true;
  }
  return false;
}

/** Valid public IPv4 authority host (not RFC1918 / loopback). */
export function isPublicIpv4Host(host: string): boolean {
  const h = host.trim();
  if (!IPV4_HOST.test(h)) {
    return false;
  }
  return !isPrivateOrLoopbackIpv4(h);
}

function hostFromHref(href: string): string | null {
  const unwrapped = unwrapRedirect(sanitizeUrlString(href.trim()));
  const parsed = parseHttpUrlLenient(unwrapped);
  return parsed?.hostname?.trim() ?? null;
}

/** Deduped public IPv4 hosts from anchors, in document order, capped. */
export function uniquePublicIpv4FromAnchors(anchors: ReadonlyArray<AnchorLink>, cap: number): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const a of anchors) {
    const host = hostFromHref(a.href);
    if (!host || !isPublicIpv4Host(host)) {
      continue;
    }
    if (seen.has(host)) {
      continue;
    }
    seen.add(host);
    out.push(host);
    if (out.length >= cap) {
      break;
    }
  }
  return out;
}
