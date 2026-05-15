/**
 * Known link wrappers (no network follow). Unwrap until stable or max hops.
 * Covers: Google url?q=, Facebook l.php, Outlook SafeLinks.
 */

const MAX_HOPS = 6; // Enough for Google → SafeLinks → shortener → target; stops infinite chains.

function decodeParam(s: string): string {
  let out = s;
  for (let i = 0; i < 3; i++) {
    try {
      const n = decodeURIComponent(out);
      if (n === out) {
        break;
      }
      out = n;
    } catch {
      break;
    }
  }
  return out.trim();
}

function isGoogleUrlHost(host: string): boolean {
  return host === 'google.com' || host.endsWith('.google.com');
}

function isFacebookLinkHost(host: string): boolean {
  return host === 'facebook.com' || host.endsWith('.facebook.com');
}

function isOutlookSafelinksHost(host: string): boolean {
  return host === 'safelinks.protection.outlook.com' || host.endsWith('.safelinks.protection.outlook.com');
}

function unwrapOnce(urlStr: string): string {
  const trimmed = urlStr.trim();
  if (!trimmed) {
    return trimmed;
  }
  let u: URL;
  try {
    u = new URL(trimmed);
  } catch {
    return trimmed;
  }

  const host = u.hostname.toLowerCase();
  const path = u.pathname;

  // Google: /url?q= or /url?url=
  if (isGoogleUrlHost(host) && (path === '/url' || path.startsWith('/url'))) {
    const q = u.searchParams.get('q') ?? u.searchParams.get('url') ?? u.searchParams.get('link');
    if (q) {
      const decoded = decodeParam(q);
      if (decoded && decoded !== trimmed) {
        return decoded;
      }
    }
  }

  // Facebook: /l.php?u=
  if (isFacebookLinkHost(host) && path.includes('l.php')) {
    const uParam = u.searchParams.get('u') ?? u.searchParams.get('url');
    if (uParam) {
      const decoded = decodeParam(uParam);
      if (decoded && decoded !== trimmed) {
        return decoded;
      }
    }
  }

  // Outlook SafeLinks: ?url=
  if (isOutlookSafelinksHost(host)) {
    const uParam = u.searchParams.get('url') ?? u.searchParams.get('u');
    if (uParam) {
      const decoded = decodeParam(uParam);
      if (decoded && decoded !== trimmed) {
        return decoded;
      }
    }
  }

  return trimmed;
}

export function unwrapRedirect(urlStr: string): string {
  let current = urlStr.trim();
  for (let i = 0; i < MAX_HOPS; i++) {
    const next = unwrapOnce(current);
    if (next === current) {
      break;
    }
    current = next;
  }
  return current;
}
