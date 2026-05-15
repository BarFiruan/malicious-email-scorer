/**
 * Lenient HTTP(S) parsing for Apps Script: sanitize common HTML junk, then
 * try `globalThis.URL`, then a small regex fallback (no full WHATWG / IPv6).
 */

export type ParsedHttpUrl = {
  protocol: string;
  hostname: string;
  username: string;
  password: string;
};

/** Strip characters that often leak from HTML / markdown into `href`. */
export function sanitizeUrlString(raw: string): string {
  let s = raw.normalize('NFC').trim();
  s = s.replace(/\uFEFF/g, '');
  // Smart quotes / backticks / stray quotes at edges
  s = s.replace(/^[\s"'“”‘’`]+|[\s"'“”‘’`]+$/g, '').trim();
  // HTML entity (single pass) in hrefs
  s = s.replace(/&amp;/gi, '&');
  return s;
}

/**
 * Query-param unwrap targets are often not valid `new URL()` inputs:
 * - `//example.com/path` (scheme-relative)
 * - `www.example.com/foo` (missing scheme)
 */
export function coerceToParsableUrl(raw: string): string {
  let s = sanitizeUrlString(raw);
  if (!s) {
    return s;
  }

  if (s.startsWith('//')) {
    return `https:${s}`;
  }

  if (/^[a-zA-Z][a-zA-Z+.-]*:/.test(s)) {
    return s;
  }

  if (/^[a-zA-Z0-9][a-zA-Z0-9.-]*\.[a-zA-Z]{2,}\b/.test(s)) {
    return `https://${s.replace(/^\/+/, '')}`;
  }

  return s;
}

function tryNativeUrl(s: string): ParsedHttpUrl | null {
  const U = (typeof globalThis !== 'undefined' && (globalThis as unknown as { URL?: typeof URL }).URL) as
    | typeof URL
    | undefined;
  if (typeof U !== 'function') {
    return null;
  }
  try {
    const u = new U(s);
    if (!u.hostname) {
      return null;
    }
    return {
      protocol: u.protocol.toLowerCase(),
      hostname: u.hostname.toLowerCase(),
      username: u.username || '',
      password: u.password || '',
    };
  } catch {
    return null;
  }
}

/** Regex fallback for common `http(s)://user:pass@host:port/...` (IPv6 not supported). */
function tryRegexHttpUrl(s: string): ParsedHttpUrl | null {
  const m = s.match(/^https?:\/\/(?:([^@/?#]+)(?::([^@/?#]*))?@)?([^/?#:]+)/i);
  if (!m || !m[3]) {
    return null;
  }
  const scheme = s.toLowerCase().startsWith('https') ? 'https:' : 'http:';
  return {
    protocol: scheme,
    hostname: m[3].toLowerCase(),
    username: m[1] ? safeDecode(m[1]) : '',
    password: m[2] ? safeDecode(m[2]) : '',
  };
}

function safeDecode(x: string): string {
  try {
    return decodeURIComponent(x);
  } catch {
    return x;
  }
}

export function parseHttpUrlLenient(raw: string): ParsedHttpUrl | null {
  const s = coerceToParsableUrl(raw);
  if (!s) {
    return null;
  }
  return tryNativeUrl(s) ?? tryRegexHttpUrl(s);
}
