import type { ParsedMailbox } from '../types';

const ANGLE_RE = /^\s*(?:"([^"]*)"|([^<]*?))\s*<([^>]+)>\s*$/;
const BARE_EMAIL = /([a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*)/;

function splitAddress(address: string): { localPart: string; domain: string } {
  const at = address.lastIndexOf('@');
  if (at <= 0 || at === address.length - 1) {
    return { localPart: '', domain: '' };
  }
  return {
    localPart: address.slice(0, at),
    domain: address.slice(at + 1),
  };
}

/** Parse a single mailbox like `"PayPal" <noreply@paypal.com>` or `user@host`. */
export function parseMailbox(raw: string): ParsedMailbox {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { raw, displayName: null, address: '', localPart: '', domain: '' };
  }

  const angle = trimmed.match(ANGLE_RE);
  if (angle) {
    const displayQuoted = angle[1];
    const displayUnquoted = angle[2];
    const addr = angle[3].trim().replace(/^mailto:/i, '');
    const lower = addr.toLowerCase();
    const { localPart, domain } = splitAddress(lower);
    const displayName = (displayQuoted ?? displayUnquoted ?? '').trim() || null;
    return { raw: trimmed, displayName, address: lower, localPart, domain };
  }

  const bare = trimmed.match(BARE_EMAIL);
  if (bare) {
    const lower = bare[1].toLowerCase();
    const { localPart, domain } = splitAddress(lower);
    return { raw: trimmed, displayName: null, address: lower, localPart, domain };
  }

  return { raw: trimmed, displayName: null, address: '', localPart: '', domain: '' };
}

/** First mailbox in a possibly multi-valued header (comma split outside quotes / angle brackets). */
export function parseFirstMailbox(header: string): ParsedMailbox | null {
  const t = header.trim();
  if (!t) {
    return null;
  }
  let angle = 0;
  let inQuotes = false;
  let escape = false;
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (escape) {
      escape = false;
      continue;
    }
    if (inQuotes && c === '\\') {
      escape = true;
      continue;
    }
    if (c === '"') {
      inQuotes = !inQuotes;
      continue;
    }
    if (!inQuotes) {
      if (c === '<') {
        angle++;
      } else if (c === '>') {
        angle = Math.max(0, angle - 1);
      } else if (c === ',' && angle === 0) {
        const first = t.slice(0, i).trim();
        return first ? parseMailbox(first) : null;
      }
    }
  }
  return parseMailbox(t);
}
