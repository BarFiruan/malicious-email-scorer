/**
 * Parse RFC 2822 header block (before first blank line) for auth-related lines.
 * Handles folded headers (continuation lines beginning with WSP).
 */

const MAX_RFC822_HEADER_BYTES = 64_000;

function unfoldHeaderBlock(raw: string): string[] {
  const end = raw.search(/\r?\n\r?\n/);
  const head = end === -1 ? raw : raw.slice(0, end);
  const lines = head.split(/\r?\n/);
  const unfolded: string[] = [];
  for (const line of lines) {
    if (/^[ \t]/.test(line) && unfolded.length > 0) {
      unfolded[unfolded.length - 1] += ' ' + line.trim();
    } else if (line.trim().length > 0) {
      unfolded.push(line);
    }
  }
  return unfolded;
}

function headerValue(line: string, prefix: string): string {
  const p = prefix.toLowerCase();
  const low = line.toLowerCase();
  if (!low.startsWith(p + ':')) {
    return '';
  }
  const i = line.indexOf(':');
  return i >= 0 ? line.slice(i + 1).trim() : '';
}

export function extractAuthBlockFromRfc822(raw: string): string | null {
  if (!raw || !raw.trim()) {
    return null;
  }
  const capped = raw.length > MAX_RFC822_HEADER_BYTES ? raw.slice(0, MAX_RFC822_HEADER_BYTES) : raw;
  const unfolded = unfoldHeaderBlock(capped);
  const pick = (name: string) => {
    const row = unfolded.find((l) => l.toLowerCase().startsWith(name.toLowerCase() + ':'));
    return row ? headerValue(row, name) : '';
  };
  const ar = pick('Authentication-Results');
  const arc = pick('ARC-Authentication-Results');
  const spf = pick('Received-SPF');
  const parts = [ar, arc, spf].filter((s) => s.length > 0);
  return parts.length ? parts.join('\n') : null;
}
