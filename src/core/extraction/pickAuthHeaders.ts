export interface NamedHeader {
  name?: string | null;
  value?: string | null;
}

function headerName(h: NamedHeader): string {
  const o = h as unknown as { name?: string; Name?: string };
  return String(o.name ?? o.Name ?? '').trim();
}

function headerValue(h: NamedHeader): string {
  const o = h as unknown as { value?: string; Value?: string };
  return String(o.value ?? o.Value ?? '').trim();
}

/**
 * Pull SPF/DKIM/DMARC-style auth lines from Gmail `messages.get` payload headers
 * (root + nested MIME parts). First occurrence wins for each name.
 */
export function pickAuthenticationHeaderBlock(headers: ReadonlyArray<NamedHeader> | undefined | null): string | null {
  if (!headers?.length) {
    return null;
  }
  const lower = (n: string) => n.trim().toLowerCase();
  const by = (want: string) => {
    const row = headers.find((h) => headerName(h) && lower(headerName(h)) === lower(want));
    return row ? headerValue(row) : '';
  };

  const ar = by('Authentication-Results');
  const arc = by('ARC-Authentication-Results');
  const spf = by('Received-SPF');

  const parts = [ar, arc, spf].filter((s) => s.length > 0);
  return parts.length ? parts.join('\n') : null;
}
