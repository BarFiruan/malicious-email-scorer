import type { NamedHeader } from './pickAuthHeaders';

/**
 * Gmail `messages.get` payload / MIME part shape (headers + optional body + nested `parts`).
 * Used for auth-line collection (`collectGmailPayloadHeaders`) and API-based snapshot build.
 */
export type GmailPayloadPart = {
  mimeType?: string;
  filename?: string;
  headers?: NamedHeader[];
  body?: { size?: number; data?: string; attachmentId?: string };
  parts?: GmailPayloadPart[];
};

/** Pre-order walk: parent headers before children (typical envelope order). */
export function collectGmailPayloadHeaders(payload: GmailPayloadPart | null | undefined): NamedHeader[] {
  if (!payload) {
    return [];
  }
  const out: NamedHeader[] = [];
  if (payload.headers?.length) {
    out.push(...payload.headers);
  }
  if (payload.parts?.length) {
    for (const p of payload.parts) {
      out.push(...collectGmailPayloadHeaders(p));
    }
  }
  return out;
}
