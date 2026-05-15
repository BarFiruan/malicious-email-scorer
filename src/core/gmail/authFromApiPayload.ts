/**
 * Auth header extraction from a Gmail API FULL `payload` tree (extraction layer, pure).
 *
 * `Code.ts` calls `Gmail.Users.Messages.get`; this module only walks `payload.headers`
 * so MIME parsing stays unit-testable without the Advanced Gmail service.
 */

import { collectGmailPayloadHeaders } from '../extraction/collectGmailPayloadHeaders';
import type { GmailPayloadPart } from '../extraction/collectGmailPayloadHeaders';
import { pickAuthenticationHeaderBlock } from '../extraction/pickAuthHeaders';

export interface AuthHeaderFetchResult {
  block: string | null;
  hint: string | null;
  payload: GmailPayloadPart | null;
}

export interface AuthHeaderFromPayloadResult {
  block: string | null;
  hint: string | null;
}

export function authHeadersFromGmailPayload(payload: GmailPayloadPart | null | undefined): AuthHeaderFromPayloadResult {
  if (!payload) {
    return { block: null, hint: 'Gmail API (FULL): response had no payload' };
  }
  const merged = collectGmailPayloadHeaders(payload);
  const block = pickAuthenticationHeaderBlock(merged);
  if (block) {
    return { block, hint: null };
  }
  return {
    block: null,
    hint: `Gmail API (FULL): scanned ${merged.length} header rows; Authentication-Results / ARC / Received-SPF not found`,
  };
}
