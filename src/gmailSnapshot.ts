/**
 * Apps Script–specific: map `GmailMessage` → plain snapshot for core extraction.
 * Fallback when `messages.get` has no payload; each getter can incur a separate server round-trip.
 */

import type { AttachmentMeta, GmailMessageSnapshot } from './core/types';

/** Prefer `gmailApiPayloadToSnapshot` when the Gmail API FULL response is already available. */
export function gmailMessageToSnapshot(
  message: GoogleAppsScript.Gmail.GmailMessage,
  authenticationResultsRaw: string | null
): GmailMessageSnapshot {
  const atts = message.getAttachments();
  const attachments: AttachmentMeta[] = atts.map((a) => ({
    name: a.getName(),
    mimeType: a.getContentType(),
    size: a.getSize(),
  }));

  return {
    fromRaw: message.getFrom(),
    replyToRaw: message.getReplyTo() || '',
    subject: message.getSubject() || '',
    bodyPlain: message.getPlainBody() || '',
    bodyHtml: message.getBody() || '',
    attachments,
    authenticationResultsRaw,
  };
}
