/**
 * Build `GmailMessageSnapshot` from one `users.messages.get` (format FULL) payload.
 * Avoids sequential `GmailMessage` getters — in Apps Script each getter is effectively its own round-trip.
 * Envelope From / Reply-To / Subject come from the root part only (matches typical `GmailMessage` behavior).
 */

import type { AttachmentMeta, GmailMessageSnapshot } from './core/types';
import type { GmailPayloadPart } from './core/extraction/collectGmailPayloadHeaders';

/** First matching header on the given block (Gmail JSON may use `Name` / `Value` casing). */
function getHeader(headers: GmailPayloadPart['headers'], name: string): string {
  if (!headers?.length) {
    return '';
  }
  const want = name.toLowerCase();
  for (const h of headers) {
    const n = String(h.name ?? (h as { Name?: string }).Name ?? '')
      .trim()
      .toLowerCase();
    if (n === want) {
      return String(h.value ?? (h as { Value?: string }).Value ?? '').trim();
    }
  }
  return '';
}

/** Gmail `body.data` is base64url; Apps Script uses `Utilities`; Vitest uses `Buffer`. */
function decodeBodyData(data: string): string {
  try {
    const g = globalThis as unknown as { Utilities?: GoogleAppsScript.Utilities.Utilities };
    if (g.Utilities?.base64DecodeWebSafe) {
      return g.Utilities.newBlob(g.Utilities.base64DecodeWebSafe(data)).getDataAsString();
    }
  } catch {
    /* fall through */
  }
  try {
    const nodeBuf = (
      globalThis as unknown as {
        Buffer?: { from(s: string, enc: string): { toString(enc: string): string } };
      }
    ).Buffer;
    if (nodeBuf) {
      const b64 = data.replace(/-/g, '+').replace(/_/g, '/');
      return nodeBuf.from(b64, 'base64').toString('utf8');
    }
  } catch {
    return '';
  }
  return '';
}

/** Collect every inline text part in the tree; caller picks longest (richest body vs tiny alternatives). */
function walkBodyCandidates(part: GmailPayloadPart, plain: string[], html: string[]): void {
  const mt = (part.mimeType ?? '').toLowerCase();
  const data = part.body?.data;
  if (data && mt === 'text/plain') {
    plain.push(decodeBodyData(data));
  } else if (data && mt === 'text/html') {
    html.push(decodeBodyData(data));
  }
  if (part.parts?.length) {
    for (const c of part.parts) {
      walkBodyCandidates(c, plain, html);
    }
  }
}

/** Prefer longest decoded body among all MIME leaves (multipart newsletters, forwards). */
function longest(cands: string[]): string {
  return cands.reduce((best, cur) => (cur.length > best.length ? cur : best), '');
}

/** Large parts use `attachmentId`; small inline files may only set `filename`. */
function isAttachmentPart(p: GmailPayloadPart): boolean {
  if (p.body?.attachmentId) {
    return true;
  }
  return Boolean((p.filename ?? '').trim());
}

/** Depth-first: every attachment-looking part (nested multiparts, message/rfc822 children). */
function walkAttachments(part: GmailPayloadPart, out: AttachmentMeta[]): void {
  if (isAttachmentPart(part)) {
    const name =
      (part.filename ?? '').trim() ||
      `(attachment ${(part.body?.attachmentId ?? 'part').toString().slice(0, 12)}…)`;
    out.push({
      name,
      mimeType: (part.mimeType ?? 'application/octet-stream').trim() || 'application/octet-stream',
      size: typeof part.body?.size === 'number' ? part.body.size : 0,
    });
  }
  if (part.parts?.length) {
    for (const c of part.parts) {
      walkAttachments(c, out);
    }
  }
}

/** Map Gmail API payload to the same plain shape as `gmailMessageToSnapshot` for `buildEmailInput`. */
export function gmailApiPayloadToSnapshot(
  root: GmailPayloadPart,
  authenticationResultsRaw: string | null
): GmailMessageSnapshot {
  const fromRaw = getHeader(root.headers, 'From');
  const replyToRaw = getHeader(root.headers, 'Reply-To');
  const subject = getHeader(root.headers, 'Subject');

  const plainC: string[] = [];
  const htmlC: string[] = [];
  walkBodyCandidates(root, plainC, htmlC);

  const attachments: AttachmentMeta[] = [];
  walkAttachments(root, attachments);

  return {
    fromRaw,
    replyToRaw,
    subject,
    bodyPlain: longest(plainC),
    bodyHtml: longest(htmlC),
    attachments,
    authenticationResultsRaw,
  };
}
