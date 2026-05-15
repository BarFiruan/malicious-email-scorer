import type { EmailInput, GmailMessageSnapshot } from '../types';
import { extractAnchorsFromHtml } from './extractAnchorsFromHtml';
import { parseFirstMailbox, parseMailbox } from './parseMailbox';

export function buildEmailInput(snapshot: GmailMessageSnapshot): EmailInput {
  const from = parseMailbox(snapshot.fromRaw);
  const replyTo = parseFirstMailbox(snapshot.replyToRaw);

  const anchors = extractAnchorsFromHtml(snapshot.bodyHtml);
  const attachments = [...snapshot.attachments];

  return {
    subject: snapshot.subject,
    fromRaw: snapshot.fromRaw,
    replyToRaw: snapshot.replyToRaw,
    from,
    replyTo,
    bodyText: snapshot.bodyPlain,
    bodyHtml: snapshot.bodyHtml,
    anchors,
    attachments,
    authenticationResultsRaw: snapshot.authenticationResultsRaw,
  };
}
