import {
  DANGEROUS_ATTACHMENT_EXTENSIONS,
  EMAIL_RULE_WEIGHTS,
  MACRO_OFFICE_EXTENSIONS,
} from '../config/emailScoringConfig';
import type { AttachmentMeta, ScoreReason } from '../types';

function extChainLower(name: string): string[] {
  const base = name.split(/[/\\]/).pop() ?? name;
  const parts = base.split('.').filter(Boolean);
  if (parts.length < 2) {
    return [];
  }
  return parts.slice(1).map((p) => p.toLowerCase());
}

export function scoreAttachments(attachments: ReadonlyArray<AttachmentMeta>): ScoreReason[] {
  const out: ScoreReason[] = [];

  for (const a of attachments) {
    const exts = extChainLower(a.name);
    if (exts.length === 0) {
      continue;
    }
    const last = exts[exts.length - 1];
    const isDangerousLast = DANGEROUS_ATTACHMENT_EXTENSIONS.has(last);

    if (isDangerousLast) {
      out.push({
        code: 'ATTACHMENT_DANGEROUS_EXT',
        message: `Attachment “${a.name}” ends with dangerous extension “.${last}”.`,
        weight: EMAIL_RULE_WEIGHTS.ATTACHMENT_DANGEROUS_EXT,
      });
    }
    // Double-extension bait (e.g. report.pdf.exe) is covered by ATTACHMENT_DANGEROUS_EXT alone — no second penalty.

    if (MACRO_OFFICE_EXTENSIONS.has(last)) {
      out.push({
        code: 'ATTACHMENT_MACRO_OFFICE',
        message: `Attachment “${a.name}” is a macro-enabled Office type (“.${last}”).`,
        weight: EMAIL_RULE_WEIGHTS.ATTACHMENT_MACRO_OFFICE,
      });
    }

    const mime = (a.mimeType || '').toLowerCase();
    const declaredPdf = last === 'pdf';
    const looksExecutableMime =
      mime.includes('application/x-msdownload') ||
      mime.includes('application/x-dosexec') ||
      mime.includes('application/x-msi');
    if (declaredPdf && looksExecutableMime) {
      out.push({
        code: 'ATTACHMENT_MIME_MISMATCH',
        message: `Attachment “${a.name}” claims “.pdf” but MIME looks executable (${mime}).`,
        weight: EMAIL_RULE_WEIGHTS.ATTACHMENT_MIME_MISMATCH,
      });
    }
  }

  return out;
}
