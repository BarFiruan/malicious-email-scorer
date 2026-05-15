import { describe, expect, it } from 'vitest';
import { gmailApiPayloadToSnapshot } from '../src/snapshotFromGmailApiPayload';

const helloB64 = Buffer.from('Hello plain', 'utf8').toString('base64').replace(/\+/g, '-').replace(/\//g, '_');

describe('gmailApiPayloadToSnapshot', () => {
  it('reads envelope headers and longest text/plain body', () => {
    const snap = gmailApiPayloadToSnapshot(
      {
        mimeType: 'multipart/mixed',
        headers: [
          { name: 'From', value: '"Shop" <shop@example.com>' },
          { name: 'Reply-To', value: 'support@example.com' },
          { name: 'Subject', value: 'Your order' },
        ],
        parts: [
          {
            mimeType: 'multipart/alternative',
            parts: [
              { mimeType: 'text/plain', body: { data: helloB64, size: 11 } },
              {
                mimeType: 'text/plain',
                body: {
                  data: Buffer.from('Short', 'utf8').toString('base64').replace(/\+/g, '-').replace(/\//g, '_'),
                  size: 5,
                },
              },
            ],
          },
        ],
      },
      'spf=pass'
    );

    expect(snap.fromRaw).toBe('"Shop" <shop@example.com>');
    expect(snap.replyToRaw).toBe('support@example.com');
    expect(snap.subject).toBe('Your order');
    expect(snap.bodyPlain).toBe('Hello plain');
    expect(snap.authenticationResultsRaw).toBe('spf=pass');
  });

  it('collects attachment metadata from nested parts', () => {
    const snap = gmailApiPayloadToSnapshot(
      {
        mimeType: 'multipart/mixed',
        headers: [{ name: 'From', value: 'a@b.co' }],
        parts: [
          {
            mimeType: 'text/plain',
            body: { data: helloB64, size: 11 },
          },
          {
            mimeType: 'application/pdf',
            filename: 'receipt.pdf',
            body: { attachmentId: 'ANG123', size: 999 },
          },
        ],
      },
      null
    );

    expect(snap.attachments).toEqual([{ name: 'receipt.pdf', mimeType: 'application/pdf', size: 999 }]);
  });
});
