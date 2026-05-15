/**
 * Redact mailbox local parts for low-sensitivity display (e.g. cache + card From line).
 * Best-effort: replaces `local@domain` tokens with `l***@domain`.
 */

function redactLocal(local: string): string {
  if (local.length <= 1) {
    return '*';
  }
  return `${local[0]}***`;
}

/** Replace bare `user@host.tld` segments (ASCII-ish mailbox). */
export function redactEmailLocalPartsInLine(line: string): string {
  return line.replace(
    /\b([a-zA-Z0-9._+-]{1,64})@([a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)+)\b/g,
    (_all, local: string, dom: string) => `${redactLocal(local)}@${dom}`
  );
}
