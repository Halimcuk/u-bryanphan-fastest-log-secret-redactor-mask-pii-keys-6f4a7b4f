// Log secret redactor: mask API keys, emails and card numbers, in that
// exact order, leaving every other byte untouched.
//
// The input is valid UTF-8 and every character the three patterns name is
// ASCII, so the file is read and written as latin1: one byte is one
// character, multi-byte sequences pass through unchanged, and no UTF-8
// decode/encode is paid for. Writing the same string back as latin1
// reproduces the original bytes exactly outside the replacements.
import { readdirSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';

// The brief's key and card patterns with their counted repetitions
// written out: (sk|pk|mfk)_[A-Za-z0-9_-]{12,} and
// \b(?:\d{4}[- ]?){3}\d{4}\b. Same language, same leftmost-greedy
// matches; the regex engine just spends no time counting repetitions
// (measured several times faster on the card pass over a 1.8 MB log).
const KEY = /sk_[A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-]*|pk_[A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-]*|mfk_[A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-]*/g;
const CARD = /\b\d\d\d\d[- ]?\d\d\d\d[- ]?\d\d\d\d[- ]?\d\d\d\d\b/g;

// Email pass, anchored on '@' instead of a regex tried at every word
// character. For each '@', the local part is the maximal run of
// [A-Za-z0-9._%+-] to its left (never reaching back into a match already
// taken), and the domain is the maximal run of [A-Za-z0-9.-] to its
// right. The brief's pattern, [A-Za-z0-9.-]+\.[A-Za-z]{2,}, is greedy:
// it takes the rightmost dot that still has a domain character before it
// and at least two letters after it, then every letter that follows.
// Scanning the domain run for that dot gives exactly the match the regex
// backtracks to (a@b.co1 -> [EMAIL]1, a@b.com.x@y.org -> [EMAIL][EMAIL],
// because the second local part then starts right after the first match).
// A failed '@' never blocks a later one: a@b@c.com masks b@c.com.
function maskEmails(s) {
  let at = s.indexOf('@');
  if (at < 0) return s;
  let out = '';
  let last = 0;
  let any = false;
  while (at >= 0) {
    let ls = at;
    while (ls > last) {
      const c = s.charCodeAt(ls - 1);
      if ((c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) ||
          c === 46 || c === 95 || c === 37 || c === 43 || c === 45) ls--;
      else break;
    }
    let end = -1;
    if (ls < at) {
      let de = at + 1;
      while (de < s.length) {
        const c = s.charCodeAt(de);
        if ((c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) ||
            c === 46 || c === 45) de++;
        else break;
      }
      for (let d = de - 3; d > at + 1; d--) {
        if (s.charCodeAt(d) === 46) {
          const a = s.charCodeAt(d + 1);
          const b = s.charCodeAt(d + 2);
          if (((a >= 65 && a <= 90) || (a >= 97 && a <= 122)) &&
              ((b >= 65 && b <= 90) || (b >= 97 && b <= 122))) {
            end = d + 3;
            while (end < s.length) {
              const c = s.charCodeAt(end);
              if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122)) end++;
              else break;
            }
            break;
          }
        }
      }
    }
    if (end > 0) {
      out += s.slice(last, ls) + '[EMAIL]';
      last = end;
      any = true;
      at = s.indexOf('@', end);
    } else {
      at = s.indexOf('@', at + 1);
    }
  }
  return any ? out + s.slice(last) : s;
}

const name = readdirSync('/input')[0];
const text = readFileSync('/input/' + name, 'latin1');

// A pass only runs when its trigger character is present at all: no '_'
// means no key, no '@' no email, no digit no card. The replacements
// [KEY] and [EMAIL] introduce none of those triggers, so checking the
// original text is enough (they can only add a word boundary, which
// matters to a card whose digits were already there).
let out = text;
if (out.includes('_')) out = out.replace(KEY, '[KEY]');
out = maskEmails(out);
if (/\d/.test(out)) out = out.replace(CARD, '[CARD]');

const target = '/output/' + name.replace(/\.in$/, '.out');
try {
  writeFileSync(target, out, 'latin1');
} catch {
  mkdirSync('/output', { recursive: true });
  writeFileSync(target, out, 'latin1');
}
