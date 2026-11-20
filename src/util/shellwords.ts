/**
 * Split a command string the way a POSIX shell would for simple cases:
 * whitespace separates words, single and double quotes group, and a backslash
 * escapes a following quote, backslash or space. No expansion happens.
 * Other backslashes are kept, so Windows paths (C:\srv\server.js) survive.
 * Used when the target is given as one string (e.g. from a GitHub Action input).
 */
export function splitCommand(input: string): string[] {
  const out: string[] = [];
  let cur = '';
  let inWord = false;
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i]!;
    const next = input[i + 1];
    if (quote) {
      if (ch === quote) quote = null;
      else if (ch === '\\' && quote === '"' && (next === '"' || next === '\\')) cur += input[++i];
      else cur += ch;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      inWord = true;
    } else if (/\s/.test(ch)) {
      if (inWord) out.push(cur);
      cur = '';
      inWord = false;
    } else if (ch === '\\' && next !== undefined && /[\s"'\\]/.test(next)) {
      cur += input[++i];
      inWord = true;
    } else {
      cur += ch;
      inWord = true;
    }
  }
  if (quote) throw new Error(`unterminated ${quote} quote in command`);
  if (inWord) out.push(cur);
  return out;
}
