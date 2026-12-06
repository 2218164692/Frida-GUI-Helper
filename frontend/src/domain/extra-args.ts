/**
 * Extra Frida CLI flags, as the header edits them and as the engine receives them.
 *
 * The wire shape is an array of already-tokenised arguments — the Rust side never
 * sees a command line, so it can never re-split a path containing a space — while
 * the field a user types into is one line. These two functions are that pair, and
 * they round-trip: `parseExtraArgs(formatExtraArgs(args))` is `args`.
 *
 * Pure module: no Vue, no IPC, no DOM. Quoting follows the shell convention a
 * user already knows: single or double quotes group, and inside double quotes a
 * backslash escapes the next character, so `"a \"b\" c"` is one token.
 */

/** True for the whitespace that separates tokens. */
function isSpace(character: string): boolean {
  return character === " " || character === "\t" || character === "\n" || character === "\r";
}

/**
 * Splits one command-line string into arguments.
 *
 * Blank tokens are dropped rather than emitted, so a trailing space or a run of
 * spaces never reaches the engine as an empty flag. An unterminated quote keeps
 * what it collected: a half-typed line is still a reasonable preview, and the
 * caller sees one token instead of losing the rest of the input.
 */
export function parseExtraArgs(raw: string): string[] {
  const tokens: string[] = [];
  let current = "";
  let started = false;
  let quote: '"' | "'" | null = null;

  for (let index = 0; index < raw.length; index += 1) {
    const character = raw[index] as string;

    if (quote !== null) {
      if (character === "\\" && quote === '"' && index + 1 < raw.length) {
        index += 1;
        current += raw[index] as string;
        continue;
      }

      if (character === quote) {
        quote = null;
        continue;
      }

      current += character;
      continue;
    }

    if (character === '"' || character === "'") {
      quote = character;
      started = true;
      continue;
    }

    if (isSpace(character)) {
      if (started) {
        tokens.push(current);
        current = "";
        started = false;
      }
      continue;
    }

    current += character;
    started = true;
  }

  if (started) {
    tokens.push(current);
  }

  return tokens.filter((token) => token !== "");
}

/**
 * Formats arguments as one command-line string.
 *
 * A token containing whitespace (or a quote, or nothing at all) is wrapped in
 * double quotes with `"` and `\` escaped, which is exactly what
 * {@link parseExtraArgs} reads back. Everything else is emitted verbatim so the
 * field stays as close to what the user typed as possible.
 */
export function formatExtraArgs(args: readonly string[]): string {
  return args
    .filter((argument) => argument !== "")
    .map((argument) => {
      if (!/[\s"'\\]/.test(argument)) {
        return argument;
      }

      return `"${argument.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
    })
    .join(" ");
}
