/**
 * The live-script console's input grammar: what a typed line asks for.
 *
 * One field carries two readings, and the RPC reading has two spellings, so the
 * parsing is exactly the part that deserves to be pure and tested rather than
 * living inside a `keydown` handler. `domain/` imports no Vue and no IPC: the
 * caller supplies the mode and receives a decision, and only the caller knows how
 * to render an error or run an answer.
 *
 * | Input                     | Mode | Meaning                          |
 * | ------------------------- | ---- | -------------------------------- |
 * | `rpc.ping()`              | any  | call `ping` with no arguments    |
 * | `rpc.ping(1, "a")`        | any  | call `ping` with two arguments   |
 * | `ping [1, "a"]`           | rpc  | the short form of the same call  |
 * | `ping`                    | rpc  | call `ping` with no arguments    |
 * | `Java.available`          | eval | evaluate the expression          |
 */

/** Which reading the console's toggle selects. */
export type ReplMode = "eval" | "rpc";

/** What one typed line asks the session to do. */
export type ReplCommand =
  | { kind: "call"; method: string; args: unknown[] }
  | { kind: "eval"; code: string }
  | { kind: "invalid" };

/** The console's last answer, as the result strip renders it. */
export interface ReplOutcome {
  kind: "value" | "error";
  text: string;
}

/** `rpc.<name>(...)`: the call form both modes understand. */
const CALL_PATTERN = /^rpc\.([A-Za-z_$][\w$]*)\s*\(([\s\S]*)\)$/;

/** `name [jsonArg, ...]`: the short form RPC mode adds. */
const SHORT_PATTERN = /^([A-Za-z_$][\w$]*)\s*(?:\[([\s\S]*)\])?$/;

/**
 * Reads a comma-separated argument list, or `null` when it is not JSON.
 *
 * The text is wrapped in brackets and handed to `JSON.parse`, so a string, a
 * number, an object, and a nested array all read the same way the script would,
 * and a typo is reported instead of being sent as a literal.
 */
function parseArgs(text: string): unknown[] | null {
  const trimmed = text.trim();
  if (trimmed === "") {
    return [];
  }

  try {
    const parsed: unknown = JSON.parse(`[${trimmed}]`);
    return Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

/** Decides what one line asks for, in the mode the toggle names. */
export function parseReplCommand(text: string, mode: ReplMode): ReplCommand {
  const trimmed = text.trim();
  if (trimmed === "") {
    return { kind: "invalid" };
  }

  const call = CALL_PATTERN.exec(trimmed);
  if (call !== null) {
    const args = parseArgs(call[2] ?? "");
    return args === null ? { kind: "invalid" } : { kind: "call", method: call[1] ?? "", args };
  }

  if (mode === "rpc") {
    const short = SHORT_PATTERN.exec(trimmed);
    if (short === null) {
      return { kind: "invalid" };
    }

    const args = parseArgs(short[2] ?? "");
    return args === null ? { kind: "invalid" } : { kind: "call", method: short[1] ?? "", args };
  }

  return { kind: "eval", code: trimmed };
}

/** One answer as the result strip prints it: strings verbatim, the rest as JSON. */
export function formatReplValue(value: unknown): string {
  if (typeof value === "string") {
    return value;
  }

  try {
    return JSON.stringify(value, null, 2) ?? String(value);
  } catch {
    return String(value);
  }
}

/** A recalled line and the cursor position that produced it. */
export interface ReplRecall {
  input: string;
  cursor: number | null;
}

/**
 * The ↑/↓ step through history.
 *
 * `cursor` is `null` while the user is typing a new line; ↑ from there enters at
 * the newest entry, and ↓ from the newest entry returns to an empty line. The
 * function answers `null` when the key changes nothing, so the caller decides
 * whether to prevent the browser's own cursor movement.
 */
export function recallReplHistory(
  history: readonly string[],
  cursor: number | null,
  delta: -1 | 1
): ReplRecall | null {
  if (history.length === 0) {
    return null;
  }

  if (delta === -1) {
    const next = cursor === null ? history.length - 1 : Math.max(0, cursor - 1);
    return { input: history[next] ?? "", cursor: next };
  }

  if (cursor === null) {
    return null;
  }

  if (cursor >= history.length - 1) {
    return { input: "", cursor: null };
  }

  const next = cursor + 1;
  return { input: history[next] ?? "", cursor: next };
}
