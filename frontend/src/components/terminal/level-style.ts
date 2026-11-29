/**
 * Level and stream presentation, in one place.
 *
 * The terminal and its filter bar both render the same four levels, so the
 * colour class, the label, and the badge text live here instead of twice inside
 * two templates. Every value is a semantic utility generated from `tokens.css`;
 * no component holds a colour literal (docs/ARCHITECTURE.md §7.2).
 */

import type { LogLevel, LogStream } from "../../ipc/types";

/** Badge and message colour per level. */
export const LEVEL_TEXT: Record<LogLevel, string> = {
  debug: "text-text-muted",
  info: "text-text",
  warn: "text-warning",
  error: "text-destructive"
};

/** The level chip's dot in the filter bar. */
export const LEVEL_DOT: Record<LogLevel, string> = {
  debug: "bg-border",
  info: "bg-text-muted",
  warn: "bg-warning",
  error: "bg-destructive"
};

/** Uppercase badge text. */
export const LEVEL_LABEL: Record<LogLevel, string> = {
  debug: "DEBUG",
  info: "INFO",
  warn: "WARN",
  error: "ERROR"
};

/** Short stream tokens; a session line's badge is the stream it came from. */
export const STREAM_LABEL: Record<LogStream, string> = {
  stdout: "out",
  stderr: "err",
  system: "sys"
};

/**
 * The row's origin badge: the producer tag for an application line, the stream
 * for a session line. A session line has no producer beyond stdout/stderr, and
 * an application line's stream is always `system`, so one column carries both
 * without a second field.
 */
export function lineBadge(line: { stream: LogStream; source?: string }): string {
  return line.source ?? STREAM_LABEL[line.stream];
}
