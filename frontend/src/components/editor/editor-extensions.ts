/**
 * CodeMirror 6 assembly for the Frida script editor.
 *
 * Every colour resolves through a semantic token, so switching `data-theme`
 * repaints the editor without rebuilding extensions. The `dark` flag only feeds
 * CodeMirror's own `dark` facet (cursor, native widgets), which is why it is
 * reconfigured through a compartment rather than restyled.
 */

import type { Extension } from "@codemirror/state";
import { EditorState } from "@codemirror/state";
import {
  EditorView,
  drawSelection,
  dropCursor,
  highlightActiveLine,
  highlightActiveLineGutter,
  highlightSpecialChars,
  keymap,
  lineNumbers,
  rectangularSelection
} from "@codemirror/view";
import { defaultKeymap, history, historyKeymap, indentWithTab } from "@codemirror/commands";
import { javascript } from "@codemirror/lang-javascript";
import {
  HighlightStyle,
  bracketMatching,
  indentOnInput,
  indentUnit,
  syntaxHighlighting
} from "@codemirror/language";
import { tags } from "@lezer/highlight";

const syntaxColors = HighlightStyle.define([
  { tag: tags.comment, color: "var(--text-muted)", fontStyle: "italic" },
  {
    tag: [tags.keyword, tags.operatorKeyword, tags.controlKeyword, tags.moduleKeyword],
    color: "var(--accent)"
  },
  { tag: [tags.string, tags.special(tags.string), tags.regexp], color: "var(--success)" },
  { tag: [tags.number, tags.bool, tags.null, tags.atom], color: "var(--warning)" },
  {
    tag: [tags.function(tags.variableName), tags.definition(tags.variableName)],
    color: "var(--text)"
  },
  { tag: [tags.typeName, tags.className, tags.namespace], color: "var(--warning)" },
  { tag: [tags.propertyName, tags.attributeName], color: "var(--text)" },
  { tag: tags.operator, color: "var(--text-muted)" },
  { tag: [tags.tagName, tags.meta, tags.punctuation], color: "var(--text-muted)" },
  { tag: tags.invalid, color: "var(--destructive)" }
]);

/** Editor chrome: 1px hairlines, mono type, and token-only colours. */
const themeSpec = {
  "&": {
    height: "100%",
    color: "var(--text)",
    backgroundColor: "var(--code-background)",
    fontSize: "12.5px"
  },
  "&.cm-focused": { outline: "none" },
  ".cm-scroller": {
    fontFamily: "var(--font-mono)",
    lineHeight: "1.7",
    overflow: "auto"
  },
  ".cm-content": { caretColor: "var(--accent)", padding: "12px 0 48px" },
  ".cm-line": { padding: "0 18px 0 8px" },
  ".cm-gutters": {
    backgroundColor: "var(--code-gutter)",
    color: "var(--text-muted)",
    border: "none",
    borderRight: "1px solid var(--border)"
  },
  ".cm-lineNumbers .cm-gutterElement": { minWidth: "34px", padding: "0 8px 0 10px" },
  ".cm-activeLineGutter": { backgroundColor: "var(--code-active-line)", color: "var(--text)" },
  ".cm-activeLine": { backgroundColor: "var(--code-active-line)" },
  ".cm-cursor, .cm-dropCursor": { borderLeftColor: "var(--accent)" },
  "&.cm-focused .cm-selectionBackground, .cm-selectionBackground, .cm-content ::selection": {
    backgroundColor: "var(--selection)"
  },
  ".cm-matchingBracket, &.cm-focused .cm-matchingBracket": {
    backgroundColor: "var(--accent-surface)",
    color: "var(--accent)"
  },
  ".cm-panels": {
    backgroundColor: "var(--surface)",
    color: "var(--text)",
    borderColor: "var(--border)"
  },
  ".cm-tooltip": {
    backgroundColor: "var(--surface-raised)",
    border: "1px solid var(--border)",
    color: "var(--text)"
  },
  ".cm-placeholder": { color: "var(--text-muted)" }
};

/** Extensions that change with the resolved theme. */
export function createThemeExtensions(dark: boolean): Extension[] {
  return [EditorView.theme(themeSpec, { dark }), syntaxHighlighting(syntaxColors)];
}

/** Extensions that never change: language, history, keymaps, gutters. */
export function createBaseExtensions(): Extension[] {
  return [
    lineNumbers(),
    highlightActiveLineGutter(),
    highlightSpecialChars(),
    history(),
    drawSelection(),
    dropCursor(),
    indentOnInput(),
    bracketMatching(),
    rectangularSelection(),
    highlightActiveLine(),
    EditorState.tabSize.of(2),
    EditorState.allowMultipleSelections.of(true),
    indentUnit.of("  "),
    EditorView.lineWrapping,
    keymap.of([...defaultKeymap, ...historyKeymap, indentWithTab]),
    javascript(),
    EditorView.contentAttributes.of({
      "aria-label": "Frida script editor",
      autocapitalize: "off",
      autocomplete: "off",
      spellcheck: "false"
    })
  ];
}
