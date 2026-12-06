/**
 * CodeMirror 6 assembly for the Frida script editor.
 *
 * Every colour resolves through a semantic token, so switching `data-theme`
 * repaints the editor without rebuilding extensions. The `dark` flag only feeds
 * CodeMirror's own `dark` facet (cursor, native widgets), which is why it is
 * reconfigured through a compartment rather than restyled.
 *
 * Three pieces live here rather than in the component:
 * - the search/replace panel (Ctrl+F, Ctrl+H) and its token styling;
 * - the Frida completion source, which is a thin adapter over the pure catalog
 *   in `domain/frida-completions.ts`;
 * - the handle `CodeMirrorEditor.vue` exposes, so the toolbar can open search and
 *   run the formatter without a second `EditorView` host.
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
import { javascript, javascriptLanguage } from "@codemirror/lang-javascript";
import {
  HighlightStyle,
  bracketMatching,
  indentOnInput,
  indentUnit,
  syntaxHighlighting,
  syntaxTree
} from "@codemirror/language";
import {
  autocompletion,
  completionKeymap,
  snippet,
  type Completion,
  type CompletionContext,
  type CompletionResult
} from "@codemirror/autocomplete";
import { highlightSelectionMatches, openSearchPanel, search, searchKeymap } from "@codemirror/search";
import { tags } from "@lezer/highlight";
import type { ResolvedLocale } from "../../domain/i18n";
import { formatScript, offeredCompletions, type FridaCompletion } from "../../domain/frida-completions";

/** What the toolbar may ask of the single editor instance. */
export interface EditorHandle {
  /** Opens the search panel with the word at the cursor, or the last query. */
  openFind(): void;
  /** Re-indents the whole document as one undoable transaction. */
  formatDocument(): void;
  /** Puts the caret back in the document, after a toolbar action. */
  focus(): void;
  /** Toggles the bookmark on the caret's line. */
  toggleBookmark(): void;
  /** Moves the caret to the next bookmark, wrapping at the end. */
  nextBookmark(): void;
  /** Moves the caret to the previous bookmark, wrapping at the start. */
  prevBookmark(): void;
  /** Reveals a 1-based line, centres it, and flashes it once. */
  jumpToLine(line: number): void;
  /** Scrolls the document to a 0..1 position, for the minimap. */
  scrollToRatio(ratio: number): void;
}

/**
 * The strings CodeMirror's search panel prints, in Simplified Chinese.
 *
 * Keys are the exact English phrases `@codemirror/search` looks up through
 * `EditorState.phrases`; a key that does not match would silently fall back to
 * English, so both spellings of the panel's close label are listed.
 */
const PHRASES_ZH: Record<string, string> = {
  Find: "查找",
  Replace: "替换",
  next: "下一个",
  previous: "上一个",
  all: "全部",
  "match case": "区分大小写",
  "by word": "全词匹配",
  regexp: "正则表达式",
  replace: "替换",
  "replace all": "全部替换",
  "Go to line": "跳转到行",
  go: "跳转",
  Close: "关闭",
  close: "关闭"
};

/**
 * Localizes the panels CodeMirror owns (search, replace, go to line).
 *
 * Reconfigured through a compartment whenever the shell's locale changes, so a
 * language switch repaints an open panel without rebuilding the view.
 */
export function createLocaleExtensions(locale: ResolvedLocale): Extension {
  return EditorState.phrases.of(locale === "zh-CN" ? PHRASES_ZH : {});
}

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
  ".cm-placeholder": { color: "var(--text-muted)" },

  /* Search and replace panel (Ctrl+F / Ctrl+H). */
  ".cm-panels": {
    backgroundColor: "var(--surface)",
    color: "var(--text)",
    borderColor: "var(--border)"
  },
  ".cm-panels-top": { borderBottom: "1px solid var(--border)" },
  ".cm-panels-bottom": { borderTop: "1px solid var(--border)" },
  ".cm-panel.cm-search": {
    position: "relative",
    padding: "6px 24px 6px 10px",
    display: "flex",
    flexWrap: "wrap",
    alignItems: "center",
    gap: "6px",
    fontFamily: "var(--font-mono)",
    fontSize: "11.5px"
  },
  ".cm-panel.cm-search label": {
    display: "inline-flex",
    alignItems: "center",
    gap: "4px",
    color: "var(--text-muted)",
    fontSize: "10.5px"
  },
  ".cm-panel.cm-search .cm-textfield": {
    backgroundColor: "var(--surface-raised)",
    color: "var(--text)",
    border: "1px solid var(--border)",
    borderRadius: "4px",
    padding: "2px 6px",
    fontFamily: "var(--font-mono)",
    fontSize: "11.5px",
    outline: "none",
    minWidth: "9em"
  },
  ".cm-panel.cm-search .cm-textfield:focus": { borderColor: "var(--accent)" },
  ".cm-panel.cm-search .cm-button": {
    backgroundImage: "none",
    backgroundColor: "var(--surface-raised)",
    color: "var(--text)",
    border: "1px solid var(--border)",
    borderRadius: "4px",
    padding: "2px 8px",
    fontFamily: "var(--font-sans)",
    fontSize: "11px",
    cursor: "pointer"
  },
  ".cm-panel.cm-search .cm-button:hover": { backgroundColor: "var(--surface-hover)" },
  ".cm-panel.cm-search .cm-button:active": { backgroundColor: "var(--surface-active)" },
  ".cm-panel.cm-search button[name=close]": {
    position: "absolute",
    top: "4px",
    right: "6px",
    backgroundColor: "transparent",
    color: "var(--text-muted)",
    border: "none",
    cursor: "pointer",
    fontSize: "14px",
    lineHeight: "1",
    padding: "2px 4px"
  },
  ".cm-panel.cm-search button[name=close]:hover": { color: "var(--text)" },
  ".cm-searchMatch": {
    backgroundColor: "var(--accent-surface)",
    outline: "1px solid var(--border)"
  },
  ".cm-searchMatch.cm-searchMatch-selected": { backgroundColor: "var(--selection)" },
  ".cm-selectionMatch": { backgroundColor: "var(--code-active-line)" },

  /* Completion tooltip. */
  ".cm-tooltip": {
    backgroundColor: "var(--surface-raised)",
    border: "1px solid var(--border)",
    color: "var(--text)"
  },
  ".cm-tooltip.cm-tooltip-autocomplete": { borderRadius: "4px" },
  ".cm-tooltip-autocomplete > ul": {
    fontFamily: "var(--font-mono)",
    fontSize: "11.5px",
    maxHeight: "15em"
  },
  ".cm-tooltip-autocomplete > ul > li": { padding: "2px 8px", color: "var(--text)" },
  ".cm-tooltip-autocomplete > ul > li[aria-selected]": {
    backgroundColor: "var(--accent-surface)",
    color: "var(--text)"
  },
  ".cm-completionLabel": { color: "var(--text)" },
  ".cm-completionDetail": {
    marginLeft: "8px",
    color: "var(--text-muted)",
    fontStyle: "normal",
    fontSize: "10.5px"
  },
  ".cm-completionIcon": { color: "var(--text-muted)", opacity: "1" }
};

/** CodeMirror's own icon/word for a catalog entry, without inventing categories. */
function completionType(option: FridaCompletion): string {
  return option.kind === "snippet" ? "text" : option.kind;
}

function toCompletion(option: FridaCompletion): Completion {
  const completion: Completion = {
    label: option.label,
    type: completionType(option),
    detail: option.kind === "snippet" ? "snippet" : option.detail,
    info: option.documentation ?? option.detail
  };

  if (option.insert !== undefined) {
    completion.apply = snippet(option.insert);
  }

  return completion;
}

/** How much text before the cursor the catalog needs to see. */
const COMPLETION_WINDOW = 256;

/** Syntax node names that mean "the caret is in prose, not in code". */
const PROSE_NODES = new Set([
  "LineComment",
  "BlockComment",
  "Comment",
  "String",
  "TemplateString",
  "RegExp"
]);

/** The slice of a Lezer node this file needs; the concrete type is a transitive dep. */
interface SyntaxNodeLike {
  name: string;
  parent: SyntaxNodeLike | null;
}

/** True when `pos` sits inside a comment or a string literal. */
function inProse(context: CompletionContext): boolean {
  const inner: SyntaxNodeLike = syntaxTree(context.state).resolveInner(context.pos, -1);

  for (let node: SyntaxNodeLike | null = inner; node !== null; node = node.parent) {
    // `${…}` is a hole in a template string, and code again: its ancestors are
    // the template, but completion there is a normal expression completion.
    if (node.name === "Interpolation") {
      return false;
    }

    if (PROSE_NODES.has(node.name)) {
      return true;
    }
  }

  return false;
}

/**
 * Frida 16/17 completions, sized to the word under the cursor.
 *
 * The source decides *whether* to open, not only what to offer: `activateOnTyping`
 * asks on every keystroke, so an implicit empty prefix or a caret inside a comment
 * must answer `null` or the popup would cover the editor and swallow Enter. Only
 * the tail of the document is read, because a completion depends on at most three
 * owner segments plus the word being typed.
 */
export function fridaCompletionSource(context: CompletionContext): CompletionResult | null {
  const start = Math.max(0, context.pos - COMPLETION_WINDOW);
  const window = context.state.sliceDoc(start, context.pos);
  const result = offeredCompletions(window, window.length, {
    explicit: context.explicit,
    inCommentOrString: inProse(context)
  });

  if (result === null) {
    return null;
  }

  return {
    from: start + result.from,
    options: result.options.map(toCompletion),
    validFor: /^[\w$]*$/
  };
}

/**
 * Ctrl+H: the search panel with the replace field focused.
 *
 * `@codemirror/search` binds only Mod-f, so the replace shortcut is ours; the
 * panel already contains a replace input, which is why this focuses rather than
 * builds one.
 */
export function openReplacePanel(view: EditorView): boolean {
  openSearchPanel(view);

  const replace = view.dom.querySelector<HTMLInputElement>('input[name="replace"]');
  if (replace !== null) {
    replace.focus();
    replace.select();
  }

  return true;
}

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
    highlightSelectionMatches(),
    search({ top: true }),
    autocompletion({ activateOnTyping: true }),
    EditorState.tabSize.of(2),
    EditorState.allowMultipleSelections.of(true),
    indentUnit.of("  "),
    EditorView.lineWrapping,
    keymap.of([
      { key: "Mod-h", run: openReplacePanel, preventDefault: true },
      ...defaultKeymap,
      ...searchKeymap,
      ...completionKeymap,
      ...historyKeymap,
      indentWithTab
    ]),
    javascript(),
    // A language-data source, so in-scope identifier completion keeps working.
    javascriptLanguage.data.of({ autocomplete: fridaCompletionSource }),
    EditorView.contentAttributes.of({
      "aria-label": "Frida script editor",
      autocapitalize: "off",
      autocomplete: "off",
      spellcheck: "false"
    })
  ];
}

/**
 * The document after formatting, or `null` when nothing would change.
 *
 * Exported so the component can skip an empty transaction — and so a future
 * "format on save" hook reuses exactly the same rule.
 */
export function formattedDocument(source: string): string | null {
  const formatted = formatScript(source);
  return formatted === source ? null : formatted;
}
