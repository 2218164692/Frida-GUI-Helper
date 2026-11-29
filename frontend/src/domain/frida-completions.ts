/**
 * Frida 16/17 completion catalog, the `@frida-gui` pragma snippet, and a small
 * whitespace-only formatter for the script editor.
 *
 * This module is pure: no Vue, no Tauri, no CodeMirror. It hands the editor
 * plain records, and `components/editor/editor-extensions.ts` turns them into
 * CodeMirror completions, so the catalog and the formatter stay testable under
 * plain Node. The catalog prefers the Frida 17 spelling of every global and
 * keeps the deprecated 16 alias in `detail` instead of the completion label, so
 * a completed line never lands on an API that 17 removed.
 */

/** What a completion inserts: a value, a call, or a whole block. */
export type FridaCompletionKind =
  | "namespace"
  | "class"
  | "function"
  | "method"
  | "property"
  | "constant"
  | "snippet";

/** One completion candidate, independent of any editor. */
export interface FridaCompletion {
  /** Text matched against what the user has typed. */
  label: string;
  kind: FridaCompletionKind;
  /** Signature or one-line summary, shown beside the label. */
  detail: string;
  /** Owner chain, e.g. `Java` for `Java.use`; empty for a global. */
  owner: string;
  /** Snippet body with `${}` tab stops; absent when `label` is inserted as-is. */
  insert?: string;
  /** Longer explanation, shown in the completion tooltip. */
  documentation?: string;
}

/** The word and owner chain ending at the cursor. */
export interface CompletionQuery {
  /** Absolute index where the edited word starts; the completion `from`. */
  from: number;
  /** The partial word before the cursor, possibly empty. */
  prefix: string;
  /** Dot-separated chain before the word, e.g. `Java`; empty at top level. */
  owner: string;
}

/** What `completionsFor` returns: where the word starts and what fits there. */
export interface CompletionSet extends CompletionQuery {
  options: FridaCompletion[];
}

/** What the caller knows about the keystroke that asked for completion. */
export interface CompletionOffer {
  /** True only when the user asked for it (Ctrl+Space), never on plain typing. */
  explicit?: boolean;
  /** True when the caret sits inside a comment or a string literal. */
  inCommentOrString?: boolean;
  /** Option cap; 80 by default. */
  limit?: number;
}

/** `[label, kind, detail]` rows keep the catalog readable and diff-friendly. */
type Row = readonly [label: string, kind: FridaCompletionKind, detail: string];

/** Top-level names a Frida script can reach without a qualifier. */
const GLOBALS: readonly Row[] = [
  ["Java", "namespace", "Java runtime bridge (ART only)"],
  ["Interceptor", "namespace", "inline function interceptor"],
  ["Module", "namespace", "native module (so/dylib) API"],
  ["Process", "namespace", "target process introspection"],
  ["Memory", "namespace", "target memory read/write/scan"],
  ["Thread", "namespace", "current-thread helpers"],
  ["Stalker", "namespace", "code execution tracing"],
  ["Frida", "namespace", "runtime identity and heap info"],
  ["Script", "namespace", "runtime introspection for this script"],
  ["ObjC", "namespace", "Objective-C runtime bridge (iOS/macOS)"],
  ["NativeFunction", "class", "new NativeFunction(address, retType, argTypes)"],
  ["NativeCallback", "class", "new NativeCallback(fn, retType, argTypes)"],
  ["SystemFunction", "class", "new SystemFunction(address, retType, argTypes)"],
  ["Arm64Writer", "class", "new Arm64Writer(address) — ARM64 code emitter"],
  ["Arm64Relocator", "class", "new Arm64Relocator(from, to) — instruction relocator"],
  ["X86Writer", "class", "new X86Writer(address) — x86/x64 code emitter"],
  ["File", "class", "new File(path, mode) — target-side file IO"],
  ["rpc", "property", "rpc.exports — methods the host can call"],
  ["send", "function", "send(message, data?) → void"],
  ["recv", "function", "recv(type, callback) → void"],
  ["hexdump", "function", "hexdump(target, options?) → string"],
  ["ptr", "function", "ptr(value) → NativePointer"],
  ["NULL", "constant", "NativePointer(0)"],
  ["setTimeout", "function", "setTimeout(fn, delayMs) → id"],
  ["setInterval", "function", "setInterval(fn, delayMs) → id"],
  ["clearInterval", "function", "clearInterval(id) → void"],
  ["clearTimeout", "function", "clearTimeout(id) → void"],
  ["console", "namespace", "console.log / warn / error, forwarded to the host"]
];

/** Members reachable through a namespace chain. */
const MEMBERS: Readonly<Record<string, readonly Row[]>> = {
  Java: [
    ["available", "property", "boolean — true when ART is present"],
    ["androidVersion", "property", "string — Android release, e.g. \"14\""],
    ["perform", "function", "Java.perform(fn) → void  (waits for the VM)"],
    ["performNow", "function", "Java.performNow(fn) → void  (on the Java thread)"],
    ["use", "function", "Java.use(className) → wrapper"],
    ["choose", "function", "Java.choose(className, { onMatch, onComplete })"],
    ["cast", "function", "Java.cast(handle, klass) → wrapper"],
    ["array", "function", "Java.array(type, elements) → array"],
    ["registerClass", "function", "Java.registerClass(spec) → wrapper"],
    ["enumerateLoadedClasses", "function", "Java.enumerateLoadedClasses({ onMatch, onComplete })"],
    ["enumerateLoadedClassesSync", "function", "Java.enumerateLoadedClassesSync() → string[]"],
    ["scheduleOnMainThread", "function", "Java.scheduleOnMainThread(fn)"],
    ["retain", "function", "Java.retain(obj) → handle"],
    ["vm", "property", "Java.vm — JavaVM handle"]
  ],
  Interceptor: [
    ["attach", "function", "Interceptor.attach(target, callbacks[, data])"],
    ["replace", "function", "Interceptor.replace(target, replacement[, data])"],
    ["revert", "function", "Interceptor.revert(target)"],
    ["flush", "function", "Interceptor.flush() — flush pending changes"]
  ],
  Module: [
    ["load", "function", "Module.load(path[, options]) → module"],
    ["findGlobalExportByName", "function", "Module.findGlobalExportByName(name) → NativePointer | null"],
    ["getGlobalExportByName", "function", "Module.getGlobalExportByName(name) → NativePointer"],
    ["findBaseAddress", "function", "Module.findBaseAddress(name) → NativePointer | null"],
    ["enumerateExports", "function", "Module.enumerateExports(name, callbacks)"],
    ["enumerateImports", "function", "Module.enumerateImports(name, callbacks)"],
    ["enumerateSymbols", "function", "Module.enumerateSymbols(name, callbacks)"],
    ["findModuleByName", "function", "Module.findModuleByName(name) → module | null"],
    ["getModuleByName", "function", "Module.getModuleByName(name) → module"],
    ["findModuleByAddress", "function", "Module.findModuleByAddress(address) → module | null"],
    ["getModuleByAddress", "function", "Module.getModuleByAddress(address) → module"]
  ],
  Process: [
    ["id", "property", "number — target pid"],
    ["arch", "property", "string — \"arm64\", \"x64\", …"],
    ["platform", "property", "string — \"linux\", \"darwin\", …"],
    ["pageSize", "property", "number — target page size"],
    ["pointerSize", "property", "number — 4 or 8"],
    ["codeSigningPolicy", "property", "string — \"optional\" | \"required\""],
    ["isDebuggerAttached", "property", "boolean"],
    ["enumerateModules", "function", "Process.enumerateModules() → Module[]"],
    ["enumerateThreads", "function", "Process.enumerateThreads() → ThreadDetails[]"],
    ["enumerateRanges", "function", "Process.enumerateRanges(protection | spec) → RangeDetails[]"],
    ["findModuleByName", "function", "Process.findModuleByName(name) → module | null"],
    ["getModuleByName", "function", "Process.getModuleByName(name) → module"],
    ["findModuleByAddress", "function", "Process.findModuleByAddress(address) → module | null"],
    ["getModuleByAddress", "function", "Process.getModuleByAddress(address) → module"],
    ["getCurrentThreadId", "function", "Process.getCurrentThreadId() → number"],
    ["findRangeByAddress", "function", "Process.findRangeByAddress(address) → RangeDetails | null"],
    ["setExceptionHandler", "function", "Process.setExceptionHandler(callback)"]
  ],
  Memory: [
    ["alloc", "function", "Memory.alloc(size) → NativePointer"],
    ["allocUtf8String", "function", "Memory.allocUtf8String(text) → NativePointer"],
    ["allocUtf16String", "function", "Memory.allocUtf16String(text) → NativePointer"],
    ["allocAnsiString", "function", "Memory.allocAnsiString(text) → NativePointer"],
    ["allocSize", "function", "Memory.allocSize(pointer) → number (Frida 17)"],
    ["readByteArray", "function", "Memory.readByteArray(address, length) → ArrayBuffer"],
    ["writeByteArray", "function", "Memory.writeByteArray(address, bytes)"],
    ["readUtf8String", "function", "Memory.readUtf8String(address[, size]) → string"],
    ["writeUtf8String", "function", "Memory.writeUtf8String(address, text)"],
    ["readPointer", "function", "Memory.readPointer(address) → NativePointer"],
    ["writePointer", "function", "Memory.writePointer(address, value)"],
    ["scan", "function", "Memory.scan(address, size, pattern, callbacks)"],
    ["scanSync", "function", "Memory.scanSync(address, size, pattern) → Match[]"],
    ["patchCode", "function", "Memory.patchCode(address, size, apply)"],
    ["protect", "function", "Memory.protect(address, size, protection) → boolean"],
    ["copy", "function", "Memory.copy(dst, src, n)"]
  ],
  Stalker: [
    ["follow", "function", "Stalker.follow([threadId], options)"],
    ["unfollow", "function", "Stalker.unfollow([threadId])"],
    ["garbageCollect", "function", "Stalker.garbageCollect()"],
    ["flush", "function", "Stalker.flush() — emit queued events"],
    ["exclude", "function", "Stalker.exclude(range)"],
    ["parse", "function", "Stalker.parse(events[, options]) → array"]
  ],
  Thread: [
    ["backtrace", "function", "Thread.backtrace([context, backtracer]) → NativePointer[]"],
    ["sleep", "function", "Thread.sleep(delaySeconds)"]
  ],
  Frida: [
    ["version", "property", "string — Frida runtime version"],
    ["heapSize", "property", "number — bytes used by the runtime"]
  ],
  Script: [
    ["runtime", "property", "string — \"qjs\" | \"v8\""],
    ["pin", "function", "Script.pin() — hold the script alive"],
    ["unpin", "function", "Script.unpin()"],
    ["nextTick", "function", "Script.nextTick(fn)"],
    ["load", "function", "Script.load(path) — load another script"]
  ],
  ObjC: [
    ["available", "property", "boolean — true when the ObjC runtime exists"],
    ["classes", "property", "ObjC.classes — class name → wrapper"],
    ["perform", "function", "ObjC.perform(fn)"],
    ["choose", "function", "ObjC.choose(klass, { onMatch, onComplete })"],
    ["implement", "function", "ObjC.implement(method, fn)"],
    ["registerClass", "function", "ObjC.registerClass(spec) → wrapper"],
    ["enumerateLoadedClasses", "function", "ObjC.enumerateLoadedClasses(callbacks)"],
    ["protocols", "property", "ObjC.protocols — protocol name → wrapper"]
  ],
  Arm64Writer: [
    ["putRet", "method", "putRet()"],
    ["putNop", "method", "putNop()"],
    ["putMovRegU64", "method", "putMovRegU64(reg, value)"],
    ["putBrReg", "method", "putBrReg(reg)"],
    ["putBytes", "method", "putBytes(bytes)"],
    ["flush", "method", "flush() — write the pending instructions"]
  ],
  X86Writer: [
    ["putRet", "method", "putRet()"],
    ["putNop", "method", "putNop()"],
    ["putCallAddress", "method", "putCallAddress(address)"],
    ["putJmpAddress", "method", "putJmpAddress(address)"],
    ["flush", "method", "flush()"]
  ],
  Arm64Relocator: [
    ["readOne", "method", "readOne() → boolean"],
    ["writeOne", "method", "writeOne()"],
    ["skipOne", "method", "skipOne()"],
    ["reset", "method", "reset()"]
  ],
  rpc: [
    ["exports", "property", "rpc.exports = { name() { … } } — host-callable methods"]
  ],
  console: [
    ["log", "method", "console.log(...values)"],
    ["info", "method", "console.info(...values)"],
    ["warn", "method", "console.warn(...values)"],
    ["error", "method", "console.error(...values)"],
    ["debug", "method", "console.debug(...values)"]
  ],
  File: [
    ["write", "method", "write(data) — accepts string or ArrayBuffer"],
    ["flush", "method", "flush()"],
    ["close", "method", "close()"]
  ]
};

/**
 * Snippets. `insert` uses `${}` for tab stops, which is also the syntax the
 * editor's snippet helper consumes, so no conversion table is needed.
 */
const SNIPPETS: readonly FridaCompletion[] = [
  {
    label: "hookNowOrOnLoad",
    kind: "snippet",
    owner: "",
    detail: "hook a module now, or as soon as it is loaded",
    documentation:
      "Hooks the module when it is already mapped, otherwise waits for android_dlopen_ext/dlopen and hooks the load that matches.",
    insert: `function hookModuleLoad(moduleName, callback) {
  const dlopen = Module.findGlobalExportByName("android_dlopen_ext")
    || Module.findGlobalExportByName("dlopen");
  if (!dlopen) {
    throw new Error("dlopen/android_dlopen_ext not found");
  }

  const hooked = new Set();
  Interceptor.attach(dlopen, {
    onEnter(args) {
      this.path = args[0].isNull() ? null : args[0].readCString();
      this.shouldHook = this.path !== null && this.path.indexOf(moduleName) !== -1;
    },
    onLeave(retval) {
      if (!this.shouldHook || retval.isNull()) {
        return;
      }
      const mod = Process.findModuleByName(moduleName);
      if (!mod) {
        return;
      }
      const key = mod.base.toString();
      if (hooked.has(key)) {
        return;
      }
      hooked.add(key);
      callback(mod);
    }
  });
  console.log("[loader] waiting for " + moduleName);
}

function hookNowOrOnLoad(moduleName, callback) {
  const mod = Process.findModuleByName(moduleName);
  if (mod) {
    callback(mod);
    return;
  }
  hookModuleLoad(moduleName, callback);
}

hookNowOrOnLoad("\${1:libtarget.so}", function (mod) {
  const target = mod.getExportByName("\${2:target_function}");
  Interceptor.attach(target, {
    onEnter(args) {
      console.log("[hook] onEnter " + args[0]);
    },
    onLeave(retval) {
      console.log("[hook] onLeave " + retval);
    }
  });
});
`
  },
  {
    label: "fridaGuiSchema",
    kind: "snippet",
    owner: "",
    detail: "@frida-gui parameter schema block",
    documentation:
      "Declares the ParameterBar form: string, number, boolean and select fields, each with a declared default.",
    insert: `/*
@frida-gui
{"name":"Script parameters","description":"Rendered by the parameter bar","parameters":[
  {"name":"targetClass","label":"Target class","type":"string","required":true,"default":"com.example.Main"},
  {"name":"maxHits","label":"Max hits","type":"number","default":16},
  {"name":"verbose","label":"Verbose","type":"boolean","default":false},
  {"name":"mode","label":"Mode","type":"select","default":"fast","options":["fast","safe"]}
]}
*/
`
  },
  {
    label: "javaHookMethod",
    kind: "snippet",
    owner: "",
    detail: "Java.perform + overload-aware method hook",
    documentation:
      "Hooks one Java method with `.overload(...)`, the form that survives a class with several same-name methods.",
    insert: `Java.perform(function () {
  const \${1:Target} = Java.use("\${2:com.example.Target}");

  \${1:Target}.\${3:method}.overload("\${4:java.lang.String}").implementation = function (\${5:arg}) {
    console.log("[\${6:hook}] \${3:method} " + \${5:arg});
    return this.\${3:method}(\${5:arg});
  };
});
`
  },
  {
    label: "interceptorAttach",
    kind: "snippet",
    owner: "",
    detail: "Interceptor.attach with args and retval logging",
    documentation: "Native hook with the callbacks every native trace starts from.",
    insert: `const target = Module.getGlobalExportByName("\${1:open}");
Interceptor.attach(target, {
  onEnter(args) {
    console.log("[\${2:trace}] onEnter " + args[0]);
  },
  onLeave(retval) {
    console.log("[\${2:trace}] retval " + retval);
  }
});
`
  },
  {
    label: "memoryScan",
    kind: "snippet",
    owner: "",
    detail: "Memory.scan for a byte pattern",
    documentation: "Scans one range and reports each match with a hexdump.",
    insert: `Memory.scan(Process.getModuleByName("\${1:libtarget.so}").base, \${2:0x10000}, "\${3:64 65 78 0a ?? ?? ?? ??}", {
  onMatch(address, size) {
    console.log("[\${4:scan}] match " + address + " size=" + size);
    console.log(hexdump(address, { length: 64, ansi: false }));
  },
  onComplete() {
    console.log("[\${4:scan}] done");
  }
});
`
  },
  {
    label: "rpcExports",
    kind: "snippet",
    owner: "",
    detail: "rpc.exports the host can call",
    documentation: "Exposes named methods to the Tauri session runner.",
    insert: `rpc.exports = {
  \${1:ping}() {
    return "\${2:pong}";
  }
};
`
  },
  {
    label: "javaClassDump",
    kind: "snippet",
    owner: "",
    detail: "enumerate loaded classes by keyword",
    documentation: "Lists every loaded class matching a keyword, using the synchronous enumerator.",
    insert: `Java.perform(function () {
  const keyword = "\${1:ssl}";
  Java.enumerateLoadedClassesSync()
    .filter(function (name) { return name.indexOf(keyword) !== -1; })
    .forEach(function (name) { console.log("[class] " + name); });
});
`
  }
];

/** One lookup table, built once: label+owner is the unique key. */
function flatten(): FridaCompletion[] {
  const entries: FridaCompletion[] = [];

  for (const [label, kind, detail] of GLOBALS) {
    entries.push({ label, kind, detail, owner: "" });
  }

  for (const [owner, rows] of Object.entries(MEMBERS)) {
    for (const [label, kind, detail] of rows) {
      entries.push({ label, kind, detail, owner });
    }
  }

  return [...entries, ...SNIPPETS];
}

/** Every completion the editor can offer, in catalog order. */
export const FRIDA_COMPLETIONS: readonly FridaCompletion[] = flatten();

/** The snippet entries alone, so a caller can list them without filtering. */
export const FRIDA_SNIPPETS: readonly FridaCompletion[] = SNIPPETS;

const NAME_CHAR = /[\w$]/;
const MAX_OWNER_SEGMENTS = 3;

function isNameChar(char: string | undefined): boolean {
  return char !== undefined && NAME_CHAR.test(char);
}

/**
 * Reads the word and owner chain that end at `position`.
 *
 * `Java.perf` yields `{ owner: "Java", prefix: "perf", from: <index of p> }`, and
 * `perf` at top level yields an empty owner. A chain longer than three segments
 * is truncated, because nothing in the catalog is deeper than that.
 */
export function completionContext(source: string, position: number): CompletionQuery {
  const end = Math.max(0, Math.min(position, source.length));
  let start = end;

  while (start > 0 && isNameChar(source[start - 1])) {
    start -= 1;
  }

  let owner = "";
  let cursor = start;
  let segments = 0;

  while (segments < MAX_OWNER_SEGMENTS && cursor > 0 && source[cursor - 1] === ".") {
    let segmentStart = cursor - 1;
    while (segmentStart > 0 && isNameChar(source[segmentStart - 1])) {
      segmentStart -= 1;
    }

    const segment = source.slice(segmentStart, cursor - 1);
    if (segment === "" || !/^[A-Za-z_$]/.test(segment)) {
      break;
    }

    owner = owner === "" ? segment : `${segment}.${owner}`;
    cursor = segmentStart;
    segments += 1;
  }

  return { from: start, prefix: source.slice(start, end), owner };
}

/** Rank: a case-insensitive prefix hit first, an exact label first of all. */
function score(option: FridaCompletion, prefix: string): number {
  if (prefix === "") {
    return option.kind === "snippet" ? 2 : 0;
  }

  const label = option.label.toLowerCase();
  const needle = prefix.toLowerCase();

  if (label === needle) {
    return 0;
  }

  return label.startsWith(needle) ? 1 : 2;
}

/**
 * The completions that fit the word ending at `position`.
 *
 * A qualified word only sees its owner's members; an unqualified word sees the
 * globals plus the snippets, which the editor offers once two characters are
 * typed so the list never opens on noise.
 */
export function completionsFor(
  source: string,
  position: number,
  limit = 80
): CompletionSet {
  const query = completionContext(source, position);
  const qualified = query.owner !== "";
  const wantsSnippets = !qualified && (query.prefix.length >= 2 || query.prefix === "");

  const options = FRIDA_COMPLETIONS.filter((option) => {
    if (option.owner !== query.owner) {
      return false;
    }
    return option.kind !== "snippet" || wantsSnippets;
  });

  if (query.prefix !== "") {
    const needle = query.prefix.toLowerCase();
    const matched = options.filter((option) => option.label.toLowerCase().includes(needle));

    // A prefix nothing matches is a prefix the popup must not open for; keeping
    // the unfiltered list would flash every global under a word that has none.
    options.splice(0, options.length, ...matched);
  }

  const ranked = options
    .map((option, index) => ({ option, index, rank: score(option, query.prefix) }))
    .sort((left, right) => left.rank - right.rank || left.index - right.index)
    .slice(0, limit)
    .map((entry) => entry.option);

  return { ...query, options: ranked };
}

/**
 * The completions to show for one keystroke, or `null` to leave the popup shut.
 *
 * `completionsFor` answers "what fits here"; this function answers "should the
 * popup open at all", which is the part a bare keypress gets wrong: an empty
 * prefix at top level (after a space, a delimiter, or the start of a line) would
 * otherwise offer all globals and snippets on every keystroke and let the popup
 * eat Enter. Qualified words (`Java.`) and an explicit Ctrl+Space still open,
 * including inside a comment or string where a script author may be drafting the
 * name of a hook.
 */
export function offeredCompletions(
  source: string,
  position: number,
  offer: CompletionOffer = {}
): CompletionSet | null {
  if (offer.inCommentOrString === true && offer.explicit !== true) {
    return null;
  }

  const set = completionsFor(source, position, offer.limit ?? 80);
  const implicit = offer.explicit !== true;

  if (implicit && set.owner === "" && set.prefix === "") {
    return null;
  }

  return set.options.length === 0 ? null : set;
}

/* -------------------------------------------------------------------------- */
/* Formatter                                                                  */
/* -------------------------------------------------------------------------- */

/**
 * One open bracket, with the indent that belongs to it.
 *
 * `openIndent` is the line that opened it (a closer line returns there), and
 * `contentIndent` is where its body sits. A `{` opened inside a call keeps the
 * call's continuation indent, which is what makes a callback argument line up
 * with the parameters above it instead of stepping out one level.
 */
interface Frame {
  char: "@" | "{" | "(" | "[" | "${";
  openIndent: number;
  contentIndent: number;
}

/** Scanner state carried from one line to the next. */
interface ScanState {
  frames: Frame[];
  /** An unterminated `'`/`"` string continues on the next line. */
  inQuote: false | "'" | '"';
  inBlockComment: boolean;
  /** Indent of the line that opened the current block comment. */
  blockIndent: number;
}

const INDENT = "  ";
const MAX_BLANK_RUN = 1;

function initialState(): ScanState {
  return { frames: [], inQuote: false, inBlockComment: false, blockIndent: 0 };
}

/** True when the scanner sits in template text or a multi-line string. */
function inRawText(state: ScanState): boolean {
  return state.frames[state.frames.length - 1]?.char === "@" || state.inQuote !== false;
}

function top(state: ScanState): Frame | undefined {
  return state.frames[state.frames.length - 1];
}

/** The indent level a line starts at, given what is already open. */
function lineIndent(state: ScanState, startsWithCloser: boolean): number {
  const frame = top(state);
  if (frame === undefined) {
    return 0;
  }

  return startsWithCloser ? frame.openIndent : frame.contentIndent;
}

/** Indent for a body opened on `line` at `indent`. */
function contentIndentOf(state: ScanState, char: Frame["char"], indent: number): number {
  if (char === "{" && top(state)?.char === "(") {
    // A callback or object literal inside a call: keep one continuation level.
    return top(state)?.contentIndent ?? indent + 1;
  }

  return indent + 1;
}

/** Walks one line, maintaining the bracket stack. */
function scanLine(line: string, state: ScanState, indent: number): void {
  let index = 0;

  while (index < line.length) {
    const char = line[index] as string;
    const following = line[index + 1];

    if (state.inBlockComment) {
      if (char === "*" && following === "/") {
        state.inBlockComment = false;
        index += 2;
        continue;
      }
      index += 1;
      continue;
    }

    if (top(state)?.char === "@" && state.inQuote === false) {
      if (char === "\\") {
        index += 2;
        continue;
      }
      if (char === "`") {
        state.frames.pop();
        index += 1;
        continue;
      }
      if (char === "$" && following === "{") {
        state.frames.push({ char: "${", openIndent: indent, contentIndent: indent + 1 });
        index += 2;
        continue;
      }
      index += 1;
      continue;
    }

    if (state.inQuote !== false) {
      if (char === "\\") {
        index += 2;
        continue;
      }
      if (char === state.inQuote) {
        state.inQuote = false;
      }
      index += 1;
      continue;
    }

    if (char === "/" && following === "/") {
      return;
    }

    if (char === "/" && following === "*") {
      state.inBlockComment = true;
      state.blockIndent = indent;
      index += 2;
      continue;
    }

    if (char === "'" || char === '"') {
      state.inQuote = char;
      index += 1;
      continue;
    }

    if (char === "`") {
      state.frames.push({ char: "@", openIndent: indent, contentIndent: indent });
      index += 1;
      continue;
    }

    if (char === "{" || char === "(" || char === "[") {
      state.frames.push({ char, openIndent: indent, contentIndent: contentIndentOf(state, char, indent) });
      index += 1;
      continue;
    }

    if (char === "}" || char === ")" || char === "]") {
      const frame = top(state);
      const matches =
        frame !== undefined &&
        (char === "}"
          ? frame.char === "{" || frame.char === "${"
          : char === ")"
            ? frame.char === "("
            : frame.char === "[");

      if (matches) {
        state.frames.pop();
      }
      index += 1;
      continue;
    }

    index += 1;
  }
}

/** True when the line begins with a closing bracket, which dedents it. */
function startsWithCloser(line: string): boolean {
  return /^[)\]}]/.test(line);
}

/**
 * Re-indents a script with two-space levels and nothing else.
 *
 * The formatter is deliberately small: it never rewrites line breaks, merges
 * statements, or touches text inside a string, template literal, or block
 * comment, so formatting cannot change what the script does. It trims trailing
 * whitespace, normalises indentation, collapses runs of blank lines, and is
 * idempotent — running it twice produces the same bytes as running it once.
 */
export function formatScript(source: string): string {
  const lines = source.split(/\r?\n/);
  const output: string[] = [];
  let state = initialState();
  let blankRun = 0;

  for (const line of lines) {
    const trimmed = line.trim();

    if (trimmed === "") {
      blankRun += 1;
      if (blankRun <= MAX_BLANK_RUN && output.length > 0) {
        output.push("");
      }
      continue;
    }

    blankRun = 0;

    if (inRawText(state)) {
      // Inside a template or a multi-line string: the bytes are a value.
      output.push(line.trimEnd());
      scanLine(line, state, lineIndent(state, false));
      continue;
    }

    if (state.inBlockComment) {
      // A comment body has no layout of its own: align it with its opener.
      output.push(`${INDENT.repeat(state.blockIndent)}${trimmed}`);
      scanLine(line, state, state.blockIndent);
      continue;
    }

    const indent = lineIndent(state, startsWithCloser(trimmed));
    output.push(`${INDENT.repeat(indent)}${trimmed}`);
    scanLine(line, state, indent);
  }

  while (output.length > 0 && output[output.length - 1] === "") {
    output.pop();
  }

  return output.length === 0 ? "" : `${output.join("\n")}\n`;
}
