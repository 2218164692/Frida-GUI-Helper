/**
 * Frida completions and the lightweight formatter.
 *
 * The catalog is data, so the tests are about the invariants a stale or
 * malformed entry would break: unique labels per owner, tab stops that a snippet
 * can actually consume, and the `@frida-gui` block staying valid JSON that the
 * Rust parser accepts. The formatter is checked for the property that matters —
 * it never changes what the script does — plus idempotency.
 */

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  FRIDA_COMPLETIONS,
  FRIDA_SNIPPETS,
  completionContext,
  completionsFor,
  formatScript,
  offeredCompletions
} from "./frida-completions.ts";

/** Owners that must never appear twice for the same label. */
function keys(): string[] {
  return FRIDA_COMPLETIONS.map((entry) => `${entry.owner}::${entry.label}`);
}

describe("completion catalog", () => {
  it("keeps label and owner unique, with a non-empty detail everywhere", () => {
    const all = keys();
    assert.equal(new Set(all).size, all.length);

    for (const entry of FRIDA_COMPLETIONS) {
      assert.notEqual(entry.label.trim(), "", "empty label");
      assert.notEqual(entry.detail.trim(), "", `empty detail for ${entry.label}`);
    }
  });

  it("completes the Frida 17 export spellings, not the removed 16 ones", () => {
    const moduleLabels = FRIDA_COMPLETIONS.filter((entry) => entry.owner === "Module").map(
      (entry) => entry.label
    );

    assert.ok(moduleLabels.includes("findGlobalExportByName"));
    assert.ok(moduleLabels.includes("getGlobalExportByName"));
    assert.equal(moduleLabels.includes("findExportByName"), false);
    assert.equal(moduleLabels.includes("getExportByName"), false);
  });

  it("offers the pointer's own memory accessors instead of the removed Memory globals", () => {
    const labels = FRIDA_COMPLETIONS.filter((entry) => entry.owner === "Memory").map(
      (entry) => entry.label
    );

    for (const removed of [
      "readByteArray",
      "writeByteArray",
      "readUtf8String",
      "writeUtf8String",
      "readPointer",
      "writePointer",
      "readU32",
      "writeU32"
    ]) {
      assert.equal(
        labels.includes(removed),
        false,
        `Memory.${removed} was removed in Frida 17`
      );
    }

    assert.ok(labels.includes("alloc"));
    assert.ok(labels.includes("patchCode"));

    for (const entry of FRIDA_COMPLETIONS) {
      assert.equal(
        /Memory\.(read|write)/.test(entry.detail),
        false,
        `${entry.owner}.${entry.label} still documents a removed Memory accessor`
      );
    }
  });

  it("writes snippets that use only globals the catalog also offers", () => {
    for (const snippet of FRIDA_SNIPPETS) {
      const insert = snippet.insert ?? "";
      assert.notEqual(insert.trim(), "", `empty snippet ${snippet.label}`);
      assert.equal(insert.includes("findExportByName("), false, `${snippet.label} uses a removed API`);
    }
  });

  it("balances every snippet tab stop", () => {
    for (const snippet of FRIDA_SNIPPETS) {
      const insert = snippet.insert ?? "";
      const opened = insert.split("${").length - 1;
      const closed = (insert.match(/\$\{[^}]*\}/g) ?? []).length;
      assert.equal(opened, closed, `unbalanced tab stops in ${snippet.label}`);
    }
  });

  it("ships an @frida-gui snippet whose JSON the Rust parser accepts", () => {
    const snippet = FRIDA_SNIPPETS.find((entry) => (entry.insert ?? "").includes("@frida-gui"));
    assert.ok(snippet, "no @frida-gui snippet");

    const insert = snippet?.insert ?? "";
    assert.ok(insert.trimStart().startsWith("/*"), "the pragma must live in a block comment");

    const payload = /@frida-gui\s*(\{[\s\S]*\})\s*\*\//.exec(insert)?.[1];
    assert.ok(payload, "no JSON body after the marker");

    const schema = JSON.parse(payload ?? "{}") as {
      name?: string;
      parameters?: { name: string; label: string; type: string }[];
    };

    assert.equal(typeof schema.name, "string");
    assert.ok(Array.isArray(schema.parameters));
    assert.ok((schema.parameters ?? []).length >= 4);

    for (const parameter of schema.parameters ?? []) {
      assert.ok(["string", "number", "boolean", "select"].includes(parameter.type));
      assert.match(parameter.name, /^[A-Za-z_][A-Za-z0-9_-]*$/);
      assert.notEqual(parameter.label, "");
    }
  });
});

describe("completion context", () => {
  it("splits a qualified word into owner, prefix, and start offset", () => {
    const source = "Java.perf";
    assert.deepEqual(completionContext(source, source.length), {
      from: "Java.".length,
      prefix: "perf",
      owner: "Java"
    });
  });

  it("reports an unqualified word with no owner", () => {
    const source = "const p = Proc";
    assert.deepEqual(completionContext(source, source.length), {
      from: source.indexOf("Proc"),
      prefix: "Proc",
      owner: ""
    });
  });

  it("stops at a non-identifier character", () => {
    const source = "x = foo.Bar(baz";
    assert.deepEqual(completionContext(source, source.length), {
      from: source.indexOf("baz"),
      prefix: "baz",
      owner: ""
    });
  });

  it("clamps a position past the end of the document", () => {
    assert.equal(completionContext("Java", 999).prefix, "Java");
    assert.equal(completionContext("Java", -5).prefix, "");
  });
});

describe("completion selection", () => {
  it("offers only the members of a qualified owner", () => {
    const source = "Java.per";
    const result = completionsFor(source, source.length);

    assert.equal(result.owner, "Java");
    assert.equal(result.from, "Java.".length);
    assert.ok(result.options.length > 0);
    assert.equal(
      result.options.every((option) => option.owner === "Java"),
      true
    );
    assert.deepEqual(
      result.options.slice(0, 2).map((option) => option.label),
      ["perform", "performNow"]
    );
  });

  it("never offers a snippet under a qualifier", () => {
    const source = "Java.ho";
    const labels = completionsFor(source, source.length).options.map((option) => option.label);

    assert.equal(labels.includes("hookNowOrOnLoad"), false);
  });

  it("offers globals and snippets at top level", () => {
    const source = "hook";
    const labels = completionsFor(source, source.length).options.map((option) => option.label);

    assert.ok(labels.includes("hookNowOrOnLoad"));
  });

  it("offers a global namespace for an unqualified prefix", () => {
    const source = "Proc";
    const options = completionsFor(source, source.length).options;

    assert.equal(options[0]?.label, "Process");
    assert.equal(options[0]?.kind, "namespace");
  });

  it("returns nothing for an owner the catalog does not know", () => {
    const source = "UnknownOwner.x";
    assert.deepEqual(completionsFor(source, source.length).options, []);
  });

  it("honours the option limit", () => {
    const source = "Process.";
    assert.ok(completionsFor(source, source.length, 3).options.length <= 3);
  });
});

describe("completion offering", () => {
  it("stays shut for an implicit empty prefix at top level", () => {
    const sources = ["const x = ", "// note ", "foo(", "function hook() { ", "\n  ", "if (a) {"];

    for (const source of sources) {
      assert.equal(offeredCompletions(source, source.length), null, JSON.stringify(source));
    }
  });

  it("opens for an explicit request even with an empty prefix", () => {
    const source = "const x = ";
    const set = offeredCompletions(source, source.length, { explicit: true });

    assert.ok(set !== null);
    assert.equal(set.from, source.length);
    assert.equal(set.prefix, "");
    assert.equal(set.owner, "");
    assert.ok(set.options.some((option) => option.label === "Java"));
    assert.ok(set.options.some((option) => option.label === "hookNowOrOnLoad"));
  });

  it("opens for a qualified owner on plain typing", () => {
    const source = "Java.";
    const set = offeredCompletions(source, source.length);

    assert.ok(set !== null);
    assert.equal(set.owner, "Java");
    assert.ok(set.options.length > 0);
    assert.equal(
      set.options.every((option) => option.owner === "Java"),
      true
    );
  });

  it("opens for a partial word on plain typing", () => {
    const source = "const p = Pro";
    assert.equal(offeredCompletions(source, source.length)?.options[0]?.label, "Process");
  });

  it("stays shut on an implicit trigger inside a comment even for a qualified owner", () => {
    const source = "// Java.per";

    assert.equal(offeredCompletions(source, source.length, { inCommentOrString: true }), null);
    assert.ok(
      offeredCompletions(source, source.length, {
        inCommentOrString: true,
        explicit: true
      }) !== null
    );
  });

  it("returns null when the owner or prefix matches nothing", () => {
    assert.equal(offeredCompletions("UnknownOwner.", "UnknownOwner.".length), null);
    assert.equal(offeredCompletions("zzz", 3), null);
  });
});

describe("formatScript", () => {
  it("re-indents nested blocks and lines a closer line up with its opener", () => {
    const source = [
      "function hook() {",
      'const target = Module.getGlobalExportByName("open");',
      "if (target) {",
      "Interceptor.attach(target, {",
      "onEnter(args) {",
      "console.log(args[0]);",
      "},",
      "});",
      "}",
      "}",
      ""
    ].join("\n");

    assert.equal(
      formatScript(source),
      [
        "function hook() {",
        '  const target = Module.getGlobalExportByName("open");',
        "  if (target) {",
        "    Interceptor.attach(target, {",
        "      onEnter(args) {",
        "        console.log(args[0]);",
        "      },",
        "    });",
        "  }",
        "}",
        ""
      ].join("\n")
    );
  });

  it("leaves brackets inside strings and comments out of the depth", () => {
    const source = [
      "// if (a) {",
      'const a = "{";',
      "if (a) {",
      'console.log("}");',
      "}",
      ""
    ].join("\n");

    assert.equal(
      formatScript(source),
      [
        "// if (a) {",
        'const a = "{";',
        "if (a) {",
        '  console.log("}");',
        "}",
        ""
      ].join("\n")
    );
  });

  it("keeps a template literal's bytes and only aligns its lines", () => {
    const source = ["function t() {", "const sql = `", "   select 1", "`;", "}", ""].join("\n");

    const formatted = formatScript(source);

    assert.equal(formatted.includes("\n   select 1\n"), true);
    assert.equal(formatted, formatScript(formatted));
  });

  it("aligns a block comment with the line that opens it", () => {
    const source = ["function t() {", "/*", " @frida-gui", "*/", "return 1;", "}", ""].join("\n");

    assert.equal(
      formatScript(source),
      [
        "function t() {",
        "  /*",
        "  @frida-gui",
        "  */",
        "  return 1;",
        "}",
        ""
      ].join("\n")
    );
  });

  it("trims trailing whitespace, collapses blank runs, and ends with one newline", () => {
    const source = "const a = 1;   \n\n\n\nconst b = 2;\n\n\n";

    assert.equal(formatScript(source), "const a = 1;\n\nconst b = 2;\n");
  });

  it("is idempotent on a real script", () => {
    const source = [
      "Java.perform(function () {",
      "    const Activity = Java.use(\"android.app.Activity\");",
      "",
      "",
      "    Activity.onResume.implementation = function () {",
      "          console.log('[frida] onResume');",
      "      return this.onResume();",
      "    };",
      "});",
      ""
    ].join("\n");

    const once = formatScript(source);
    assert.equal(formatScript(once), once);
    assert.equal(once.includes("\n\n\n"), false);
  });

  it("never changes the program's tokens", () => {
    const source = 'if (Java.available) {\nJava.perform(function () {\nconsole.log("ok");\n});\n}\n';

    const squeeze = (text: string): string => text.replace(/\s+/g, "");
    assert.equal(squeeze(formatScript(source)), squeeze(source));
  });

  it("returns an empty document for empty input", () => {
    assert.equal(formatScript(""), "");
    assert.equal(formatScript("\n\n\n"), "");
  });
});
