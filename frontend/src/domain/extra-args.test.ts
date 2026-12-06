/**
 * Extra Frida CLI flags: the quote-aware tokenizer and its inverse.
 *
 * The pair has to round-trip, because the field, the profile, and the request all
 * carry the same flags: a path with a space must survive being typed, saved, and
 * handed to the CLI as one argument.
 */

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { formatExtraArgs, parseExtraArgs } from "./extra-args.ts";

describe("parseExtraArgs", () => {
  it("splits on whitespace and drops blanks", () => {
    assert.deepEqual(parseExtraArgs("-o output.log --runtime=v8"), [
      "-o",
      "output.log",
      "--runtime=v8"
    ]);
    assert.deepEqual(parseExtraArgs("   -o    output.log   "), ["-o", "output.log"]);
    assert.deepEqual(parseExtraArgs(""), []);
    assert.deepEqual(parseExtraArgs("    "), []);
  });

  it("groups with single and double quotes", () => {
    assert.deepEqual(parseExtraArgs(`-o "C:/my logs/out.log"`), ["-o", "C:/my logs/out.log"]);
    assert.deepEqual(parseExtraArgs(`-o 'C:/my logs/out.log'`), ["-o", "C:/my logs/out.log"]);
  });

  it("unescapes a quote inside double quotes", () => {
    assert.deepEqual(parseExtraArgs(`--label="a \\"b\\" c"`), ["--label=a \"b\" c"]);
    assert.deepEqual(parseExtraArgs('--label="a \\\\ b"'), ["--label=a \\ b"]);
  });

  it("keeps a literal backslash inside single quotes", () => {
    assert.deepEqual(parseExtraArgs(`--path='a\\b'`), ["--path=a\\b"]);
  });

  it("keeps an empty quoted token out of the result", () => {
    assert.deepEqual(parseExtraArgs(`-o "" --runtime=v8`), ["-o", "--runtime=v8"]);
  });

  it("keeps what an unterminated quote collected", () => {
    assert.deepEqual(parseExtraArgs(`-o "half typed`), ["-o", "half typed"]);
  });

  it("joins adjacent quoted and bare text into one token", () => {
    assert.deepEqual(parseExtraArgs(`--name=a"b c"d`), ["--name=ab cd"]);
  });
});

describe("formatExtraArgs", () => {
  it("emits plain tokens verbatim", () => {
    assert.equal(formatExtraArgs(["-o", "output.log", "--runtime=v8"]), "-o output.log --runtime=v8");
  });

  it("quotes a token containing whitespace", () => {
    assert.equal(formatExtraArgs(["-o", "C:/my logs/out.log"]), '-o "C:/my logs/out.log"');
  });

  it("escapes a quote and a backslash so the field stays one line", () => {
    assert.equal(formatExtraArgs(['--label=a "b" c']), '"--label=a \\"b\\" c"');
  });

  it("drops empty tokens and is empty for no flags", () => {
    assert.equal(formatExtraArgs([]), "");
    assert.equal(formatExtraArgs(["", "  "]), '"  "');
  });

  it("round-trips every shape the tokenizer accepts", () => {
    const cases: string[][] = [
      [],
      ["-o", "out.log"],
      ["-o", "C:/my logs/out.log", "--runtime=v8"],
      ['--label=a "b" c'],
      ["--path=C:\\logs\\out.log"],
      ["--code=print('hi')"],
      ["-e", "Java.perform(() => {})"]
    ];

    for (const args of cases) {
      assert.deepEqual(parseExtraArgs(formatExtraArgs(args)), args, `round trip ${args.join(" ")}`);
    }
  });
});
