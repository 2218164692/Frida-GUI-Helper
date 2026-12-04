/**
 * MCP client-configuration rules: the port gate, the token mask, and the four
 * snippets a user pastes into an agent.
 *
 * Pure module under test — no Vue, no IPC, no DOM. The snippets are asserted by
 * parsing them back (JSON) or by reading the lines (TOML), because a string
 * equality assertion would freeze whitespace nobody relies on.
 */

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  DEFAULT_MCP_PORT,
  MCP_CLIENTS,
  MCP_CONFIG_KEY,
  MCP_MAX_PORT,
  MCP_MIN_PORT,
  formatMcpClientConfig,
  maskMcpToken,
  validateMcpPort
} from "./mcp-config.ts";

const TOKEN = "0123456789abcdef0123456789abcdef";
const URL = "http://127.0.0.1:27045/mcp";

const SECURED = { endpointUrl: URL, requireAuth: true, authToken: TOKEN } as const;
const OPEN = { endpointUrl: URL, requireAuth: false, authToken: TOKEN } as const;

interface Snippet {
  mcpServers: Record<string, { type?: string; transport?: string; url?: string; headers?: Record<string, string> }>;
}

function parse(text: string): Snippet {
  return JSON.parse(text) as Snippet;
}

describe("the client catalog", () => {
  it("lists the four documented clients exactly once", () => {
    const ids = MCP_CLIENTS.map((client) => client.id);

    assert.deepEqual(ids, ["claude-code", "cursor", "codex", "generic"]);
    assert.equal(new Set(ids).size, ids.length);
  });

  it("keeps the documented default port inside the bindable range", () => {
    assert.equal(DEFAULT_MCP_PORT, 27045);
    assert.ok(MCP_MIN_PORT < DEFAULT_MCP_PORT);
    assert.ok(MCP_MAX_PORT > DEFAULT_MCP_PORT);
  });
});

describe("maskMcpToken", () => {
  it("keeps the first and last four characters of a long token", () => {
    assert.equal(maskMcpToken(TOKEN), "0123••••••••cdef");
  });

  it("masks a short token whole, so nothing usable is shown", () => {
    assert.equal(maskMcpToken(""), "••••");
    assert.equal(maskMcpToken("   "), "••••");
    assert.equal(maskMcpToken("abc"), "••••");
    assert.equal(maskMcpToken("abcdefghijk"), "••••");
  });

  it("masks a token exactly at the boundary and above", () => {
    assert.equal(maskMcpToken("abcdefghijkl"), "abcd••••••••ijkl");
    assert.equal(maskMcpToken(`  ${TOKEN}  `), "0123••••••••cdef");
  });
});

describe("validateMcpPort", () => {
  it("accepts integers across the range", () => {
    assert.equal(validateMcpPort(String(MCP_MIN_PORT)), MCP_MIN_PORT);
    assert.equal(validateMcpPort(String(MCP_MAX_PORT)), MCP_MAX_PORT);
    assert.equal(validateMcpPort(String(DEFAULT_MCP_PORT)), DEFAULT_MCP_PORT);
    assert.equal(validateMcpPort(8080), 8080);
    assert.equal(validateMcpPort("  27045  "), 27045);
  });

  it("refuses a privileged, out-of-range, or non-integer entry", () => {
    for (const raw of ["", "   ", "80", "1023", "65536", "1.5", "abc", "27045x", "-1"]) {
      assert.equal(validateMcpPort(raw), null, raw);
    }

    assert.equal(validateMcpPort(0), null);
    assert.equal(validateMcpPort(1023), null);
    assert.equal(validateMcpPort(MCP_MAX_PORT + 1), null);
    assert.equal(validateMcpPort(Number.NaN), null);
  });
});

describe("Claude Code snippet", () => {
  it("declares the HTTP transport, the loopback URL, and the bearer header", () => {
    const snippet = parse(formatMcpClientConfig("claude-code", SECURED));
    const server = snippet.mcpServers[MCP_CONFIG_KEY];

    assert.ok(server !== undefined);
    assert.equal(server.type, "http");
    assert.equal(server.url, URL);
    assert.equal(server.headers?.Authorization, `Bearer ${TOKEN}`);
  });

  it("omits the header object entirely when authentication is off", () => {
    const snippet = parse(formatMcpClientConfig("claude-code", OPEN));
    const server = snippet.mcpServers[MCP_CONFIG_KEY];

    assert.equal(server?.url, URL);
    assert.equal("headers" in (server ?? {}), false);
  });
});

describe("Cursor snippet", () => {
  it("carries the URL and header under the same envelope", () => {
    const snippet = parse(formatMcpClientConfig("cursor", SECURED));
    const server = snippet.mcpServers[MCP_CONFIG_KEY];

    assert.equal(server?.url, URL);
    assert.equal(server?.type, undefined, "Cursor derives the transport from the URL");
    assert.equal(server?.headers?.Authorization, `Bearer ${TOKEN}`);
  });
});

describe("Codex snippet", () => {
  it("is a TOML stanza with the hyphen-free table name", () => {
    const text = formatMcpClientConfig("codex", SECURED);
    const lines = text.split("\n");

    assert.equal(lines[0], "[mcp_servers.frida_gui_helper]");
    assert.equal(lines[1], `url = "${URL}"`);
    assert.equal(lines[2], `http_headers = { Authorization = "Bearer ${TOKEN}" }`);
  });

  it("drops the inline header table when authentication is off", () => {
    const lines = formatMcpClientConfig("codex", OPEN).split("\n");

    assert.equal(lines.length, 2);
    assert.equal(lines[0], "[mcp_servers.frida_gui_helper]");
  });
});

describe("generic streamable-HTTP snippet", () => {
  it("names the transport explicitly and keeps the header", () => {
    const snippet = parse(formatMcpClientConfig("generic", SECURED));
    const server = snippet.mcpServers[MCP_CONFIG_KEY];

    assert.equal(server?.transport, "streamable-http");
    assert.equal(server?.url, URL);
    assert.equal(server?.headers?.Authorization, `Bearer ${TOKEN}`);
  });

  it("never invents a header for a blank token", () => {
    const snippet = parse(
      formatMcpClientConfig("generic", { endpointUrl: URL, requireAuth: true, authToken: "   " })
    );

    assert.equal("headers" in (snippet.mcpServers[MCP_CONFIG_KEY] ?? {}), false);
  });
});

describe("every snippet", () => {
  it("points at loopback only", () => {
    for (const client of MCP_CLIENTS) {
      const text = formatMcpClientConfig(client.id, SECURED);

      assert.ok(text.includes("http://127.0.0.1:"), client.id);
      assert.ok(!text.includes("0.0.0.0"), client.id);
    }
  });

  it("is deterministic, so a re-render does not rewrite the clipboard", () => {
    for (const client of MCP_CLIENTS) {
      assert.equal(
        formatMcpClientConfig(client.id, SECURED),
        formatMcpClientConfig(client.id, SECURED),
        client.id
      );
    }
  });
});
