/**
 * Pure MCP client configuration: the snippets a user pastes into an agent, plus
 * the two field rules the panel and the store share.
 *
 * Pure module — no Vue, no IPC, no DOM. The panel renders what a function here
 * returns and `stores/mcp.ts` validates a port with the same predicate, so the
 * text in the `<pre>` and the value written to `settings.json` cannot disagree.
 *
 * One shape per client, because every agent spells the same three facts
 * differently: the endpoint URL, the transport name, and the bearer header. The
 * endpoint is always loopback (`core::mcp::HOST`), so no snippet here can hand an
 * agent a network-reachable address.
 */

import type { McpSettings, McpStatus } from "../ipc/types";

/** An MCP client the panel can generate a snippet for. */
export type McpClientKind = "claude-code" | "cursor" | "codex" | "generic";

/** One tab in the "connect an external agent" section. */
export interface McpClientChoice {
  id: McpClientKind;
  label: string;
}

/** Fixed client names, so the tabs never reorder between renders. */
export const MCP_CLIENTS: readonly McpClientChoice[] = [
  { id: "claude-code", label: "Claude Code" },
  { id: "cursor", label: "Cursor" },
  { id: "codex", label: "Codex" },
  { id: "generic", label: "Generic JSON" }
];

/** Lowest port `core::mcp` will bind without elevation. */
export const MCP_MIN_PORT = 1024;

/** Highest port a `u16` can carry. */
export const MCP_MAX_PORT = 65535;

/** The port `storage::DEFAULT_MCP_PORT` uses. */
export const DEFAULT_MCP_PORT = 27045;

/** The key every snippet nests the server under. */
export const MCP_CONFIG_KEY = "frida-gui-helper";

/** The TOML table name, which cannot carry a hyphen. */
const CODEX_KEY = "frida_gui_helper";

/** What a settings document with no MCP block implies. */
export const DEFAULT_MCP_SETTINGS: McpSettings = {
  enabled: false,
  port: DEFAULT_MCP_PORT,
  requireAuth: true,
  authToken: ""
};

/** The masks: eight dots, or four when there is nothing worth hiding. */
const LONG_MASK = "••••••••";
const SHORT_MASK = "••••";

/** Shortest token worth showing its ends of; four plus four plus mask. */
const MASKABLE_LENGTH = 12;

/**
 * Masks a token for display.
 *
 * A token shorter than [`MASKABLE_LENGTH`] is replaced whole: showing four
 * leading and four trailing characters of an eleven-character secret would leave
 * little secret. The real value is still what the copy button writes, and it is
 * still what the generated snippets carry.
 */
export function maskMcpToken(token: string): string {
  const trimmed = token.trim();
  if (trimmed.length < MASKABLE_LENGTH) {
    return SHORT_MASK;
  }

  return `${trimmed.slice(0, 4)}${LONG_MASK}${trimmed.slice(-4)}`;
}

/**
 * Reads a port the user typed.
 *
 * Returns the number when it is an integer inside the bindable range, and `null`
 * otherwise — a blank field, a partial entry, a decimal, or a number the OS would
 * refuse. The caller renders the message; this module owns only the rule.
 */
export function validateMcpPort(raw: string | number): number | null {
  const text = typeof raw === "number" ? String(raw) : raw.trim();
  if (!/^\d+$/.test(text)) {
    return null;
  }

  const port = Number(text);
  if (!Number.isInteger(port) || port < MCP_MIN_PORT || port > MCP_MAX_PORT) {
    return null;
  }

  return port;
}

/** The bearer header, or `null` when authentication is off. */
function authHeaders(
  status: Pick<McpStatus, "requireAuth" | "authToken">
): Record<string, string> | null {
  const token = status.authToken.trim();
  if (!status.requireAuth || token === "") {
    return null;
  }

  return { Authorization: `Bearer ${token}` };
}

/** The Codex TOML stanza, whose header row is an inline table. */
function codexConfig(url: string, headers: Record<string, string> | null): string {
  const lines = [`[mcp_servers.${CODEX_KEY}]`, `url = "${url}"`];

  if (headers !== null) {
    const authorization = headers.Authorization ?? "";
    lines.push(`http_headers = { Authorization = "${authorization}" }`);
  }

  return lines.join("\n");
}

/**
 * Generates the configuration one client needs to reach the workbench.
 *
 * The three JSON clients share the `mcpServers` envelope and differ in the
 * transport field and in whether the HTTP wrapper is declared; Codex is TOML
 * because that is what it reads. Headers are omitted entirely when
 * authentication is off, rather than emitted empty: a client that sends a blank
 * `Authorization` is rejected by the server, and the snippet should not suggest
 * otherwise.
 */
export function formatMcpClientConfig(
  client: McpClientKind,
  status: Pick<McpStatus, "endpointUrl" | "requireAuth" | "authToken">
): string {
  const url = status.endpointUrl;
  const headers = authHeaders(status);
  const withHeaders = headers === null ? {} : { headers };

  switch (client) {
    case "claude-code":
      return JSON.stringify(
        {
          mcpServers: {
            [MCP_CONFIG_KEY]: { type: "http", url, ...withHeaders }
          }
        },
        null,
        2
      );
    case "cursor":
      return JSON.stringify(
        { mcpServers: { [MCP_CONFIG_KEY]: { url, ...withHeaders } } },
        null,
        2
      );
    case "codex":
      return codexConfig(url, headers);
    case "generic":
      return JSON.stringify(
        {
          mcpServers: {
            [MCP_CONFIG_KEY]: { transport: "streamable-http", url, ...withHeaders }
          }
        },
        null,
        2
      );
  }
}
