import { defineConfig } from "vite";
import { readFileSync } from "node:fs";
import vue from "@vitejs/plugin-vue";
import tailwindcss from "@tailwindcss/vite";

/** Reads a repository-pinned version file so the bundle never drifts from SSOT. */
function readVersion(file: string): string {
  return readFileSync(new URL(file, import.meta.url), "utf8").trim();
}

// Tauri drives this dev server; the port is pinned in src-tauri/tauri.conf.json.
export default defineConfig({
  plugins: [vue(), tailwindcss()],
  define: {
    __APP_VERSION__: JSON.stringify(readVersion("../VERSION")),
    __FRIDA_VERSION__: JSON.stringify(readVersion("../FRIDA_VERSION"))
  },
  clearScreen: false,
  server: {
    strictPort: true,
    port: 5173
  }
});
