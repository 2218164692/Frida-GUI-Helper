import { createApp } from "vue";
import App from "./App.vue";
import { initTheme } from "./stores/theme";
import { initWorkbench } from "./stores/workbench";
import { loadSettings } from "./stores/workspace";
import "./styles/base.css";

// Apply the stored theme before the first render so a light-preference user
// never sees a dark frame flash.
initTheme();

createApp(App).mount("#app");

// Hydration must not delay first paint: the shell renders with defaults, then
// settings and the IPC handshake settle underneath it. Neither call throws; both
// report failures through their store, where the terminal can show them.
void Promise.all([initWorkbench(), loadSettings()]);
