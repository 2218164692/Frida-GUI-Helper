import { createApp } from "vue";
import App from "./App.vue";
import { refreshDevices } from "./stores/device";
import { refreshProfiles } from "./stores/profiles";
import { refreshScripts } from "./stores/scripts";
import { initLocale } from "./stores/locale";
import { initTheme } from "./stores/theme";
import { refreshToolchain } from "./stores/toolchain";
import { loadSettings } from "./stores/workspace";
import "./styles/base.css";

// Apply the stored theme and locale before the first render so a light-preference
// or Chinese-locale user never sees a wrong frame flash.
initTheme();
initLocale();

createApp(App).mount("#app");

// Hydration must not delay first paint: the shell renders with defaults, then
// settings and the first store reads settle underneath it. None of these calls
// throws; each reports a failure through its store. `AppShell` owns the
// workbench lifecycle — it subscribes on mount and releases the listeners on
// unmount — so a hot reload cannot leak a second subscription.
void Promise.all([
  loadSettings(),
  refreshDevices(),
  refreshToolchain(),
  refreshProfiles(),
  refreshScripts()
]);
