import { createApp } from "vue";
import App from "./App.vue";
import { initTheme } from "./stores/theme";
import "./styles/base.css";

// Apply the stored theme before the first render so a light-preference user
// never sees a dark frame flash.
initTheme();

createApp(App).mount("#app");
