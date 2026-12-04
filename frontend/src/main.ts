import { createApp } from "vue";
import { createPinia } from "pinia";
import App from "./App.vue";
import router from "./router";
import { onUnauthorized } from "./api/client";
import { useAuth } from "./stores/auth";
import "./style.css";
import "./utils/theme";

const app = createApp(App);
app.use(createPinia());
app.use(router);

onUnauthorized(() => {
  useAuth().user = null;
  router.push({ name: "login", query: { next: router.currentRoute.value.fullPath } });
});

app.mount("#app");
