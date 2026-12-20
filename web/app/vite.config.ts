import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const api = process.env.PQTRAIL_API ?? "http://127.0.0.1:8080";
const idp = process.env.PQTRAIL_IDP ?? "http://127.0.0.1:8081";

const proxy = {
  "/v1": { target: api, changeOrigin: false },
  "/healthz": { target: api, changeOrigin: false },
  "/idp": {
    target: idp,
    changeOrigin: false,
    rewrite: (path: string) => path.replace(/^\/idp/, ""),
  },
};

export default defineConfig({
  plugins: [react()],
  server: {
    host: "127.0.0.1",
    port: 5175,
    strictPort: true,
    proxy,
  },
  preview: {
    host: "127.0.0.1",
    port: 5175,
    strictPort: true,
    proxy,
  },
});
