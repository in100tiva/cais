import { defineConfig } from "vite";
import preact from "@preact/preset-vite";

export default defineConfig({
  plugins: [preact()],
  base: "/",
  build: {
    outDir: "dist",
    emptyOutDir: true,
    target: "es2020",
    sourcemap: false,
  },
  server: {
    port: 5173,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:8700",
        changeOrigin: true,
        ws: true,
      },
      "/hooks": {
        target: "http://127.0.0.1:8700",
        changeOrigin: true,
      },
      "/status": {
        target: "http://127.0.0.1:8700",
        changeOrigin: true,
      },
      "/healthz": {
        target: "http://127.0.0.1:8700",
        changeOrigin: true,
      },
    },
  },
});
