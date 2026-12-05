/// <reference types="vitest/config" />
import react from "@vitejs/plugin-react";
import { defineConfig, loadEnv } from "vite";

// In development the API runs separately (uvicorn on port 8000). Vite
// forwards /api requests to it, so the browser only talks to one origin.
const apiTarget = loadEnv("", ".", "SECURESTART_").SECURESTART_API_URL ?? "http://127.0.0.1:8000";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: { "/api": { target: apiTarget, changeOrigin: false } },
  },
  build: {
    // Most of the bundle is the charting library. SecureStart is served on
    // a local network, so one ~210 kB (gzipped) file is acceptable.
    chunkSizeWarningLimit: 800,
  },
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: ["./src/test/setup.ts"],
    css: false,
  },
});
