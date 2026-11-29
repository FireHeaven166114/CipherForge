import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

// The browser talks to the API on its own origin by default. In development the
// Vite server forwards those paths to the backend; in Docker, nginx does.
// Binding defaults to 127.0.0.1 for single-machine safety; set VITE_DEV_HOST=0.0.0.0
// to opt in to local-network / LAN access.
const backendTarget =
  process.env.VITE_DEV_PROXY_TARGET ?? process.env.INTERNAL_API_URL ?? "http://127.0.0.1:8000";
const devHost = process.env.VITE_DEV_HOST || "127.0.0.1";

const proxyRules = {
  "/health": backendTarget,
  "/ready": backendTarget,
  "/api": backendTarget,
};

export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: {
    // The nginx CSP allows fonts only from this origin, so nothing may be inlined as a data: URL.
    assetsInlineLimit: 0,
  },
  server: {
    host: devHost,
    port: 5173,
    strictPort: true,
    proxy: proxyRules,
  },
  preview: {
    host: devHost,
    port: 4173,
    strictPort: true,
    proxy: proxyRules,
  },
  test: {
    environment: "jsdom",
    // The browser end-to-end specs live in e2e/ and run under Playwright, not here.
    include: ["src/**/*.test.{ts,tsx}"],
    setupFiles: ["./src/test/setup.ts"],
    css: false,
    restoreMocks: true,
    unstubGlobals: true,
  },
});
