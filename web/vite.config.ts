import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import path from "node:path";

// Builds into rvmc/static so FastAPI serves the SPA. Relative base so it works
// regardless of the mount path (path-based routing later).
export default defineConfig({
  plugins: [react()],
  base: "/", // absolute asset paths so the SPA works on nested routes
  resolve: { alias: { "@": path.resolve(__dirname, "src") } },
  build: {
    outDir: path.resolve(__dirname, "../rvmc/static"),
    emptyOutDir: true,
    target: "es2022", // noVNC 1.7 uses top-level await
  },
  server: {
    port: 5173,
    proxy: {
      "/api": "http://127.0.0.1:8000",
      "/plugins": "http://127.0.0.1:8000",
      "/openapi.json": "http://127.0.0.1:8000",
    },
  },
});
