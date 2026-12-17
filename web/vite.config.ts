import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Relative base so the build works both behind `depdiff serve` and on GitHub Pages.
export default defineConfig({
  base: "./",
  plugins: [react()],
  build: { outDir: "../src/depdiff/web/dist", emptyOutDir: true },
  server: { proxy: { "/api": "http://127.0.0.1:8765" } },
});
