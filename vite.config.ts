import { readFileSync } from "node:fs";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// App version injected as __APP_VERSION__ (fallback version source for the update
// notice when the Tauri shell command is unavailable — see src/components/UpdateNotice.tsx).
const pkg = JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf8")) as { version: string };

// Desktop-only build: `npm run build` produces dist/, which Tauri serves
// (frontendDist) for both `tauri dev` and packaged builds — no dev server.
export default defineConfig({
  plugins: [react()],
  clearScreen: false,
  define: { __APP_VERSION__: JSON.stringify(pkg.version) },
  build: { target: "es2021", outDir: "dist", emptyOutDir: true, sourcemap: false, chunkSizeWarningLimit: 1200 },
});
