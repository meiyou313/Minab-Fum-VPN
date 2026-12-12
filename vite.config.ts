import { defineConfig } from "vite";

// Tauri expects a fixed port and ignores src-tauri during dev watching.
export default defineConfig({
  clearScreen: false,
  server: {
    port: 1420,
    strictPort: true,
    watch: { ignored: ["**/src-tauri/**", "**/crates/**"] },
  },
  build: {
    target: "es2022",
    outDir: "dist",
  },
});
