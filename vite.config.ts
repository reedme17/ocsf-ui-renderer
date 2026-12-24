import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { fileURLToPath, URL } from "node:url";

export default defineConfig(({ mode }) => ({
  plugins: [react()],
  base: "./",
  resolve: {
    alias: [
      ...(mode === "demo" ? [{find: /^@\/samples$/, replacement: fileURLToPath(new URL("./src/samples/demoRegistry.ts", import.meta.url))}] : []),
      {find: "@", replacement: fileURLToPath(new URL("./src", import.meta.url))},
    ],
  },
  build: { outDir: mode === "demo" ? "dist-demo" : "dist" },
}));

