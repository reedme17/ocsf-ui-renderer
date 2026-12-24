import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { fileURLToPath, URL } from "node:url";
export default defineConfig({
  plugins: [react()],
  resolve: { alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) } },
  build: {
    outDir: "dist-lib",
    lib: { entry: "src/library/index.ts", formats: ["es"], fileName: "index", cssFileName: "style" },
    rollupOptions: { external: (id) => /^(react|react-dom)(\/|$)/.test(id) },
  },
});
