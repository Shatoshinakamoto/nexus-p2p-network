// vite.package.config.ts -- builds the shared page package (src/pages-package.tsx) into dist-package/: one ES module and
// one style sheet, React included. The desktop app's own build is vite.config.ts and is not changed by this file.
// SECURITY: no source maps (nothing internal shipped); public/ is not copied, so no unrelated file gets in.
import { defineConfig } from "vite";
import tailwindcss from "@tailwindcss/vite";

export default defineConfig({
  plugins: [tailwindcss()],
  oxc: { jsx: { runtime: "automatic" } },
  // A library build keeps process.env.NODE_ENV for the caller's bundler; a browser has no `process`.
  define: { "process.env.NODE_ENV": JSON.stringify("production") },
  publicDir: false,
  build: {
    outDir: "dist-package", target: "es2022", sourcemap: false,
    lib: { entry: "src/pages-package.tsx", formats: ["es"], fileName: () => "p2p-ai-pages.js", cssFileName: "p2p-ai-pages" },
  },
});
