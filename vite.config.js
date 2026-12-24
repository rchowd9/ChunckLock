import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";

export default defineConfig({
  build: {
    target: "esnext",
  },
  resolve: {
    alias: [
      {
        find: "./libsodium-sumo.mjs",
        replacement: fileURLToPath(
          new URL(
            "./node_modules/libsodium-sumo/dist/modules-sumo-esm/libsodium-sumo.mjs",
            import.meta.url
          )
        ),
      },
    ],
  },
});
