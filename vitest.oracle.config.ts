import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

export default defineConfig({
  resolve: {
    alias: {
      "fumadb-effect/pglite": fileURLToPath(
        new URL("./packages/sdk/node_modules/fumadb-effect/src/pglite.ts", import.meta.url),
      ),
    },
  },
  test: {
    include: [
      "packages/apps/test/**/*.oracle.ts",
      "packages/sdk/test/**/*.oracle.ts",
      "apps/*/server/test/**/*.oracle.ts",
      "apps/*/web/test/**/*.oracle.{ts,tsx}",
      "packages/ui/test/**/*.oracle.{ts,tsx}",
    ],
    exclude: ["**/node_modules/**", "**/dist/**"],
    testTimeout: 120_000,
    hookTimeout: 120_000,
  },
});
