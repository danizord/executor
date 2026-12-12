import { defineConfig } from "vitest/config";
import { resolve } from "node:path";
const root = import.meta.dirname;
const repo = process.env.EXECUTOR_ROOT!;
export default defineConfig({
  root,
  resolve: {
    dedupe: ["vitest", "@vitest/runner", "@vitest/utils"],
    alias: [
      {
        find: /^fumadb-effect\/pglite$/,
        replacement: resolve(repo, "packages/fumadb-effect/src/pglite.ts"),
      },
    ],
  },
  test: {
    include:
      process.env.OBO_REPORTS_EXAMPLE === "1"
        ? ["packages/sdk/test/reports.example.ts"]
        : ["packages/*/test/*.oracle.{ts,tsx}", "apps/*/*/test/*.oracle.{ts,tsx}"],
    exclude: ["**/node_modules/**", "**/dist/**"],
    testTimeout: 120000,
    hookTimeout: 120000,
    maxWorkers: 1,
  },
});
