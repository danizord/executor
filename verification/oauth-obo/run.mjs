import {
  cpSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";

const repo = realpathSync(process.argv[2] ?? process.cwd());
const mode = process.argv[3];
const controls = mode === "--tear-controls";
const source = import.meta.dirname;
if (
  !existsSync(join(repo, "packages/sdk/src/implementation/oauth-subject.ts")) ||
  !existsSync(join(repo, "node_modules"))
) {
  throw new Error("Pass a checkout of PR 2662 after running bun install and bun run apps:build.");
}
const scratch = mkdtempSync(join(tmpdir(), "executor-obo-oracles-"));
const run = (cmd, args) => {
  const out = spawnSync(cmd, args, {
    cwd: scratch,
    env: { ...process.env, EXECUTOR_ROOT: repo },
    stdio: "inherit",
  });
  if (out.error) throw out.error;
  return out.status ?? 1;
};
const required = (cmd, args) => {
  if (run(cmd, args) !== 0) throw new Error(cmd + " failed");
};
function tear() {
  for (const [name, change, assertion] of [
    ["consent", "subject-account-consent", "only-approved-destination"],
    ["renewal", "renew-rejected-window-and-taxonomy", "renewal-outcome-and-posts"],
  ]) {
    const patch = join(repo, "packages/sdk/test/breaks", "sdk-oauth-obo." + change + ".patch");
    const report = join(scratch, name + ".json");
    const flags = controls
      ? ["--seed", "2662", "--runs", "8", "--no-shrink"]
      : ["--seeds", "2660..2663", "--runs", "25"];
    if (controls) required("git", ["apply", "--no-index", patch]);
    const status = run(process.execPath, [
      "node_modules/@anomaly/tear/bin/tear.mjs",
      "test",
      "packages/sdk/test/" + name + ".tear.ts",
      ...flags,
      "--out",
      report,
    ]);
    const result = JSON.parse(readFileSync(report, "utf8"));
    if (controls) {
      required("git", ["apply", "--no-index", "-R", patch]);
      const failure = result.failure?.kind;
      if (
        status !== 1 ||
        result.status !== "fail" ||
        failure?.kind !== "assert" ||
        failure.name !== assertion
      )
        throw new Error("Expected " + change + " to break " + assertion);
      console.log("Detected", change, "at", assertion);
    } else {
      if (
        status !== 0 ||
        result.status !== "pass" ||
        result.masked ||
        result.passed !== 100 ||
        result.totalSteps !== 100 * (name === "consent" ? 12 : 16)
      )
        throw new Error("Incomplete or failed model: " + name);
      console.log(
        JSON.stringify({
          model: result.testId,
          passed: result.passed,
          steps: result.totalSteps,
          seeds: result.seeds.map((s) => s.seed),
        }),
      );
    }
  }
}
try {
  for (const file of ["package.json", "bun.lock", "vitest.config.ts", "packages", "apps"]) {
    cpSync(join(source, file), join(scratch, file), { recursive: true });
  }
  symlinkSync(join(repo, "lab"), join(scratch, "lab"), "dir");
  for (const pkg of [
    "packages/sdk",
    "packages/apps",
    "packages/ui",
    "apps/local/server",
    "apps/hosted/server",
    "apps/hosted/web",
  ]) {
    for (const name of ["src", "node_modules", "package.json"]) {
      const from = join(repo, pkg, name);
      if (controls && pkg === "packages/sdk" && name === "src")
        cpSync(from, join(scratch, pkg, name), { recursive: true });
      else if (existsSync(from))
        symlinkSync(from, join(scratch, pkg, name), name === "package.json" ? "file" : "dir");
    }
  }
  required("bun", ["install", "--frozen-lockfile", "--ignore-scripts"]);
  if (controls || mode === "--tear") tear();
  else if (mode === "--typecheck") {
    writeFileSync(
      join(scratch, "tsconfig.json"),
      JSON.stringify({
        extends: join(repo, "tsconfig.json"),
        compilerOptions: { typeRoots: [join(repo, "node_modules/@types")] },
        include: ["packages/*/test/**/*", "apps/*/*/test/**/*", "vitest.config.ts"],
        exclude: [],
      }),
    );
    process.exitCode = run(join(repo, "node_modules/.bin/tsc"), ["--project", "tsconfig.json"]);
  } else
    process.exitCode = run(process.execPath, [
      "node_modules/vitest/vitest.mjs",
      "run",
      "-c",
      "vitest.config.ts",
      ...process.argv.slice(3),
    ]);
} finally {
  rmSync(scratch, { recursive: true, force: true });
}
