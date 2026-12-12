import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const pg = fileURLToPath(new URL("./postgres.mjs", import.meta.url));
const repo = process.argv[2] ?? process.cwd();

for (const [mode, evidence, outcome] of [
  ["guarded", "peer blocked by this transaction", ["completed", "subject_token_unavailable"]],
  ["mutant", "two uncommitted writes", ["completed", "completed"]],
]) {
  const child = spawnSync(process.execPath, [pg, repo, "--reporter=verbose"], {
    env: { ...process.env, OBO_PG_RACE: mode, NO_COLOR: "1" },
    encoding: "utf8",
    timeout: 300_000,
  });
  if (child.error) throw child.error;
  const output = child.stdout + child.stderr;
  const results = output.split("\n").filter((line) => line.includes("PG_RESULT"));
  const match =
    results.length > 0 &&
    results.every((line) => line.includes(JSON.stringify(outcome))) &&
    output.includes("PG_RACE " + evidence);
  const expected =
    mode === "guarded"
      ? child.status === 0 && /1 passed/.test(output)
      : child.status === 1 && /received|expected/i.test(output) && /1 failed/.test(output);
  if (!match || !expected) {
    console.error(output);
    throw new Error("Unexpected concurrency result for " + mode);
  }
  console.log(mode, evidence, JSON.stringify(outcome), `(${results.length} observations)`);
}
