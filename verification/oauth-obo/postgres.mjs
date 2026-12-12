import {
  cpSync,
  existsSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { spawnSync, execFileSync } from "node:child_process";
import { join } from "node:path";
import { tmpdir } from "node:os";

const repo = realpathSync(process.argv[2] ?? process.cwd());
const sdk = join(repo, "packages/sdk");
const pg = join(repo, "packages/fumadb-effect/node_modules/@effect/sql-pg/dist/index.js");
const harness = join(sdk, "test/oauth-obo-harness.ts");
if (!existsSync(harness) || !existsSync(pg))
  throw new Error("Pass a checkout of PR 2662 after running bun install and bun run apps:build.");
const root = mkdtempSync(join(tmpdir(), "obo-pg-"));
const scratch = join(root, "sdk");
const race = process.env.OBO_PG_RACE;
const raceTest = "sdk-oauth-obo.subject-account-cycle-under-concurrent-reconnects";
if (race && !["guarded", "mutant"].includes(race)) throw new Error("Invalid race mode");
const socket = join(scratch, "sock");
const run = (cmd, args) => execFileSync(cmd, args, { encoding: "utf8" }).trim();
const vitest = join(repo, "node_modules/vitest/vitest.mjs");
let container;
try {
  mkdirSync(scratch);
  symlinkSync(join(repo, "node_modules"), join(root, "node_modules"), "dir");
  mkdirSync(socket);
  mkdirSync(join(scratch, "test"));
  symlinkSync(join(sdk, "node_modules"), join(scratch, "node_modules"), "dir");
  if (race === "mutant") {
    cpSync(join(sdk, "src"), join(scratch, "src"), { recursive: true });
    execFileSync("git", ["apply", "-p2", join(sdk, "test/breaks", raceTest + ".patch")], {
      cwd: root,
    });
  } else symlinkSync(join(sdk, "src"), join(scratch, "src"), "dir");
  for (const name of ["oauth-obo.test.ts", "oauth-obo.verifies.ts"])
    cpSync(join(sdk, "test", name), join(scratch, "test", name));
  writeFileSync(join(scratch, "package.json"), JSON.stringify({ private: true, type: "module" }));
  writeFileSync(
    join(scratch, "vitest.config.ts"),
    'export default {root: import.meta.dirname, test:{include:["test/*.test.ts"],testTimeout:300000,hookTimeout:300000,pool:"forks",maxWorkers:1,retry:0,bail:1}};',
  );
  const original = readFileSync(harness, "utf8");
  let live = original
    .replace(
      'import { pgliteLayer } from "fumadb-effect/pglite";',
      "import { PgClient } from " + JSON.stringify(pg) + ";",
    )
    .replace(
      "  const context = yield* Layer.build(",
      "  yield* makeControlledClock(startTime);\n  const context = yield* Layer.build(",
    )
    .replace(
      "pgliteLayer({})",
      "PgClient.layer({ host:" +
        JSON.stringify(socket) +
        ', database:"oboverify", username:"postgres", maxConnections:8, idleTimeout:86_400_000, applicationName:"obo-check" })',
    );
  if (
    !live.includes("PgClient.layer(") ||
    live.includes("pgliteLayer") ||
    !live.includes("  yield* makeControlledClock(startTime);")
  )
    throw new Error("Unexpected fixture version");
  if (race) {
    const insert = "            advisoryLocksAtSave.push(rows[0]?.held ?? 0);";
    if (!live.includes(insert)) throw new Error("No pre-commit hook");
    live = live.replace(
      insert + "\n          }),",
      insert +
        "\n            return advisoryLocksAtSave.length;\n          })," +
        `
          Effect.flatMap((save) => Effect.gen(function* () {
            if (save !== 6) return;
            const deadline = performance.now() + 20_000;
            while (performance.now() < deadline) {
              if (advisoryLocksAtSave.length > 6) {
                console.info("PG_RACE two uncommitted writes");
                return;
              }
              const waiters = yield* sql\`
                SELECT pid FROM pg_locks
                WHERE locktype = 'advisory' AND NOT granted
                  AND pg_backend_pid() = ANY(pg_blocking_pids(pid))\`;
              if (waiters.length > 0) {
                console.info("PG_RACE peer blocked by this transaction");
                return;
              }
              yield* Effect.promise(() => new Promise((done) => setTimeout(done, 5)));
            }
            return yield* Effect.die(new Error("No concurrent transactions observed"));
          })),`,
    );
    if (!live.includes("PG_RACE two")) throw new Error("Could not add the pre-commit hook");
    const test = join(scratch, "test/oauth-obo.test.ts");
    const source = readFileSync(test, "utf8");
    const point = "          expect(closingFour.toSorted())";
    if (!source.includes(point)) throw new Error("Missing concurrent result assertion");
    writeFileSync(
      test,
      source.replace(
        point,
        '          console.info("PG_RESULT", JSON.stringify(closingFour.toSorted()));\n' + point,
      ),
    );
  }
  writeFileSync(join(scratch, "test/oauth-obo-harness.ts"), live);
  container = run("docker", [
    "run",
    "--rm",
    "-d",
    "--network",
    "none",
    "--mount",
    "type=bind,src=" + socket + ",dst=/var/run/postgresql",
    "--tmpfs",
    "/var/lib/postgresql/data:rw,size=512m",
    "-e",
    "POSTGRES_HOST_AUTH_METHOD=trust",
    "-e",
    "POSTGRES_DB=oboverify",
    "postgres:17-alpine",
    "-c",
    "listen_addresses=",
    "-c",
    "unix_socket_permissions=0777",
  ]);
  run("docker", [
    "exec",
    container,
    "sh",
    "-ec",
    'for n in $(seq 1 120); do if [ "$(cat /proc/1/comm)" = postgres ] && pg_isready -q -U postgres -d oboverify; then exit 0; fi; sleep 1; done; exit 1',
  ]);
  console.log(
    run("docker", [
      "exec",
      container,
      "psql",
      "-At",
      "-U",
      "postgres",
      "-d",
      "oboverify",
      "-c",
      "SHOW server_version",
    ]),
  );
  const out = spawnSync(
    process.execPath,
    [vitest, "run", "--config", join(scratch, "vitest.config.ts"), ...process.argv.slice(3)],
    {
      cwd: repo,
      stdio: "inherit",
      env: {
        ...process.env,
        LAB_RESULTS_DIR: join(scratch, "results"),
        ...(race ? { LAB_BREAK_TEST: raceTest } : {}),
        LAB_SEED: process.env.LAB_SEED ?? "1570581270",
      },
    },
  );
  if (out.error) throw out.error;
  process.exitCode = out.status ?? 1;
} finally {
  if (container) run("docker", ["stop", "-t", "5", container]);
  rmSync(root, { recursive: true, force: true });
}
