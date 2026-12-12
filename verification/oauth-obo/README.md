# OAuth On-Behalf-Of verification

These tests exercise [Executor PR #2662](https://github.com/UsefulSoftwareCo/executor/pull/2662) at [586c90b](https://github.com/UsefulSoftwareCo/executor/commit/586c90b6a367fa9f90ad150060fee831ace529fe). The verification branch adds only this directory to that tree. The PR has no dependency on Oracles or Tear.

| Check                                               | Observed result                         | What the check observes                                                                    |
| --------------------------------------------------- | --------------------------------------- | ------------------------------------------------------------------------------------------ |
| [Oracles](#oracles)                                 | 19 properties, 469 passing Vitest cases | Grant declarations, HTTP requests, account ownership, renewal, redaction and connect forms |
| [Tear consent](packages/sdk/test/consent.tear.ts)   | 100 sequences, 1,200 steps              | Destination, client, scopes, subject token sent and account binding after each action      |
| [Tear renewal](packages/sdk/test/renewal.tear.ts)   | 100 sequences, 1,600 steps              | Cached credential, requested grant, refresh rotation, fallback and retry delay             |
| [Reports app](packages/sdk/test/reports.example.ts) | 1 passing integration test              | Two accounts calling the same tool through the credential proxy                            |
| [PostgreSQL](postgres.mjs)                          | 28 passing SDK tests                    | The PR's SDK suite against PostgreSQL 17.12                                                |
| [Concurrent reconnects](race.mjs)                   | One of two bindings accepted            | A second binding would complete a cycle across four accounts                               |

[Run counts and seeds](results.json) distinguish generated histories, test cases and model steps. The PostgreSQL run exercises existing SDK tests again on a different database. These counts overlap.

## Reproduce

From the root of this verification checkout, use Node.js 26.14.0 and Bun 1.4.4. The runner installs the pinned test dependencies under a temporary directory and links the checkout's source and dependencies into it. A cold cache needs registry access. The tests use synthetic credentials and simulated OAuth servers. No OAuth tenant or live API is required.

```sh
bun install --frozen-lockfile
bun run apps:build
suite=verification/oauth-obo
node "$suite/run.mjs" "$PWD" --typecheck
ORACLE_SEED=2662 node "$suite/run.mjs" "$PWD"
node "$suite/run.mjs" "$PWD" --tear
node "$suite/run.mjs" "$PWD" --tear-controls
OBO_REPORTS_EXAMPLE=1 node "$suite/run.mjs" "$PWD"
```

To check another checkout, pass its absolute path in place of `"$PWD"` after installing and building there. To verify the production tree matches the reviewed commit, run the following from the verification branch.

```sh
git diff --exit-code 586c90b6a367fa9f90ad150060fee831ace529fe HEAD -- . ':(exclude)verification/oauth-obo/**'
```

The repository's focused tests also passed in an isolated network namespace. Run them separately with the following command.

```sh
LAB_SEED=1144946679 bun run test packages/sdk/test/oauth-obo.test.ts \
  packages/sdk/test/storage-versions.test.ts apps/hosted/server/test/oauth-obo-access.test.ts \
  lab/test/okta-provider.test.ts lab/test/oauth-provider.test.ts --maxWorkers=2
```

## Oracles

The properties predict results independently of the implementation. They include fixed examples, generated histories, determinism checks and calibrations that deliberately corrupt observations. Use `ORACLE_SEED=2662` to reproduce the generated portion or omit it to draw new seeds. Extra arguments go to Vitest.

- [Provider declarations](packages/apps/test/oauth-obo-declaration.oracle.ts) cover valid and rejected configurations for [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693) and [RFC 7523](https://www.rfc-editor.org/rfc/rfc7523).
- [Exchange and renewal](packages/sdk/test/oauth-obo.oracle.ts), [consent and account lifecycle](packages/sdk/test/oauth-obo-authority.oracle.ts) and [SDK surfaces](packages/sdk/test/oauth-obo-surface.oracle.ts) use PGlite and a controlled clock. The [SDK fixture](packages/sdk/test/oauth-obo-harness.ts) imports the clock directly, captures both JSON and form bodies and exposes stored state for assertions.
- [Local client selection](apps/local/server/test/oauth-obo-clients.oracle.ts), [local routes](apps/local/server/test/oauth-obo-routes.oracle.ts) and [hosted authorization](apps/hosted/server/test/oauth-obo-authz.oracle.ts) exercise product boundaries with simulated principals and account data.
- [Shared fields](packages/ui/test/oauth-obo-fields.oracle.tsx) and the [hosted form](apps/hosted/web/test/hosted-account-form-obo.oracle.tsx) mount React components in happy-dom with controlled query and selection inputs. Browser journeys run separately in the PR.
- The [Reports app](packages/sdk/test/reports/) checks that the handler sees opaque handles, that the proxy refuses a different app or destination and that each account gets only its own reports.

## Tear and negative controls

Each model runs 25 sequences per seed for seeds 2660 through 2663. The SDK starts each sequence with fresh tables and a controlled clock. The model predicts the allowed requests and state transitions. Tear compares those predictions with the SDK's replies, outbound requests and persisted state after each action.

The control commands change only a disposable source copy. An unexpected failure, a missing observation or a surviving change fails the command.

| Deliberate change                                                                                                               | Expected failure               | Observation                                                                                                    |
| ------------------------------------------------------------------------------------------------------------------------------- | ------------------------------ | -------------------------------------------------------------------------------------------------------------- |
| [Skip comparison with the approved exchange target](../../packages/sdk/test/breaks/sdk-oauth-obo.subject-account-consent.patch) | `only-approved-destination`    | The SDK posted a subject token with a new client ID without renewed consent. The model expected zero requests. |
| [Disable the rejection window](../../packages/sdk/test/breaks/sdk-oauth-obo.renew-rejected-window-and-taxonomy.patch)           | `renewal-outcome-and-posts`    | A rejection after 29,999 ms triggered another exchange with 1 ms left to wait.                                 |
| [Remove the owner lock](../../packages/sdk/test/breaks/sdk-oauth-obo.subject-account-cycle-under-concurrent-reconnects.patch)   | Concurrent reconnect assertion | Both transactions installed bindings and completed the cycle.                                                  |

The first two failures are expected output from `--tear-controls`. The runner checks the assertion name and exits successfully only when both changes are detected.

## PostgreSQL and concurrent reconnects

Run these commands on Linux with Docker and the `postgres:17-alpine` image available.

```sh
LAB_SEED=1570581270 LAB_PROPERTY_MODE=explore LAB_EXPLORE_SEED=2662 LAB_EXPLORE_SCALE=5 \
  node verification/oauth-obo/postgres.mjs "$PWD"
LAB_SEED=1570581270 node verification/oauth-obo/race.mjs "$PWD"
```

The runner uses an eight-connection pool and a temporary Unix socket. The container runs without networking and stores the database on tmpfs. The race fixture pauses the first writer before commit until PostgreSQL reports the second writer waiting on its lock or both writers reach the same point. The guarded run must return `completed` and `subject_token_unavailable`. The copy without the lock must return two `completed` results and fail the original assertion. A timeout fails verification.

These checks cover the modeled inputs and interleavings. They do not establish compatibility with a particular live issuer, tenant policy or every possible execution order.
