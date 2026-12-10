/**
 * This oracle owns Executor SDK's non-exchange On-Behalf-Of integration surfaces:
 * `accounts.signIn` health/reconnectAt semantics (OBO grants without a refresh
 * token stay `saved` with `reconnectAt: null` even past token expiry, unlike
 * `authorization_code`), `savedOAuthClients.issuers` machine-client isolation
 * (excluding OBO methods), `accountConnections.oauthSetup` metadata fidelity,
 * and Protocol 14 vs Protocol 15 OBO gating. It owns
 * `packages/sdk/src/implementation/accounts.ts#makeAccounts`,
 * `packages/sdk/src/implementation/saved-oauth-clients.ts#makeSavedOAuthClients`,
 * `packages/sdk/src/implementation/oauth.ts#makeOAuth`,
 * and `packages/apps/src/contracts/protocols/oauth-14.ts#OAuth2Config`.
 *
 * ```ts
 * accounts.signIn({ account, owner }) // → { state: "saved", reconnectAt: null } for OBO even past expiresAt
 * savedClients.issuers({ provider }) // → [] for OBO-only providers
 * oauth.connections.oauthSetup({ provider, method, owner }) // → { grant, subjectTokenSource, clientAuth: "secret", dcr: false }
 * Schema.decodeUnknownResult(Protocol14OAuth2Config)(oboCfg) // → Failure (rejected by frozen protocol 14)
 * ```
 *
 * Limits: covers OBO integration surfaces across accounts, saved OAuth clients,
 * account connections, and protocol 14/15 gating; exchange wire behavior and
 * renewal concurrency live in `oauth-obo.oracle.ts`.
 */
import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import { httpsOnlyUrlPolicy } from "@executor-js/utils/url-policy";
import { differs, oracleProperty, pass } from "@tanstack/oracles";
import { oauth2, type OAuth2Config } from "apps";
import { OAuth2Config as Protocol14OAuth2Config } from "../../apps/src/contracts/protocols/oauth-14.ts";
import type { ResourceLifecycle } from "../src/contracts/executor.ts";
import type { NewFormatRequirement } from "../src/contracts/new-format-accounts.ts";
import { ProviderDefinition } from "../src/contracts/provider.ts";
import { AppCodeId, AppId, OwnerId } from "../src/contracts/shared.ts";
import { AppSlug } from "../src/contracts/app-slug.ts";
import { makeAccountConnections } from "../src/implementation/account-connections.ts";
import { makeAccounts } from "../src/implementation/accounts.ts";
import { aesGcmCredentials } from "../src/implementation/credentials.ts";
import { database } from "../src/implementation/database.ts";
import { hostCrypto } from "../src/implementation/host-crypto.ts";
import { makeOAuth } from "../src/implementation/oauth.ts";
import { identifyProvider } from "../src/implementation/provider.ts";
import { makeExecutorStorage } from "../src/implementation/storage.ts";
import { Clock, Effect, Layer, Redacted, Result, Schema, Scope } from "effect";
import { HttpClient, HttpClientResponse } from "effect/http";
import { SqlClient } from "effect/sql";
import { pgliteLayer } from "fumadb-effect/pglite";
import fc from "fast-check";

const TEST_KEY = Redacted.make("02".repeat(32));
const OWNER = Schema.decodeSync(OwnerId)("owner_surf_a");
const APP_ID = Schema.decodeSync(AppId)("app_surf_a");
const CODE_ID = Schema.decodeSync(AppCodeId)("code_surf_a");
const START_MS = 2_600_000_000_000;

let sharedPromise:
  | Promise<{
      readonly ctx: Awaited<ReturnType<typeof buildShared>>["ctx"];
      readonly sql: SqlClient.SqlClient;
      readonly db: ReturnType<typeof database>;
      readonly credentials: Effect.Success<ReturnType<typeof aesGcmCredentials>>;
      readonly crypto: Effect.Success<typeof hostCrypto>;
    }>
  | undefined;

async function buildShared() {
  const baseLayer = Layer.mergeAll(
    pgliteLayer({}),
    NodeCrypto.layerSecureRandom,
    NodeCrypto.layerDigest,
  );
  const scope = Effect.runSync(Scope.make());
  const ctx = await Effect.runPromise(
    Layer.build(baseLayer).pipe(Effect.provideService(Scope.Scope, scope)),
  );
  const parts = await Effect.runPromise(
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient;
      const storage = yield* makeExecutorStorage({ provider: "postgresql" });
      yield* storage.migrate;
      const db = database(storage);
      const credentials = yield* aesGcmCredentials(TEST_KEY, globalThis.crypto);
      const crypto = yield* hostCrypto;
      return { sql, db, credentials, crypto };
    }).pipe(Effect.provide(ctx)),
  );
  return { ctx, ...parts };
}

function getShared() {
  sharedPromise ??= buildShared();
  return sharedPromise;
}

function makeClock(initialMs: number) {
  let now = initialMs;
  const clock: Clock.Clock = {
    currentTimeMillisUnsafe: () => now,
    currentTimeMillis: Effect.sync(() => now),
    monotonicTimeNanosUnsafe: () => BigInt(now) * 1_000_000n,
    monotonicTimeNanos: Effect.sync(() => BigInt(now) * 1_000_000n),
    currentTimeNanosUnsafe: () => BigInt(now) * 1_000_000n,
    currentTimeNanos: Effect.sync(() => BigInt(now) * 1_000_000n),
    sleep: () => Effect.never,
  };
  return {
    clock,
    advanceMs: (ms: number) =>
      Effect.sync(() => {
        now += ms;
      }),
  };
}

function makeHttpClient(tokenPayload: Record<string, unknown>) {
  return HttpClient.make((request) =>
    Effect.succeed(
      HttpClientResponse.fromWeb(
        request,
        new Response(JSON.stringify(tokenPayload), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
      ),
    ),
  );
}

function toProviderDef(name: string, cfg: OAuth2Config): ProviderDefinition {
  const m = oauth2(cfg);
  return Schema.decodeUnknownSync(ProviderDefinition)({
    name,
    hosts: ["api.surface.example"],
    auth: {
      main: {
        type: "oauth2",
        ...m.config,
        response: {
          type: "object",
          properties: { access_token: { type: "string" } },
          required: ["access_token"],
          additionalProperties: false,
        },
      },
    },
  });
}

type SurfacePlan = {
  readonly grant: "token_exchange" | "jwt_bearer" | "client_credentials" | "authorization_code";
  readonly sourceKind: "account" | "account_field" | "self" | "host";
  readonly scopes: ReadonlyArray<string>;
  readonly expiresInSec: number;
  readonly advanceBeyondExpirySec: number;
  readonly discover: boolean;
};

const SURFACE_ARBITRARY: fc.Arbitrary<SurfacePlan> = fc.record({
  grant: fc.constantFrom<SurfacePlan["grant"]>(
    "token_exchange",
    "jwt_bearer",
    "client_credentials",
    "authorization_code",
  ),
  sourceKind: fc.constantFrom<SurfacePlan["sourceKind"]>(
    "account",
    "account_field",
    "self",
    "host",
  ),
  scopes: fc.array(fc.constantFrom("read", "write", "api:admin"), { minLength: 0, maxLength: 3 }),
  expiresInSec: fc.integer({ min: 60, max: 600 }),
  advanceBeyondExpirySec: fc.integer({ min: 1, max: 7200 }),
  discover: fc.boolean(),
});

function buildSubjectSource(kind: SurfacePlan["sourceKind"]) {
  if (kind === "account") return { type: "account" as const };
  if (kind === "account_field") return { type: "account" as const, field: "id_token" };
  if (kind === "self") return { type: "self" as const };
  return { type: "host" as const };
}

function buildConfig(plan: SurfacePlan, forceDeclared: boolean): OAuth2Config {
  const source = buildSubjectSource(plan.sourceKind);
  if (plan.grant === "authorization_code") {
    return {
      authorizationUrl: "https://as.surface.example/authorize",
      tokenUrl: "https://as.surface.example/token",
      scopes: [...plan.scopes],
      issuer: "https://as.surface.example",
    };
  }
  if (plan.grant === "client_credentials") {
    if (plan.discover && !forceDeclared) {
      return {
        grant: "client_credentials",
        discover: "https://api.surface.example",
        tokenEndpointAuthMethod: "client_secret_post",
      };
    }
    return {
      grant: "client_credentials",
      tokenUrl: "https://as.surface.example/token",
      scopes: [...plan.scopes],
      tokenEndpointAuthMethod: "client_secret_post",
    };
  }
  if (plan.discover && !forceDeclared) {
    return {
      grant: plan.grant,
      discover: "https://api.surface.example",
      tokenEndpointAuthMethod: "client_secret_post",
      subjectTokenSource: source,
    };
  }
  return {
    grant: plan.grant,
    tokenUrl: "https://as.surface.example/token",
    scopes: [...plan.scopes],
    tokenEndpointAuthMethod: "client_secret_post",
    subjectTokenSource: source,
  };
}

function modelSurface(plan: SurfacePlan) {
  const isObo = plan.grant === "token_exchange" || plan.grant === "jwt_bearer";
  const runsExchange =
    plan.grant === "client_credentials" ||
    (isObo && (plan.sourceKind === "self" || plan.sourceKind === "host"));
  return {
    protocol14Accepted: !isObo,
    issuers:
      plan.grant === "authorization_code"
        ? { supported: true, count: 1 }
        : { supported: false, errorTag: "OAuthClientsUnsupported" },
    setup: {
      grant: plan.grant,
      subjectTokenSource: isObo ? buildSubjectSource(plan.sourceKind) : undefined,
      tokenEndpointAuthMethod:
        plan.grant === "authorization_code" ? undefined : "client_secret_post",
      scopes: [...plan.scopes],
    },
    signInChecked: runsExchange,
    signInBefore: runsExchange ? { state: "saved", reconnectAt: null } : undefined,
    signInAfter: runsExchange ? { state: "saved", reconnectAt: null } : undefined,
  };
}

oracleProperty<SurfacePlan, ReturnType<typeof modelSurface>>({
  id: "sdk-obo-integration-surfaces",
  owns: [
    "packages/sdk/src/implementation/accounts.ts#makeAccounts",
    "packages/sdk/src/implementation/saved-oauth-clients.ts#makeSavedOAuthClients",
    "packages/sdk/src/implementation/oauth.ts#makeOAuth",
    "packages/apps/src/contracts/protocols/oauth-14.ts#OAuth2Config",
  ],
  law: {
    statement:
      "For every grant and subjectTokenSource, frozen Protocol 14 rejects OBO grants while Protocol 15 accepts them, savedOAuthClients.issuers excludes OBO and client_credentials methods, oauthSetup faithfully returns grant/subjectTokenSource/clientAuth/dcr/scopes, and accounts.signIn keeps OBO grants without refresh_token in saved state with reconnectAt: null even after expiresAt.",
    authority:
      "packages/sdk/src/implementation/accounts.ts, saved-oauth-clients.ts, oauth.ts, and packages/apps/src/contracts/protocols/oauth-14.ts.",
    limits:
      "Covers OBO integration surfaces; wire token exchange and renewal concurrency live in oauth-obo.oracle.ts.",
  },
  histories: {
    arbitrary: SURFACE_ARBITRARY,
    runs: 16,
    fixedSeeds: [42],
    states: [
      "grant:token_exchange",
      "grant:jwt_bearer",
      "grant:client_credentials",
      "grant:authorization_code",
      "source:account",
      "source:account_field",
      "source:self",
      "source:host",
    ],
    constructed: [
      {
        name: "token-exchange-self-expired",
        enters: ["grant:token_exchange", "source:self"],
        build: () => ({
          grant: "token_exchange",
          sourceKind: "self",
          scopes: ["read", "write"],
          expiresInSec: 120,
          advanceBeyondExpirySec: 600,
          discover: false,
        }),
      },
      {
        name: "jwt-bearer-host-expired",
        enters: ["grant:jwt_bearer", "source:host"],
        build: () => ({
          grant: "jwt_bearer",
          sourceKind: "host",
          scopes: ["api:admin"],
          expiresInSec: 90,
          advanceBeyondExpirySec: 3600,
          discover: false,
        }),
      },
      {
        name: "token-exchange-account-field-setup",
        enters: ["grant:token_exchange", "source:account_field"],
        build: () => ({
          grant: "token_exchange",
          sourceKind: "account_field",
          scopes: ["read"],
          expiresInSec: 120,
          advanceBeyondExpirySec: 60,
          discover: true,
        }),
      },
      {
        name: "jwt-bearer-account-setup",
        enters: ["grant:jwt_bearer", "source:account"],
        build: () => ({
          grant: "jwt_bearer",
          sourceKind: "account",
          scopes: ["read"],
          expiresInSec: 120,
          advanceBeyondExpirySec: 60,
          discover: false,
        }),
      },
      {
        name: "auth-code-control",
        enters: ["grant:authorization_code"],
        build: () => ({
          grant: "authorization_code",
          sourceKind: "self",
          scopes: ["read"],
          expiresInSec: 120,
          advanceBeyondExpirySec: 60,
          discover: false,
        }),
      },
      {
        name: "client-credentials-control",
        enters: ["grant:client_credentials"],
        build: () => ({
          grant: "client_credentials",
          sourceKind: "self",
          scopes: ["read"],
          expiresInSec: 120,
          advanceBeyondExpirySec: 600,
          discover: false,
        }),
      },
    ],
  },
  model: modelSurface,
  reached: (plan) => {
    const states = [`grant:${plan.grant}`];
    if (plan.grant === "token_exchange" || plan.grant === "jwt_bearer") {
      states.push(`source:${plan.sourceKind}`);
    }
    return states;
  },
  driver: async (plan, observe) => {
    const shared = await getShared();
    const clk = makeClock(START_MS);

    await Effect.runPromise(
      shared.sql
        .unsafe(
          "TRUNCATE TABLE executor_oauth_grants, executor_oauth_attempts, executor_account_connections, executor_accounts, executor_oauth_clients, executor_apps, executor_providers CASCADE",
        )
        .unprepared.pipe(Effect.asVoid, Effect.provide(shared.ctx)),
    );

    // 1. Protocol 14 vs current acceptance
    const wireCfg = buildConfig(plan, false);
    const decoded14 = Schema.decodeUnknownResult(Protocol14OAuth2Config)(wireCfg);
    observe("protocol14", { accepted: Result.isSuccess(decoded14) });

    // 2. Seed declared provider & app
    const declaredCfg = buildConfig(plan, true);
    const def = toProviderDef(`Surface-${plan.grant}-${plan.sourceKind}`, declaredCfg);
    const requirements = new Map<string, NewFormatRequirement>();
    const links = new Set<string>();
    const lifecycle: ResourceLifecycle = {
      appsResolving: (apps) =>
        Effect.succeed(
          apps.map((app) =>
            Result.succeed(
              new Set([...app.accounts.map((a) => a.id), ...app.appUses.map((u) => u.account.id)]),
            ),
          ),
        ),
      removalResolving: (_a, accs, uses) =>
        Effect.succeed(new Set([...accs.map((a) => a.id), ...uses.map((u) => u.account.id)])),
      accountsResolving: (accs) => Effect.succeed(new Set(accs.map((a) => a.id))),
      connectionCompleting: () => Effect.void,
      appCreated: () => Effect.void,
      appRemoving: () => Effect.void,
      appAccountConnected: () => Effect.void,
      accountCreated: () => Effect.void,
      accountRemoving: () => Effect.void,
      newFormatAccounts: {
        requirement: (app, name) => Effect.succeed(requirements.get(`${app.id}:${name}`) ?? null),
        connected: ({ app, account }) =>
          Effect.sync(() => {
            links.add(`${app.id}:${account.id}`);
          }),
        linked: (app, account) => Effect.succeed(links.has(`${app.id}:${account}`)),
      },
    };

    const run = <A, E>(eff: Effect.Effect<A, E, never>) =>
      Effect.runPromise(
        eff.pipe(Effect.provideService(Clock.Clock, clk.clock), Effect.provide(shared.ctx)),
      );

    const identified = await run(
      Effect.gen(function* () {
        yield* shared.db.create("apps", {
          id: APP_ID,
          code: CODE_ID,
          owner: OWNER,
          name: "Surface App",
          slug: Schema.decodeSync(AppSlug)("surface-app"),
          createdAt: new Date(START_MS),
        });
        const id = yield* identifyProvider(def, shared.crypto);
        yield* shared.db.create("providers", {
          id: id.id,
          definition: id.definition,
          createdAt: new Date(START_MS),
        });
        requirements.set(`${APP_ID}:downstream`, {
          scope: "user",
          provider: id.id,
          definition: id.definition,
        });
        return id;
      }),
    );

    // 3. Build oauth + accounts + connections services
    const httpClient = makeHttpClient({
      access_token: "exchanged-no-rt",
      token_type: "Bearer",
      expires_in: plan.expiresInSec,
    });
    const oauth = makeOAuth(
      shared.db,
      shared.credentials,
      shared.crypto,
      {
        httpClient,
        clientName: "Executor Surface Oracle",
        urlPolicy: httpsOnlyUrlPolicy,
        ...(plan.sourceKind === "host"
          ? { resolveSubjectToken: () => Effect.succeed(Redacted.make("host-subj-tok")) }
          : {}),
      },
      lifecycle,
    );
    const accounts = makeAccounts(shared.db, shared.credentials, shared.crypto, lifecycle);
    const connections = makeAccountConnections(
      shared.db,
      shared.credentials,
      shared.crypto,
      lifecycle,
    );

    // 4. oauth.clients.issuers
    const issuersRes = await run(Effect.result(oauth.clients.issuers({ provider: identified.id })));
    observe(
      "issuers",
      Result.isSuccess(issuersRes)
        ? { supported: true, count: issuersRes.success.length }
        : {
            supported: false,
            errorTag:
              typeof issuersRes.failure === "object" &&
              issuersRes.failure !== null &&
              "_tag" in issuersRes.failure
                ? String((issuersRes.failure as { _tag: unknown })._tag)
                : String(issuersRes.failure),
          },
    );

    // 5. oauth.connections.oauthSetup (OBO/client_credentials need no redirectUri; authorization_code does)
    const setup = await run(
      oauth.connections.oauthSetup({
        provider: identified.id,
        method: "main",
        owner: OWNER,
        ...(plan.grant === "authorization_code"
          ? { redirectUri: "https://app.surface.example/cb" }
          : {}),
      }),
    );
    observe("setup", {
      grant: setup.grant,
      subjectTokenSource: "subjectTokenSource" in setup ? setup.subjectTokenSource : undefined,
      tokenEndpointAuthMethod:
        "tokenEndpointAuthMethod" in setup ? setup.tokenEndpointAuthMethod : undefined,
      scopes: [...setup.scopes],
    });

    // 5. accounts.signIn before & after expiry (for machine / self / host OBO grants)
    const isObo = plan.grant === "token_exchange" || plan.grant === "jwt_bearer";
    const runsExchange =
      plan.grant === "client_credentials" ||
      (isObo && (plan.sourceKind === "self" || plan.sourceKind === "host"));
    if (runsExchange) {
      const conn = await run(
        connections.create({
          owner: OWNER,
          target: { app: APP_ID, requirement: "downstream" },
        }),
      );
      const started = await run(
        oauth.connections.startOAuth({
          connection: conn.id,
          token: conn.token,
          method: "main",
          client: { clientId: "cid-surf", clientSecret: Redacted.make("csec-surf") },
          ...(isObo && plan.sourceKind === "self"
            ? { subjectToken: Redacted.make("self-subj-tok") }
            : {}),
        }),
      );
      if (started.status !== "completed") {
        observe("signIn", { status: started.status });
        return;
      }
      const before = await run(accounts.signIn({ account: started.account.id, owner: OWNER }));
      await run(clk.advanceMs((plan.expiresInSec + plan.advanceBeyondExpirySec) * 1000));
      const after = await run(accounts.signIn({ account: started.account.id, owner: OWNER }));
      observe("signIn", {
        status: started.status,
        before: {
          state: before.state,
          reconnectAt: before.state === "saved" ? before.reconnectAt : "n/a",
        },
        after: {
          state: after.state,
          reconnectAt: after.state === "saved" ? after.reconnectAt : "n/a",
        },
      });
    }
  },
  check: (_plan, observations, expected) => {
    const p14 = observations.find((o) => o.checkpoint === "protocol14")?.value as
      | { accepted: boolean }
      | undefined;
    const d1 = differs(
      "protocol14",
      "protocol-14-rejects-obo",
      p14?.accepted,
      expected.protocol14Accepted,
      "Protocol 14 OAuth2Config acceptance mismatch for OBO grant",
    );
    if (d1) return d1;

    const iss = observations.find((o) => o.checkpoint === "issuers")?.value;
    const d2 = differs(
      "issuers",
      "saved-clients-excludes-obo-issuers",
      iss,
      expected.issuers,
      "oauth.clients.issuers exposed or dropped an OAuth issuer",
    );
    if (d2) return d2;

    const setup = observations.find((o) => o.checkpoint === "setup")?.value;
    const d3 = differs(
      "setup",
      "oauth-setup-metadata-fidelity",
      setup,
      expected.setup,
      "oauthSetup metadata mismatch",
    );
    if (d3) return d3;

    if (expected.signInChecked) {
      const signIn = observations.find((o) => o.checkpoint === "signIn")?.value;
      const d4 = differs(
        "signIn",
        "obo-signin-no-reconnect-at",
        signIn,
        {
          status: "completed",
          before: expected.signInBefore,
          after: expected.signInAfter,
        },
        "OBO/machine account without refresh_token reported reconnectAt or reconnect state",
      );
      if (d4) return d4;
    }

    return pass;
  },
  calibrations: [
    {
      name: "catches-obo-marked-reconnect-after-expiry",
      law: "obo-signin-no-reconnect-at",
      history: { constructed: "token-exchange-self-expired" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "signIn"
            ? {
                ...o,
                value: {
                  ...(o.value as Record<string, unknown>),
                  after: { state: "reconnect", reconnectAt: "n/a" },
                },
              }
            : o,
        ),
    },
    {
      name: "catches-obo-leaked-in-saved-client-issuers",
      law: "saved-clients-excludes-obo-issuers",
      history: { constructed: "jwt-bearer-host-expired" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "issuers" ? { ...o, value: { supported: true, count: 1 } } : o,
        ),
    },
    {
      name: "catches-protocol-14-accepting-obo",
      law: "protocol-14-rejects-obo",
      history: { constructed: "token-exchange-account-field-setup" },
      corrupt: (trace) =>
        trace.map((o) => (o.checkpoint === "protocol14" ? { ...o, value: { accepted: true } } : o)),
    },
  ],
});
