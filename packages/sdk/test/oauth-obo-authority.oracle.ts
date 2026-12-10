/**
 * This oracle owns Executor SDK's OBO trust-boundary and lifecycle authority
 * invariants:
 * - `{ type: "account" }` accepts ONLY `oauth2` upstream accounts (rejecting
 *   `secrets`/API-key accounts with `subject_token_unavailable`) and extracts
 *   the exact named field (`access_token` or `id_token`).
 * - `resolveSubjectToken` for `{ type: "host" }` receives the exact downstream
 *   `tokenEndpoint` URL.
 * - `windowed: true` on `exchangeOboWithUpstreamRetry` bounds upstream
 *   refresh-token rotations to at most 1 per 30s window across consecutive
 *   downstream `invalid_grant` rejections (A4).
 * - `accounts.remove` refuses to delete an upstream account with `AccountSubjectInUse`
 *   (409) naming its dependent OBO accounts, and succeeds once dependents are
 *   removed (A5).
 * - Reconnecting an `{ type: "account" }` OBO grant with `subjectAccount` omitted
 *   preserves the previously bound upstream account.
 * - `lifecycle.accountsResolving` refusal blocks upstream credential read and
 *   prevents any downstream token POST.
 *
 * It owns `packages/sdk/src/implementation/oauth.ts#makeOAuth` and
 * `packages/sdk/src/implementation/accounts.ts#makeAccounts`.
 *
 * Limits: tests SDK-level enforcement directly against real PGlite storage;
 * HTTP browser-session headers live in the Hosted and Local server oracles.
 */
import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import { httpsOnlyUrlPolicy } from "@executor-js/utils/url-policy";
import { differs, oracleProperty, pass } from "@tanstack/oracles";
import { oauth2, type OAuth2Config } from "apps";
import { SubjectAccountConsent, type ResourceLifecycle } from "../src/contracts/executor.ts";
import type { NewFormatRequirement } from "../src/contracts/new-format-accounts.ts";
import type { OAuthOptions } from "../src/contracts/oauth.ts";
import { ProviderDefinition } from "../src/contracts/provider.ts";
import { AccountId, AppCodeId, AppId, HttpUrl, OwnerId } from "../src/contracts/shared.ts";
import { AppSlug } from "../src/contracts/app-slug.ts";
import { makeAccountConnections } from "../src/implementation/account-connections.ts";
import { makeAccounts } from "../src/implementation/accounts.ts";
import { aesGcmCredentials } from "../src/implementation/credentials.ts";
import { database } from "../src/implementation/database.ts";
import { hostCrypto } from "../src/implementation/host-crypto.ts";
import { makeOAuth } from "../src/implementation/oauth.ts";
import { identifyProvider } from "../src/implementation/provider.ts";
import { makeExecutorStorage } from "../src/implementation/storage.ts";
import { Clock, Effect, Layer, Redacted, Result, Schema, Scope, Stream } from "effect";
import { HttpClient, HttpClientResponse } from "effect/http";
import { SqlClient } from "effect/sql";
import { pgliteLayer } from "fumadb-effect/pglite";
import fc from "fast-check";

const TEST_KEY = Redacted.make("03".repeat(32));
const OWNER = Schema.decodeSync(OwnerId)("owner_auth_a");
const APP_ID = Schema.decodeSync(AppId)("app_auth_a");
const CODE_ID = Schema.decodeSync(AppCodeId)("code_auth_a");
const BROKER_APP = { id: APP_ID, owner: OWNER } as const;
const START_MS = 2_700_000_000_000;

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

interface RecordedReq {
  readonly url: string;
  readonly form: Readonly<Record<string, string>>;
}

function readReqBody(request: {
  readonly body:
    | { readonly _tag: "Empty" }
    | { readonly _tag: "Uint8Array"; readonly body: Uint8Array }
    | { readonly _tag: "Stream"; readonly stream: Stream.Stream<Uint8Array, unknown> }
    | { readonly _tag: "Raw"; readonly body: unknown }
    | { readonly _tag: "FormData"; readonly formData: FormData };
}): Effect.Effect<string> {
  if (request.body._tag === "Empty") return Effect.succeed("");
  if (request.body._tag === "Uint8Array")
    return Effect.succeed(new TextDecoder().decode(request.body.body));
  if (request.body._tag === "Stream")
    return Stream.runCollect(request.body.stream).pipe(
      Effect.map((chunks) => {
        const total = chunks.reduce((s, c) => s + c.byteLength, 0);
        const merged = new Uint8Array(total);
        let o = 0;
        for (const c of chunks) {
          merged.set(c, o);
          o += c.byteLength;
        }
        return new TextDecoder().decode(merged);
      }),
      Effect.orDie,
    );
  if (request.body._tag === "Raw") {
    const raw = request.body.body;
    if (typeof raw === "string") return Effect.succeed(raw);
    if (raw != null) return Effect.promise(() => new Response(raw as BodyInit).text());
  }
  return Effect.succeed("");
}

function jsonResp(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function toProviderDef(
  name: string,
  auth: Record<
    string,
    OAuth2Config | { readonly kind: "secrets"; readonly fields: readonly string[] }
  >,
): ProviderDefinition {
  const declaredAuth: Record<string, unknown> = {};
  for (const [k, cfg] of Object.entries(auth)) {
    if (!("kind" in cfg)) {
      const m = oauth2(cfg);
      declaredAuth[k] = {
        type: "oauth2",
        ...m.config,
        response: {
          type: "object",
          properties: {
            access_token: { type: "string" },
            id_token: { type: "string" },
          },
          required: ["access_token"],
          additionalProperties: true,
        },
      };
    } else {
      declaredAuth[k] = {
        type: "secrets",
        label: "Secret",
        fields: {
          type: "object",
          properties: Object.fromEntries(cfg.fields.map((f) => [f, { type: "string" }])),
          required: [...cfg.fields],
        },
      };
    }
  }
  return Schema.decodeUnknownSync(ProviderDefinition)({
    name,
    hosts: ["api.auth-ora.example"],
    auth: declaredAuth,
  });
}

async function createAuthorityHarness(args: {
  readonly responder: (req: RecordedReq) => Response;
  readonly oauthOpts?: Partial<OAuthOptions>;
  readonly allowAccount?: (id: AccountId) => boolean;
}) {
  const shared = await getShared();
  const clk = makeClock(START_MS);
  const recorded: RecordedReq[] = [];

  await Effect.runPromise(
    shared.sql
      .unsafe(
        "TRUNCATE TABLE executor_oauth_grants, executor_oauth_attempts, executor_account_connections, executor_accounts, executor_oauth_clients, executor_apps, executor_providers CASCADE",
      )
      .unprepared.pipe(Effect.asVoid, Effect.provide(shared.ctx)),
  );

  const httpClient = HttpClient.make((request, url) =>
    Effect.gen(function* () {
      const body = yield* readReqBody(request);
      const form: Record<string, string> = {};
      for (const [k, v] of new URLSearchParams(body).entries()) form[k] = v;
      const rec: RecordedReq = { url: url.href, form };
      recorded.push(rec);
      return HttpClientResponse.fromWeb(request, args.responder(rec));
    }),
  );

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
    accountsResolving: (accs) =>
      Effect.succeed(
        new Set(
          accs.filter((a) => (args.allowAccount ? args.allowAccount(a.id) : true)).map((a) => a.id),
        ),
      ),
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

  const connections = makeAccountConnections(
    shared.db,
    shared.credentials,
    shared.crypto,
    lifecycle,
  );
  const accounts = makeAccounts(shared.db, shared.credentials, shared.crypto, lifecycle);
  const oauth = makeOAuth(
    shared.db,
    shared.credentials,
    shared.crypto,
    {
      httpClient,
      clientName: "Executor Authority Oracle",
      urlPolicy: httpsOnlyUrlPolicy,
      ...args.oauthOpts,
    },
    lifecycle,
  );

  const registerSlot = (slot: string, def: ProviderDefinition) =>
    Effect.gen(function* () {
      const existingApp = yield* shared.db.findFirst("apps", {
        where: (b) => b("id", "=", APP_ID),
      });
      if (existingApp === null) {
        yield* shared.db.create("apps", {
          id: APP_ID,
          code: CODE_ID,
          owner: OWNER,
          name: "Authority App",
          slug: Schema.decodeSync(AppSlug)("authority-app"),
          createdAt: new Date(START_MS),
        });
      }
      const identified = yield* identifyProvider(def, shared.crypto);
      const existing = yield* shared.db.findFirst("providers", {
        where: (b) => b("id", "=", identified.id),
      });
      if (existing === null) {
        yield* shared.db.create("providers", {
          id: identified.id,
          definition: identified.definition,
          createdAt: new Date(START_MS),
        });
      }
      requirements.set(`${APP_ID}:${slot}`, {
        scope: "user",
        provider: identified.id,
        definition: identified.definition,
      });
      return identified;
    });

  const run = <A, E>(eff: Effect.Effect<A, E>, browserConsent = true) =>
    Effect.runPromise(
      eff.pipe(
        Effect.provide(shared.ctx),
        Effect.provideService(Clock.Clock, clk.clock),
        Effect.provideService(SubjectAccountConsent, browserConsent),
        Effect.result,
      ),
    );

  return { clk, recorded, connections, accounts, oauth, registerSlot, run };
}

// ============================================================================
// Oracle 1: A1 (oauth2-only upstream, exact field extraction, resolveSubjectToken.tokenEndpoint)
// ============================================================================
type TrustPlan = {
  readonly grant: "token_exchange" | "jwt_bearer";
  readonly upstreamKind: "secrets" | "oauth2";
  readonly field: "access_token" | "id_token";
};

const TRUST_ARBITRARY: fc.Arbitrary<TrustPlan> = fc.record({
  grant: fc.constantFrom<"token_exchange" | "jwt_bearer">("token_exchange", "jwt_bearer"),
  upstreamKind: fc.constantFrom<"secrets" | "oauth2">("secrets", "oauth2"),
  field: fc.constantFrom<"access_token" | "id_token">("access_token", "id_token"),
});

function modelTrust(plan: TrustPlan) {
  const ok = plan.upstreamKind === "oauth2";
  return {
    accountChainOk: ok,
    errorReason: ok ? null : "subject_token_unavailable",
    sentSubjectToken: ok ? (plan.field === "id_token" ? "up_id_jwt_77" : "up_access_tok_88") : null,
    downstreamPostCount: ok ? 1 : 0,
    hostCallbackSawTokenEndpoint: "https://as.downstream.example/token",
  };
}

oracleProperty<TrustPlan, ReturnType<typeof modelTrust>>({
  id: "obo-a1-oauth2-only-and-host-token-endpoint",
  owns: ["packages/sdk/src/implementation/oauth.ts#makeOAuth"],
  law: {
    statement:
      "For every OBO grant, { type: 'account' } accepts only oauth2 upstream accounts (rejecting secrets accounts with subject_token_unavailable before posting to downstream), extracts the exact declared field (access_token or id_token), and { type: 'host' } passes tokenEndpoint to OAuthOptions.resolveSubjectToken.",
    authority: "policy/src/invariants.ts and packages/sdk/src/implementation/oauth.ts.",
    limits: "Exercises SDK beginOAuth directly against PGlite storage.",
  },
  histories: {
    arbitrary: TRUST_ARBITRARY,
    runs: 16,
    fixedSeeds: [42],
    states: ["upstream:secrets", "upstream:oauth2:access_token", "upstream:oauth2:id_token"],
    constructed: [
      {
        name: "rejects-secrets-upstream",
        enters: ["upstream:secrets"],
        build: () => ({ grant: "token_exchange", upstreamKind: "secrets", field: "access_token" }),
      },
      {
        name: "accepts-oauth2-access-token",
        enters: ["upstream:oauth2:access_token"],
        build: () => ({ grant: "jwt_bearer", upstreamKind: "oauth2", field: "access_token" }),
      },
      {
        name: "accepts-oauth2-id-token",
        enters: ["upstream:oauth2:id_token"],
        build: () => ({ grant: "token_exchange", upstreamKind: "oauth2", field: "id_token" }),
      },
    ],
  },
  model: modelTrust,
  reached: (plan) =>
    plan.upstreamKind === "secrets" ? ["upstream:secrets"] : [`upstream:oauth2:${plan.field}`],
  driver: async (plan, observe) => {
    let seenHostEndpoint: string | undefined;
    const h = await createAuthorityHarness({
      responder: (req) => {
        if (req.url === "https://as.upstream.example/token") {
          return jsonResp({
            access_token: "up_access_tok_88",
            id_token: "up_id_jwt_77",
            token_type: "Bearer",
            expires_in: 3600,
          });
        }
        return jsonResp({
          access_token: "down_tok_1",
          token_type: "Bearer",
          expires_in: 3600,
        });
      },
      oauthOpts: {
        resolveSubjectToken: ((input: { readonly tokenEndpoint?: string }) => {
          seenHostEndpoint = input.tokenEndpoint;
          return Effect.succeed(Redacted.make("host_tok_1"));
        }) as unknown as OAuthOptions["resolveSubjectToken"],
      },
    });

    const upstreamDef =
      plan.upstreamKind === "secrets"
        ? toProviderDef("SecretsUp", {
            sec: { kind: "secrets", fields: ["access_token", "id_token"] },
          })
        : toProviderDef("OAuthUp", {
            up: {
              grant: "client_credentials",
              tokenUrl: "https://as.upstream.example/token",
              scopes: ["openid"],
              tokenEndpointAuthMethod: "client_secret_post",
            },
          });

    const downstreamAccountDef = toProviderDef("DownAcc", {
      obo: {
        grant: plan.grant,
        tokenUrl: "https://as.downstream.example/token",
        scopes: ["read"],
        tokenEndpointAuthMethod: "client_secret_post",
        subjectTokenSource: { type: "account", field: plan.field },
      },
    });

    const downstreamHostDef = toProviderDef("DownHost", {
      obo: {
        grant: plan.grant,
        tokenUrl: "https://as.downstream.example/token",
        scopes: ["read"],
        tokenEndpointAuthMethod: "client_secret_post",
        subjectTokenSource: { type: "host" },
      },
    });

    const outcome = await h.run(
      Effect.gen(function* () {
        yield* h.registerSlot("up", upstreamDef);
        yield* h.registerSlot("down_acc", downstreamAccountDef);
        yield* h.registerSlot("down_host", downstreamHostDef);

        // Create upstream account
        let upstreamId: AccountId;
        if (plan.upstreamKind === "secrets") {
          const cUp = yield* h.connections.create({
            owner: OWNER,
            target: { app: APP_ID, requirement: "up" },
          });
          const acc = yield* h.connections.submit({
            connection: cUp.id,
            token: cUp.token,
            method: "sec",
            fields: Redacted.make({ access_token: "sec_tok", id_token: "sec_id" }),
          });
          upstreamId = acc.id;
        } else {
          const cUp = yield* h.connections.create({
            owner: OWNER,
            target: { app: APP_ID, requirement: "up" },
          });
          const startedUp = yield* h.oauth.connections.startOAuth({
            connection: cUp.id,
            token: cUp.token,
            method: "up",
            client: { clientId: "up_cid", clientSecret: Redacted.make("up_csec") },
          });
          if (startedUp.status !== "completed") return yield* Effect.die("expected completed");
          upstreamId = startedUp.account.id;
        }

        // Connect downstream account-chained OBO
        const cDown = yield* h.connections.create({
          owner: OWNER,
          target: { app: APP_ID, requirement: "down_acc" },
        });
        const downRes = yield* Effect.result(
          h.oauth.connections.startOAuth({
            connection: cDown.id,
            token: cDown.token,
            method: "obo",
            client: { clientId: "down_cid", clientSecret: Redacted.make("down_csec") },
            subjectAccount: upstreamId,
          }),
        );

        const downstreamReqs = h.recorded.filter(
          (r) => r.url === "https://as.downstream.example/token",
        );
        const firstDown = downstreamReqs[0];
        const sentSubjectToken = firstDown
          ? plan.grant === "token_exchange"
            ? (firstDown.form.subject_token ?? null)
            : (firstDown.form.assertion ?? null)
          : null;

        // Also connect host-sourced OBO to verify resolveSubjectToken receives tokenEndpoint
        const cHost = yield* h.connections.create({
          owner: OWNER,
          target: { app: APP_ID, requirement: "down_host" },
        });
        yield* h.oauth.connections.startOAuth({
          connection: cHost.id,
          token: cHost.token,
          method: "obo",
          client: { clientId: "host_cid", clientSecret: Redacted.make("host_csec") },
        });

        const errorReason = Result.isFailure(downRes)
          ? typeof downRes.failure === "object" &&
            downRes.failure !== null &&
            "reason" in downRes.failure
            ? String((downRes.failure as { reason: unknown }).reason)
            : String(downRes.failure)
          : null;

        return {
          accountChainOk: Result.isSuccess(downRes),
          errorReason,
          sentSubjectToken,
          downstreamPostCount: downstreamReqs.length,
          hostCallbackSawTokenEndpoint: seenHostEndpoint,
        };
      }),
    );

    if (Result.isFailure(outcome)) {
      observe("trust", { err: String(outcome.failure) });
      return;
    }
    observe("trust", outcome.success);
  },
  check: (_plan, observations, expected) => {
    const obs = observations.find((o) => o.checkpoint === "trust")?.value;
    return (
      differs(
        "trust",
        "obo-a1-oauth2-only-and-host-token-endpoint",
        obs,
        expected,
        "OBO A1 oauth2-only upstream, field extraction, or resolveSubjectToken.tokenEndpoint invariant violated",
      ) ?? pass
    );
  },
  calibrations: [
    {
      name: "catches-secrets-account-accepted-as-subject",
      law: "obo-a1-oauth2-only-and-host-token-endpoint",
      history: { constructed: "rejects-secrets-upstream" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "trust"
            ? {
                ...o,
                value: {
                  ...(o.value as Record<string, unknown>),
                  accountChainOk: true,
                  errorReason: null,
                },
              }
            : o,
        ),
    },
    {
      name: "catches-missing-host-token-endpoint",
      law: "obo-a1-oauth2-only-and-host-token-endpoint",
      history: { constructed: "accepts-oauth2-access-token" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "trust"
            ? {
                ...o,
                value: {
                  ...(o.value as Record<string, unknown>),
                  hostCallbackSawTokenEndpoint: undefined,
                },
              }
            : o,
        ),
    },
  ],
});

// ============================================================================
// Oracle 2: A4 (windowed upstream retry), A5 (AccountSubjectInUse 409),
//           reconnect preserving subjectAccount, and accountsResolving refusal
// ============================================================================
type LifecyclePlan = {
  readonly grant: "token_exchange" | "jwt_bearer";
  readonly consecutiveDownstreamRejections: number;
  readonly refuseUpstreamByActor: boolean;
};

const LIFECYCLE_ARBITRARY: fc.Arbitrary<LifecyclePlan> = fc.record({
  grant: fc.constantFrom<"token_exchange" | "jwt_bearer">("token_exchange", "jwt_bearer"),
  consecutiveDownstreamRejections: fc.integer({ min: 2, max: 4 }),
  refuseUpstreamByActor: fc.boolean(),
});

function modelLifecycle(plan: LifecyclePlan) {
  return {
    removeBlockedTag: "AccountSubjectInUse",
    removeBlockedContainsDependent: true,
    reconnectOmittingSubjectOk: true,
    upstreamRefreshesDuringRejections: plan.refuseUpstreamByActor ? 0 : 1,
    downstreamPostsWhenRefused: 0,
    removeAfterDependentDeletedOk: true,
  };
}

oracleProperty<LifecyclePlan, ReturnType<typeof modelLifecycle>>({
  id: "obo-a4-a5-lifecycle-and-authority",
  owns: [
    "packages/sdk/src/implementation/oauth.ts#makeOAuth",
    "packages/sdk/src/implementation/accounts.ts#makeAccounts",
  ],
  law: {
    statement:
      "For every account-chained OBO grant: accounts.remove refuses deleting an upstream with AccountSubjectInUse naming dependents (and succeeds once dependents are removed); reconnecting with subjectAccount omitted preserves the upstream; N consecutive downstream invalid_grant renewals within 30s trigger at most 1 upstream refresh; and accountsResolving refusal blocks upstream read and downstream token POST.",
    authority: "policy/src/invariants.ts and packages/sdk/src/implementation/accounts.ts.",
    limits: "Uses deterministic Clock and PGlite storage.",
  },
  histories: {
    arbitrary: LIFECYCLE_ARBITRARY,
    runs: 12,
    fixedSeeds: [42],
    states: ["retry:windowed-capped", "actor:refused"],
    constructed: [
      {
        name: "windowed-upstream-retry-and-delete-guard",
        enters: ["retry:windowed-capped"],
        build: () => ({
          grant: "token_exchange",
          consecutiveDownstreamRejections: 3,
          refuseUpstreamByActor: false,
        }),
      },
      {
        name: "actor-refused-blocks-downstream-exchange",
        enters: ["actor:refused"],
        build: () => ({
          grant: "jwt_bearer",
          consecutiveDownstreamRejections: 2,
          refuseUpstreamByActor: true,
        }),
      },
    ],
  },
  model: modelLifecycle,
  reached: (plan) => [plan.refuseUpstreamByActor ? "actor:refused" : "retry:windowed-capped"],
  driver: async (plan, observe) => {
    let downstreamRejecting = false;
    let upstreamRefreshCount = 0;
    let allowUpstream = true;
    let upstreamIdRef: AccountId | undefined;

    const h = await createAuthorityHarness({
      allowAccount: (id) => (id === upstreamIdRef ? allowUpstream : true),
      responder: (req) => {
        if (req.url === "https://as.upstream.example/token") {
          upstreamRefreshCount++;
          return jsonResp({
            access_token: `up_tok_${upstreamRefreshCount}`,
            refresh_token: `up_rt_${upstreamRefreshCount}`,
            token_type: "Bearer",
            expires_in: 3600,
          });
        }
        if (downstreamRejecting) {
          return jsonResp({ error: "invalid_grant", error_description: "rejected" }, 400);
        }
        return jsonResp({
          access_token: "down_tok_ok",
          token_type: "Bearer",
          expires_in: 60,
        });
      },
    });

    const upstreamDef = toProviderDef("UpOAuth", {
      up: {
        grant: "client_credentials",
        tokenUrl: "https://as.upstream.example/token",
        scopes: ["read"],
        tokenEndpointAuthMethod: "client_secret_post",
      },
    });
    const downstreamDef = toProviderDef("DownObo", {
      obo: {
        grant: plan.grant,
        tokenUrl: "https://as.downstream.example/token",
        scopes: ["read"],
        tokenEndpointAuthMethod: "client_secret_post",
        subjectTokenSource: { type: "account" },
      },
    });

    const outcome = await h.run(
      Effect.gen(function* () {
        yield* h.registerSlot("up", upstreamDef);
        yield* h.registerSlot("down", downstreamDef);

        // 1. Connect upstream OAuth2 account
        const cUp = yield* h.connections.create({
          owner: OWNER,
          target: { app: APP_ID, requirement: "up" },
        });
        const upStart = yield* h.oauth.connections.startOAuth({
          connection: cUp.id,
          token: cUp.token,
          method: "up",
          client: { clientId: "up_cid", clientSecret: Redacted.make("up_csec") },
        });
        if (upStart.status !== "completed") return yield* Effect.die("upstream failed");
        const upstreamId = upStart.account.id;
        upstreamIdRef = upstreamId;

        // 2. Connect downstream OBO account chained from upstream
        const cDown = yield* h.connections.create({
          owner: OWNER,
          target: { app: APP_ID, requirement: "down" },
        });
        const downStart = yield* h.oauth.connections.startOAuth({
          connection: cDown.id,
          token: cDown.token,
          method: "obo",
          client: { clientId: "down_cid", clientSecret: Redacted.make("down_csec") },
          subjectAccount: upstreamId,
        });
        if (downStart.status !== "completed") return yield* Effect.die("downstream failed");
        const downstreamId = downStart.account.id;

        // 3. A5: Deleting upstream while downstream depends on it MUST fail with AccountSubjectInUse
        const removeBlocked = yield* Effect.result(
          h.accounts.remove({ account: upstreamId, owner: OWNER }),
        );
        const removeBlockedTag = Result.isFailure(removeBlocked)
          ? typeof removeBlocked.failure === "object" &&
            removeBlocked.failure !== null &&
            "_tag" in removeBlocked.failure
            ? String((removeBlocked.failure as { _tag: unknown })._tag)
            : String(removeBlocked.failure)
          : "SUCCEEDED";
        const removeBlockedContainsDependent =
          Result.isFailure(removeBlocked) &&
          typeof removeBlocked.failure === "object" &&
          removeBlocked.failure !== null &&
          "dependents" in removeBlocked.failure &&
          Array.isArray((removeBlocked.failure as { dependents: unknown }).dependents) &&
          (removeBlocked.failure as { dependents: AccountId[] }).dependents.includes(downstreamId);

        // 4. Reconnect downstream OMITTING subjectAccount must preserve existing upstream
        const cReconn = yield* h.connections.create({
          owner: OWNER,
          target: { app: APP_ID, requirement: "down" },
          account: downstreamId,
        });
        const reconnRes = yield* Effect.result(
          h.oauth.connections.startOAuth({
            connection: cReconn.id,
            token: cReconn.token,
            method: "obo",
          }),
        );

        // 5. Advance past downstream 60s expiry, then trigger N consecutive rejections
        yield* h.clk.advanceMs(65_000);
        const upCountBefore = upstreamRefreshCount;
        const downCountBefore = h.recorded.filter(
          (r) => r.url === "https://as.downstream.example/token",
        ).length;

        if (plan.refuseUpstreamByActor) {
          allowUpstream = false;
        }
        downstreamRejecting = true;

        for (let i = 0; i < plan.consecutiveDownstreamRejections; i++) {
          yield* Effect.result(
            h.oauth.brokeredAccounts.resolve({ app: BROKER_APP, account: downstreamId }),
          );
          yield* h.clk.advanceMs(1_000);
        }

        const upstreamRefreshesDuringRejections = upstreamRefreshCount - upCountBefore;
        const downCountAfter = h.recorded.filter(
          (r) => r.url === "https://as.downstream.example/token",
        ).length;
        const downstreamPostsWhenRefused = plan.refuseUpstreamByActor
          ? downCountAfter - downCountBefore
          : 0;

        // 6. Remove dependent, then upstream removal MUST succeed
        allowUpstream = true;
        yield* h.accounts.remove({ account: downstreamId, owner: OWNER });
        const removeAfter = yield* Effect.result(
          h.accounts.remove({ account: upstreamId, owner: OWNER }),
        );

        return {
          removeBlockedTag,
          removeBlockedContainsDependent,
          reconnectOmittingSubjectOk: Result.isSuccess(reconnRes),
          upstreamRefreshesDuringRejections,
          downstreamPostsWhenRefused,
          removeAfterDependentDeletedOk: Result.isSuccess(removeAfter),
        };
      }),
    );

    if (Result.isFailure(outcome)) {
      observe("lifecycle", { err: String(outcome.failure) });
      return;
    }
    observe("lifecycle", outcome.success);
  },
  check: (_plan, observations, expected) => {
    const obs = observations.find((o) => o.checkpoint === "lifecycle")?.value;
    return (
      differs(
        "lifecycle",
        "obo-a4-a5-lifecycle-and-authority",
        obs,
        expected,
        "OBO A4 windowed retry, A5 AccountSubjectInUse delete guard, reconnect preservation, or accountsResolving refusal violated",
      ) ?? pass
    );
  },
  calibrations: [
    {
      name: "catches-unbounded-upstream-refresh-thrashing",
      law: "obo-a4-a5-lifecycle-and-authority",
      history: { constructed: "windowed-upstream-retry-and-delete-guard" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "lifecycle"
            ? {
                ...o,
                value: {
                  ...(o.value as Record<string, unknown>),
                  upstreamRefreshesDuringRejections: 3,
                },
              }
            : o,
        ),
    },
    {
      name: "catches-upstream-delete-not-blocked",
      law: "obo-a4-a5-lifecycle-and-authority",
      history: { constructed: "windowed-upstream-retry-and-delete-guard" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "lifecycle"
            ? {
                ...o,
                value: {
                  ...(o.value as Record<string, unknown>),
                  removeBlockedTag: "SUCCEEDED",
                },
              }
            : o,
        ),
    },
  ],
});

// ============================================================================
// Oracle 3: SubjectAccountConsent & trustedSubjectTokenEndpoints allowlist
// ============================================================================
type ConsentPlan = {
  readonly grant: "token_exchange" | "jwt_bearer";
  readonly browserConsent: boolean;
  readonly allowlist: "empty" | "same_origin_wrong_path" | "exact_match";
  readonly operation: "initial_bind" | "reconnect_keep_same" | "reconnect_change_subject";
};

const CONSENT_ARBITRARY: fc.Arbitrary<ConsentPlan> = fc.record({
  grant: fc.constantFrom<"token_exchange" | "jwt_bearer">("token_exchange", "jwt_bearer"),
  browserConsent: fc.boolean(),
  allowlist: fc.constantFrom<ConsentPlan["allowlist"]>(
    "empty",
    "same_origin_wrong_path",
    "exact_match",
  ),
  operation: fc.constantFrom<ConsentPlan["operation"]>(
    "initial_bind",
    "reconnect_keep_same",
    "reconnect_change_subject",
  ),
});

function modelConsent(plan: ConsentPlan) {
  const allowed =
    plan.operation === "reconnect_keep_same" ||
    plan.browserConsent ||
    plan.allowlist === "exact_match";
  return {
    ok: allowed,
    errorReason: allowed ? null : "subject_token_endpoint_untrusted",
    downstreamPostsOnOp: allowed ? 1 : 0,
  };
}

oracleProperty<ConsentPlan, ReturnType<typeof modelConsent>>({
  id: "obo-subject-account-consent-and-allowlist",
  owns: ["packages/sdk/src/implementation/oauth.ts#makeOAuth"],
  law: {
    statement:
      "Creating or changing an { type: 'account' } subjectAccount binding succeeds iff SubjectAccountConsent is true or OAuthOptions.trustedSubjectTokenEndpoints contains the exact downstream token endpoint URL (same-origin different-path never matches); otherwise it fails with subject_token_endpoint_untrusted before posting downstream. Reconnecting while omitting subjectAccount keeps the existing binding regardless of consent.",
    authority:
      "packages/sdk/src/contracts/oauth.ts#OAuthOptions and packages/sdk/src/implementation/oauth.ts.",
    limits: "Exercises SDK beginOAuth directly against PGlite storage.",
  },
  histories: {
    arbitrary: CONSENT_ARBITRARY,
    runs: 24,
    fixedSeeds: [42],
    states: [
      "refused-without-consent",
      "refused-same-origin-wrong-path",
      "allowed-exact-allowlist",
      "allowed-browser-consent",
      "reconnect-keep-same-without-consent",
      "reconnect-change-refused-without-consent",
    ],
    constructed: [
      {
        name: "initial-refused-without-consent",
        enters: ["refused-without-consent"],
        build: () => ({
          grant: "token_exchange",
          browserConsent: false,
          allowlist: "empty",
          operation: "initial_bind",
        }),
      },
      {
        name: "same-origin-wrong-path-still-refused",
        enters: ["refused-same-origin-wrong-path"],
        build: () => ({
          grant: "jwt_bearer",
          browserConsent: false,
          allowlist: "same_origin_wrong_path",
          operation: "initial_bind",
        }),
      },
      {
        name: "exact-allowlist-allows-non-browser-bind",
        enters: ["allowed-exact-allowlist"],
        build: () => ({
          grant: "token_exchange",
          browserConsent: false,
          allowlist: "exact_match",
          operation: "initial_bind",
        }),
      },
      {
        name: "browser-consent-allows-bind",
        enters: ["allowed-browser-consent"],
        build: () => ({
          grant: "jwt_bearer",
          browserConsent: true,
          allowlist: "empty",
          operation: "initial_bind",
        }),
      },
      {
        name: "reconnect-omitting-subject-allowed-without-consent",
        enters: ["reconnect-keep-same-without-consent"],
        build: () => ({
          grant: "token_exchange",
          browserConsent: false,
          allowlist: "empty",
          operation: "reconnect_keep_same",
        }),
      },
      {
        name: "reconnect-changing-subject-refused-without-consent",
        enters: ["reconnect-change-refused-without-consent"],
        build: () => ({
          grant: "jwt_bearer",
          browserConsent: false,
          allowlist: "empty",
          operation: "reconnect_change_subject",
        }),
      },
    ],
  },
  model: modelConsent,
  reached: (plan) => {
    if (
      plan.operation === "reconnect_keep_same" &&
      !plan.browserConsent &&
      plan.allowlist === "empty"
    )
      return ["reconnect-keep-same-without-consent"];
    if (
      plan.operation === "reconnect_change_subject" &&
      !plan.browserConsent &&
      plan.allowlist === "empty"
    )
      return ["reconnect-change-refused-without-consent"];
    if (plan.operation === "initial_bind") {
      if (!plan.browserConsent && plan.allowlist === "empty") return ["refused-without-consent"];
      if (!plan.browserConsent && plan.allowlist === "same_origin_wrong_path")
        return ["refused-same-origin-wrong-path"];
      if (!plan.browserConsent && plan.allowlist === "exact_match")
        return ["allowed-exact-allowlist"];
      if (plan.browserConsent) return ["allowed-browser-consent"];
    }
    return [];
  },
  driver: async (plan, observe) => {
    const trustedSubjectTokenEndpoints: readonly (typeof HttpUrl.Type)[] =
      plan.allowlist === "exact_match"
        ? [HttpUrl.make("https://as.downstream.example/tenant-a/token")]
        : plan.allowlist === "same_origin_wrong_path"
          ? [HttpUrl.make("https://as.downstream.example/tenant-b/token")]
          : [];

    const h = await createAuthorityHarness({
      responder: (req) => {
        if (req.url === "https://as.upstream.example/token") {
          return jsonResp({
            access_token: "up_consent_tok",
            token_type: "Bearer",
            expires_in: 3600,
          });
        }
        return jsonResp({
          access_token: "down_consent_tok",
          token_type: "Bearer",
          expires_in: 3600,
        });
      },
      oauthOpts: { trustedSubjectTokenEndpoints },
    });

    const upDef = toProviderDef("UpConsent", {
      up: {
        grant: "client_credentials",
        tokenUrl: "https://as.upstream.example/token",
        scopes: ["up"],
        tokenEndpointAuthMethod: "client_secret_post",
      },
    });
    const downDef = toProviderDef("DownConsent", {
      obo: {
        grant: plan.grant,
        tokenUrl: "https://as.downstream.example/tenant-a/token",
        scopes: ["read"],
        tokenEndpointAuthMethod: "client_secret_post",
        subjectTokenSource: { type: "account" },
      },
    });

    const outcome = await h.run(
      Effect.gen(function* () {
        yield* h.registerSlot("up", upDef);
        yield* h.registerSlot("down", downDef);

        const cUp1 = yield* h.connections.create({
          owner: OWNER,
          target: { app: APP_ID, requirement: "up" },
        });
        const up1 = yield* h.oauth.connections.startOAuth({
          connection: cUp1.id,
          token: cUp1.token,
          method: "up",
          client: { clientId: "up_cid", clientSecret: Redacted.make("up_csec") },
        });
        if (up1.status !== "completed") return yield* Effect.die("expected up1 completed");

        if (plan.operation === "initial_bind") {
          const cDown = yield* h.connections.create({
            owner: OWNER,
            target: { app: APP_ID, requirement: "down" },
          });
          const beforePosts = h.recorded.filter(
            (r) => r.url === "https://as.downstream.example/tenant-a/token",
          ).length;
          const res = yield* Effect.result(
            h.oauth.connections
              .startOAuth({
                connection: cDown.id,
                token: cDown.token,
                method: "obo",
                client: { clientId: "d_cid", clientSecret: Redacted.make("d_csec") },
                subjectAccount: up1.account.id,
              })
              .pipe(Effect.provideService(SubjectAccountConsent, plan.browserConsent)),
          );
          const afterPosts = h.recorded.filter(
            (r) => r.url === "https://as.downstream.example/tenant-a/token",
          ).length;
          return {
            ok: Result.isSuccess(res),
            errorReason: Result.isFailure(res)
              ? String((res.failure as { reason?: unknown }).reason ?? res.failure)
              : null,
            downstreamPostsOnOp: afterPosts - beforePosts,
          };
        }

        // Seed an initial consented downstream account first
        const cDownInit = yield* h.connections.create({
          owner: OWNER,
          target: { app: APP_ID, requirement: "down" },
        });
        const downInit = yield* h.oauth.connections
          .startOAuth({
            connection: cDownInit.id,
            token: cDownInit.token,
            method: "obo",
            client: { clientId: "d_cid", clientSecret: Redacted.make("d_csec") },
            subjectAccount: up1.account.id,
          })
          .pipe(Effect.provideService(SubjectAccountConsent, true));
        if (downInit.status !== "completed")
          return yield* Effect.die("expected downInit completed");

        let newUpstreamId: AccountId | undefined;
        if (plan.operation === "reconnect_change_subject") {
          const cUp2 = yield* h.connections.create({
            owner: OWNER,
            target: { app: APP_ID, requirement: "up" },
          });
          const up2 = yield* h.oauth.connections.startOAuth({
            connection: cUp2.id,
            token: cUp2.token,
            method: "up",
            client: { clientId: "up2_cid", clientSecret: Redacted.make("up2_csec") },
          });
          if (up2.status !== "completed") return yield* Effect.die("expected up2 completed");
          newUpstreamId = up2.account.id;
        }

        const cReconn = yield* h.connections.create({
          owner: OWNER,
          target: { app: APP_ID, requirement: "down" },
          account: downInit.account.id,
        });
        const beforePosts = h.recorded.filter(
          (r) => r.url === "https://as.downstream.example/tenant-a/token",
        ).length;
        const res = yield* Effect.result(
          h.oauth.connections
            .startOAuth({
              connection: cReconn.id,
              token: cReconn.token,
              method: "obo",
              ...(newUpstreamId !== undefined ? { subjectAccount: newUpstreamId } : {}),
            })
            .pipe(Effect.provideService(SubjectAccountConsent, plan.browserConsent)),
        );
        const afterPosts = h.recorded.filter(
          (r) => r.url === "https://as.downstream.example/tenant-a/token",
        ).length;
        return {
          ok: Result.isSuccess(res),
          errorReason: Result.isFailure(res)
            ? String((res.failure as { reason?: unknown }).reason ?? res.failure)
            : null,
          downstreamPostsOnOp: afterPosts - beforePosts,
        };
      }),
    );

    if (Result.isFailure(outcome)) {
      observe("consent", { err: String(outcome.failure) });
      return;
    }
    observe("consent", outcome.success);
  },
  check: (_plan, observations, expected) => {
    const obs = observations.find((o) => o.checkpoint === "consent")?.value;
    return (
      differs(
        "consent",
        "obo-subject-account-consent-and-allowlist",
        obs,
        expected,
        "OBO SubjectAccountConsent or trustedSubjectTokenEndpoints invariant violated",
      ) ?? pass
    );
  },
  calibrations: [
    {
      name: "catches-unconsented-bind-allowed",
      law: "obo-subject-account-consent-and-allowlist",
      history: { constructed: "initial-refused-without-consent" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "consent"
            ? {
                ...o,
                value: {
                  ...(o.value as Record<string, unknown>),
                  ok: true,
                  errorReason: null,
                  downstreamPostsOnOp: 1,
                },
              }
            : o,
        ),
    },
    {
      name: "catches-same-origin-wrong-path-bypass",
      law: "obo-subject-account-consent-and-allowlist",
      history: { constructed: "same-origin-wrong-path-still-refused" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "consent"
            ? {
                ...o,
                value: {
                  ...(o.value as Record<string, unknown>),
                  ok: true,
                  errorReason: null,
                  downstreamPostsOnOp: 1,
                },
              }
            : o,
        ),
    },
  ],
});
