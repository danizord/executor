/**
 * This oracle owns Executor SDK's OAuth 2.0 On-Behalf-Of (`token_exchange` and
 * `jwt_bearer`) runtime promises: wire parameters (form and JSON, scopes and
 * scopeSeparator), bounded 1-hour caching across initial connect and renewal,
 * connecting-actor binding for `host` grants (including reconnect without
 * ambient actor), static & runtime cycle rejection plus valid reconnect and
 * upstream invalid_grant retry for `account` chains, healthy `refresh_token`
 * preservation alongside dead `refresh_token` fallback and persistent clearing,
 * and error taxonomy + secret redaction (with `[redacted]` verification and
 * `retryAfter` propagation). It owns `packages/sdk/src/implementation/oauth.ts#makeOAuth`
 * and `packages/sdk/src/implementation/oauth-protocol.ts#makeOAuthProtocol`.
 *
 * ```ts
 * startOAuth({ method: "obo", subjectToken }) // → RFC 8693/7523 POST (form/json); cached <= 1h; secrets stripped
 * resolve({ account }) // → reuses fresh cache; renews with <= 1h cap and bound host subjectActor
 * startOAuth({ account: A, subjectAccount: B }) // → subject_token_unavailable on cycle, succeeds on valid chain
 * resolve({ account }) // → healthy RT stays intact; invalid_grant RT falls back & clears dead RT persistently
 * startOAuth({ method: "obo" }) // → on AS error, exact OAuthSetupFailed reason + redacted serviceError + retryAfter
 * ```
 *
 * Limits: does not cover browser `authorization_code` PKCE/DCR, first-party
 * operator clients, or pre-existing 30-second `renewRejected` deferral when a
 * short-lived token expires inside the window.
 */
import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import { httpsOnlyUrlPolicy } from "@executor-js/utils/url-policy";
import { differs, oracleProperty, pass } from "@tanstack/oracles";
import { oauth2, type OAuth2Config } from "apps";
import type { NewFormatRequirement } from "../src/contracts/new-format-accounts.ts";
import {
  CurrentActor,
  SubjectAccountConsent,
  type ResourceLifecycle,
} from "../src/contracts/executor.ts";
import type { OAuthOptions } from "../src/contracts/oauth.ts";
import { ProviderDefinition } from "../src/contracts/provider.ts";
import { AccountId, AppCodeId, AppId, OwnerId } from "../src/contracts/shared.ts";
import { AppSlug } from "../src/contracts/app-slug.ts";
import { makeAccountConnections } from "../src/implementation/account-connections.ts";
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

const TEST_KEY = Redacted.make("01".repeat(32));
const OWNER_A = Schema.decodeSync(OwnerId)("owner_ora_a");
const OWNER_B = Schema.decodeSync(OwnerId)("owner_ora_b");
const APP_A = Schema.decodeSync(AppId)("app_ora_a");
const APP_B = Schema.decodeSync(AppId)("app_ora_b");
const CODE_A = Schema.decodeSync(AppCodeId)("code_ora_a");
const CODE_B = Schema.decodeSync(AppCodeId)("code_ora_b");
const BROKER_APP_A = { id: APP_A, owner: OWNER_A } as const;
const START_MS = 2_500_000_000_000;
const ONE_HOUR_MS = 3_600_000;
const PROACTIVE_WINDOW_MS = 30_000;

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

interface RecordedHttp {
  readonly url: string;
  readonly method: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: string;
  readonly form: Readonly<Record<string, string>>;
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
    now: () => now,
    advanceMs: (ms: number) =>
      Effect.sync(() => {
        now += ms;
      }),
  };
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

function jsonResp(body: unknown, status = 200, extra?: Record<string, string>) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...extra },
  });
}

function toProviderDef(
  name: string,
  auth: Record<
    string,
    OAuth2Config | { readonly kind: "secrets"; readonly fields: readonly string[] }
  >,
  allowExtraResponse = false,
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
          properties: { access_token: { type: "string" } },
          required: ["access_token"],
          additionalProperties: allowExtraResponse,
        },
      };
    } else {
      declaredAuth[k] = {
        type: "secrets",
        label: "Token",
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
    hosts: ["api.downstream.example"],
    auth: declaredAuth,
  });
}

async function createHarness(
  responder: (req: RecordedHttp) => Response,
  oauthOpts?: Partial<OAuthOptions>,
) {
  const shared = await getShared();
  const stepClock = makeClock(START_MS);
  const recorded: RecordedHttp[] = [];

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
      const headers: Record<string, string> = {};
      for (const [k, v] of Object.entries(request.headers)) {
        if (typeof v === "string") headers[k.toLowerCase()] = v;
      }
      const form: Record<string, string> = {};
      if (request.method === "POST") {
        if (headers["content-type"]?.includes("application/json")) {
          try {
            const parsed = JSON.parse(body) as Record<string, unknown>;
            for (const [k, v] of Object.entries(parsed)) {
              if (typeof v === "string") form[k] = v;
            }
          } catch {
            // keep empty form
          }
        } else if (body.includes("=")) {
          for (const [k, v] of new URLSearchParams(body).entries()) form[k] = v;
        }
      }
      const entry: RecordedHttp = {
        url: url.toString(),
        method: request.method,
        headers,
        body,
        form,
      };
      recorded.push(entry);
      return HttpClientResponse.fromWeb(request, responder(entry));
    }),
  );

  const requirements = new Map<string, NewFormatRequirement>();
  const links = new Set<string>();
  const lifecycle: ResourceLifecycle = {
    userLinks: () => Effect.succeed([]),
    appLinks: () => Effect.succeed([]),
    sourceActorLost: () => Effect.void,
    appResolving: (_a, accs, uses) =>
      Effect.succeed(new Set([...accs.map((a) => a.id), ...uses.map((u) => u.account.id)])),
    appsResolving: (_o, apps) =>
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

  const connections = makeAccountConnections(
    shared.db,
    shared.credentials,
    shared.crypto,
    lifecycle,
  );
  const oauth = makeOAuth(
    shared.db,
    shared.credentials,
    shared.crypto,
    {
      httpClient,
      clientName: "Executor Oracle",
      urlPolicy: httpsOnlyUrlPolicy,
      ...oauthOpts,
    },
    lifecycle,
  );

  const registerSlot = (slot: string, def: ProviderDefinition, owner = OWNER_A, app = APP_A) =>
    Effect.gen(function* () {
      const existingApp = yield* shared.db.findFirst("apps", { where: (b) => b("id", "=", app) });
      if (existingApp === null) {
        yield* shared.db.create("apps", {
          id: app,
          code: app === APP_A ? CODE_A : CODE_B,
          owner,
          name: app === APP_A ? "Oracle App A" : "Oracle App B",
          slug: Schema.decodeSync(AppSlug)(app === APP_A ? "oracle-app-a" : "oracle-app-b"),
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
      requirements.set(`${app}:${slot}`, {
        scope: "user",
        provider: identified.id,
        definition: identified.definition,
      });
      return identified;
    });

  const connectObo = (args: {
    slot: string;
    owner?: OwnerId;
    app?: AppId;
    method?: string;
    clientId?: string;
    clientSecret?: string;
    subjectAccount?: AccountId;
    subjectToken?: string;
    reconnectAccount?: AccountId;
    actor?: string;
  }) =>
    Effect.gen(function* () {
      const owner = args.owner ?? OWNER_A;
      const conn = yield* connections.create({
        owner,
        target: { app: args.app ?? APP_A, requirement: args.slot },
        ...(args.reconnectAccount === undefined ? {} : { account: args.reconnectAccount }),
      });
      const call = oauth.connections.startOAuth({
        connection: conn.id,
        token: conn.token,
        method: args.method ?? "obo",
        client: {
          clientId: args.clientId ?? "cid",
          clientSecret: Redacted.make(args.clientSecret ?? "csec"),
        },
        ...(args.subjectAccount === undefined ? {} : { subjectAccount: args.subjectAccount }),
        ...(args.subjectToken === undefined
          ? {}
          : { subjectToken: Redacted.make(args.subjectToken) }),
      });
      return yield* args.actor !== undefined
        ? Effect.provideService(call, CurrentActor, args.actor)
        : call;
    });

  const connectSecrets = (
    slot: string,
    fields: Record<string, string>,
    owner = OWNER_A,
    app = APP_A,
  ) =>
    Effect.gen(function* () {
      const conn = yield* connections.create({
        owner,
        target: { app, requirement: slot },
      });
      return yield* connections.submit({
        connection: conn.id,
        token: conn.token,
        method: "sec",
        fields: Redacted.make(fields),
      });
    });

  const resolve = (accountId: AccountId, actor?: string) => {
    const call = oauth.brokeredAccounts.resolve({ app: BROKER_APP_A, account: accountId });
    return actor !== undefined ? Effect.provideService(call, CurrentActor, actor) : call;
  };

  const run = <A, E>(eff: Effect.Effect<A, E>) =>
    Effect.runPromise(
      eff.pipe(
        Effect.provide(shared.ctx),
        Effect.provideService(Clock.Clock, stepClock.clock),
        Effect.provideService(SubjectAccountConsent, true),
        Effect.result,
      ),
    );

  return {
    db: shared.db,
    oauth,
    recorded,
    stepClock,
    registerSlot,
    connectObo,
    connectSecrets,
    resolve,
    run,
  };
}

// ============================================================================
// LAW 1: Wire parameters (form/json, scopes/separator), 1h cache cap (connect & renewal)
// ============================================================================

type WireCacheHistory = {
  readonly grant: "token_exchange" | "jwt_bearer";
  readonly expiresIn: number | null;
  readonly renewalExpiresIn: number;
  readonly scopesMode: "empty" | "multi_default" | "multi_comma";
  readonly tokenRequestFormat: "form" | "json";
  readonly customSubjectType: boolean;
  readonly includeRequestedType: boolean;
  readonly includeAudience: boolean;
  readonly includeRequestedTokenUse: boolean;
  readonly includeResource: boolean;
  readonly advanceSeconds: number;
};

const WIRE_CACHE_ARB: fc.Arbitrary<WireCacheHistory> = fc.record({
  grant: fc.constantFrom<"token_exchange" | "jwt_bearer">("token_exchange", "jwt_bearer"),
  expiresIn: fc.oneof(
    fc.constant(null),
    fc.constant(0),
    fc.constant(60),
    fc.constant(3600),
    fc.constant(7200),
    fc.integer({ min: 35, max: 10_000 }),
  ),
  renewalExpiresIn: fc.constantFrom(60, 7200),
  scopesMode: fc.constantFrom<"empty" | "multi_default" | "multi_comma">(
    "empty",
    "multi_default",
    "multi_comma",
  ),
  tokenRequestFormat: fc.constantFrom<"form" | "json">("form", "json"),
  customSubjectType: fc.boolean(),
  includeRequestedType: fc.boolean(),
  includeAudience: fc.boolean(),
  includeRequestedTokenUse: fc.boolean(),
  includeResource: fc.boolean(),
  advanceSeconds: fc.oneof(fc.constant(5), fc.constant(3605), fc.integer({ min: 0, max: 4000 })),
});

function modelWireCache(h: WireCacheHistory) {
  const effectiveLifetimeMs =
    h.expiresIn === null || h.expiresIn <= 0
      ? ONE_HOUR_MS
      : Math.min(h.expiresIn * 1000, ONE_HOUR_MS);
  const elapsedMs = h.advanceSeconds * 1000;
  const shouldRenewAfterAdvance = effectiveLifetimeMs - elapsedMs <= PROACTIVE_WINDOW_MS;
  const expectedAfterExpiresAtDeltaMs = shouldRenewAfterAdvance
    ? elapsedMs + Math.min(h.renewalExpiresIn * 1000, ONE_HOUR_MS)
    : effectiveLifetimeMs;
  const expectedGrantType =
    h.grant === "token_exchange"
      ? "urn:ietf:params:oauth:grant-type:token-exchange"
      : "urn:ietf:params:oauth:grant-type:jwt-bearer";
  const expectedScope =
    h.scopesMode === "empty"
      ? null
      : h.scopesMode === "multi_default"
        ? "read write"
        : "read,write";
  return {
    expectedGrantType,
    expectedExpiresAtDeltaMs: effectiveLifetimeMs,
    expectedAfterExpiresAtDeltaMs,
    expectedExchangesAfterAdvance: shouldRenewAfterAdvance ? 2 : 1,
    expectedScope,
    expectedIsJsonBody: h.tokenRequestFormat === "json",
    expectedSubjectTokenType:
      h.grant === "token_exchange"
        ? h.customSubjectType
          ? "urn:ietf:params:oauth:token-type:jwt"
          : "urn:ietf:params:oauth:token-type:access_token"
        : null,
    expectedRequestedTokenType:
      h.grant === "token_exchange" && h.includeRequestedType
        ? "urn:ietf:params:oauth:token-type:access_token"
        : null,
    expectedAudience:
      h.grant === "token_exchange" && h.includeAudience ? "https://aud.downstream.example" : null,
    expectedRequestedTokenUse:
      h.grant === "jwt_bearer" && h.includeRequestedTokenUse ? "on_behalf_of" : null,
    expectedResource: h.includeResource ? "https://res.downstream.example" : null,
  };
}

oracleProperty({
  id: "obo-wire-and-cache-cap",
  owns: [
    "packages/sdk/src/implementation/oauth.ts#makeOAuth",
    "packages/sdk/src/implementation/oauth-protocol.ts#makeOAuthProtocol",
  ],
  law: {
    statement:
      "For every token_exchange or jwt_bearer config and expires_in, connect sends exact RFC 8693/7523 wire parameters (including form/json encoding, empty/multi scopes, and scopeSeparator), strips secret response keys, caches up to min(expires_in, 3600)s on both connect and renewal, reuses while fresh, and renews once within 30s of expiry.",
    authority:
      "RFC 8693 §2.1, RFC 7523 §2.1, apps/docs/content/authoring/accounts.md:53-65, policy/src/invariants.ts (oauth-obo-token-exchange-and-caching).",
    limits:
      "Uses self subject token and client_secret_post; negative expires_in is rejected by oauth4webapi.",
  },
  histories: {
    arbitrary: WIRE_CACHE_ARB,
    runs: 20,
    fixedSeeds: [42],
    bases: 2,
    states: [
      "token-exchange-capped-above-1h",
      "token-exchange-expires-omitted",
      "token-exchange-expires-zero",
      "jwt-bearer-entra-obo-renewed-capped",
      "json-empty-scopes",
      "custom-scope-separator",
      "cache-hit-fresh",
    ],
    constructed: [
      {
        name: "token-exchange-capped-above-1h",
        enters: ["token-exchange-capped-above-1h"],
        build: (base): WireCacheHistory => ({
          ...base,
          grant: "token_exchange",
          expiresIn: 7200,
          renewalExpiresIn: 7200,
          customSubjectType: true,
          includeRequestedType: true,
          includeAudience: true,
          includeResource: true,
          advanceSeconds: 3605,
        }),
      },
      {
        name: "token-exchange-expires-omitted",
        enters: ["token-exchange-expires-omitted"],
        build: (base): WireCacheHistory => ({
          ...base,
          grant: "token_exchange",
          expiresIn: null,
          advanceSeconds: 5,
        }),
      },
      {
        name: "token-exchange-expires-zero",
        enters: ["token-exchange-expires-zero"],
        build: (base): WireCacheHistory => ({
          ...base,
          grant: "token_exchange",
          expiresIn: 0,
          advanceSeconds: 5,
        }),
      },
      {
        name: "jwt-bearer-entra-obo-renewed-capped",
        enters: ["jwt-bearer-entra-obo-renewed-capped"],
        build: (base): WireCacheHistory => ({
          ...base,
          grant: "jwt_bearer",
          expiresIn: 60,
          renewalExpiresIn: 7200,
          includeRequestedTokenUse: true,
          includeResource: true,
          advanceSeconds: 40,
        }),
      },
      {
        name: "json-empty-scopes",
        enters: ["json-empty-scopes"],
        build: (base): WireCacheHistory => ({
          ...base,
          scopesMode: "empty",
          tokenRequestFormat: "json",
        }),
      },
      {
        name: "custom-scope-separator",
        enters: ["custom-scope-separator"],
        build: (base): WireCacheHistory => ({
          ...base,
          scopesMode: "multi_comma",
          tokenRequestFormat: "form",
        }),
      },
      {
        name: "cache-hit-fresh",
        enters: ["cache-hit-fresh"],
        build: (base): WireCacheHistory => ({
          ...base,
          grant: "token_exchange",
          expiresIn: 3600,
          advanceSeconds: 5,
        }),
      },
    ],
  },
  model: (plan) => modelWireCache(plan),
  reached: (plan) => {
    const m = modelWireCache(plan);
    const out: string[] = [];
    if (plan.grant === "token_exchange" && plan.expiresIn !== null && plan.expiresIn > 3600)
      out.push("token-exchange-capped-above-1h");
    if (plan.grant === "token_exchange" && plan.expiresIn === null)
      out.push("token-exchange-expires-omitted");
    if (plan.grant === "token_exchange" && plan.expiresIn === 0)
      out.push("token-exchange-expires-zero");
    if (
      plan.grant === "jwt_bearer" &&
      plan.includeRequestedTokenUse &&
      m.expectedExchangesAfterAdvance === 2 &&
      plan.renewalExpiresIn > 3600
    )
      out.push("jwt-bearer-entra-obo-renewed-capped");
    if (plan.scopesMode === "empty" && plan.tokenRequestFormat === "json")
      out.push("json-empty-scopes");
    if (plan.scopesMode === "multi_comma" && plan.tokenRequestFormat === "form")
      out.push("custom-scope-separator");
    if (m.expectedExchangesAfterAdvance === 1) out.push("cache-hit-fresh");
    return out;
  },
  driver: async (plan, observe) => {
    let seq = 0;
    const h = await createHarness(() => {
      seq++;
      const exp = seq === 1 ? plan.expiresIn : plan.renewalExpiresIn;
      const body: Record<string, unknown> = {
        access_token: `tok_${seq}`,
        token_type: "Bearer",
        subject_token: "SHOULD_BE_STRIPPED",
        actor_token: "SHOULD_BE_STRIPPED",
        assertion: "SHOULD_BE_STRIPPED",
      };
      if (exp !== null) body.expires_in = exp;
      return jsonResp(body);
    });

    const scopes = plan.scopesMode === "empty" ? [] : ["read", "write"];
    const common = {
      tokenUrl: "https://as.example/token",
      scopes,
      ...(plan.scopesMode === "multi_comma" ? { scopeSeparator: "," } : {}),
      ...(plan.tokenRequestFormat === "json" ? { tokenRequestFormat: "json" as const } : {}),
      tokenEndpointAuthMethod: "client_secret_post" as const,
      subjectTokenSource: { type: "self" as const },
      ...(plan.includeResource ? { resource: "https://res.downstream.example" } : {}),
    };

    const cfg: OAuth2Config =
      plan.grant === "token_exchange"
        ? {
            ...common,
            grant: "token_exchange",
            ...(plan.customSubjectType
              ? { subjectTokenType: "urn:ietf:params:oauth:token-type:jwt" }
              : {}),
            ...(plan.includeRequestedType
              ? { requestedTokenType: "urn:ietf:params:oauth:token-type:access_token" }
              : {}),
            ...(plan.includeAudience ? { audience: "https://aud.downstream.example" } : {}),
          }
        : {
            ...common,
            grant: "jwt_bearer",
            ...(plan.includeRequestedTokenUse
              ? { requestedTokenUse: "on_behalf_of" as const }
              : {}),
          };

    const def = toProviderDef("WireP", { obo: cfg }, true);
    const res = await h.run(
      Effect.gen(function* () {
        yield* h.registerSlot("wire", def);
        const start = yield* h.connectObo({ slot: "wire", subjectToken: "self_subj_1" });
        if (start.status !== "completed") return { err: "not_completed" };
        const initial = yield* h.resolve(start.account.id);
        yield* h.stepClock.advanceMs(plan.advanceSeconds * 1000);
        const after = yield* h.resolve(start.account.id);
        const req0 = h.recorded[0]!;
        const initialKeys = Object.keys(Redacted.value(initial.fields));
        return {
          grantType: req0.form.grant_type ?? null,
          subjectTokenSent:
            plan.grant === "token_exchange"
              ? (req0.form.subject_token ?? null)
              : (req0.form.assertion ?? null),
          scopeSent: req0.form.scope ?? null,
          isJsonBody: (req0.headers["content-type"] ?? "").includes("application/json"),
          subjectTokenType: req0.form.subject_token_type ?? null,
          requestedTokenType: req0.form.requested_token_type ?? null,
          audience: req0.form.audience ?? null,
          requestedTokenUse: req0.form.requested_token_use ?? null,
          resource: req0.form.resource ?? null,
          expiresAtDeltaMs: initial.expiresAt === undefined ? null : initial.expiresAt - START_MS,
          afterExpiresAtDeltaMs: after.expiresAt === undefined ? null : after.expiresAt - START_MS,
          exchangesAfterAdvance: seq,
          afterToken: String(Redacted.value(after.fields).access_token),
          leakedSecretField:
            initialKeys.includes("subject_token") ||
            initialKeys.includes("actor_token") ||
            initialKeys.includes("assertion"),
        };
      }),
    );

    if (Result.isFailure(res)) {
      observe("result", { failed: true, tag: String((res.failure as { _tag?: unknown })._tag) });
      return;
    }
    observe("result", res.success);
  },
  check: (_plan, observations, expected) => {
    const obs = observations.find((o) => o.checkpoint === "result")?.value as Record<
      string,
      unknown
    >;
    return (
      differs(
        "result",
        "obo-wire-and-cache-cap",
        {
          grantType: obs.grantType,
          subjectTokenSent: obs.subjectTokenSent,
          scopeSent: obs.scopeSent,
          isJsonBody: obs.isJsonBody,
          subjectTokenType: obs.subjectTokenType,
          requestedTokenType: obs.requestedTokenType,
          audience: obs.audience,
          requestedTokenUse: obs.requestedTokenUse,
          resource: obs.resource,
          expiresAtDeltaMs: obs.expiresAtDeltaMs,
          afterExpiresAtDeltaMs: obs.afterExpiresAtDeltaMs,
          exchangesAfterAdvance: obs.exchangesAfterAdvance,
          afterToken: obs.afterToken,
          leakedSecretField: obs.leakedSecretField,
        },
        {
          grantType: expected.expectedGrantType,
          subjectTokenSent: "self_subj_1",
          scopeSent: expected.expectedScope,
          isJsonBody: expected.expectedIsJsonBody,
          subjectTokenType: expected.expectedSubjectTokenType,
          requestedTokenType: expected.expectedRequestedTokenType,
          audience: expected.expectedAudience,
          requestedTokenUse: expected.expectedRequestedTokenUse,
          resource: expected.expectedResource,
          expiresAtDeltaMs: expected.expectedExpiresAtDeltaMs,
          afterExpiresAtDeltaMs: expected.expectedAfterExpiresAtDeltaMs,
          exchangesAfterAdvance: expected.expectedExchangesAfterAdvance,
          afterToken: `tok_${expected.expectedExchangesAfterAdvance}`,
          leakedSecretField: false,
        },
        "OBO wire parameters, cache cap (connect or renewal), or encoding differed from expected",
      ) ?? pass
    );
  },
  calibrations: [
    {
      name: "catches-uncapped-renewal-expiry",
      law: "obo-wire-and-cache-cap",
      history: { constructed: "jwt-bearer-entra-obo-renewed-capped" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "result"
            ? {
                ...o,
                value: {
                  ...(o.value as Record<string, unknown>),
                  afterExpiresAtDeltaMs: 7_240_000,
                },
              }
            : o,
        ),
    },
  ],
});

// ============================================================================
// LAW 2: `{ type: "host" }` binds `subjectActor` on connect, reconnect & renewal
// ============================================================================

type HostActorHistory = {
  readonly grant: "token_exchange" | "jwt_bearer";
  readonly connectActor: "alice" | "carol";
  readonly renewalAmbientActor: "alice" | "bob" | null;
  readonly reconnectWithUndefinedActor: boolean;
  readonly boundActorStillValid: boolean;
};

const HOST_ACTOR_ARB: fc.Arbitrary<HostActorHistory> = fc.record({
  grant: fc.constantFrom<"token_exchange" | "jwt_bearer">("token_exchange", "jwt_bearer"),
  connectActor: fc.constantFrom<"alice" | "carol">("alice", "carol"),
  renewalAmbientActor: fc.constantFrom<"alice" | "bob" | null>("alice", "bob", null),
  reconnectWithUndefinedActor: fc.boolean(),
  boundActorStillValid: fc.boolean(),
});

oracleProperty({
  id: "obo-host-actor-binding",
  owns: ["packages/sdk/src/implementation/oauth.ts#makeOAuth"],
  law: {
    statement:
      "For every host-sourced OBO account connected by connectActor, every reconnect without an ambient actor and every renewal passes connectActor (along with owner, provider, method, scopes, and account) to resolveSubjectToken regardless of the ambient CurrentActor.",
    authority:
      "CONTEXT.md (Account: one saved instance; App account linked for everyone) and policy/src/invariants.ts (oauth-obo-jwt-bearer-and-subject-sources): bind subjectActor at connect time and reuse on renewal and reconnect.",
    limits:
      "Single owner; tests two distinct caller actors plus undefined (background schedule/webhook).",
  },
  histories: {
    arbitrary: HOST_ACTOR_ARB,
    runs: 15,
    fixedSeeds: [42],
    bases: 2,
    states: [
      "other-actor-triggers-renewal",
      "background-undefined-actor-triggers-renewal",
      "reconnect-with-undefined-actor-preserves-subject-actor",
      "bound-actor-revoked-on-renewal",
    ],
    constructed: [
      {
        name: "other-actor-triggers-renewal",
        enters: ["other-actor-triggers-renewal"],
        build: (base): HostActorHistory => ({
          ...base,
          connectActor: "alice",
          renewalAmbientActor: "bob",
          reconnectWithUndefinedActor: false,
          boundActorStillValid: true,
        }),
      },
      {
        name: "background-undefined-actor-triggers-renewal",
        enters: ["background-undefined-actor-triggers-renewal"],
        build: (base): HostActorHistory => ({
          ...base,
          connectActor: "alice",
          renewalAmbientActor: null,
          reconnectWithUndefinedActor: false,
          boundActorStillValid: true,
        }),
      },
      {
        name: "reconnect-with-undefined-actor-preserves-subject-actor",
        enters: ["reconnect-with-undefined-actor-preserves-subject-actor"],
        build: (base): HostActorHistory => ({
          ...base,
          connectActor: "carol",
          renewalAmbientActor: "bob",
          reconnectWithUndefinedActor: true,
          boundActorStillValid: true,
        }),
      },
      {
        name: "bound-actor-revoked-on-renewal",
        enters: ["bound-actor-revoked-on-renewal"],
        build: (base): HostActorHistory => ({
          ...base,
          connectActor: "alice",
          renewalAmbientActor: "bob",
          reconnectWithUndefinedActor: false,
          boundActorStillValid: false,
        }),
      },
    ],
  },
  model: (plan) => ({
    expectedAllActorsEqualConnectActor: true,
    expectedContextValid: true,
    expectedRenewalOutcome: plan.boundActorStillValid ? "ok" : "OAuthReconnectRequired",
    expectedRenewedToken: plan.boundActorStillValid
      ? `down_for_subj_${plan.connectActor}_${plan.reconnectWithUndefinedActor ? 3 : 2}`
      : null,
  }),
  reached: (plan) => {
    const s: string[] = [];
    if (
      plan.renewalAmbientActor !== null &&
      plan.renewalAmbientActor !== plan.connectActor &&
      !plan.reconnectWithUndefinedActor &&
      plan.boundActorStillValid
    )
      s.push("other-actor-triggers-renewal");
    if (
      plan.renewalAmbientActor === null &&
      !plan.reconnectWithUndefinedActor &&
      plan.boundActorStillValid
    )
      s.push("background-undefined-actor-triggers-renewal");
    if (plan.reconnectWithUndefinedActor && plan.boundActorStillValid)
      s.push("reconnect-with-undefined-actor-preserves-subject-actor");
    if (!plan.boundActorStillValid) s.push("bound-actor-revoked-on-renewal");
    return s;
  },
  driver: async (plan, observe) => {
    let exchangeSeq = 0;
    let phase: "connect" | "reconnect" | "renew" = "connect";
    const seenCalls: Array<{
      readonly actor: string | null;
      readonly owner: string;
      readonly method: string;
      readonly hasAccount: boolean;
      readonly scopesCount: number;
    }> = [];
    const h = await createHarness(
      (req) => {
        exchangeSeq++;
        const subj = req.form.subject_token ?? req.form.assertion ?? "missing";
        return jsonResp({
          access_token: `down_for_${subj}_${exchangeSeq}`,
          token_type: "Bearer",
          expires_in: 60,
        });
      },
      {
        resolveSubjectToken: (input) => {
          seenCalls.push({
            actor: input.actor ?? null,
            owner: input.owner,
            method: input.method,
            hasAccount: input.account !== undefined,
            scopesCount: input.scopes.length,
          });
          if (
            phase === "renew" &&
            !plan.boundActorStillValid &&
            input.actor === plan.connectActor
          ) {
            return Effect.succeed(undefined);
          }
          return Effect.succeed(
            input.actor === undefined ? undefined : Redacted.make(`subj_${input.actor}`),
          );
        },
      },
    );

    const def = toProviderDef("HostBind", {
      obo: {
        grant: plan.grant,
        tokenUrl: "https://as.example/token",
        scopes: ["read"],
        tokenEndpointAuthMethod: "client_secret_post",
        subjectTokenSource: { type: "host" },
      },
    });

    const out = await h.run(
      Effect.gen(function* () {
        yield* h.registerSlot("host", def);
        const start = yield* h.connectObo({ slot: "host", actor: plan.connectActor });
        if (start.status !== "completed") return { err: "connect_failed" };
        if (plan.reconnectWithUndefinedActor) {
          phase = "reconnect";
          const rec = yield* h.connectObo({
            slot: "host",
            reconnectAccount: start.account.id,
          });
          if (rec.status !== "completed") return { err: "reconnect_failed" };
        }
        yield* h.stepClock.advanceMs(65_000);
        phase = "renew";
        const renewed = yield* Effect.result(
          h.resolve(start.account.id, plan.renewalAmbientActor ?? undefined),
        );
        const allActorsMatch =
          seenCalls.length >= 2 && seenCalls.every((c) => c.actor === plan.connectActor);
        const contextValid =
          seenCalls.every(
            (c) => c.owner === OWNER_A && c.method === "obo" && c.scopesCount === 1,
          ) && seenCalls[seenCalls.length - 1]!.hasAccount;
        return {
          allActorsEqualConnectActor: allActorsMatch,
          contextValid,
          renewalOutcome: Result.isSuccess(renewed)
            ? "ok"
            : String((renewed.failure as { _tag?: unknown })._tag),
          renewedToken: Result.isSuccess(renewed)
            ? String(Redacted.value(renewed.success.fields).access_token)
            : null,
        };
      }),
    );

    if (Result.isFailure(out)) {
      observe("result", { failed: true, tag: String((out.failure as { _tag?: unknown })._tag) });
      return;
    }
    observe("result", out.success);
  },
  check: (_plan, observations, expected) => {
    const obs = observations.find((o) => o.checkpoint === "result")?.value as Record<
      string,
      unknown
    >;
    return (
      differs(
        "result",
        "obo-host-actor-binding",
        {
          allActorsEqualConnectActor: obs.allActorsEqualConnectActor,
          contextValid: obs.contextValid,
          renewalOutcome: obs.renewalOutcome,
          renewedToken: obs.renewedToken,
        },
        {
          allActorsEqualConnectActor: expected.expectedAllActorsEqualConnectActor,
          contextValid: expected.expectedContextValid,
          renewalOutcome: expected.expectedRenewalOutcome,
          renewedToken: expected.expectedRenewedToken,
        },
        "host OBO grant did not stay bound to its connecting subjectActor or lost context",
      ) ?? pass
    );
  },
  calibrations: [
    {
      name: "catches-actor-flip-flop",
      law: "obo-host-actor-binding",
      history: { constructed: "other-actor-triggers-renewal" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "result"
            ? {
                ...o,
                value: {
                  ...(o.value as Record<string, unknown>),
                  allActorsEqualConnectActor: false,
                },
              }
            : o,
        ),
    },
  ],
});

// ============================================================================
// LAW 3: Account-chain cycle safety, valid reconnect, cross-owner & upstream retry
// ============================================================================

type ChainCycleHistory = {
  readonly scenario:
    | "self_cycle"
    | "indirect_cycle_cached"
    | "indirect_cycle_expired"
    | "cross_owner"
    | "valid_reconnect"
    | "upstream_invalid_grant_retry";
  readonly grant: "token_exchange" | "jwt_bearer";
};

const CHAIN_CYCLE_ARB: fc.Arbitrary<ChainCycleHistory> = fc.record({
  scenario: fc.constantFrom<ChainCycleHistory["scenario"]>(
    "self_cycle",
    "indirect_cycle_cached",
    "indirect_cycle_expired",
    "cross_owner",
    "valid_reconnect",
    "upstream_invalid_grant_retry",
  ),
  grant: fc.constantFrom<"token_exchange" | "jwt_bearer">("token_exchange", "jwt_bearer"),
});

function modelChain(h: ChainCycleHistory) {
  if (h.scenario === "valid_reconnect") {
    return { expectedTag: "completed", expectedReason: "", expectedUpstreamHealthy: true };
  }
  if (h.scenario === "upstream_invalid_grant_retry") {
    return { expectedTag: "retried_ok", expectedReason: "", expectedUpstreamHealthy: true };
  }
  return {
    expectedTag: "OAuthSetupFailed",
    expectedReason: "subject_token_unavailable",
    expectedUpstreamHealthy: true,
  };
}

oracleProperty({
  id: "obo-account-chain-cycle-safety",
  owns: ["packages/sdk/src/implementation/oauth.ts#makeOAuth"],
  law: {
    statement:
      "For every account-chained OBO connect or reconnect, direct and indirect cycles (cached or expired) and cross-owner accounts fail with subject_token_unavailable without harming healthy upstreams, valid acyclic reconnects succeed, and an early downstream invalid_grant triggers a one-shot upstream refresh retry.",
    authority:
      "policy/src/invariants.ts (oauth-obo-jwt-bearer-and-subject-sources): static cycle walk in beginOAuth and runtime cycle detection.",
    limits: "Tests chains up to length 2 and one-shot upstream refresh retry.",
  },
  histories: {
    arbitrary: CHAIN_CYCLE_ARB,
    runs: 15,
    fixedSeeds: [42],
    bases: 2,
    states: [
      "self-cycle",
      "indirect-cycle-cached",
      "indirect-cycle-expired",
      "cross-owner",
      "valid-reconnect",
      "upstream-invalid-grant-retry",
    ],
    constructed: [
      {
        name: "self-cycle",
        enters: ["self-cycle"],
        build: (base): ChainCycleHistory => ({ ...base, scenario: "self_cycle" }),
      },
      {
        name: "indirect-cycle-cached",
        enters: ["indirect-cycle-cached"],
        build: (base): ChainCycleHistory => ({ ...base, scenario: "indirect_cycle_cached" }),
      },
      {
        name: "indirect-cycle-expired",
        enters: ["indirect-cycle-expired"],
        build: (base): ChainCycleHistory => ({ ...base, scenario: "indirect_cycle_expired" }),
      },
      {
        name: "cross-owner",
        enters: ["cross-owner"],
        build: (base): ChainCycleHistory => ({ ...base, scenario: "cross_owner" }),
      },
      {
        name: "valid-reconnect",
        enters: ["valid-reconnect"],
        build: (base): ChainCycleHistory => ({ ...base, scenario: "valid_reconnect" }),
      },
      {
        name: "upstream-invalid-grant-retry",
        enters: ["upstream-invalid-grant-retry"],
        build: (base): ChainCycleHistory => ({ ...base, scenario: "upstream_invalid_grant_retry" }),
      },
    ],
  },
  model: (plan) => modelChain(plan),
  reached: (plan) => [plan.scenario.replaceAll("_", "-")],
  driver: async (plan, observe) => {
    let upSeq = 0;
    let downSeq = 0;
    let rejectFirstStaleUpstream = false;
    const h = await createHarness((req) => {
      if (req.url === "https://upstream.example/token") {
        upSeq++;
        return jsonResp({
          access_token: `up_tok_${upSeq}`,
          token_type: "Bearer",
          expires_in: 3600,
        });
      }
      const subj = req.form.subject_token ?? req.form.assertion ?? "none";
      if (rejectFirstStaleUpstream && subj === "up_tok_1") {
        rejectFirstStaleUpstream = false;
        return jsonResp({ error: "invalid_grant", error_description: "stale upstream" }, 400);
      }
      downSeq++;
      return jsonResp({
        access_token: `ex_${downSeq}_${subj}`,
        token_type: "Bearer",
        expires_in: 60,
      });
    });

    const upOAuthDef = toProviderDef("UpstreamCC", {
      obo: {
        grant: "client_credentials",
        tokenUrl: "https://upstream.example/token",
        scopes: ["up"],
        tokenEndpointAuthMethod: "client_secret_post",
      },
    });
    const oboDef = toProviderDef("Chain", {
      obo: {
        grant: plan.grant,
        tokenUrl: "https://as.example/token",
        scopes: ["read"],
        tokenEndpointAuthMethod: "client_secret_post",
        subjectTokenSource: { type: "account" },
      },
    });

    const out = await h.run(
      Effect.gen(function* () {
        yield* h.registerSlot("seed", upOAuthDef);
        yield* h.registerSlot("chain", oboDef);
        const seedRes = yield* h.connectObo({ slot: "seed" });
        if (seedRes.status !== "completed") return { err: "seed_failed" };
        const seed = seedRes.account;

        if (plan.scenario === "cross_owner") {
          yield* h.registerSlot("seed_b", upOAuthDef, OWNER_B, APP_B);
          const otherSeedRes = yield* h.connectObo({
            slot: "seed_b",
            owner: OWNER_B,
            app: APP_B,
          });
          if (otherSeedRes.status !== "completed") return { err: "other_seed_failed" };
          const attempt = yield* Effect.result(
            h.connectObo({
              slot: "chain",
              owner: OWNER_A,
              subjectAccount: otherSeedRes.account.id,
            }),
          );
          return {
            tag: Result.isFailure(attempt)
              ? String((attempt.failure as { _tag?: unknown })._tag)
              : "completed",
            reason: Result.isFailure(attempt)
              ? String((attempt.failure as { reason?: unknown }).reason ?? "")
              : "",
            upstreamHealthy: true,
          };
        }

        if (plan.scenario === "upstream_invalid_grant_retry") {
          upSeq = 0;
          yield* h.registerSlot("up_cc", upOAuthDef);
          const upAcc = yield* h.connectObo({ slot: "up_cc" });
          if (upAcc.status !== "completed") return { err: "up_failed" };
          const downAcc = yield* h.connectObo({ slot: "chain", subjectAccount: upAcc.account.id });
          if (downAcc.status !== "completed") return { err: "down_failed" };
          // Expire downstream (60s) while upstream (3600s) is still cached; reject up_tok_1 once!
          yield* h.stepClock.advanceMs(65_000);
          rejectFirstStaleUpstream = true;
          const renewed = yield* Effect.result(h.resolve(downAcc.account.id));
          return {
            tag:
              Result.isSuccess(renewed) &&
              String(Redacted.value(renewed.success.fields).access_token).includes("up_tok_2")
                ? "retried_ok"
                : "failed_retry",
            reason: "",
            upstreamHealthy: upSeq === 2,
          };
        }

        const accA = yield* h.connectObo({ slot: "chain", subjectAccount: seed.id });
        if (accA.status !== "completed") return { err: "accA_failed" };

        if (plan.scenario === "valid_reconnect") {
          const seed2Res = yield* h.connectObo({ slot: "seed" });
          if (seed2Res.status !== "completed") return { err: "seed2_failed" };
          const rec = yield* Effect.result(
            h.connectObo({
              slot: "chain",
              subjectAccount: seed2Res.account.id,
              reconnectAccount: accA.account.id,
            }),
          );
          return {
            tag: Result.isSuccess(rec) ? rec.success.status : "failed",
            reason: "",
            upstreamHealthy: true,
          };
        }

        const accB = yield* h.connectObo({ slot: "chain", subjectAccount: accA.account.id });
        if (accB.status !== "completed") return { err: "accB_failed" };

        if (plan.scenario === "indirect_cycle_expired") {
          yield* h.stepClock.advanceMs(65_000);
        }

        const targetSubject = plan.scenario === "self_cycle" ? accA.account.id : accB.account.id;
        const attempt = yield* Effect.result(
          h.connectObo({
            slot: "chain",
            subjectAccount: targetSubject,
            reconnectAccount: accA.account.id,
          }),
        );

        const rowB = yield* h.db.findFirst("oauthGrants", {
          where: (b) => b("id", "=", accB.account.id),
        });
        const upstreamHealthy =
          rowB !== null && rowB.status !== "reconnect" && rowB.status.startsWith("ready_");

        return {
          tag: Result.isFailure(attempt)
            ? String((attempt.failure as { _tag?: unknown })._tag)
            : "completed",
          reason: Result.isFailure(attempt)
            ? String((attempt.failure as { reason?: unknown }).reason ?? "")
            : "",
          upstreamHealthy,
        };
      }),
    );

    if (Result.isFailure(out)) {
      observe("result", { failed: true, tag: String((out.failure as { _tag?: unknown })._tag) });
      return;
    }
    observe("result", out.success);
  },
  check: (_plan, observations, expected) => {
    const obs = observations.find((o) => o.checkpoint === "result")?.value as Record<
      string,
      unknown
    >;
    return (
      differs(
        "result",
        "obo-account-chain-cycle-safety",
        {
          tag: obs.tag,
          reason: obs.reason,
          upstreamHealthy: obs.upstreamHealthy,
        },
        {
          tag: expected.expectedTag,
          reason: expected.expectedReason,
          upstreamHealthy: expected.expectedUpstreamHealthy,
        },
        "account-chain cycle safety, valid reconnect, or upstream refresh retry deviated",
      ) ?? pass
    );
  },
  calibrations: [
    {
      name: "catches-persisted-cycle",
      law: "obo-account-chain-cycle-safety",
      history: { constructed: "indirect-cycle-cached" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "result"
            ? { ...o, value: { tag: "completed", reason: "", upstreamHealthy: true } }
            : o,
        ),
    },
    {
      name: "catches-valid-reconnect-rejected",
      law: "obo-account-chain-cycle-safety",
      history: { constructed: "valid-reconnect" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "result"
            ? {
                ...o,
                value: {
                  tag: "OAuthSetupFailed",
                  reason: "subject_token_unavailable",
                  upstreamHealthy: true,
                },
              }
            : o,
        ),
    },
  ],
});

// ============================================================================
// LAW 4: Healthy refresh_token preserved; dead refresh_token fallback & clearing
// ============================================================================

type RefreshFallbackHistory = {
  readonly grant: "token_exchange" | "jwt_bearer";
  readonly source: "account" | "host" | "self";
  readonly refreshSucceeds: boolean;
  readonly fallbackTransientFailFirst: boolean;
  readonly fallbackReturnsNewRefreshToken: boolean;
  readonly fallbackAlsoInvalidGrant: boolean;
};

const REFRESH_FALLBACK_ARB: fc.Arbitrary<RefreshFallbackHistory> = fc.record({
  grant: fc.constantFrom<"token_exchange" | "jwt_bearer">("token_exchange", "jwt_bearer"),
  source: fc.constantFrom<"account" | "host" | "self">("account", "host", "self"),
  refreshSucceeds: fc.boolean(),
  fallbackTransientFailFirst: fc.boolean(),
  fallbackReturnsNewRefreshToken: fc.boolean(),
  fallbackAlsoInvalidGrant: fc.boolean(),
});

function modelRefreshFallback(h: RefreshFallbackHistory) {
  if (h.refreshSucceeds) {
    // Two sequential expiries both succeed via refresh_token (proves healthy RT is NOT wiped!).
    return {
      expectedTotalRefreshAttempts: 2,
      expectedFirstOutcome: "ok",
      expectedSecondOutcome: "ok",
      expectedMarkedReconnect: false,
    };
  }
  return {
    expectedTotalRefreshAttempts: 1,
    expectedFirstOutcome: h.fallbackTransientFailFirst
      ? "OAuthRenewalFailed"
      : h.fallbackAlsoInvalidGrant
        ? "OAuthReconnectRequired"
        : "ok",
    expectedSecondOutcome: h.fallbackTransientFailFirst
      ? h.fallbackAlsoInvalidGrant
        ? "OAuthReconnectRequired"
        : "ok"
      : "skipped",
    expectedMarkedReconnect: h.fallbackAlsoInvalidGrant && h.source === "self",
  };
}

oracleProperty({
  id: "obo-refresh-fallback-and-clearing",
  owns: ["packages/sdk/src/implementation/oauth.ts#makeOAuth"],
  law: {
    statement:
      "For every OBO grant (account, host, or self) with a refresh_token, a valid refresh_token is preserved across renewals; when rejected with invalid_grant, it falls back to subjectTokenSource and clears the dead refresh_token persistently even on transient 503 failure, marking self grants for reconnect on failed fallback while keeping account/host recoverable.",
    authority:
      "policy/src/invariants.ts (oauth-obo-jwt-bearer-and-subject-sources): preserve healthy refresh_token, fall back on all three sources, and persist dead refreshToken clearing in releaseClaim CAS.",
    limits: "Uses 503 for transient fallback failure and 400 invalid_grant for terminal rejection.",
  },
  histories: {
    arbitrary: REFRESH_FALLBACK_ARB,
    runs: 20,
    fixedSeeds: [42],
    bases: 2,
    states: [
      "healthy-refresh-preserved",
      "host-transient-fallback-clears-rt",
      "account-transient-fallback-clears-rt",
      "self-refresh-fallback-succeeds",
      "self-refresh-fallback-rejected-marks-reconnect",
      "host-fallback-rejected-stays-recoverable",
    ],
    constructed: [
      {
        name: "healthy-refresh-preserved",
        enters: ["healthy-refresh-preserved"],
        build: (base): RefreshFallbackHistory => ({
          ...base,
          refreshSucceeds: true,
        }),
      },
      {
        name: "host-transient-fallback-clears-rt",
        enters: ["host-transient-fallback-clears-rt"],
        build: (base): RefreshFallbackHistory => ({
          ...base,
          source: "host",
          refreshSucceeds: false,
          fallbackTransientFailFirst: true,
          fallbackAlsoInvalidGrant: false,
        }),
      },
      {
        name: "account-transient-fallback-clears-rt",
        enters: ["account-transient-fallback-clears-rt"],
        build: (base): RefreshFallbackHistory => ({
          ...base,
          source: "account",
          refreshSucceeds: false,
          fallbackTransientFailFirst: true,
          fallbackAlsoInvalidGrant: false,
        }),
      },
      {
        name: "self-refresh-fallback-succeeds",
        enters: ["self-refresh-fallback-succeeds"],
        build: (base): RefreshFallbackHistory => ({
          ...base,
          source: "self",
          refreshSucceeds: false,
          fallbackTransientFailFirst: false,
          fallbackAlsoInvalidGrant: false,
        }),
      },
      {
        name: "self-refresh-fallback-rejected-marks-reconnect",
        enters: ["self-refresh-fallback-rejected-marks-reconnect"],
        build: (base): RefreshFallbackHistory => ({
          ...base,
          source: "self",
          refreshSucceeds: false,
          fallbackTransientFailFirst: false,
          fallbackAlsoInvalidGrant: true,
        }),
      },
      {
        name: "host-fallback-rejected-stays-recoverable",
        enters: ["host-fallback-rejected-stays-recoverable"],
        build: (base): RefreshFallbackHistory => ({
          ...base,
          source: "host",
          refreshSucceeds: false,
          fallbackTransientFailFirst: false,
          fallbackAlsoInvalidGrant: true,
        }),
      },
    ],
  },
  model: (plan) => modelRefreshFallback(plan),
  reached: (plan) => {
    const out: string[] = [];
    if (plan.refreshSucceeds) out.push("healthy-refresh-preserved");
    if (
      !plan.refreshSucceeds &&
      plan.source === "host" &&
      plan.fallbackTransientFailFirst &&
      !plan.fallbackAlsoInvalidGrant
    )
      out.push("host-transient-fallback-clears-rt");
    if (
      !plan.refreshSucceeds &&
      plan.source === "account" &&
      plan.fallbackTransientFailFirst &&
      !plan.fallbackAlsoInvalidGrant
    )
      out.push("account-transient-fallback-clears-rt");
    if (
      !plan.refreshSucceeds &&
      plan.source === "self" &&
      !plan.fallbackTransientFailFirst &&
      !plan.fallbackAlsoInvalidGrant
    )
      out.push("self-refresh-fallback-succeeds");
    if (
      !plan.refreshSucceeds &&
      plan.source === "self" &&
      !plan.fallbackTransientFailFirst &&
      plan.fallbackAlsoInvalidGrant
    )
      out.push("self-refresh-fallback-rejected-marks-reconnect");
    if (
      !plan.refreshSucceeds &&
      plan.source === "host" &&
      !plan.fallbackTransientFailFirst &&
      plan.fallbackAlsoInvalidGrant
    )
      out.push("host-fallback-rejected-stays-recoverable");
    return out;
  },
  driver: async (plan, observe) => {
    let phase: "init" | "renew1" | "renew2" = "init";
    let refreshAttempts = 0;
    let exchangeSeq = 0;
    const h = await createHarness(
      (req) => {
        if (req.url === "https://seed4.example/token") {
          return jsonResp({
            access_token: "seed_subj_tok",
            token_type: "Bearer",
            expires_in: 3600,
          });
        }
        if (req.form.grant_type === "refresh_token") {
          refreshAttempts++;
          if (plan.refreshSucceeds) {
            return jsonResp({
              access_token: `tok_refreshed_${refreshAttempts}`,
              token_type: "Bearer",
              expires_in: 60,
            });
          }
          return jsonResp({ error: "invalid_grant", error_description: "rt revoked" }, 400);
        }
        exchangeSeq++;
        if (phase === "init") {
          return jsonResp({
            access_token: "tok_init",
            refresh_token: "rt_initial",
            token_type: "Bearer",
            expires_in: 60,
          });
        }
        if (phase === "renew1" && plan.fallbackTransientFailFirst) {
          return jsonResp({ error: "temporarily_unavailable" }, 503);
        }
        if (plan.fallbackAlsoInvalidGrant) {
          return jsonResp({ error: "invalid_grant", error_description: "subj rejected" }, 400);
        }
        return jsonResp({
          access_token: `tok_recovered_${exchangeSeq}`,
          ...(plan.fallbackReturnsNewRefreshToken ? { refresh_token: "rt_fresh" } : {}),
          token_type: "Bearer",
          expires_in: 60,
        });
      },
      {
        resolveSubjectToken: ({ actor }) =>
          Effect.succeed(actor ? Redacted.make(`host_subj_${actor}`) : undefined),
      },
    );

    const seedOAuthDef = toProviderDef("Seed4", {
      obo: {
        grant: "client_credentials",
        tokenUrl: "https://seed4.example/token",
        scopes: ["seed"],
        tokenEndpointAuthMethod: "client_secret_post",
      },
    });
    const oboDef = toProviderDef("Obo4", {
      obo: {
        grant: plan.grant,
        tokenUrl: "https://as.example/token",
        scopes: ["read"],
        tokenEndpointAuthMethod: "client_secret_post",
        subjectTokenSource:
          plan.source === "account"
            ? { type: "account" }
            : plan.source === "host"
              ? { type: "host" }
              : { type: "self" },
      },
    });

    const out = await h.run(
      Effect.gen(function* () {
        yield* h.registerSlot("seed4", seedOAuthDef);
        yield* h.registerSlot("obo4", oboDef);
        let seedId: AccountId | undefined;
        if (plan.source === "account") {
          const seedStart = yield* h.connectObo({ slot: "seed4" });
          if (seedStart.status !== "completed") return { err: "seed4_failed" };
          seedId = seedStart.account.id;
        }
        const start = yield* h.connectObo({
          slot: "obo4",
          actor: "alice",
          ...(seedId !== undefined ? { subjectAccount: seedId } : {}),
          ...(plan.source === "self" ? { subjectToken: "self_subj_tok" } : {}),
        });
        if (start.status !== "completed") return { err: "connect_failed" };

        yield* h.stepClock.advanceMs(65_000);
        phase = "renew1";
        const r1 = yield* Effect.result(h.resolve(start.account.id, "alice"));
        const firstOutcome = Result.isSuccess(r1)
          ? "ok"
          : String((r1.failure as { _tag?: unknown })._tag);

        let secondOutcome = "skipped";
        if (plan.refreshSucceeds || plan.fallbackTransientFailFirst) {
          if (plan.refreshSucceeds) yield* h.stepClock.advanceMs(65_000);
          phase = "renew2";
          const r2 = yield* Effect.result(h.resolve(start.account.id, "alice"));
          secondOutcome = Result.isSuccess(r2)
            ? "ok"
            : String((r2.failure as { _tag?: unknown })._tag);
        }

        const row = yield* h.db.findFirst("oauthGrants", {
          where: (b) => b("id", "=", start.account.id),
        });
        return {
          totalRefreshAttempts: refreshAttempts,
          firstOutcome,
          secondOutcome,
          markedReconnect: row?.status === "reconnect",
        };
      }),
    );

    if (Result.isFailure(out)) {
      observe("result", { failed: true, tag: String((out.failure as { _tag?: unknown })._tag) });
      return;
    }
    observe("result", out.success);
  },
  check: (_plan, observations, expected) => {
    const obs = observations.find((o) => o.checkpoint === "result")?.value as Record<
      string,
      unknown
    >;
    return (
      differs(
        "result",
        "obo-refresh-fallback-and-clearing",
        {
          totalRefreshAttempts: obs.totalRefreshAttempts,
          firstOutcome: obs.firstOutcome,
          secondOutcome: obs.secondOutcome,
          markedReconnect: obs.markedReconnect,
        },
        {
          totalRefreshAttempts: expected.expectedTotalRefreshAttempts,
          firstOutcome: expected.expectedFirstOutcome,
          secondOutcome: expected.expectedSecondOutcome,
          markedReconnect: expected.expectedMarkedReconnect,
        },
        "OBO refresh preservation, fallback, or dead refresh_token clearing deviated",
      ) ?? pass
    );
  },
  calibrations: [
    {
      name: "catches-dead-rt-resent",
      law: "obo-refresh-fallback-and-clearing",
      history: { constructed: "host-transient-fallback-clears-rt" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "result"
            ? { ...o, value: { ...(o.value as Record<string, unknown>), totalRefreshAttempts: 2 } }
            : o,
        ),
    },
    {
      name: "catches-healthy-rt-wiped",
      law: "obo-refresh-fallback-and-clearing",
      history: { constructed: "healthy-refresh-preserved" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "result"
            ? { ...o, value: { ...(o.value as Record<string, unknown>), totalRefreshAttempts: 1 } }
            : o,
        ),
    },
  ],
});

// ============================================================================
// LAW 5: Error taxonomy, cause.stage, retryAfter, and active `[redacted]` scrubbing
// ============================================================================

type RedactionHistory = {
  readonly grant: "token_exchange" | "jwt_bearer";
  readonly asError:
    | "invalid_grant"
    | "unsupported_grant_type"
    | "invalid_client"
    | "rate_limited"
    | "server_error";
  readonly subjectToken: string;
  readonly clientSecret: string;
};

const REDACTION_ARB: fc.Arbitrary<RedactionHistory> = fc.record({
  grant: fc.constantFrom<"token_exchange" | "jwt_bearer">("token_exchange", "jwt_bearer"),
  asError: fc.constantFrom<RedactionHistory["asError"]>(
    "invalid_grant",
    "unsupported_grant_type",
    "invalid_client",
    "rate_limited",
    "server_error",
  ),
  subjectToken: fc.constantFrom(
    "subj+a/b=c&d%20e",
    "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig987654321",
    'tok"quote\\slash',
    "short_tok",
  ),
  clientSecret: fc.constantFrom("sec_abc+123/=", "secret_plain_999"),
});

function modelRedaction(h: RedactionHistory) {
  const expectedReason =
    h.asError === "invalid_grant"
      ? "subject_token_rejected"
      : h.asError === "unsupported_grant_type"
        ? "unsupported"
        : h.asError === "invalid_client"
          ? "invalid_client"
          : h.asError === "rate_limited"
            ? "rate_limited"
            : "service_unavailable";
  return {
    expectedTag: "OAuthSetupFailed",
    expectedReason,
    expectedStage: h.grant === "token_exchange" ? "tokenExchange" : "jwtBearer",
    expectedHasRetryAfter: h.asError === "rate_limited",
    expectedHasRedactedServiceError: true,
    leakedAnySecret: false,
  };
}

oracleProperty({
  id: "obo-redaction-and-error-taxonomy",
  owns: [
    "packages/sdk/src/implementation/oauth.ts#makeOAuth",
    "packages/sdk/src/implementation/oauth-protocol.ts#makeOAuthProtocol",
  ],
  law: {
    statement:
      "For every OBO setup failure where the authorization server returns an OAuth error body echoing raw, URL-encoded, or JSON-escaped subject_token or client_secret, setup fails with the exact expected reason, cause.stage, retryAfter (on 429), and a present serviceError containing [redacted] with zero leaked secret substrings.",
    authority:
      "policy/src/invariants.ts (oauth-obo-failures-redaction-and-host-allowlist), apps/docs/content/authoring/accounts.md:65.",
    limits:
      "Tests entered confidential clients; first-party operator clients drop serviceError altogether.",
  },
  histories: {
    arbitrary: REDACTION_ARB,
    runs: 15,
    fixedSeeds: [42],
    bases: 2,
    states: [
      "invalid-grant",
      "unsupported-grant-type",
      "invalid-client",
      "rate-limited",
      "server-error",
    ],
    constructed: [
      {
        name: "invalid-grant",
        enters: ["invalid-grant"],
        build: (base): RedactionHistory => ({ ...base, asError: "invalid_grant" }),
      },
      {
        name: "unsupported-grant-type",
        enters: ["unsupported-grant-type"],
        build: (base): RedactionHistory => ({ ...base, asError: "unsupported_grant_type" }),
      },
      {
        name: "invalid-client",
        enters: ["invalid-client"],
        build: (base): RedactionHistory => ({ ...base, asError: "invalid_client" }),
      },
      {
        name: "rate-limited",
        enters: ["rate-limited"],
        build: (base): RedactionHistory => ({ ...base, asError: "rate_limited" }),
      },
      {
        name: "server-error",
        enters: ["server-error"],
        build: (base): RedactionHistory => ({ ...base, asError: "server_error" }),
      },
    ],
  },
  model: (plan) => modelRedaction(plan),
  reached: (plan) => [plan.asError.replaceAll("_", "-")],
  driver: async (plan, observe) => {
    const h = await createHarness(() => {
      const echo = `raw=${plan.subjectToken} enc=${encodeURIComponent(plan.subjectToken)} sec=${plan.clientSecret}`;
      if (plan.asError === "rate_limited") {
        return jsonResp({ error: "temporarily_unavailable", error_description: echo }, 429, {
          "retry-after": "12",
        });
      }
      if (plan.asError === "server_error") {
        return jsonResp({ error: "server_error", error_description: echo }, 503);
      }
      return jsonResp({ error: plan.asError, error_description: echo }, 400);
    });

    const def = toProviderDef("Red5", {
      obo: {
        grant: plan.grant,
        tokenUrl: "https://as.example/token",
        scopes: ["read"],
        tokenEndpointAuthMethod: "client_secret_post",
        subjectTokenSource: { type: "self" },
      },
    });

    const out = await h.run(
      Effect.gen(function* () {
        yield* h.registerSlot("red5", def);
        const attempt = yield* Effect.result(
          h.connectObo({
            slot: "red5",
            clientSecret: plan.clientSecret,
            subjectToken: plan.subjectToken,
          }),
        );
        if (Result.isSuccess(attempt)) {
          return {
            tag: "completed",
            reason: "",
            stage: "",
            hasRetryAfter: false,
            hasRedactedServiceError: false,
            leakedAnySecret: false,
          };
        }
        const fail = attempt.failure as {
          _tag?: string;
          reason?: string;
          cause?: { stage?: string };
          retryAfter?: Date;
          serviceError?: { error?: string; description?: string };
        };
        const desc = fail.serviceError?.description ?? "";
        const text = `${fail.serviceError?.error ?? ""} ${desc}`;
        const leakedAnySecret =
          text.includes(plan.subjectToken) ||
          text.includes(encodeURIComponent(plan.subjectToken)) ||
          text.includes(plan.clientSecret) ||
          text.includes(encodeURIComponent(plan.clientSecret));
        return {
          tag: String(fail._tag ?? ""),
          reason: String(fail.reason ?? ""),
          stage: String(fail.cause?.stage ?? ""),
          hasRetryAfter: fail.retryAfter instanceof Date,
          hasRedactedServiceError: desc.includes("[redacted]"),
          leakedAnySecret,
        };
      }),
    );

    if (Result.isFailure(out)) {
      observe("result", { failed: true, tag: String((out.failure as { _tag?: unknown })._tag) });
      return;
    }
    observe("result", out.success);
  },
  check: (_plan, observations, expected) => {
    const obs = observations.find((o) => o.checkpoint === "result")?.value as Record<
      string,
      unknown
    >;
    return (
      differs(
        "result",
        "obo-redaction-and-error-taxonomy",
        {
          tag: obs.tag,
          reason: obs.reason,
          stage: obs.stage,
          hasRetryAfter: obs.hasRetryAfter,
          hasRedactedServiceError: obs.hasRedactedServiceError,
          leakedAnySecret: obs.leakedAnySecret,
        },
        {
          tag: expected.expectedTag,
          reason: expected.expectedReason,
          stage: expected.expectedStage,
          hasRetryAfter: expected.expectedHasRetryAfter,
          hasRedactedServiceError: expected.expectedHasRedactedServiceError,
          leakedAnySecret: expected.leakedAnySecret,
        },
        "OBO failure taxonomy, cause.stage, retryAfter, or active secret redaction violated",
      ) ?? pass
    );
  },
  calibrations: [
    {
      name: "catches-dropped-service-error",
      law: "obo-redaction-and-error-taxonomy",
      history: { constructed: "invalid-grant" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "result"
            ? {
                ...o,
                value: {
                  ...(o.value as Record<string, unknown>),
                  hasRedactedServiceError: false,
                },
              }
            : o,
        ),
    },
    {
      name: "catches-secret-leak",
      law: "obo-redaction-and-error-taxonomy",
      history: { constructed: "invalid-grant" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "result"
            ? { ...o, value: { ...(o.value as Record<string, unknown>), leakedAnySecret: true } }
            : o,
        ),
    },
  ],
});
