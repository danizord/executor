/**
 * This oracle owns Local Server's connection-link HTTP routes for OAuth 2.0
 * On-Behalf-Of flows (`apps/local/server/src/implementation/account-connections.ts`):
 * - `/account-connect/api/oauth/setup` enumerates `subjectAccounts` (OAuth2
 *   only, excluding `managed.account` and `reconnectAccount`) iff the caller
 *   holds a valid browser session cookie with matching Origin and no
 *   `Authorization` header; otherwise it omits `subjectAccounts` without
 *   querying workspace accounts.
 * - `/account-connect/api/oauth/start` refuses `subjectAccount === managed.account`
 *   with HTTP 404 (`AccountNotFound`) before touching the SDK, and forwards
 *   `SubjectAccountConsent = browserConsent` to `executor.accountConnections.startOAuth`.
 *
 * Limits: exercises `AccountConnectApi` via `HttpApiBuilder.toWebHandler` with
 * signed HMAC connection tokens, deterministic crypto, and an instrumented
 * `Executor`.
 */
import { differs, oracleProperty, pass } from "@tanstack/oracles";
import { signAccountConnect } from "@executor-js/apps-host/connect-return";
import { oauth2 } from "apps";
import {
  AccountConnectionId,
  AccountId,
  AppId,
  HttpUrl,
  OwnerId,
  ProviderDefinition,
  ProviderId,
  RequestRejection,
  SubjectAccountConsent,
  type Account,
  type AccountConnection,
  type Executor,
  type OAuthConnectOptions,
} from "@executor-js/sdk/core";
import { Effect, Layer, Redacted, Schema } from "effect";
import { HttpRouter } from "effect/http";
import { HttpApiBuilder } from "effect/http-api";
import fc from "fast-check";
import { AccountConnectApi } from "../src/contracts/account-connections.ts";
import type { ServerConfig } from "../src/contracts/config.ts";
import {
  accountConnectHandlers,
  connectionKey,
} from "../src/implementation/account-connections.ts";
import { sessionCookie, type LocalAuth } from "../src/implementation/auth.ts";
import { localOwner } from "../src/implementation/owners.ts";

const APP_ID = Schema.decodeSync(AppId)("app_local_route_ora");
const MANAGED_APP = Schema.decodeSync(AppId)("app_local_managed_ora");
const MANAGED_ACC = Schema.decodeSync(AccountId)("acc_local_managed_ora");
const RECONNECT_ACC = Schema.decodeSync(AccountId)("acc_local_reconnect_ora");
const ELIGIBLE_ACC = Schema.decodeSync(AccountId)("acc_local_eligible_ora");
const SECRETS_ACC = Schema.decodeSync(AccountId)("acc_local_secrets_ora");
const CREATED_ACC = Schema.decodeSync(AccountId)("acc_local_created_ora");
const PROV_OBO = Schema.decodeSync(ProviderId)("prv_local_route_obo");
const PROV_UP = Schema.decodeSync(ProviderId)("prv_local_route_up");
const CONN_ID = Schema.decodeSync(AccountConnectionId)("con_local_route_ora");
const ORIGIN = "http://localhost:4321";

const CONFIG = {
  port: 4321,
  apiKey: Redacted.make("local_test_api_key_for_oracles_123456"),
  browserOrigin: ORIGIN,
} as unknown as ServerConfig;

const COOKIE_NAME = sessionCookie(CONFIG);
const VALID_SESSION = "valid_session_cookie_token";

type RoutePlan = {
  readonly grant: "token_exchange" | "jwt_bearer";
  readonly hasSessionCookie: boolean;
  readonly hasAuthHeader: boolean;
  readonly originMode: "matching" | "omitted" | "foreign";
  readonly isReconnect: boolean;
  readonly subjectIsManaged: boolean;
};

const ROUTE_ARBITRARY: fc.Arbitrary<RoutePlan> = fc.record({
  grant: fc.constantFrom<"token_exchange" | "jwt_bearer">("token_exchange", "jwt_bearer"),
  hasSessionCookie: fc.boolean(),
  hasAuthHeader: fc.boolean(),
  originMode: fc.constantFrom<RoutePlan["originMode"]>("matching", "omitted", "foreign"),
  isReconnect: fc.boolean(),
  subjectIsManaged: fc.boolean(),
});

function modelRoute(plan: RoutePlan) {
  if (plan.originMode === "foreign") {
    return {
      setupStatus: 403,
      setupAccountsListCalled: false,
      setupSubjectAccountIds: undefined,
      startStatus: 403,
      sdkStartCalled: false,
      sdkSawBrowserConsent: null,
    };
  }
  const browserConsent =
    plan.hasSessionCookie && !plan.hasAuthHeader && plan.originMode === "matching";
  const expectedSetupIds = browserConsent
    ? plan.isReconnect
      ? [ELIGIBLE_ACC]
      : [RECONNECT_ACC, ELIGIBLE_ACC]
    : undefined;
  return {
    setupStatus: 200,
    setupAccountsListCalled: browserConsent,
    setupSubjectAccountIds: expectedSetupIds,
    startStatus: plan.subjectIsManaged ? 404 : 200,
    sdkStartCalled: !plan.subjectIsManaged,
    sdkSawBrowserConsent: plan.subjectIsManaged ? null : browserConsent,
  };
}

function makeProviderDef(grant: "token_exchange" | "jwt_bearer"): ProviderDefinition {
  const m = oauth2({
    grant,
    tokenUrl: "https://as.local-route.example/token",
    scopes: ["read"],
    tokenEndpointAuthMethod: "client_secret_post",
    subjectTokenSource: { type: "account" },
  });
  return Schema.decodeUnknownSync(ProviderDefinition)({
    name: `LocalRoute-${grant}`,
    hosts: ["api.local-route.example"],
    auth: {
      obo: {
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

oracleProperty<RoutePlan, ReturnType<typeof modelRoute>>({
  id: "local-account-connect-obo-boundaries",
  owns: ["apps/local/server/src/implementation/account-connections.ts#accountConnectHandlers"],
  law: {
    statement:
      "Local connection-link /account-connect/api/oauth/setup enumerates OAuth2 subjectAccounts (excluding managed.account, reconnectAccount, and secrets accounts) iff the POST carries a valid browser session cookie, matching Origin, and no Authorization header; /account-connect/api/oauth/start refuses managed.account with HTTP 404 before touching the SDK and forwards SubjectAccountConsent equal to browserConsent.",
    authority: "apps/local/server/src/implementation/account-connections.ts.",
    limits:
      "Exercises AccountConnectApi HTTP handlers directly with signed HMAC tokens and instrumented Executor.",
  },
  histories: {
    arbitrary: ROUTE_ARBITRARY,
    runs: 28,
    fixedSeeds: [42],
    states: [
      "browser-session-connect-enumerates",
      "browser-session-reconnect-excludes-self",
      "no-session-hides-accounts-and-no-consent",
      "auth-header-downgrades-browser-consent",
      "missing-origin-downgrades-browser-consent",
      "foreign-origin-rejected-403",
      "managed-account-subject-refused-404",
    ],
    constructed: [
      {
        name: "browser-session-connect-enumerates",
        enters: ["browser-session-connect-enumerates"],
        build: () => ({
          grant: "token_exchange",
          hasSessionCookie: true,
          hasAuthHeader: false,
          originMode: "matching",
          isReconnect: false,
          subjectIsManaged: false,
        }),
      },
      {
        name: "browser-session-reconnect-excludes-self",
        enters: ["browser-session-reconnect-excludes-self"],
        build: () => ({
          grant: "jwt_bearer",
          hasSessionCookie: true,
          hasAuthHeader: false,
          originMode: "matching",
          isReconnect: true,
          subjectIsManaged: false,
        }),
      },
      {
        name: "no-session-hides-accounts",
        enters: ["no-session-hides-accounts-and-no-consent"],
        build: () => ({
          grant: "token_exchange",
          hasSessionCookie: false,
          hasAuthHeader: false,
          originMode: "matching",
          isReconnect: false,
          subjectIsManaged: false,
        }),
      },
      {
        name: "auth-header-downgrades-consent",
        enters: ["auth-header-downgrades-browser-consent"],
        build: () => ({
          grant: "jwt_bearer",
          hasSessionCookie: true,
          hasAuthHeader: true,
          originMode: "matching",
          isReconnect: false,
          subjectIsManaged: false,
        }),
      },
      {
        name: "missing-origin-downgrades-consent",
        enters: ["missing-origin-downgrades-browser-consent"],
        build: () => ({
          grant: "token_exchange",
          hasSessionCookie: true,
          hasAuthHeader: false,
          originMode: "omitted",
          isReconnect: false,
          subjectIsManaged: false,
        }),
      },
      {
        name: "foreign-origin-rejected",
        enters: ["foreign-origin-rejected-403"],
        build: () => ({
          grant: "token_exchange",
          hasSessionCookie: true,
          hasAuthHeader: false,
          originMode: "foreign",
          isReconnect: false,
          subjectIsManaged: false,
        }),
      },
      {
        name: "managed-subject-refused",
        enters: ["managed-account-subject-refused-404"],
        build: () => ({
          grant: "jwt_bearer",
          hasSessionCookie: true,
          hasAuthHeader: false,
          originMode: "matching",
          isReconnect: false,
          subjectIsManaged: true,
        }),
      },
    ],
  },
  model: modelRoute,
  reached: (plan) => {
    if (plan.originMode === "foreign") return ["foreign-origin-rejected-403"];
    const browserConsent =
      plan.hasSessionCookie && !plan.hasAuthHeader && plan.originMode === "matching";
    const out: string[] = [];
    if (plan.subjectIsManaged) out.push("managed-account-subject-refused-404");
    if (browserConsent && !plan.isReconnect && !plan.subjectIsManaged)
      out.push("browser-session-connect-enumerates");
    if (browserConsent && plan.isReconnect && !plan.subjectIsManaged)
      out.push("browser-session-reconnect-excludes-self");
    if (!plan.hasSessionCookie && !plan.hasAuthHeader && plan.originMode === "matching")
      out.push("no-session-hides-accounts-and-no-consent");
    if (plan.hasSessionCookie && plan.hasAuthHeader && plan.originMode === "matching")
      out.push("auth-header-downgrades-browser-consent");
    if (plan.hasSessionCookie && !plan.hasAuthHeader && plan.originMode === "omitted")
      out.push("missing-origin-downgrades-browser-consent");
    return out;
  },
  driver: async (plan, observe) => {
    let setupAccountsListCalled = false;
    let sdkStartCalled = false;
    let sdkSawBrowserConsent: boolean | null = null;

    const oboDef = makeProviderDef(plan.grant);
    const createdAccount: Account = {
      id: CREATED_ACC,
      owner: localOwner,
      provider: PROV_OBO,
      method: "obo",
      label: "Connected OBO",
      description: null,
      createdAt: new Date(1_700_000_000_000),
    };
    const reconnectAccObj: Account = {
      id: RECONNECT_ACC,
      owner: localOwner,
      provider: PROV_OBO,
      method: "obo",
      label: "Reconnect Target",
      description: null,
      createdAt: new Date(1_700_000_000_000),
    };
    const connection: AccountConnection = {
      id: CONN_ID,
      owner: localOwner,
      target: { app: APP_ID, requirement: "downstream", scope: "user" },
      provider: { id: PROV_OBO, definition: oboDef, createdAt: new Date(1_700_000_000_000) },
      reconnectAccount: plan.isReconnect ? reconnectAccObj : null,
      state: { status: "pending" },
      createdAt: new Date(1_700_000_000_000),
      expiresAt: new Date(1_700_000_900_000),
    };

    const baseSetup: OAuthConnectOptions = {
      mode: "client-required",
      grant: plan.grant,
      tokenEndpoint: HttpUrl.make("https://as.local-route.example/token"),
      tokenEndpointAuthMethod: "client_secret_post",
      subjectTokenSource: { type: "account" },
      scopes: ["read"],
      resource: { value: null, source: "none" },
      clients: [],
    };

    const fakeExecutor = {
      accountConnections: {
        get: () => Effect.succeed(connection),
        oauthSetup: () => Effect.succeed(baseSetup),
        startOAuth: () =>
          Effect.gen(function* () {
            sdkStartCalled = true;
            sdkSawBrowserConsent = yield* SubjectAccountConsent;
            return { status: "completed" as const, account: createdAccount };
          }),
      },
      accounts: {
        list: () => {
          setupAccountsListCalled = true;
          return Effect.succeed([
            {
              id: MANAGED_ACC,
              owner: localOwner,
              provider: PROV_UP,
              method: "oauth",
              label: "Managed Internal",
              description: null,
              createdAt: new Date(1_700_000_000_000),
            },
            {
              id: RECONNECT_ACC,
              owner: localOwner,
              provider: PROV_UP,
              method: "oauth",
              label: "Reconnect Self",
              description: null,
              createdAt: new Date(1_700_000_000_000),
            },
            {
              id: ELIGIBLE_ACC,
              owner: localOwner,
              provider: PROV_UP,
              method: "oauth",
              label: "Eligible OAuth",
              description: null,
              createdAt: new Date(1_700_000_000_000),
            },
            {
              id: SECRETS_ACC,
              owner: localOwner,
              provider: PROV_UP,
              method: "sec",
              label: "Secrets API Key",
              description: null,
              createdAt: new Date(1_700_000_000_000),
            },
          ]);
        },
        providers: () =>
          Effect.succeed([
            {
              id: PROV_UP,
              definition: {
                name: "Upstream OAuth Provider",
                auth: {
                  oauth: { type: "oauth2" },
                  sec: { type: "secrets" },
                },
              },
              createdAt: new Date(1_700_000_000_000),
            },
          ]),
      },
      oauthClients: { list: () => Effect.succeed([]) },
    } as unknown as Executor;

    const fakeAuth = {
      valid: (cookie: string | undefined) => Effect.succeed(cookie === VALID_SESSION),
    } as unknown as LocalAuth;

    const key = await Effect.runPromise(connectionKey(CONFIG, globalThis.crypto));
    const linkToken = await Effect.runPromise(signAccountConnect(globalThis.crypto, key, CONN_ID));

    const apiLayer = HttpApiBuilder.layer(AccountConnectApi).pipe(
      Layer.provide(
        accountConnectHandlers(
          fakeExecutor,
          CONFIG,
          globalThis.crypto,
          { app: MANAGED_APP, account: MANAGED_ACC },
          fakeAuth,
        ),
      ),
      Layer.provide(Layer.succeed(RequestRejection, (response) => response)),
    );

    const { handler, dispose } = HttpRouter.toWebHandler(apiLayer);
    try {
      const headers: Record<string, string> = {
        "content-type": "application/json",
        host: "localhost:4321",
        ...(plan.originMode === "matching"
          ? { origin: ORIGIN }
          : plan.originMode === "foreign"
            ? { origin: "https://evil.example" }
            : {}),
        ...(plan.hasSessionCookie ? { cookie: `${COOKIE_NAME}=${VALID_SESSION}` } : {}),
        ...(plan.hasAuthHeader ? { authorization: "Bearer some_token" } : {}),
      };

      const setupRes = await handler(
        new Request(`${ORIGIN}/account-connect/api/oauth/setup`, {
          method: "POST",
          headers,
          body: JSON.stringify({ connection: CONN_ID, token: linkToken, method: "obo" }),
        }),
      );
      const setupJson =
        setupRes.status === 200
          ? ((await setupRes.json()) as {
              readonly subjectAccounts?: ReadonlyArray<{ readonly id: AccountId }>;
            })
          : {};

      const startRes = await handler(
        new Request(`${ORIGIN}/account-connect/api/oauth/start`, {
          method: "POST",
          headers,
          body: JSON.stringify({
            connection: CONN_ID,
            token: linkToken,
            method: "obo",
            subjectAccount: plan.subjectIsManaged ? MANAGED_ACC : ELIGIBLE_ACC,
          }),
        }),
      );

      observe("localRoute", {
        setupStatus: setupRes.status,
        setupAccountsListCalled,
        setupSubjectAccountIds: setupJson.subjectAccounts?.map((a) => a.id),
        startStatus: startRes.status,
        sdkStartCalled,
        sdkSawBrowserConsent,
      });
    } finally {
      await dispose();
    }
  },
  check: (_plan, observations, expected) => {
    const obs = observations.find((o) => o.checkpoint === "localRoute")?.value;
    return (
      differs(
        "localRoute",
        "local-account-connect-obo-boundaries",
        obs,
        expected,
        "Local account-connect OBO setup enumeration, managed-account refusal, or browser-consent forwarding violated",
      ) ?? pass
    );
  },
  calibrations: [
    {
      name: "catches-unauthenticated-link-enumerating-accounts",
      law: "local-account-connect-obo-boundaries",
      history: { constructed: "no-session-hides-accounts" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "localRoute"
            ? {
                ...o,
                value: {
                  ...(o.value as Record<string, unknown>),
                  setupAccountsListCalled: true,
                  setupSubjectAccountIds: [ELIGIBLE_ACC],
                },
              }
            : o,
        ),
    },
    {
      name: "catches-managed-account-accepted-as-subject",
      law: "local-account-connect-obo-boundaries",
      history: { constructed: "managed-subject-refused" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "localRoute"
            ? {
                ...o,
                value: {
                  ...(o.value as Record<string, unknown>),
                  startStatus: 200,
                  sdkStartCalled: true,
                },
              }
            : o,
        ),
    },
  ],
});
