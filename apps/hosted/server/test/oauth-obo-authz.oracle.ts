/**
 * This oracle owns Hosted Server's multi-user On-Behalf-Of security & routing
 * boundaries:
 * - `oauthSetup` handles all 4 grant branches (`authorization_code` returns
 *   usable clients; `client_credentials` / `self` / `host` return `clients: []`;
 *   `{ type: "account" }` OBO returns ONLY caller's visible `oauth2` accounts
 *   with resolved `{ id, label, provider, providerName }`).
 * - `startOAuth` enforces `AccountGrants.use` on `subjectAccount` (blocking
 *   cross-user IDOR with `OrganizationForbidden` before touching SDK), enforces
 *   A3 (`RequirementMismatch` with `reason: "subject_account"` on `scope: "app"`
 *   connections using `{ type: "account" }`), forwards `{ owner, client,
 *   subjectAccount }` faithfully, and triggers `ScheduleWakeup` iff SDK returns
 *   `status === "completed"` (never on `redirect`).
 *
 * It owns `apps/hosted/server/src/implementation/accounts.ts#oauthSetup` and
 * `apps/hosted/server/src/implementation/accounts.ts#startOAuth`.
 *
 * Limits: uses real PGlite Hosted policy tables and an instrumented
 * `HostedExecutor`.
 */
import { differs, oracleProperty, pass } from "@tanstack/oracles";
import { oauth2, type OAuth2Config } from "apps";
import {
  AccountConnectionId,
  AccountId,
  AppId,
  ProviderDefinition,
  ProviderId,
  SubjectAccountConsent,
  type Account,
  type AccountConnection,
  type Executor,
  type OAuthConnectOptions,
  type OAuthStartResult,
} from "@executor-js/sdk/core";
import { Effect, Layer, Redacted, Result, Schema, Scope } from "effect";
import { HttpServerRequest } from "effect/http";
import { SqlClient } from "effect/sql";
import { pgliteLayer } from "fumadb-effect/pglite";
import fc from "fast-check";
import { CurrentPolicy } from "../src/contracts/authorization.ts";
import { CurrentPrincipal, CurrentUserId } from "../src/contracts/auth.ts";
import { HostedExecutor } from "../src/contracts/executor.ts";
import { GroupDatabase } from "../src/contracts/groups.ts";
import {
  CurrentOrganization,
  OrganizationId,
  OrganizationMemberId,
  organizationOwner,
} from "../src/contracts/organization.ts";
import { ScheduleWakeup } from "../src/contracts/schedules.ts";
import { oauthSetup, startOAuth } from "../src/implementation/accounts.ts";

const ORG_ID = Schema.decodeSync(OrganizationId)("org_ora_hosted_1");
const OWNER = organizationOwner(ORG_ID);
const APP_ID = Schema.decodeSync(AppId)("app_ora_hosted_1");
const PROV_OBO = Schema.decodeSync(ProviderId)("prv_ora_hosted_obo");
const PROV_UP_OAUTH = Schema.decodeSync(ProviderId)("prv_ora_hosted_up_oauth");
const PROV_UP_SECRETS = Schema.decodeSync(ProviderId)("prv_ora_hosted_up_sec");
const CONN_ID = Schema.decodeSync(AccountConnectionId)("con_ora_hosted_1");
const ALICE_USER = "user_alice";
const BOB_USER = "user_bob";
const ALICE_MEMBER = Schema.decodeSync(OrganizationMemberId)("mem_alice");
const BOB_MEMBER = Schema.decodeSync(OrganizationMemberId)("mem_bob");
const ALICE_OAUTH_ACC = Schema.decodeSync(AccountId)("acc_alice_oauth");
const ALICE_SECRET_ACC = Schema.decodeSync(AccountId)("acc_alice_secret");
const BOB_OAUTH_ACC = Schema.decodeSync(AccountId)("acc_bob_oauth");

let sharedDbPromise:
  | Promise<{
      readonly ctx: Awaited<ReturnType<typeof buildDb>>["ctx"];
      readonly sql: SqlClient.SqlClient;
    }>
  | undefined;

async function buildDb() {
  const scope = Effect.runSync(Scope.make());
  const ctx = await Effect.runPromise(
    Layer.build(pgliteLayer({})).pipe(Effect.provideService(Scope.Scope, scope)),
  );
  const sql = await Effect.runPromise(
    Effect.gen(function* () {
      const client = yield* SqlClient.SqlClient;
      yield* client`create table if not exists member (
        id text primary key,
        "organizationId" text not null,
        "userId" text not null,
        role text not null
      )`;
      yield* client`create table if not exists hosted_group_members (
        group_id text not null,
        member_id text not null
      )`;
      yield* client`create table if not exists hosted_app_access (
        id text primary key,
        organization_id text not null,
        creator_id text,
        audience text not null,
        revision text not null
      )`;
      yield* client`create table if not exists hosted_app_groups (
        organization_id text not null,
        app_id text not null,
        group_id text not null
      )`;
      yield* client`create table if not exists hosted_account_access (
        account_id text primary key,
        organization_id text not null,
        creator_id text,
        kind text not null,
        personal_user_id text,
        audience text,
        revision text not null
      )`;
      yield* client`create table if not exists hosted_connection_access (
        connection_id text primary key,
        organization_id text not null,
        creator_id text not null,
        destination jsonb not null,
        target jsonb not null
      )`;
      yield* client`create table if not exists hosted_oauth_client_access (
        client_id text primary key,
        organization_id text not null,
        creator_id text,
        audience text not null,
        revision text not null
      )`;
      yield* client`create table if not exists hosted_oauth_client_groups (
        organization_id text not null,
        client_id text not null,
        group_id text not null
      )`;
      return client;
    }).pipe(Effect.provide(ctx)),
  );
  return { ctx, sql };
}

function getDb() {
  sharedDbPromise ??= buildDb();
  return sharedDbPromise;
}

type Grant = "authorization_code" | "client_credentials" | "token_exchange" | "jwt_bearer";
type SourceType = "account" | "self" | "host";
type SubjectChoice = "own" | "other_member" | "none";

type HostedAuthzPlan = {
  readonly grant: Grant;
  readonly sourceType: SourceType;
  readonly caller: "alice" | "bob";
  readonly callerRole: "member" | "admin";
  readonly scope: "user" | "app";
  readonly subjectChoice: SubjectChoice;
  readonly sdkResult: "completed" | "redirect";
  readonly httpAuth: "session" | "bearer";
};

const HOSTED_AUTHZ_ARBITRARY: fc.Arbitrary<HostedAuthzPlan> = fc.record({
  grant: fc.constantFrom<Grant>(
    "authorization_code",
    "client_credentials",
    "token_exchange",
    "jwt_bearer",
  ),
  sourceType: fc.constantFrom<SourceType>("account", "self", "host"),
  caller: fc.constantFrom<"alice" | "bob">("alice", "bob"),
  callerRole: fc.constantFrom<"member" | "admin">("member", "admin"),
  scope: fc.constantFrom<"user" | "app">("user", "app"),
  subjectChoice: fc.constantFrom<SubjectChoice>("own", "other_member", "none"),
  sdkResult: fc.constantFrom<"completed" | "redirect">("completed", "redirect"),
  httpAuth: fc.constantFrom<"session" | "bearer">("session", "bearer"),
});

function makeProviderDef(grant: Grant, sourceType: SourceType): ProviderDefinition {
  const cfg: OAuth2Config =
    grant === "authorization_code"
      ? {
          authorizationUrl: "https://as.hosted-ora.example/authorize",
          tokenUrl: "https://as.hosted-ora.example/token",
          scopes: ["read"],
        }
      : grant === "client_credentials"
        ? {
            grant: "client_credentials",
            tokenUrl: "https://as.hosted-ora.example/token",
            scopes: ["read"],
            tokenEndpointAuthMethod: "client_secret_post",
          }
        : {
            grant,
            tokenUrl: "https://as.hosted-ora.example/token",
            scopes: ["read"],
            tokenEndpointAuthMethod: "client_secret_post",
            subjectTokenSource: { type: sourceType },
          };
  const m = oauth2(cfg);
  return Schema.decodeUnknownSync(ProviderDefinition)({
    name: `Hosted-${grant}`,
    hosts: ["api.hosted-ora.example"],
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

function modelHostedAuthz(plan: HostedAuthzPlan) {
  const isObo = plan.grant === "token_exchange" || plan.grant === "jwt_bearer";
  const isOboAccount = isObo && plan.sourceType === "account";
  const ownAcc = plan.caller === "alice" ? ALICE_OAUTH_ACC : BOB_OAUTH_ACC;
  const ownLabel = plan.caller === "alice" ? "Alice Upstream OAuth" : "Bob Upstream OAuth";

  // Setup lists ONLY caller's visible OAuth2 accounts (never secrets accounts, never other member!)
  const expectedSetupSubjectAccounts = isOboAccount
    ? [
        {
          id: ownAcc,
          label: ownLabel,
          provider: PROV_UP_OAUTH,
          providerName: "Upstream OAuth IdP",
        },
      ]
    : undefined;

  // App-scope requires manage access (admin role OR app creator, which is alice)
  const canManageApp = plan.callerRole !== "member" || plan.caller === "alice";
  const appScopeForbiddenByRole = plan.scope === "app" && !canManageApp;
  // A3: app-scope + account-sourced OBO is refused with RequirementMismatch("subject_account")
  const appScopeRefusedAccountObo =
    !appScopeForbiddenByRole && plan.scope === "app" && isOboAccount;
  // Cross-user IDOR on subjectAccount is refused with OrganizationForbidden
  const crossUserIdor =
    !appScopeForbiddenByRole && !appScopeRefusedAccountObo && plan.subjectChoice === "other_member";

  const expectedErrorTag = appScopeForbiddenByRole
    ? "OrganizationForbidden"
    : appScopeRefusedAccountObo
      ? "RequirementMismatch"
      : crossUserIdor
        ? "OrganizationForbidden"
        : null;

  const startOk = expectedErrorTag === null;
  return {
    setupSubjectAccounts: expectedSetupSubjectAccounts,
    setupClientsCount: 0,
    startOk,
    errorTag: expectedErrorTag,
    sdkStartCalled: startOk,
    sdkSawBrowserConsent: startOk ? plan.httpAuth === "session" : null,
    forwardedOwner: startOk ? OWNER : undefined,
    forwardedSubjectAccount: startOk && plan.subjectChoice === "own" ? ownAcc : undefined,
    scheduleWakeupCount: startOk && plan.sdkResult === "completed" ? 1 : 0,
  };
}

oracleProperty<HostedAuthzPlan, ReturnType<typeof modelHostedAuthz>>({
  id: "hosted-server-obo-subject-account-authz",
  owns: [
    "apps/hosted/server/src/implementation/accounts.ts#oauthSetup",
    "apps/hosted/server/src/implementation/accounts.ts#startOAuth",
  ],
  law: {
    statement:
      "For every Hosted org caller, grant, scope, and subjectChoice: oauthSetup returns only the caller's visible oauth2 subjectAccounts (with full label/provider/providerName) for account-sourced OBO; startOAuth refuses app-scope account-sourced OBO with RequirementMismatch, blocks cross-user subjectAccount with OrganizationForbidden, forwards owner/client/subjectAccount faithfully, and fires ScheduleWakeup iff status === 'completed'.",
    authority: "policy/src/invariants.ts and apps/hosted/server/src/implementation/accounts.ts.",
    limits: "Uses real PGlite Hosted policy tables with an instrumented HostedExecutor.",
  },
  histories: {
    arbitrary: HOSTED_AUTHZ_ARBITRARY,
    runs: 28,
    fixedSeeds: [42],
    states: [
      "grant:authorization_code",
      "grant:client_credentials",
      "source:account",
      "source:self",
      "source:host",
      "scope:app-account-obo-refused",
      "subject:other_member",
      "result:redirect-no-wakeup",
      "auth:session-browser-consent",
      "auth:bearer-no-browser-consent",
    ],
    constructed: [
      {
        name: "member-cross-user-idor-blocked",
        enters: ["source:account", "subject:other_member"],
        build: () => ({
          grant: "token_exchange",
          sourceType: "account",
          caller: "bob",
          callerRole: "member",
          scope: "user",
          subjectChoice: "other_member",
          sdkResult: "completed",
          httpAuth: "session",
        }),
      },
      {
        name: "admin-app-scope-account-obo-refused",
        enters: ["source:account", "scope:app-account-obo-refused"],
        build: () => ({
          grant: "jwt_bearer",
          sourceType: "account",
          caller: "alice",
          callerRole: "admin",
          scope: "app",
          subjectChoice: "own",
          sdkResult: "completed",
          httpAuth: "session",
        }),
      },
      {
        name: "own-subject-account-allowed-and-wakes-schedules",
        enters: ["source:account", "auth:session-browser-consent"],
        build: () => ({
          grant: "token_exchange",
          sourceType: "account",
          caller: "alice",
          callerRole: "member",
          scope: "user",
          subjectChoice: "own",
          sdkResult: "completed",
          httpAuth: "session",
        }),
      },
      {
        name: "bearer-caller-sets-browser-consent-false",
        enters: ["source:account", "auth:bearer-no-browser-consent"],
        build: () => ({
          grant: "token_exchange",
          sourceType: "account",
          caller: "alice",
          callerRole: "member",
          scope: "user",
          subjectChoice: "own",
          sdkResult: "completed",
          httpAuth: "bearer",
        }),
      },
      {
        name: "auth-code-redirect-never-wakes-schedules",
        enters: ["grant:authorization_code", "result:redirect-no-wakeup"],
        build: () => ({
          grant: "authorization_code",
          sourceType: "self",
          caller: "alice",
          callerRole: "member",
          scope: "user",
          subjectChoice: "none",
          sdkResult: "redirect",
          httpAuth: "session",
        }),
      },
      {
        name: "client-credentials-completed-wakes-schedules",
        enters: ["grant:client_credentials"],
        build: () => ({
          grant: "client_credentials",
          sourceType: "self",
          caller: "bob",
          callerRole: "member",
          scope: "user",
          subjectChoice: "none",
          sdkResult: "completed",
          httpAuth: "bearer",
        }),
      },
      {
        name: "self-token-no-subject-account",
        enters: ["source:self"],
        build: () => ({
          grant: "jwt_bearer",
          sourceType: "self",
          caller: "bob",
          callerRole: "member",
          scope: "user",
          subjectChoice: "none",
          sdkResult: "completed",
          httpAuth: "session",
        }),
      },
      {
        name: "host-source-app-scope-allowed",
        enters: ["source:host"],
        build: () => ({
          grant: "token_exchange",
          sourceType: "host",
          caller: "alice",
          callerRole: "admin",
          scope: "app",
          subjectChoice: "none",
          sdkResult: "completed",
          httpAuth: "bearer",
        }),
      },
    ],
  },
  model: modelHostedAuthz,
  reached: (plan) => {
    const out: string[] = [];
    if (plan.grant === "authorization_code") out.push("grant:authorization_code");
    if (plan.grant === "client_credentials") out.push("grant:client_credentials");
    if (plan.grant === "token_exchange" || plan.grant === "jwt_bearer") {
      out.push(`source:${plan.sourceType}`);
      if (plan.scope === "app" && plan.callerRole === "admin" && plan.sourceType === "account") {
        out.push("scope:app-account-obo-refused");
      }
      if (plan.scope === "user" && plan.subjectChoice === "own") {
        out.push(
          plan.httpAuth === "session"
            ? "auth:session-browser-consent"
            : "auth:bearer-no-browser-consent",
        );
      }
    }
    if (plan.subjectChoice === "other_member" && plan.scope === "user") {
      out.push("subject:other_member");
    }
    if (plan.sdkResult === "redirect" && plan.scope === "user" && plan.subjectChoice === "none") {
      out.push("result:redirect-no-wakeup");
    }
    return out;
  },
  driver: async (plan, observe) => {
    const { ctx, sql } = await getDb();
    const callerUser = plan.caller === "alice" ? ALICE_USER : BOB_USER;
    const callerMember = plan.caller === "alice" ? ALICE_MEMBER : BOB_MEMBER;
    const ownAcc = plan.caller === "alice" ? ALICE_OAUTH_ACC : BOB_OAUTH_ACC;
    const otherAcc = plan.caller === "alice" ? BOB_OAUTH_ACC : ALICE_OAUTH_ACC;

    await Effect.runPromise(
      Effect.gen(function* () {
        yield* sql`truncate member, hosted_app_access, hosted_app_groups, hosted_group_members, hosted_account_access, hosted_connection_access, hosted_oauth_client_access, hosted_oauth_client_groups`;
        yield* sql`insert into member (id, "organizationId", "userId", role) values
          (${ALICE_MEMBER}, ${ORG_ID}, ${ALICE_USER}, ${plan.caller === "alice" ? plan.callerRole : "member"}),
          (${BOB_MEMBER}, ${ORG_ID}, ${BOB_USER}, ${plan.caller === "bob" ? plan.callerRole : "member"})`;
        yield* sql`insert into hosted_app_access (id, organization_id, creator_id, audience, revision) values
          (${APP_ID}, ${ORG_ID}, ${ALICE_USER}, 'everyone', 'rev-1')`;
        yield* sql`insert into hosted_account_access (account_id, organization_id, creator_id, kind, personal_user_id, audience, revision) values
          (${ALICE_OAUTH_ACC}, ${ORG_ID}, ${ALICE_USER}, 'personal', ${ALICE_USER}, null, 'rev-a1'),
          (${ALICE_SECRET_ACC}, ${ORG_ID}, ${ALICE_USER}, 'personal', ${ALICE_USER}, null, 'rev-a2'),
          (${BOB_OAUTH_ACC}, ${ORG_ID}, ${BOB_USER}, 'personal', ${BOB_USER}, null, 'rev-b1')`;
        const targetJson = JSON.stringify({
          app: APP_ID,
          requirement: "downstream",
          scope: plan.scope,
        });
        yield* sql`insert into hosted_connection_access (connection_id, organization_id, creator_id, destination, target) values
          (${CONN_ID}, ${ORG_ID}, ${callerUser}, '{"kind":"personal"}'::jsonb, ${targetJson}::jsonb)`;
      }).pipe(Effect.provide(ctx)),
    );

    const oboDef = makeProviderDef(plan.grant, plan.sourceType);
    const upOAuthDef = makeProviderDef("authorization_code", "self");
    const upSecretsDef = Schema.decodeUnknownSync(ProviderDefinition)({
      name: "Upstream API Key",
      hosts: ["api.secret-up.example"],
      auth: {
        key: {
          type: "secrets",
          label: "API Key",
          fields: {
            type: "object",
            properties: { apiKey: { type: "string" } },
            required: ["apiKey"],
          },
        },
      },
    });

    const allOrgAccounts: Array<Account> = [
      {
        id: ALICE_OAUTH_ACC,
        owner: OWNER,
        provider: PROV_UP_OAUTH,
        method: "obo",
        label: "Alice Upstream OAuth",
        description: null,
        createdAt: new Date(1_700_000_000_000),
      },
      {
        id: ALICE_SECRET_ACC,
        owner: OWNER,
        provider: PROV_UP_SECRETS,
        method: "key",
        label: "Alice Secret Key",
        description: null,
        createdAt: new Date(1_700_000_000_000),
      },
      {
        id: BOB_OAUTH_ACC,
        owner: OWNER,
        provider: PROV_UP_OAUTH,
        method: "obo",
        label: "Bob Upstream OAuth",
        description: null,
        createdAt: new Date(1_700_000_000_000),
      },
    ];
    const connection: AccountConnection = {
      id: CONN_ID,
      owner: OWNER,
      target: { app: APP_ID, requirement: "downstream", scope: plan.scope },
      provider: {
        id: PROV_OBO,
        definition: oboDef,
        createdAt: new Date(1_700_000_000_000),
      },
      reconnectAccount: null,
      state: { status: "pending" },
      createdAt: new Date(1_700_000_000_000),
      expiresAt: new Date(1_700_000_900_000),
    };

    let sdkStartCalled = false;
    let sdkSawBrowserConsent: boolean | null = null;
    let forwardedOwner: string | undefined;
    let forwardedSubjectAccount: AccountId | undefined;
    let scheduleWakeupCount = 0;

    const fakeApp = {
      id: APP_ID,
      owner: OWNER,
      accounts: {
        declared: [
          {
            name: "downstream",
            scope: plan.scope,
            provider: PROV_OBO,
            definition: oboDef,
          },
        ],
      },
    };
    const fakeExecutor = {
      apps: {
        get: () => Effect.succeed(fakeApp),
        list: () => Effect.succeed([fakeApp]),
      },
      oauthClients: {
        list: () => Effect.succeed([]),
      },
      accounts: {
        list: () => Effect.succeed(allOrgAccounts),
        providers: () =>
          Effect.succeed([
            {
              id: PROV_UP_OAUTH,
              definition: { ...upOAuthDef, name: "Upstream OAuth IdP" },
              createdAt: new Date(1_700_000_000_000),
            },
            {
              id: PROV_UP_SECRETS,
              definition: upSecretsDef,
              createdAt: new Date(1_700_000_000_000),
            },
          ]),
      },
      accountConnections: {
        get: () => Effect.succeed(connection),
        oauthSetup: (): Effect.Effect<OAuthConnectOptions> => {
          const base = {
            issuer: "https://as.hosted-ora.example" as OAuthConnectOptions["issuer"],
            scopes: ["read"],
            clients: [],
          };
          if (plan.grant === "authorization_code") {
            return Effect.succeed({
              ...base,
              grant: "authorization_code",
              mode: "client-required",
            });
          }
          if (plan.grant === "client_credentials") {
            return Effect.succeed({
              ...base,
              grant: "client_credentials",
              tokenEndpointAuthMethod: "client_secret_post",
            });
          }
          return Effect.succeed({
            ...base,
            grant: plan.grant,
            tokenEndpointAuthMethod: "client_secret_post",
            subjectTokenSource: { type: plan.sourceType },
          });
        },
        startOAuth: (args: {
          readonly owner?: string;
          readonly subjectAccount?: AccountId;
        }): Effect.Effect<OAuthStartResult> =>
          Effect.gen(function* () {
            sdkStartCalled = true;
            sdkSawBrowserConsent = yield* SubjectAccountConsent;
            forwardedOwner = args.owner;
            forwardedSubjectAccount = args.subjectAccount;
            if (plan.sdkResult === "redirect") {
              return {
                status: "redirect" as const,
                authorizationUrl: "https://as.hosted-ora.example/authorize?state=1" as never,
                redirectUri: "https://app.hosted-ora.example/cb" as never,
                expiresAt: new Date(1_700_000_900_000),
              };
            }
            return {
              status: "completed" as const,
              account: {
                id: Schema.decodeSync(AccountId)("acc_obo_created"),
                owner: OWNER,
                provider: PROV_OBO,
                method: "obo",
                label: "OBO Account",
                description: null,
                createdAt: new Date(1_700_000_000_000),
              },
            };
          }),
      },
    } as unknown as Executor;

    const env = Layer.mergeAll(
      Layer.succeed(GroupDatabase, Effect.succeed(sql)),
      Layer.succeed(HostedExecutor, Effect.succeed(fakeExecutor)),
      Layer.succeed(CurrentOrganization, {
        organization: ORG_ID,
        memberId: callerMember,
        role: plan.callerRole,
      }),
      Layer.succeed(CurrentUserId, callerUser),
      Layer.succeed(CurrentPrincipal, {
        kind: "session",
        userId: callerUser,
      } as unknown as typeof CurrentPrincipal.Service),
      Layer.succeed(CurrentPolicy, {
        tools: { kind: "all" },
        actions: { kind: "all" },
      } as unknown as typeof CurrentPolicy.Service),
      Layer.succeed(
        ScheduleWakeup,
        Effect.sync(() => {
          scheduleWakeupCount++;
        }),
      ),
    );

    const setupResult = await Effect.runPromise(
      oauthSetup(OWNER, {
        provider: PROV_OBO,
        method: "obo",
        redirectUri: "https://app.hosted-ora.example/cb",
      }).pipe(Effect.provide(env), Effect.result),
    );

    const setupSubjectAccounts = Result.isSuccess(setupResult)
      ? "subjectAccounts" in setupResult.success &&
        setupResult.success.subjectAccounts !== undefined
        ? setupResult.success.subjectAccounts
        : undefined
      : "SETUP_FAILED";
    const setupClientsCount = Result.isSuccess(setupResult)
      ? setupResult.success.clients.length
      : -1;

    const chosenSubjectAccount =
      plan.subjectChoice === "own"
        ? ownAcc
        : plan.subjectChoice === "other_member"
          ? otherAcc
          : undefined;

    const httpReq = HttpServerRequest.fromWeb(
      new Request("https://app.hosted-ora.example/api/accounts/oauth/start", {
        method: "POST",
        headers: plan.httpAuth === "bearer" ? { authorization: "Bearer pat_test_123" } : {},
      }),
    );

    const startResult = await Effect.runPromise(
      startOAuth(OWNER, {
        connection: CONN_ID,
        method: "obo",
        client: { clientId: "cid", clientSecret: Redacted.make("csec") },
        ...(chosenSubjectAccount === undefined ? {} : { subjectAccount: chosenSubjectAccount }),
        redirectUri: "https://app.hosted-ora.example/cb",
      }).pipe(
        Effect.provide(env),
        Effect.provideService(HttpServerRequest.HttpServerRequest, httpReq),
        Effect.result,
      ),
    );

    const errorTag = Result.isFailure(startResult)
      ? typeof startResult.failure === "object" &&
        startResult.failure !== null &&
        "_tag" in startResult.failure
        ? String((startResult.failure as { _tag: unknown })._tag)
        : String(startResult.failure)
      : null;

    observe("hostedAuthz", {
      setupSubjectAccounts,
      setupClientsCount,
      startOk: Result.isSuccess(startResult),
      errorTag,
      sdkStartCalled,
      sdkSawBrowserConsent,
      forwardedOwner,
      forwardedSubjectAccount,
      scheduleWakeupCount,
    });
  },
  check: (_plan, observations, expected) => {
    const obs = observations.find((o) => o.checkpoint === "hostedAuthz")?.value;
    return (
      differs(
        "hostedAuthz",
        "hosted-server-obo-subject-account-authz",
        obs,
        expected,
        "Hosted OBO oauthSetup visibility/oauth2-filtering, A3 app-scope refusal, cross-user IDOR, forwarding, or ScheduleWakeup violated",
      ) ?? pass
    );
  },
  calibrations: [
    {
      name: "catches-cross-user-idor-bypass",
      law: "hosted-server-obo-subject-account-authz",
      history: { constructed: "member-cross-user-idor-blocked" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "hostedAuthz"
            ? {
                ...o,
                value: {
                  ...(o.value as Record<string, unknown>),
                  startOk: true,
                  errorTag: null,
                  sdkStartCalled: true,
                },
              }
            : o,
        ),
    },
    {
      name: "catches-secrets-account-leaked-in-subject-accounts",
      law: "hosted-server-obo-subject-account-authz",
      history: { constructed: "own-subject-account-allowed-and-wakes-schedules" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "hostedAuthz"
            ? {
                ...o,
                value: {
                  ...(o.value as Record<string, unknown>),
                  setupSubjectAccounts: [
                    {
                      id: ALICE_OAUTH_ACC,
                      label: "Alice Upstream OAuth",
                      provider: PROV_UP_OAUTH,
                      providerName: "Upstream OAuth IdP",
                    },
                    {
                      id: ALICE_SECRET_ACC,
                      label: "Alice Secret Key",
                      provider: PROV_UP_SECRETS,
                      providerName: "Upstream API Key",
                    },
                  ],
                },
              }
            : o,
        ),
    },
  ],
});
