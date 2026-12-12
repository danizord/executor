import { runProbe } from "../../../../packages/sdk/test/probe.ts";
import { differs, oracleProperty, pass } from "@tanstack/oracles";
import { oauth2, type OAuth2Config } from "apps";
import {
  AccountConnectionId,
  AccountId,
  HttpUrl,
  AppId,
  OAuthClientId,
  OwnerId,
  ProviderDefinition,
  ProviderId,
  type AccountConnection,
  type Executor,
  type OAuthClient,
  type OAuthConnectOptions,
} from "@executor-js/sdk/core";
import { Effect, Redacted, Result, Schema } from "effect";
import fc from "fast-check";
import { ConnectionOAuthStart } from "../src/contracts/account-connections.ts";
import { connectOptions, connectionClient } from "../src/implementation/oauth-clients.ts";

const OWNER = Schema.decodeSync(OwnerId)("owner_local_ora");
const PROVIDER_ID = Schema.decodeSync(ProviderId)("prv_local_ora");
const CONN_ID = Schema.decodeSync(AccountConnectionId)("con_local_ora");
const CLIENT_ID = Schema.decodeSync(OAuthClientId)("client_local_ora");

type Grant = "authorization_code" | "client_credentials" | "token_exchange" | "jwt_bearer";

function methodConfigFor(grant: Grant): OAuth2Config {
  if (grant === "authorization_code") {
    return {
      authorizationUrl: "https://as.local.example/authorize",
      tokenUrl: "https://as.local.example/token",
      scopes: ["read"],
    };
  }
  if (grant === "client_credentials") {
    return {
      grant: "client_credentials",
      tokenUrl: "https://as.local.example/token",
      scopes: ["read"],
      tokenEndpointAuthMethod: "client_secret_post",
    };
  }
  return {
    grant,
    tokenUrl: "https://as.local.example/token",
    scopes: ["read"],
    tokenEndpointAuthMethod: "client_secret_post",
    subjectTokenField: "access_token",
  };
}

function makeFakeConnection(grant: Grant): AccountConnection {
  const m = oauth2(methodConfigFor(grant));
  const definition = Schema.decodeUnknownSync(ProviderDefinition)({
    name: `Local-${grant}`,
    hosts: ["api.local.example"],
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
  return {
    id: CONN_ID,
    owner: OWNER,
    target: { app: AppId.make("app_local"), requirement: "downstream", name: "Reports" },
    reconnectAccount: null,
    provider: {
      id: PROVIDER_ID,
      definition,
    },
    state: { status: "pending" },
    createdAt: new Date(1_700_000_000_000),
    expiresAt: new Date(1_700_000_900_000),
  };
}

type LocalServerPlan = {
  readonly grant: Grant;
  readonly manualCount: number;
  readonly registeredCount: number;
  readonly selectionKind: "none" | "automatic" | "reference" | "manual";
  readonly hasSubjectAccount: boolean;
  readonly confirmationKind: "omit" | "valid" | "empty";
  readonly rawSecret: string;
};

const LOCAL_SERVER_ARBITRARY: fc.Arbitrary<LocalServerPlan> = fc.record({
  grant: fc.constantFrom<Grant>(
    "authorization_code",
    "client_credentials",
    "token_exchange",
    "jwt_bearer",
  ),
  manualCount: fc.integer({ min: 0, max: 3 }),
  registeredCount: fc.integer({ min: 0, max: 2 }),
  selectionKind: fc.constantFrom<"none" | "automatic" | "reference" | "manual">(
    "none",
    "automatic",
    "reference",
    "manual",
  ),
  hasSubjectAccount: fc.boolean(),
  confirmationKind: fc.constantFrom<"omit" | "valid" | "empty">("omit", "valid", "empty"),
  rawSecret: fc
    .string({ minLength: 8, maxLength: 32 })
    .filter((s) => s.trim().length >= 8 && /^[A-Za-z0-9._-]+$/.test(s)),
});

function modelLocalServer(plan: LocalServerPlan) {
  return {
    connectOptions: {
      clientCount:
        plan.grant === "authorization_code"
          ? plan.manualCount
          : plan.grant === "client_credentials"
            ? 0
            : Math.ceil(plan.manualCount / 2),
      listCalled: plan.grant !== "client_credentials",
      allManual: true,
    },
    connectionClient: {
      preservedIdentity: plan.selectionKind !== "manual",
      hasSaveTrue: plan.selectionKind === "manual" && plan.grant !== "client_credentials",
    },
    startSchema: {
      ok: plan.confirmationKind !== "empty",
      subjectAccountMatch: plan.confirmationKind !== "empty" ? plan.hasSubjectAccount : false,
      confirmed: plan.confirmationKind === "valid",
      leakedPlaintext: false,
    },
  };
}

oracleProperty<LocalServerPlan, ReturnType<typeof modelLocalServer>>({
  id: "local-server-obo-clients-and-start-schema",
  owns: [
    "apps/local/server/src/implementation/oauth-clients.ts#connectOptions",
    "apps/local/server/src/implementation/oauth-clients.ts#connectionClient",
    "apps/local/server/src/contracts/account-connections.ts#ConnectionOAuthStart",
  ],
  law: {
    statement:
      "The local picker offers only confidential saved clients for exchange and never offers a saved client for client credentials. The connection schema validates the confirmed token endpoint and account ID.",
    authority: "Executor OAuth provider, account and connection contracts under test.",
    limits:
      "The issuer, browser context or product dependencies are simulated. See README.md for the boundaries of this suite.",
  },
  histories: {
    arbitrary: LOCAL_SERVER_ARBITRARY,
    runs: 32,
    fixedSeeds: [42],
    states: [
      "grant:authorization_code",
      "grant:client_credentials",
      "grant:token_exchange",
      "grant:jwt_bearer",
      "selection:none",
      "selection:automatic",
      "selection:reference",
      "selection:manual",
      "token:omit",
      "token:valid",
      "token:empty",
    ],
    constructed: [
      {
        name: "token-exchange-manual-valid-token",
        enters: ["grant:token_exchange", "selection:manual", "token:valid"],
        build: () => ({
          grant: "token_exchange",
          manualCount: 2,
          registeredCount: 1,
          selectionKind: "manual",
          hasSubjectAccount: false,
          confirmationKind: "valid",
          rawSecret: "subj_secret_987654321",
        }),
      },
      {
        name: "jwt-bearer-empty-endpoint-rejected",
        enters: ["grant:jwt_bearer", "selection:manual", "token:empty"],
        build: () => ({
          grant: "jwt_bearer",
          manualCount: 1,
          registeredCount: 1,
          selectionKind: "manual",
          hasSubjectAccount: true,
          confirmationKind: "empty",
          rawSecret: "unused_secret_1234",
        }),
      },
      {
        name: "auth-code-manual-saves-and-lists-clients",
        enters: ["grant:authorization_code", "selection:manual", "token:omit"],
        build: () => ({
          grant: "authorization_code",
          manualCount: 2,
          registeredCount: 1,
          selectionKind: "manual",
          hasSubjectAccount: false,
          confirmationKind: "omit",
          rawSecret: "unused_secret_5678",
        }),
      },
      {
        name: "client-credentials-none-selection",
        enters: ["grant:client_credentials", "selection:none", "token:omit"],
        build: () => ({
          grant: "client_credentials",
          manualCount: 1,
          registeredCount: 0,
          selectionKind: "none",
          hasSubjectAccount: false,
          confirmationKind: "omit",
          rawSecret: "unused_secret_9012",
        }),
      },
      {
        name: "token-exchange-automatic-selection",
        enters: ["grant:token_exchange", "selection:automatic", "token:valid"],
        build: () => ({
          grant: "token_exchange",
          manualCount: 1,
          registeredCount: 1,
          selectionKind: "automatic",
          hasSubjectAccount: false,
          confirmationKind: "valid",
          rawSecret: "subj_auto_secret_1234",
        }),
      },
      {
        name: "jwt-bearer-reference-selection",
        enters: ["grant:jwt_bearer", "selection:reference", "token:omit"],
        build: () => ({
          grant: "jwt_bearer",
          manualCount: 1,
          registeredCount: 1,
          selectionKind: "reference",
          hasSubjectAccount: true,
          confirmationKind: "omit",
          rawSecret: "unused_secret_3456",
        }),
      },
    ],
  },
  model: modelLocalServer,
  reached: (plan) => [
    `grant:${plan.grant}`,
    `selection:${plan.selectionKind}`,
    `token:${plan.confirmationKind}`,
  ],
  driver: async (plan, observe) => {
    let listCalled = false;
    const storedClients: Array<OAuthClient> = [
      ...Array.from({ length: plan.manualCount }, (_, i) => ({
        id: Schema.decodeSync(OAuthClientId)(`client_man_${i}`),
        owner: OWNER,
        issuer: "https://as.local.example" as OAuthClient["issuer"],
        clientId: `manual-${i}`,
        source: "manual" as const,
        hasSecret: i % 2 === 0,
        createdAt: new Date(1_700_000_000_000),
      })),
      ...Array.from({ length: plan.registeredCount }, (_, i) => ({
        id: Schema.decodeSync(OAuthClientId)(`client_reg_${i}`),
        owner: OWNER,
        issuer: "https://as.local.example" as OAuthClient["issuer"],
        clientId: `reg-${i}`,
        source: "registered" as const,
        hasSecret: true,
        createdAt: new Date(1_700_000_000_000),
      })),
    ];
    const baseSetup = {
      mode: "client-required" as const,
      resource: { value: null, source: "none" as const },
      issuer: HttpUrl.make("https://as.local.example"),
      tokenEndpointAuthMethod: "client_secret_post" as const,
      scopes: ["read"],
      clients: [],
    };
    const setup: OAuthConnectOptions =
      plan.grant === "authorization_code"
        ? { ...baseSetup, grant: "authorization_code" }
        : plan.grant === "client_credentials"
          ? { ...baseSetup, grant: "client_credentials" }
          : {
              ...baseSetup,
              grant: plan.grant,
              tokenEndpoint: HttpUrl.make("https://as.local.example/token"),
              subjectTokenField: "access_token",
            };
    const fakeExecutor = {
      accountConnections: { oauthSetup: () => Effect.succeed(setup) },
      oauthClients: {
        list: () => {
          listCalled = true;
          return Effect.succeed(storedClients);
        },
      },
    } as unknown as Executor;
    const opts = await runProbe(
      connectOptions(fakeExecutor, { provider: PROVIDER_ID, method: "main", owner: OWNER }, "none"),
    );
    observe("connectOptions", {
      clientCount: opts.clients.length,
      listCalled,
      allManual: opts.clients.every((c) => c.source === "manual"),
    });

    const conn = makeFakeConnection(plan.grant);
    const client =
      plan.selectionKind === "none"
        ? undefined
        : plan.selectionKind === "automatic"
          ? { automatic: true as const }
          : plan.selectionKind === "reference"
            ? { id: CLIENT_ID }
            : { clientId: "cid-1", clientSecret: Redacted.make("sec-1") };
    const chosen = await runProbe(connectionClient(conn, { method: "main", client }));
    observe("connectionClient", {
      preservedIdentity: plan.selectionKind !== "manual" ? chosen === client : false,
      hasSaveTrue: chosen !== undefined && "save" in chosen && chosen.save === true,
    });

    const payload: Record<string, unknown> = {
      connection: CONN_ID,
      token: "grant-tok-abc",
      method: "main",
      ...(plan.hasSubjectAccount ? { subjectAccount: "acc_subject_123" } : {}),
      ...(plan.confirmationKind === "valid"
        ? { subjectToken: plan.rawSecret, confirmedTokenEndpoint: "https://as.local.example/token" }
        : plan.confirmationKind === "empty"
          ? { confirmedTokenEndpoint: "" }
          : {}),
    };
    const decoded = Schema.decodeUnknownResult(ConnectionOAuthStart)(payload);
    if (Result.isFailure(decoded)) {
      observe("startSchema", {
        ok: false,
        subjectAccountMatch: false,
        confirmed: false,
        leakedPlaintext: false,
      });
    } else {
      const val = decoded.success;
      const leakedPlaintext =
        plan.confirmationKind === "valid" &&
        (("subjectToken" in val && String(val.subjectToken).includes(plan.rawSecret)) ||
          JSON.stringify(val).includes(plan.rawSecret));
      observe("startSchema", {
        ok: true,
        subjectAccountMatch: val.subjectAccount === Schema.decodeSync(AccountId)("acc_subject_123"),
        confirmed: val.confirmedTokenEndpoint === "https://as.local.example/token",
        leakedPlaintext,
      });
    }
  },
  check: (_plan, observations, expected) => {
    const c1 = observations.find((o) => o.checkpoint === "connectOptions")?.value;
    const d1 = differs(
      "connectOptions",
      "connect-options-client-filter",
      c1,
      expected.connectOptions,
      "connectOptions leaked or skipped OAuth clients",
    );
    if (d1) return d1;

    const c2 = observations.find((o) => o.checkpoint === "connectionClient")?.value;
    const d2 = differs(
      "connectionClient",
      "connection-client-save-flag",
      c2,
      expected.connectionClient,
      "connectionClient save flag mismatch for OBO vs authorization_code",
    );
    if (d2) return d2;

    const c3 = observations.find((o) => o.checkpoint === "startSchema")?.value;
    const d3 = differs(
      "startSchema",
      "connection-oauth-start-redaction",
      c3,
      expected.startSchema,
      "ConnectionOAuthStart validation or redaction invariant violated",
    );
    if (d3) return d3;

    return pass;
  },
  calibrations: [
    {
      name: "catches-obo-manual-client-not-saved",
      law: "connection-client-save-flag",
      history: { constructed: "token-exchange-manual-valid-token" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "connectionClient"
            ? { ...o, value: { preservedIdentity: false, hasSaveTrue: false } }
            : o,
        ),
    },
    {
      name: "catches-empty-endpoint-accepted",
      law: "connection-oauth-start-redaction",
      history: { constructed: "jwt-bearer-empty-endpoint-rejected" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "startSchema"
            ? {
                ...o,
                value: {
                  ok: true,
                  subjectAccountMatch: true,
                  confirmed: false,
                  leakedPlaintext: false,
                },
              }
            : o,
        ),
    },
  ],
});

type SubjectAccountsPlan = {
  readonly grant: Grant;
  readonly sourceType: "account" | "id_token" | "access_token";
  readonly includeSubjectAccounts: boolean;
  readonly excludeManaged: boolean;
  readonly excludeReconnect: boolean;
};

const SUBJECT_ACCOUNTS_ARBITRARY: fc.Arbitrary<SubjectAccountsPlan> = fc.record({
  grant: fc.constantFrom<Grant>(
    "authorization_code",
    "client_credentials",
    "token_exchange",
    "jwt_bearer",
  ),
  sourceType: fc.constantFrom<"account" | "id_token" | "access_token">(
    "account",
    "id_token",
    "access_token",
  ),
  includeSubjectAccounts: fc.boolean(),
  excludeManaged: fc.boolean(),
  excludeReconnect: fc.boolean(),
});

const MANAGED_ACC = Schema.decodeSync(AccountId)("acc_local_managed");
const RECONNECT_ACC = Schema.decodeSync(AccountId)("acc_local_reconnect");
const ELIGIBLE_ACC = Schema.decodeSync(AccountId)("acc_local_eligible");
const UPSTREAM_PROV = Schema.decodeSync(ProviderId)("prv_local_upstream");

function modelSubjectAccounts(plan: SubjectAccountsPlan) {
  const isOboAccount = plan.grant === "token_exchange" || plan.grant === "jwt_bearer";
  const shouldEnumerate = isOboAccount && plan.includeSubjectAccounts;
  const excluded = new Set<AccountId>([
    ...(plan.excludeManaged ? [MANAGED_ACC] : []),
    ...(plan.excludeReconnect ? [RECONNECT_ACC] : []),
  ]);
  const expectedIds = shouldEnumerate
    ? [MANAGED_ACC, RECONNECT_ACC, ELIGIBLE_ACC].filter((id) => !excluded.has(id))
    : undefined;
  return {
    accountsListCalled: shouldEnumerate,
    subjectAccountIds: expectedIds,
    resolvedProviderNames: shouldEnumerate
      ? (expectedIds ?? []).map(() => "Upstream Local IdP")
      : undefined,
  };
}

oracleProperty<SubjectAccountsPlan, ReturnType<typeof modelSubjectAccounts>>({
  id: "local-server-obo-subject-accounts-and-isolation",
  owns: ["apps/local/server/src/implementation/oauth-clients.ts#connectOptions"],
  law: {
    statement:
      "Only exchange grants enumerate candidate OAuth accounts. Exclude the reconnect target and managed accounts when the host marks them as such.",
    authority: "Executor OAuth provider, account and connection contracts under test.",
    limits:
      "The issuer, browser context or product dependencies are simulated. See README.md for the boundaries of this suite.",
  },
  histories: {
    arbitrary: SUBJECT_ACCOUNTS_ARBITRARY,
    runs: 24,
    fixedSeeds: [42],
    states: [
      "obo-account-excludes-both",
      "obo-account-no-excludes",
      "obo-account-hidden-without-session",
      "obo-id-token-accounts",
      "obo-access-token-accounts",
      "non-obo-skips-accounts",
    ],
    constructed: [
      {
        name: "token-exchange-account-excludes-managed-and-reconnect",
        enters: ["obo-account-excludes-both"],
        build: () => ({
          grant: "token_exchange",
          sourceType: "account",
          includeSubjectAccounts: true,
          excludeManaged: true,
          excludeReconnect: true,
        }),
      },
      {
        name: "jwt-bearer-account-no-excludes",
        enters: ["obo-account-no-excludes"],
        build: () => ({
          grant: "jwt_bearer",
          sourceType: "account",
          includeSubjectAccounts: true,
          excludeManaged: false,
          excludeReconnect: false,
        }),
      },
      {
        name: "token-exchange-account-hidden-without-session",
        enters: ["obo-account-hidden-without-session"],
        build: () => ({
          grant: "token_exchange",
          sourceType: "account",
          includeSubjectAccounts: false,
          excludeManaged: true,
          excludeReconnect: false,
        }),
      },
      {
        name: "token-exchange-id-token-accounts",
        enters: ["obo-id-token-accounts"],
        build: () => ({
          grant: "token_exchange",
          sourceType: "id_token",
          includeSubjectAccounts: true,
          excludeManaged: true,
          excludeReconnect: true,
        }),
      },
      {
        name: "jwt-bearer-access-token-accounts",
        enters: ["obo-access-token-accounts"],
        build: () => ({
          grant: "jwt_bearer",
          sourceType: "access_token",
          includeSubjectAccounts: true,
          excludeManaged: true,
          excludeReconnect: false,
        }),
      },
      {
        name: "auth-code-skips-accounts",
        enters: ["non-obo-skips-accounts"],
        build: () => ({
          grant: "authorization_code",
          sourceType: "account",
          includeSubjectAccounts: true,
          excludeManaged: true,
          excludeReconnect: true,
        }),
      },
    ],
  },
  model: modelSubjectAccounts,
  reached: (plan) => {
    const isObo = plan.grant === "token_exchange" || plan.grant === "jwt_bearer";
    if (!isObo) return ["non-obo-skips-accounts"];
    if (plan.sourceType === "id_token") return ["obo-id-token-accounts"];
    if (plan.sourceType === "access_token") return ["obo-access-token-accounts"];
    if (!plan.includeSubjectAccounts) return ["obo-account-hidden-without-session"];
    if (plan.excludeManaged && plan.excludeReconnect) return ["obo-account-excludes-both"];
    if (!plan.excludeManaged && !plan.excludeReconnect) return ["obo-account-no-excludes"];
    return [];
  },
  driver: async (plan, observe) => {
    let accountsListCalled = false;
    const baseSetup = {
      mode: "client-required" as const,
      resource: { value: null, source: "none" as const },
      issuer: HttpUrl.make("https://as.local.example"),
      scopes: ["read"],
      clients: [],
    };
    const setup: OAuthConnectOptions =
      plan.grant === "authorization_code"
        ? { ...baseSetup, grant: "authorization_code", mode: "client-required" }
        : plan.grant === "client_credentials"
          ? {
              ...baseSetup,
              grant: "client_credentials",
              tokenEndpointAuthMethod: "client_secret_post",
            }
          : {
              ...baseSetup,
              grant: plan.grant,
              tokenEndpoint: HttpUrl.make("https://as.local.example/token"),
              tokenEndpointAuthMethod: "client_secret_post",
              subjectTokenField: plan.sourceType === "id_token" ? "id_token" : "access_token",
            };

    const fakeExecutor = {
      accountConnections: { oauthSetup: () => Effect.succeed(setup) },
      oauthClients: { list: () => Effect.succeed([]) },
      accounts: {
        subjectAccountOptions: ({
          owner,
          field,
          reconnect,
        }: Parameters<Executor["accounts"]["subjectAccountOptions"]>[0]) => {
          accountsListCalled = true;
          if (
            owner !== OWNER ||
            field !== (plan.sourceType === "id_token" ? "id_token" : "access_token") ||
            reconnect !== (plan.excludeReconnect ? RECONNECT_ACC : undefined)
          )
            throw Error("subject criteria not passed through");
          return Effect.succeed(
            [MANAGED_ACC, RECONNECT_ACC, ELIGIBLE_ACC]
              .filter((id) => id !== reconnect)
              .map((id) => ({
                id,
                provider: UPSTREAM_PROV,
                providerName: "Upstream Local IdP",
                label: "local",
              })),
          );
        },
      },
    } as unknown as Executor;

    const result = await runProbe(
      connectOptions(
        fakeExecutor,
        { provider: PROVIDER_ID, method: "main", owner: OWNER },
        plan.includeSubjectAccounts
          ? {
              except: plan.excludeManaged ? [MANAGED_ACC] : [],
              reconnect: plan.excludeReconnect ? RECONNECT_ACC : undefined,
            }
          : "none",
      ),
    );

    const subjectAccounts =
      "subjectAccounts" in result && result.subjectAccounts !== undefined
        ? result.subjectAccounts
        : undefined;

    observe("subjectAccounts", {
      accountsListCalled,
      subjectAccountIds: subjectAccounts?.map((a) => a.id),
      resolvedProviderNames: subjectAccounts?.map((a) => a.providerName),
    });
  },
  check: (_plan, observations, expected) => {
    const obs = observations.find((o) => o.checkpoint === "subjectAccounts")?.value;
    return (
      differs(
        "subjectAccounts",
        "local-server-obo-subject-accounts-and-isolation",
        obs,
        expected,
        "connectOptions subjectAccounts population or exclusion invariant violated",
      ) ?? pass
    );
  },
  calibrations: [
    {
      name: "catches-managed-account-leaked-in-subject-accounts",
      law: "local-server-obo-subject-accounts-and-isolation",
      history: { constructed: "token-exchange-account-excludes-managed-and-reconnect" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "subjectAccounts"
            ? {
                ...o,
                value: {
                  ...(o.value as Record<string, unknown>),
                  subjectAccountIds: [MANAGED_ACC, ELIGIBLE_ACC],
                },
              }
            : o,
        ),
    },
  ],
});
