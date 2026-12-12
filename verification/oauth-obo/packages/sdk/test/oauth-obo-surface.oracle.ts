import { differs, oracleProperty, pass } from "@tanstack/oracles";
import { Effect, Schema, Result } from "effect";
import fc from "fast-check";
import { oauth2, type OAuth2Config } from "apps";
import { OAuth2Config as Protocol14OAuth2Config } from "../../apps/src/contracts/protocols/oauth-14.ts";
import { scenario, register, provider, opts, upstream, fromIdp, idpUrl } from "./oracle-base.ts";
import { issued, ownerA } from "./oauth-obo-harness.ts";
type SurfacePlan = {
  readonly grant: "token_exchange" | "jwt_bearer" | "client_credentials" | "authorization_code";
  readonly sourceKind: "account" | "account_field" | "id_token" | "default";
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
    "id_token",
    "default",
  ),
  scopes: fc.array(fc.constantFrom("read", "write", "api:admin"), { minLength: 0, maxLength: 3 }),
  expiresInSec: fc.integer({ min: 60, max: 600 }),
  advanceBeyondExpirySec: fc.integer({ min: 1, max: 7200 }),
  discover: fc.boolean(),
});

function buildSubjectSource(kind: SurfacePlan["sourceKind"]) {
  return kind === "account_field" || kind === "id_token"
    ? ("id_token" as const)
    : kind === "account"
      ? ("access_token" as const)
      : undefined;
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
      ...(source === undefined ? {} : { subjectTokenField: source }),
    };
  }
  return {
    grant: plan.grant,
    tokenUrl: "https://as.surface.example/token",
    scopes: [...plan.scopes],
    tokenEndpointAuthMethod: "client_secret_post",
    ...(source === undefined ? {} : { subjectTokenField: source }),
  };
}

function modelSurface(plan: SurfacePlan) {
  const isObo = plan.grant === "token_exchange" || plan.grant === "jwt_bearer";
  const runsExchange = plan.grant === "client_credentials" || isObo;
  return {
    protocol14Accepted: !isObo,
    issuers:
      plan.grant !== "client_credentials"
        ? { supported: true, count: 1 }
        : { supported: false, errorTag: "OAuthClientsUnsupported" },
    setup: {
      grant: plan.grant,
      subjectTokenField: isObo
        ? (buildSubjectSource(plan.sourceKind) ?? "access_token")
        : undefined,
      endpoint: isObo ? "https://as.surface.example/token" : undefined,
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
    "packages/sdk/src/implementation/oauth.ts#issuers",
    "packages/sdk/src/implementation/oauth.ts#makeOAuth",
    "packages/apps/src/contracts/protocols/oauth-14.ts#OAuth2Config",
  ],
  law: {
    statement:
      "Protocol 14 rejects exchanges. Protocol 15 exposes the correct field and destination and supports saved clients. Renewable accounts remain saved past the first access token expiry.",
    authority: "Executor OAuth provider, account and connection contracts under test.",
    limits:
      "The issuer, browser context or product dependencies are simulated. See README.md for the boundaries of this suite.",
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
      "source:id_token",
      "source:default",
    ],
    constructed: [
      {
        name: "token-exchange-id-expired",
        enters: ["grant:token_exchange", "source:id_token"],
        build: () => ({
          grant: "token_exchange",
          sourceKind: "id_token",
          scopes: ["read", "write"],
          expiresInSec: 120,
          advanceBeyondExpirySec: 600,
          discover: false,
        }),
      },
      {
        name: "jwt-bearer-default-expired",
        enters: ["grant:jwt_bearer", "source:default"],
        build: () => ({
          grant: "jwt_bearer",
          sourceKind: "default",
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
          sourceKind: "id_token",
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
          sourceKind: "id_token",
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
    const wireCfg = buildConfig(plan, false);
    const decoded14 = Schema.decodeUnknownResult(Protocol14OAuth2Config)(wireCfg);
    observe("protocol14", { accepted: Result.isSuccess(decoded14) });
    oauth2(wireCfg);
    await scenario(
      (req) =>
        req.url === idpUrl
          ? fromIdp()
          : issued({
              access_token: "exchanged-no-rt",
              token_type: "Bearer",
              expires_in: plan.expiresInSec,
            }),
      (h) =>
        Effect.gen(function* () {
          const isObo = plan.grant === "token_exchange" || plan.grant === "jwt_bearer";
          yield* register(h, "surface", buildConfig(plan, true));
          const id = provider("surface");
          const issuersRes = yield* Effect.result(h.oauthClients.issuers({ provider: id }));
          observe(
            "issuers",
            Result.isSuccess(issuersRes)
              ? { supported: true, count: issuersRes.success.length }
              : { supported: false, errorTag: issuersRes.failure._tag },
          );
          const setup = yield* h.oauth.connections.oauthSetup({
            provider: id,
            method: "main",
            owner: ownerA,
            ...(plan.grant === "authorization_code"
              ? { redirectUri: "https://app.surface.example/cb" }
              : {}),
          });
          observe("setup", {
            grant: setup.grant,
            subjectTokenField: setup.subjectTokenField,
            endpoint: setup.tokenEndpoint,
            tokenEndpointAuthMethod: setup.tokenEndpointAuthMethod,
            scopes: [...setup.scopes],
          });
          if (plan.grant === "authorization_code") return;
          const base = isObo ? yield* upstream(h) : undefined;
          const started = yield* h.connect(opts("surface", { subjectAccount: base?.id }));
          if (started.status !== "completed") {
            observe("signIn", { status: started.status });
            return;
          }
          const signin = h.accounts.signIn({ account: started.account.id, owner: ownerA });
          const before = yield* signin;
          yield* h.advance((plan.expiresInSec + plan.advanceBeyondExpirySec) * 1000);
          const after = yield* signin;
          const describe = (it: typeof before) => ({
            state: it.state,
            reconnectAt: it.state === "saved" ? it.reconnectAt : "n/a",
          });
          observe("signIn", {
            status: started.status,
            before: describe(before),
            after: describe(after),
          });
        }),
    );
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
      "saved-clients-includes-obo-issuers",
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
      history: { constructed: "token-exchange-id-expired" },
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
      name: "catches-obo-missing-in-saved-client-issuers",
      law: "saved-clients-includes-obo-issuers",
      history: { constructed: "jwt-bearer-default-expired" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "issuers"
            ? { ...o, value: { supported: false, errorTag: "OAuthClientsUnsupported" } }
            : o,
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
