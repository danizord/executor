import fc from "fast-check";
import { differs, oracleProperty, pass } from "@tanstack/oracles";
import { oauth2 } from "../src/index.ts";

type OboDeclHistory = {
  readonly grant: "token_exchange" | "jwt_bearer";
  readonly endpointMode: "declared" | "discover";
  readonly authMethod:
    | "client_secret_post"
    | "client_secret_basic"
    | "client_secret_basic_raw"
    | "none";
  readonly sourceKind:
    | "account"
    | "account_field"
    | "account_access_field"
    | "account_empty_field"
    | "account_refresh_token_field"
    | "account_apikey_field"
    | "self"
    | "host"
    | "missing";
  readonly includeAuthorizationUrl: boolean;
  readonly includeRevocationUrl: boolean;
  readonly includeMetadataUrl: boolean;
  readonly includeTokenUrlOnDiscover: boolean;
  readonly subjectTokenType: "omit" | "valid_urn" | "bad_no_scheme" | "bad_space";
  readonly requestedTokenType: "omit" | "valid_urn" | "bad_no_scheme";
  readonly audience: "omit" | "valid" | "empty";
  readonly requestedTokenUse: "omit" | "on_behalf_of";
  readonly resource: "omit" | "valid" | "null";
  readonly includeScopes: boolean;
};

const OBO_DECL_ARBITRARY: fc.Arbitrary<OboDeclHistory> = fc.record({
  grant: fc.constantFrom<"token_exchange" | "jwt_bearer">("token_exchange", "jwt_bearer"),
  endpointMode: fc.constantFrom<"declared" | "discover">("declared", "discover"),
  authMethod: fc.constantFrom(
    "client_secret_post",
    "client_secret_basic",
    "client_secret_basic_raw",
    "none",
  ),
  sourceKind: fc.constantFrom(
    "account",
    "account_field",
    "account_access_field",
    "account_empty_field",
    "account_refresh_token_field",
    "account_apikey_field",
    "self",
    "host",
    "missing",
  ),
  includeAuthorizationUrl: fc.boolean(),
  includeRevocationUrl: fc.boolean(),
  includeMetadataUrl: fc.boolean(),
  includeTokenUrlOnDiscover: fc.boolean(),
  subjectTokenType: fc.constantFrom("omit", "valid_urn", "bad_no_scheme", "bad_space"),
  requestedTokenType: fc.constantFrom("omit", "valid_urn", "bad_no_scheme"),
  audience: fc.constantFrom("omit", "valid", "empty"),
  requestedTokenUse: fc.constantFrom("omit", "on_behalf_of"),
  resource: fc.constantFrom("omit", "valid", "null"),
  includeScopes: fc.boolean(),
});

function buildRawConfig(h: OboDeclHistory): Record<string, unknown> {
  const cfg: Record<string, unknown> = {
    grant: h.grant,
    tokenEndpointAuthMethod: h.authMethod,
  };
  if (h.endpointMode === "declared") {
    cfg.tokenUrl = "https://as.example/token";
  } else {
    cfg.discover = "https://api.downstream.example";
    if (h.includeTokenUrlOnDiscover) cfg.tokenUrl = "https://as.example/token";
  }
  if (h.includeRevocationUrl) cfg.revocationUrl = "https://as.example/revoke";
  if (h.includeMetadataUrl)
    cfg.authorizationServerMetadataUrl =
      "https://as.example/.well-known/oauth-authorization-server";
  if (h.includeScopes) cfg.scopes = ["read"];
  if (h.includeAuthorizationUrl) cfg.authorizationUrl = "https://as.example/authorize";

  if (h.sourceKind === "account_field") cfg.subjectTokenField = "id_token";
  if (h.sourceKind === "account_access_field") cfg.subjectTokenField = "access_token";
  if (h.sourceKind === "account_empty_field") cfg.subjectTokenField = "";
  if (h.sourceKind === "account_refresh_token_field") cfg.subjectTokenField = "refresh_token";
  if (h.sourceKind === "account_apikey_field") cfg.subjectTokenField = "apiKey";
  if (h.sourceKind === "host" || h.sourceKind === "self" || h.sourceKind === "account")
    cfg.subjectTokenSource = { type: h.sourceKind };

  if (h.subjectTokenType === "valid_urn")
    cfg.subjectTokenType = "urn:ietf:params:oauth:token-type:jwt";
  else if (h.subjectTokenType === "bad_no_scheme") cfg.subjectTokenType = "access_token";
  else if (h.subjectTokenType === "bad_space") cfg.subjectTokenType = "urn:foo bar";

  if (h.requestedTokenType === "valid_urn")
    cfg.requestedTokenType = "urn:ietf:params:oauth:token-type:access_token";
  else if (h.requestedTokenType === "bad_no_scheme") cfg.requestedTokenType = "jwt";

  if (h.audience === "valid") cfg.audience = "https://api.downstream.example";
  else if (h.audience === "empty") cfg.audience = "";

  if (h.requestedTokenUse === "on_behalf_of") cfg.requestedTokenUse = "on_behalf_of";

  if (h.resource === "valid") cfg.resource = "https://resource.downstream.example";
  else if (h.resource === "null") cfg.resource = null;

  return cfg;
}

function modelOboDeclaration(h: OboDeclHistory): {
  readonly ok: boolean;
  readonly expectedConfig?: Record<string, unknown>;
} {
  if (h.authMethod === "none") return { ok: false };
  if (
    ["host", "self", "account"].includes(h.sourceKind) ||
    h.sourceKind === "account_empty_field" ||
    h.sourceKind === "account_refresh_token_field" ||
    h.sourceKind === "account_apikey_field"
  )
    return { ok: false };
  if (h.includeAuthorizationUrl) return { ok: false };
  if (h.endpointMode === "declared" && (!h.includeScopes || h.includeMetadataUrl))
    return { ok: false };
  if (h.endpointMode === "discover" && (h.includeTokenUrlOnDiscover || h.includeRevocationUrl))
    return { ok: false };

  if (h.grant === "token_exchange") {
    if (h.requestedTokenUse !== "omit") return { ok: false };
    if (h.subjectTokenType === "bad_no_scheme" || h.subjectTokenType === "bad_space")
      return { ok: false };
    if (h.requestedTokenType === "bad_no_scheme") return { ok: false };
    if (h.audience === "empty") return { ok: false };
  } else {
    if (h.subjectTokenType !== "omit") return { ok: false };
    if (h.requestedTokenType !== "omit") return { ok: false };
    if (h.audience !== "omit") return { ok: false };
  }

  return { ok: true, expectedConfig: buildRawConfig(h) };
}

function classifyStates(h: OboDeclHistory): ReadonlyArray<string> {
  const expected = modelOboDeclaration(h);
  const states: string[] = [];
  if (expected.ok && h.grant === "token_exchange" && h.endpointMode === "declared")
    states.push("valid-token-exchange-declared");
  if (expected.ok && h.grant === "token_exchange" && h.endpointMode === "discover")
    states.push("valid-token-exchange-discover");
  if (expected.ok && h.grant === "jwt_bearer" && h.endpointMode === "declared")
    states.push("valid-jwt-bearer-declared");
  if (expected.ok && h.grant === "jwt_bearer" && h.endpointMode === "discover")
    states.push("valid-jwt-bearer-discover");
  if (
    h.grant === "jwt_bearer" &&
    h.audience === "valid" &&
    h.authMethod !== "none" &&
    h.sourceKind === "missing" &&
    !h.includeAuthorizationUrl &&
    !h.includeMetadataUrl &&
    h.includeScopes &&
    h.subjectTokenType === "omit" &&
    h.requestedTokenType === "omit"
  )
    states.push("foreign-audience-on-jwt-bearer");
  if (
    h.grant === "jwt_bearer" &&
    h.subjectTokenType === "valid_urn" &&
    h.authMethod !== "none" &&
    h.sourceKind === "missing" &&
    !h.includeAuthorizationUrl &&
    !h.includeMetadataUrl &&
    h.includeScopes &&
    h.audience === "omit" &&
    h.requestedTokenType === "omit"
  )
    states.push("foreign-subject-token-type-on-jwt-bearer");
  if (
    h.grant === "token_exchange" &&
    h.requestedTokenUse === "on_behalf_of" &&
    h.authMethod !== "none" &&
    h.sourceKind === "missing" &&
    !h.includeAuthorizationUrl &&
    !h.includeMetadataUrl &&
    h.includeScopes &&
    h.subjectTokenType === "omit" &&
    h.requestedTokenType === "omit" &&
    h.audience === "omit"
  )
    states.push("foreign-requested-token-use-on-token-exchange");
  if (["host", "self", "account"].includes(h.sourceKind)) states.push("rejects-obsolete-source");
  if (h.authMethod === "none") states.push("rejected-public-client");
  if (h.sourceKind === "account_refresh_token_field" || h.sourceKind === "account_apikey_field")
    states.push("rejected-disallowed-subject-field");
  if (h.subjectTokenType === "bad_no_scheme" || h.subjectTokenType === "bad_space")
    states.push("rejected-bad-token-type-uri");
  if (
    h.endpointMode === "discover" &&
    (h.includeTokenUrlOnDiscover || h.includeRevocationUrl) &&
    h.authMethod !== "none" &&
    h.sourceKind === "missing"
  )
    states.push("rejected-declared-url-on-discover");
  return states;
}

const VALID_BASE: OboDeclHistory = {
  grant: "token_exchange",
  endpointMode: "declared",
  authMethod: "client_secret_post",
  sourceKind: "missing",
  includeAuthorizationUrl: false,
  includeRevocationUrl: false,
  includeMetadataUrl: false,
  includeTokenUrlOnDiscover: false,
  subjectTokenType: "omit",
  requestedTokenType: "omit",
  audience: "omit",
  requestedTokenUse: "omit",
  resource: "omit",
  includeScopes: true,
};

oracleProperty({
  id: "obo-declaration-validation",
  owns: [
    "packages/apps/src/implementation/provider.ts#oauth2",
    "packages/apps/src/contracts/provider.ts#OAuth2Config",
  ],
  law: {
    statement:
      "Exchange declarations require a confidential client and a legal field. Reject invalid grant parameters, misspelled fields and legacy token sources.",
    authority: "Executor OAuth provider, account and connection contracts under test.",
    limits:
      "The issuer, browser context or product dependencies are simulated. See README.md for the boundaries of this suite.",
  },
  histories: {
    arbitrary: OBO_DECL_ARBITRARY,
    runs: 150,
    fixedSeeds: [42, 1373321358],
    states: [
      "rejects-obsolete-source",
      "valid-token-exchange-declared",
      "valid-token-exchange-discover",
      "valid-jwt-bearer-declared",
      "valid-jwt-bearer-discover",
      "foreign-audience-on-jwt-bearer",
      "foreign-subject-token-type-on-jwt-bearer",
      "foreign-requested-token-use-on-token-exchange",
      "rejected-public-client",
      "rejected-disallowed-subject-field",
      "rejected-bad-token-type-uri",
      "rejected-declared-url-on-discover",
    ],
    constructed: [
      {
        name: "rejects-obsolete-source",
        enters: ["rejects-obsolete-source"],
        build: (): OboDeclHistory => ({ ...VALID_BASE, sourceKind: "host" }),
      },
      {
        name: "valid-token-exchange-declared",
        enters: ["valid-token-exchange-declared"],
        build: (base): OboDeclHistory => ({
          ...VALID_BASE,
          authMethod: base.authMethod === "none" ? "client_secret_basic" : base.authMethod,
          sourceKind: "account_field",
          includeRevocationUrl: true,
          audience: "valid",
          subjectTokenType: "valid_urn",
          requestedTokenType: "valid_urn",
          resource: base.resource,
        }),
      },
      {
        name: "valid-token-exchange-discover",
        enters: ["valid-token-exchange-discover"],
        build: (base): OboDeclHistory => ({
          ...VALID_BASE,
          endpointMode: "discover",
          includeMetadataUrl: true,
          includeScopes: base.includeScopes,
          sourceKind: "account_access_field",
        }),
      },
      {
        name: "valid-jwt-bearer-declared",
        enters: ["valid-jwt-bearer-declared"],
        build: (base): OboDeclHistory => ({
          ...VALID_BASE,
          grant: "jwt_bearer",
          includeRevocationUrl: true,
          requestedTokenUse: base.requestedTokenUse,
          sourceKind: "account_field",
        }),
      },
      {
        name: "valid-jwt-bearer-discover",
        enters: ["valid-jwt-bearer-discover"],
        build: (): OboDeclHistory => ({
          ...VALID_BASE,
          grant: "jwt_bearer",
          endpointMode: "discover",
          includeMetadataUrl: true,
          includeScopes: false,
          requestedTokenUse: "on_behalf_of",
        }),
      },
      {
        name: "foreign-audience-on-jwt-bearer",
        enters: ["foreign-audience-on-jwt-bearer"],
        build: (): OboDeclHistory => ({
          ...VALID_BASE,
          grant: "jwt_bearer",
          audience: "valid",
        }),
      },
      {
        name: "foreign-subject-token-type-on-jwt-bearer",
        enters: ["foreign-subject-token-type-on-jwt-bearer"],
        build: (): OboDeclHistory => ({
          ...VALID_BASE,
          grant: "jwt_bearer",
          subjectTokenType: "valid_urn",
        }),
      },
      {
        name: "foreign-requested-token-use-on-token-exchange",
        enters: ["foreign-requested-token-use-on-token-exchange"],
        build: (): OboDeclHistory => ({
          ...VALID_BASE,
          grant: "token_exchange",
          requestedTokenUse: "on_behalf_of",
        }),
      },
      {
        name: "rejected-public-client",
        enters: ["rejected-public-client"],
        build: (base): OboDeclHistory => ({
          ...VALID_BASE,
          grant: base.grant,
          authMethod: "none",
        }),
      },
      {
        name: "rejected-refresh-token-subject-field",
        enters: ["rejected-disallowed-subject-field"],
        build: (base): OboDeclHistory => ({
          ...VALID_BASE,
          grant: base.grant,
          sourceKind: "account_refresh_token_field",
        }),
      },
      {
        name: "rejected-bad-token-type-uri",
        enters: ["rejected-bad-token-type-uri"],
        build: (): OboDeclHistory => ({
          ...VALID_BASE,
          grant: "token_exchange",
          subjectTokenType: "bad_space",
        }),
      },
      {
        name: "rejected-declared-url-on-discover",
        enters: ["rejected-declared-url-on-discover"],
        build: (base): OboDeclHistory => ({
          ...VALID_BASE,
          grant: base.grant,
          endpointMode: "discover",
          includeTokenUrlOnDiscover: true,
          includeRevocationUrl: true,
        }),
      },
    ],
  },
  model: (plan) => modelOboDeclaration(plan),
  reached: (plan) => classifyStates(plan),
  driver: (plan, observe) => {
    const raw = buildRawConfig(plan);
    try {
      const method = oauth2(raw as never);
      observe("result", { ok: true, config: JSON.parse(JSON.stringify(method.config)) });
    } catch (error) {
      const tag =
        typeof error === "object" && error !== null && "_tag" in error
          ? String((error as { _tag: unknown })._tag)
          : error instanceof Error
            ? error.name
            : typeof error;
      observe("result", { ok: false, errorTag: tag });
    }
  },
  check: (_plan, observations, expected) => {
    const result = observations.find((o) => o.checkpoint === "result")?.value as
      | { ok: boolean; config?: Record<string, unknown>; errorTag?: string }
      | undefined;
    if (result === undefined) {
      return (
        differs(
          "result",
          "obo-declaration-validation",
          result,
          expected,
          "missing result observation",
        ) ?? pass
      );
    }
    if (expected.ok) {
      return (
        differs(
          "result",
          "obo-declaration-validation",
          { ok: result.ok, config: result.config },
          { ok: true, config: expected.expectedConfig },
          "valid OBO declaration was rejected or dropped/altered declared fields",
        ) ?? pass
      );
    }
    return (
      differs(
        "result",
        "obo-declaration-validation",
        {
          ok: result.ok,
          isDeclarationError:
            result.errorTag === "DeclarationInvalid" || result.errorTag === "Error",
        },
        { ok: false, isDeclarationError: true },
        "invalid OBO declaration was accepted instead of throwing DeclarationInvalid",
      ) ?? pass
    );
  },
  calibrations: [
    {
      name: "rejects-false-acceptance",
      law: "obo-declaration-validation",
      history: { constructed: "rejected-public-client" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "result" ? { ...o, value: { ok: true, config: {} } } : o,
        ),
    },
    {
      name: "rejects-dropped-optional-field",
      law: "obo-declaration-validation",
      history: { constructed: "valid-token-exchange-declared" },
      corrupt: (trace) =>
        trace.map((o) => {
          if (o.checkpoint !== "result") return o;
          const v = o.value as { ok: boolean; config?: Record<string, unknown> };
          if (!v.config) return o;
          const copy = { ...v.config };
          delete copy.audience;
          return { ...o, value: { ok: true, config: copy } };
        }),
    },
  ],
});
