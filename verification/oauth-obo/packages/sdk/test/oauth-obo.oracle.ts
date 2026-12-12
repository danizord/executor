import { differs, oracleProperty, pass } from "@tanstack/oracles";
import { Effect, Result, Redacted } from "effect";
import type { OAuth2Config } from "apps";
import fc from "fast-check";
import {
  scenario,
  register,
  opts,
  upstream,
  fromIdp,
  idpUrl,
  endpoint,
  service,
  machine,
  authCode,
  outcome,
} from "./oracle-base.ts";
import { issued, refused, ownerB, appB } from "./oauth-obo-harness.ts";
const ONE_HOUR_MS = 3600000,
  PROACTIVE_WINDOW_MS = 30000,
  START_MS = 2500000000000;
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
      "Both grant types send the expected parameters. Cache lifetimes are bounded at issue and renewal. Projected fields omit private credentials.",
    authority: "Executor OAuth provider, account and connection contracts under test.",
    limits:
      "The issuer, browser context or product dependencies are simulated. See README.md for the boundaries of this suite.",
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
    const scopes = plan.scopesMode === "empty" ? [] : ["read", "write"];
    const common = {
      tokenUrl: "https://as.example/token",
      scopes,
      ...(plan.scopesMode === "multi_comma" ? { scopeSeparator: "," } : {}),
      ...(plan.tokenRequestFormat === "json" ? { tokenRequestFormat: "json" as const } : {}),
      tokenEndpointAuthMethod: "client_secret_post" as const,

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

    let seq = 0;
    await scenario(
      (req) => {
        if (req.url === idpUrl) return fromIdp("caller_subj_1");
        const exp = ++seq === 1 ? plan.expiresIn : plan.renewalExpiresIn;
        return issued({
          access_token: "tok_" + seq,
          subject_token: "must-not-leak",
          assertion: "must-not-leak",
          actor_token: "must-not-leak",
          ...(exp === null ? {} : { expires_in: exp }),
        });
      },
      (h) =>
        Effect.gen(function* () {
          const base = yield* upstream(h);
          yield* register(h, "wire", cfg);
          const linked = yield* h.connected(opts("wire", { subjectAccount: base.id }));
          const initial = yield* h.resolve(linked.id);
          yield* h.advance(plan.advanceSeconds * 1000);
          const after = yield* h.resolve(linked.id);
          const req0 = h.requestsTo(cfg.tokenUrl!)[0]!;
          const initialKeys = Object.keys(Redacted.value(initial.fields));
          observe("result", {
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
            afterExpiresAtDeltaMs:
              after.expiresAt === undefined ? null : after.expiresAt - START_MS,
            exchangesAfterAdvance: seq,
            afterToken: String(Redacted.value(after.fields).access_token),
            leakedSecretField:
              initialKeys.includes("subject_token") ||
              initialKeys.includes("actor_token") ||
              initialKeys.includes("assertion"),
          });
        }),
    );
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
          subjectTokenSent: "caller_subj_1",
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

type OwnerHistory = {
  readonly grant: "token_exchange" | "jwt_bearer";
  readonly connectActor: "alice" | "carol";
  readonly renewalAmbientActor: "alice" | "bob" | null;
  readonly reconnectWithUndefinedActor: boolean;
  readonly boundActorStillValid: boolean;
};

const OWNER_ARB: fc.Arbitrary<OwnerHistory> = fc.record({
  grant: fc.constantFrom<"token_exchange" | "jwt_bearer">("token_exchange", "jwt_bearer"),
  connectActor: fc.constantFrom<"alice" | "carol">("alice", "carol"),
  renewalAmbientActor: fc.constantFrom<"alice" | "bob" | null>("alice", "bob", null),
  reconnectWithUndefinedActor: fc.boolean(),
  boundActorStillValid: fc.boolean(),
});

oracleProperty({
  id: "obo-owner-bound-subject",
  owns: ["packages/sdk/src/implementation/oauth.ts#makeOAuth"],
  law: {
    statement:
      "An unrelated account owner cannot use or renew a bound credential. Reconnection and renewal preserve the subject account. Revoked access blocks a new exchange.",
    authority: "Executor OAuth provider, account and connection contracts under test.",
    limits:
      "The issuer, browser context or product dependencies are simulated. See README.md for the boundaries of this suite.",
  },
  histories: {
    arbitrary: OWNER_ARB,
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
        build: (base): OwnerHistory => ({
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
        build: (base): OwnerHistory => ({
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
        build: (base): OwnerHistory => ({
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
        build: (base): OwnerHistory => ({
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
    expectedRenewalOutcome: plan.boundActorStillValid ? "ok" : "AccountNotLinkedToApp",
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
    let n = 0;
    const seen: string[] = [];
    await scenario(
      (req) => {
        if (req.url === idpUrl) return fromIdp("subj_" + req.form.client_id);
        const who = req.form.subject_token ?? req.form.assertion;
        if (!who) throw Error("Missing subject token");
        seen.push(who);
        return issued({ access_token: "down_for_" + who + "_" + ++n, expires_in: 60 });
      },
      (h) =>
        Effect.gen(function* () {
          const base = yield* upstream(h, "idp", machine(), { clientId: plan.connectActor });
          yield* register(h, "service", service(plan.grant));
          const linked = yield* h.connected(opts("service", { subjectAccount: base.id }));
          if (plan.reconnectWithUndefinedActor)
            yield* h.connected(
              opts("service", { reconnectAccount: linked.id, browserConsent: false }),
            );
          yield* h.advance(65000);
          if (!plan.boundActorStillValid) h.refuseUse(base.id);
          let contextValid = true;
          if (plan.renewalAmbientActor !== null && plan.renewalAmbientActor !== plan.connectActor) {
            const before = seen.length;
            const foreign = yield* Effect.result(
              h.oauth.brokeredAccounts.resolve({
                app: { id: appB, owner: ownerB },
                account: linked.id,
              }),
            );
            contextValid =
              Result.isFailure(foreign) &&
              foreign.failure._tag === "AccountNotLinkedToApp" &&
              seen.length === before;
          }
          const r = yield* Effect.result(h.resolve(linked.id));
          observe("result", {
            allActorsEqualConnectActor: seen.every((x) => x === "subj_" + plan.connectActor),
            contextValid,
            renewalOutcome: Result.isSuccess(r) ? "ok" : r.failure._tag,
            renewedToken: Result.isSuccess(r)
              ? Redacted.value(r.success.fields).access_token
              : null,
          });
        }),
    );
  },
  check: (_plan, observations, expected) => {
    const obs = observations.find((o) => o.checkpoint === "result")?.value as Record<
      string,
      unknown
    >;
    return (
      differs(
        "result",
        "obo-owner-bound-subject",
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
        "the account owner, client or caller changed when renewing an exchange",
      ) ?? pass
    );
  },
  calibrations: [
    {
      name: "catches-actor-flip-flop",
      law: "obo-owner-bound-subject",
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
      "Refuse direct and indirect cycles and cross-owner references before posting to the token endpoint. A valid replacement or a successful one-shot retry preserves the subject grant.",
    authority: "Executor OAuth provider, account and connection contracts under test.",
    limits:
      "The issuer, browser context or product dependencies are simulated. See README.md for the boundaries of this suite.",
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
    let seq = 0;
    await scenario(
      (req) => {
        if (req.url === idpUrl) return fromIdp("upstream_" + ++seq);
        if (
          plan.scenario === "upstream_invalid_grant_retry" &&
          (req.form.subject_token ?? req.form.assertion) === "upstream_1"
        )
          return refused("invalid_grant");
        return issued({ access_token: "exchanged", expires_in: 60 });
      },
      (h) =>
        Effect.gen(function* () {
          const base = yield* upstream(h, "idp", machine());
          yield* register(h, "chain", service(plan.grant));
          const target = opts("chain", { subjectAccount: base.id });
          const first = yield* h.connected(target);
          let r;
          if (plan.scenario === "upstream_invalid_grant_retry") {
            const last = h.requestsTo(endpoint).at(-1)?.form;
            const valid =
              seq === 2 &&
              h.requestsTo(endpoint).length === 2 &&
              (last?.subject_token ?? last?.assertion) === "upstream_2";
            observe("result", {
              tag: valid ? "retried_ok" : "retry_missing",
              reason: "",
              upstreamHealthy: (yield* h.signInState(base.id)) === "saved",
            });
            return;
          }
          let next = first.id;
          if (plan.scenario === "cross_owner") {
            const other = yield* upstream(h, "other", machine(), { owner: ownerB, app: appB });
            next = other.id;
          } else if (plan.scenario === "valid_reconnect") {
            const other = yield* upstream(h, "second", machine());
            next = other.id;
          } else if (plan.scenario.startsWith("indirect")) {
            const downstream = yield* h.connected(opts("chain", { subjectAccount: first.id }));
            next = downstream.id;
            if (plan.scenario === "indirect_cycle_expired") yield* h.advance(65000);
          }
          const sent = h.requestsTo(endpoint).length;
          r = yield* outcome(
            h.connected(opts("chain", { reconnectAccount: first.id, subjectAccount: next })),
          );
          const row = yield* h.db.findFirst("oauthGrants", {
            where: (b) => b("id", "=", first.id),
          });
          const intact =
            row?.subjectAccount === (r.ok ? next : base.id) &&
            h.requestsTo(endpoint).length - sent === Number(r.ok);
          observe("result", {
            tag: r.ok ? "completed" : r.tag,
            reason: r.reason ?? "",
            upstreamHealthy: intact && (yield* h.signInState(base.id)) === "saved",
          });
        }),
    );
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

type RefreshFallbackHistory = {
  readonly grant: "token_exchange" | "jwt_bearer";
  readonly source: "account" | "machine" | "id";
  readonly refreshSucceeds: boolean;
  readonly fallbackTransientFailFirst: boolean;
  readonly fallbackReturnsNewRefreshToken: boolean;
  readonly fallbackAlsoInvalidGrant: boolean;
};

const REFRESH_FALLBACK_ARB: fc.Arbitrary<RefreshFallbackHistory> = fc.record({
  grant: fc.constantFrom<"token_exchange" | "jwt_bearer">("token_exchange", "jwt_bearer"),
  source: fc.constantFrom<"account" | "machine" | "id">("account", "machine", "id"),
  refreshSucceeds: fc.boolean(),
  fallbackTransientFailFirst: fc.boolean(),
  fallbackReturnsNewRefreshToken: fc.boolean(),
  fallbackAlsoInvalidGrant: fc.boolean(),
});

function modelRefreshFallback(h: RefreshFallbackHistory) {
  if (h.refreshSucceeds) {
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
    expectedMarkedReconnect: h.fallbackAlsoInvalidGrant,
  };
}

oracleProperty({
  id: "obo-refresh-fallback-and-clearing",
  owns: ["packages/sdk/src/implementation/oauth.ts#makeOAuth"],
  law: {
    statement:
      "Keep a healthy refresh token across multiple renewals and discard a rejected one before fallback, including when the issuer is temporarily unavailable.",
    authority: "Executor OAuth provider, account and connection contracts under test.",
    limits:
      "The issuer, browser context or product dependencies are simulated. See README.md for the boundaries of this suite.",
  },
  histories: {
    arbitrary: REFRESH_FALLBACK_ARB,
    runs: 20,
    fixedSeeds: [42],
    bases: 2,
    states: [
      "healthy-refresh-preserved",
      "machine-transient-fallback-clears-rt",
      "account-transient-fallback-clears-rt",
      "id-refresh-fallback-succeeds",
      "id-refresh-fallback-rejected-marks-reconnect",
      "machine-fallback-rejected-marks-reconnect",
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
        name: "machine-transient-fallback-clears-rt",
        enters: ["machine-transient-fallback-clears-rt"],
        build: (base): RefreshFallbackHistory => ({
          ...base,
          source: "machine",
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
        name: "id-refresh-fallback-succeeds",
        enters: ["id-refresh-fallback-succeeds"],
        build: (base): RefreshFallbackHistory => ({
          ...base,
          source: "id",
          refreshSucceeds: false,
          fallbackTransientFailFirst: false,
          fallbackAlsoInvalidGrant: false,
        }),
      },
      {
        name: "id-refresh-fallback-rejected-marks-reconnect",
        enters: ["id-refresh-fallback-rejected-marks-reconnect"],
        build: (base): RefreshFallbackHistory => ({
          ...base,
          source: "id",
          refreshSucceeds: false,
          fallbackTransientFailFirst: false,
          fallbackAlsoInvalidGrant: true,
        }),
      },
      {
        name: "machine-fallback-rejected-marks-reconnect",
        enters: ["machine-fallback-rejected-marks-reconnect"],
        build: (base): RefreshFallbackHistory => ({
          ...base,
          source: "machine",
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
      plan.source === "machine" &&
      plan.fallbackTransientFailFirst &&
      !plan.fallbackAlsoInvalidGrant
    )
      out.push("machine-transient-fallback-clears-rt");
    if (
      !plan.refreshSucceeds &&
      plan.source === "account" &&
      plan.fallbackTransientFailFirst &&
      !plan.fallbackAlsoInvalidGrant
    )
      out.push("account-transient-fallback-clears-rt");
    if (
      !plan.refreshSucceeds &&
      plan.source === "id" &&
      !plan.fallbackTransientFailFirst &&
      !plan.fallbackAlsoInvalidGrant
    )
      out.push("id-refresh-fallback-succeeds");
    if (
      !plan.refreshSucceeds &&
      plan.source === "id" &&
      !plan.fallbackTransientFailFirst &&
      plan.fallbackAlsoInvalidGrant
    )
      out.push("id-refresh-fallback-rejected-marks-reconnect");
    if (
      !plan.refreshSucceeds &&
      plan.source === "machine" &&
      !plan.fallbackTransientFailFirst &&
      plan.fallbackAlsoInvalidGrant
    )
      out.push("machine-fallback-rejected-marks-reconnect");
    return out;
  },
  driver: async (plan, observe) => {
    let phase = 0,
      refreshAttempts = 0,
      ids = 0;
    await scenario(
      (req) => {
        if (req.url === idpUrl) return fromIdp("upstream_" + ++ids, "id_" + ids);
        if (req.form.grant_type === "refresh_token") {
          refreshAttempts++;
          if (req.form.refresh_token !== "rt_initial") throw new Error("Unexpected refresh token");
          return plan.refreshSucceeds
            ? issued({ access_token: "refreshed_" + refreshAttempts, expires_in: 60 })
            : refused("invalid_grant");
        }
        if (phase === 0)
          return issued({ access_token: "tok_init", refresh_token: "rt_initial", expires_in: 60 });
        if (phase === 1 && plan.fallbackTransientFailFirst)
          return refused("temporarily_unavailable", undefined, { status: 503 });
        if (plan.fallbackAlsoInvalidGrant) return refused("invalid_grant");
        return issued({
          access_token: "fresh",
          expires_in: 60,
          ...(plan.fallbackReturnsNewRefreshToken ? { refresh_token: "fallback_refresh" } : {}),
        });
      },
      (h) =>
        Effect.gen(function* () {
          const base = yield* upstream(
            h,
            "idp",
            plan.source === "machine" ? machine() : authCode(),
          );
          yield* register(
            h,
            "exchange",
            service(plan.grant, plan.source === "id" ? { subjectTokenField: "id_token" } : {}),
          );
          const linked = yield* h.connected(opts("exchange", { subjectAccount: base.id }));
          yield* h.advance(65000);
          phase = 1;
          const resolve = h.resolve(linked.id);
          const r1 = yield* outcome(resolve);
          let secondOutcome = "skipped";
          if (plan.refreshSucceeds || plan.fallbackTransientFailFirst) {
            if (plan.refreshSucceeds) yield* h.advance(65000);
            phase = 2;
            const r2 = yield* outcome(resolve);
            secondOutcome = r2.ok ? "ok" : r2.tag;
          }
          const final = yield* h.db.findFirst("oauthGrants", {
            where: (b) => b("id", "=", linked.id),
          });
          observe("result", {
            totalRefreshAttempts: refreshAttempts,
            firstOutcome: r1.ok ? "ok" : r1.tag,
            secondOutcome,
            markedReconnect: final?.status === "reconnect",
          });
        }),
    );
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
      history: { constructed: "machine-transient-fallback-clears-rt" },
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
      "The error reports the operation, reason and retry time where applicable. Raw, encoded and escaped subject tokens and secrets are absent from diagnostics.",
    authority: "Executor OAuth provider, account and connection contracts under test.",
    limits:
      "The issuer, browser context or product dependencies are simulated. See README.md for the boundaries of this suite.",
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
    const echo =
      "raw=" +
      plan.subjectToken +
      " enc=" +
      encodeURIComponent(plan.subjectToken) +
      " sec=" +
      plan.clientSecret;
    await scenario(
      (req) => {
        if (req.url === idpUrl) return fromIdp(plan.subjectToken);
        if (plan.asError === "rate_limited")
          return refused("temporarily_unavailable", echo, {
            status: 429,
            headers: { "retry-after": "12" },
          });
        return refused(plan.asError, echo, { status: plan.asError === "server_error" ? 503 : 400 });
      },
      (h) =>
        Effect.gen(function* () {
          const base = yield* upstream(h, "idp", machine());
          yield* register(h, "redaction", service(plan.grant));
          const res = yield* Effect.result(
            h.connected(
              opts("redaction", { subjectAccount: base.id, clientSecret: plan.clientSecret }),
            ),
          );
          if (Result.isSuccess(res)) throw new Error("Unexpectedly connected");
          const e = res.failure;
          if (e._tag !== "OAuthSetupFailed") throw Error("Unexpected failure type: " + e._tag);
          const description =
            e.serviceError && "description" in e.serviceError
              ? e.serviceError.description
              : undefined;
          const text = JSON.stringify(e) + " " + String(e) + " " + (description ?? "");
          const leakedAnySecret = [plan.subjectToken, plan.clientSecret].some((s) =>
            [s, encodeURIComponent(s), JSON.stringify(s).slice(1, -1)].some((x) =>
              text.includes(x),
            ),
          );
          observe("result", {
            tag: e._tag,
            reason: e.reason,
            stage: e.cause?.stage,
            hasRetryAfter: e.retryAfter instanceof Date,
            hasRedactedServiceError: description?.includes("[redacted]") ?? false,
            leakedAnySecret,
          });
        }),
    );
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
