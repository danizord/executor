import { differs, oracleProperty, pass } from "@tanstack/oracles";
import { Effect, Result } from "effect";
import fc from "fast-check";
import {
  scenario,
  register,
  provider,
  opts,
  upstream,
  fromIdp,
  idpUrl,
  endpoint,
  service,
  machine,
  outcome,
} from "./oracle-base.ts";
import {
  issued,
  refused,
  secretsMethod,
  providerDefinition,
  ownerA,
  notShown,
} from "./oauth-obo-harness.ts";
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
    shownTokenEndpoint: "https://service.oracle.example/token",
    offered: ok,
  };
}

oracleProperty<TrustPlan, ReturnType<typeof modelTrust>>({
  id: "obo-a1-oauth2-only-and-disclosed-token-endpoint",
  owns: ["packages/sdk/src/implementation/oauth.ts#makeOAuth"],
  law: {
    statement:
      "Only an OAuth account may supply the selected access or ID token. The picker and server agree, and setup shows the actual destination.",
    authority: "Executor OAuth provider, account and connection contracts under test.",
    limits:
      "The issuer, browser context or product dependencies are simulated. See README.md for the boundaries of this suite.",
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
    const field = plan.field;
    await scenario(
      (req) =>
        req.url === idpUrl
          ? fromIdp("up_access_tok_88", "up_id_jwt_77")
          : issued({ access_token: "result", expires_in: 1800 }),
      (h) =>
        Effect.gen(function* () {
          let subject;
          if (plan.upstreamKind === "oauth2") subject = yield* upstream(h);
          else {
            yield* h.require(
              "secrets",
              providerDefinition("secrets", { token: secretsMethod([field]) }),
            );
            subject = yield* h.connectSecrets({ slot: "secrets", fields: { [field]: "pasted" } });
          }
          const options = yield* h.accounts.subjectAccountOptions({ owner: ownerA, field });
          yield* register(h, "service", service(plan.grant, { subjectTokenField: field }));
          const setup = yield* h.oauth.connections.oauthSetup({
            provider: provider("service"),
            method: "main",
            owner: ownerA,
          });
          const res = yield* outcome(h.connected(opts("service", { subjectAccount: subject.id })));
          const posts = h.requestsTo(endpoint);
          observe("trust", {
            accountChainOk: res.ok,
            errorReason: res.reason ?? null,
            sentSubjectToken:
              posts[0]?.form[plan.grant === "jwt_bearer" ? "assertion" : "subject_token"] ?? null,
            downstreamPostCount: posts.length,
            shownTokenEndpoint: setup.tokenEndpoint,
            offered: options.some((o) => o.id === subject.id),
          });
        }),
    );
  },
  check: (_plan, observations, expected) => {
    const obs = observations.find((o) => o.checkpoint === "trust")?.value;
    return (
      differs(
        "trust",
        "obo-a1-oauth2-only-and-disclosed-token-endpoint",
        obs,
        expected,
        "OBO A1 oauth2-only upstream, field extraction, or resolveSubjectToken.tokenEndpoint invariant violated",
      ) ?? pass
    );
  },
  calibrations: [
    {
      name: "catches-secrets-account-accepted-as-subject",
      law: "obo-a1-oauth2-only-and-disclosed-token-endpoint",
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
      name: "catches-missing-disclosed-token-endpoint",
      law: "obo-a1-oauth2-only-and-disclosed-token-endpoint",
      history: { constructed: "accepts-oauth2-access-token" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "trust"
            ? {
                ...o,
                value: {
                  ...(o.value as Record<string, unknown>),
                  shownTokenEndpoint: undefined,
                },
              }
            : o,
        ),
    },
  ],
});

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
    rejected: plan.consecutiveDownstreamRejections,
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
      "A binding prevents removal of the subject account. A reconnect can keep the binding. Denial prevents another exchange and repeated rejections cause at most one upstream renewal per window.",
    authority: "Executor OAuth provider, account and connection contracts under test.",
    limits:
      "The issuer, browser context or product dependencies are simulated. See README.md for the boundaries of this suite.",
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
    let rejecting = false,
      up = 0;
    await scenario(
      (req) =>
        req.url === idpUrl
          ? fromIdp("upstream_" + ++up)
          : rejecting
            ? refused("invalid_grant")
            : issued({ access_token: "downstream", expires_in: 60 }),
      (h) =>
        Effect.gen(function* () {
          const base = yield* upstream(h, "base", machine());
          yield* register(h, "service", service(plan.grant));
          const linked = yield* h.connected(opts("service", { subjectAccount: base.id }));
          const remove = h.accounts.remove({ owner: ownerA, account: base.id });
          const blocked = yield* Effect.result(remove);
          if (Result.isSuccess(blocked) || blocked.failure._tag !== "AccountSubjectInUse")
            throw Error("Expected removal to identify dependents");
          const reconnect = yield* outcome(
            h.connected(opts("service", { reconnectAccount: linked.id, browserConsent: false })),
          );
          yield* h.advance(65000);
          if (plan.refuseUpstreamByActor) h.refuseUse(base.id);
          const counts = { up, down: h.requestsTo(endpoint).length };
          rejecting = true;
          let rejected = 0;
          yield* Effect.forEach(
            Array.from({ length: plan.consecutiveDownstreamRejections }),
            () =>
              Effect.gen(function* () {
                const x = yield* Effect.result(h.resolve(linked.id));
                if (Result.isFailure(x)) rejected++;
                yield* h.advance(1000);
              }),
            { discard: true },
          );
          yield* h.accounts.remove({ owner: ownerA, account: linked.id });
          const final = yield* outcome(remove);
          observe("lifecycle", {
            removeBlockedTag: blocked.failure._tag,
            removeBlockedContainsDependent: blocked.failure.dependents.includes(linked.id),
            reconnectOmittingSubjectOk: reconnect.ok,
            upstreamRefreshesDuringRejections: up - counts.up,
            downstreamPostsWhenRefused: plan.refuseUpstreamByActor
              ? h.requestsTo(endpoint).length - counts.down
              : 0,
            removeAfterDependentDeletedOk: final.ok,
            rejected,
          });
        }),
    );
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

type ConsentPlan = {
  readonly grant: "token_exchange" | "jwt_bearer";
  readonly browserConsent: boolean;
  readonly confirmation: "empty" | "same_origin_wrong_path" | "exact_match";
  readonly operation: "initial_bind" | "reconnect_keep_same" | "reconnect_change_subject";
};

const CONSENT_ARBITRARY: fc.Arbitrary<ConsentPlan> = fc.record({
  grant: fc.constantFrom<"token_exchange" | "jwt_bearer">("token_exchange", "jwt_bearer"),
  browserConsent: fc.boolean(),
  confirmation: fc.constantFrom<ConsentPlan["confirmation"]>(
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
    plan.confirmation !== "same_origin_wrong_path" &&
    (plan.operation === "reconnect_keep_same" ||
      (plan.browserConsent && plan.confirmation === "exact_match"));
  return {
    ok: allowed,
    errorReason: allowed ? null : "subject_token_endpoint_untrusted",
    downstreamPostsOnOp: allowed ? 1 : 0,
  };
}

oracleProperty<ConsentPlan, ReturnType<typeof modelConsent>>({
  id: "obo-subject-account-consent-and-confirmation",
  owns: ["packages/sdk/src/implementation/oauth.ts#makeOAuth"],
  law: {
    statement:
      "Binding a subject requires browser consent and confirmation of the exact endpoint. An unchanged binding can be kept. A changed path is refused.",
    authority: "Executor OAuth provider, account and connection contracts under test.",
    limits:
      "The issuer, browser context or product dependencies are simulated. See README.md for the boundaries of this suite.",
  },
  histories: {
    arbitrary: CONSENT_ARBITRARY,
    runs: 24,
    fixedSeeds: [42],
    states: [
      "refused-without-consent",
      "refused-same-origin-wrong-path",
      "refused-without-browser",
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
          confirmation: "empty",
          operation: "initial_bind",
        }),
      },
      {
        name: "same-origin-wrong-path-still-refused",
        enters: ["refused-same-origin-wrong-path"],
        build: () => ({
          grant: "jwt_bearer",
          browserConsent: false,
          confirmation: "same_origin_wrong_path",
          operation: "initial_bind",
        }),
      },
      {
        name: "exact-endpoint-alone-refuses-non-browser-bind",
        enters: ["refused-without-browser"],
        build: () => ({
          grant: "token_exchange",
          browserConsent: false,
          confirmation: "exact_match",
          operation: "initial_bind",
        }),
      },
      {
        name: "browser-consent-and-exact-endpoint-allows-bind",
        enters: ["allowed-browser-consent"],
        build: () => ({
          grant: "jwt_bearer",
          browserConsent: true,
          confirmation: "exact_match",
          operation: "initial_bind",
        }),
      },
      {
        name: "reconnect-omitting-subject-allowed-without-consent",
        enters: ["reconnect-keep-same-without-consent"],
        build: () => ({
          grant: "token_exchange",
          browserConsent: false,
          confirmation: "empty",
          operation: "reconnect_keep_same",
        }),
      },
      {
        name: "reconnect-changing-subject-refused-without-consent",
        enters: ["reconnect-change-refused-without-consent"],
        build: () => ({
          grant: "jwt_bearer",
          browserConsent: false,
          confirmation: "empty",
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
      plan.confirmation === "empty"
    )
      return ["reconnect-keep-same-without-consent"];
    if (
      plan.operation === "reconnect_change_subject" &&
      !plan.browserConsent &&
      plan.confirmation === "empty"
    )
      return ["reconnect-change-refused-without-consent"];
    if (plan.operation === "initial_bind") {
      if (!plan.browserConsent && plan.confirmation === "empty") return ["refused-without-consent"];
      if (!plan.browserConsent && plan.confirmation === "same_origin_wrong_path")
        return ["refused-same-origin-wrong-path"];
      if (!plan.browserConsent && plan.confirmation === "exact_match")
        return ["refused-without-browser"];
      if (plan.browserConsent && plan.confirmation === "exact_match")
        return ["allowed-browser-consent"];
    }
    return [];
  },
  driver: async (plan, observe) => {
    await scenario(
      (req) =>
        req.url === idpUrl ? fromIdp() : issued({ access_token: "issued", expires_in: 3600 }),
      (h) =>
        Effect.gen(function* () {
          const one = yield* upstream(h, "one");
          yield* register(h, "service", service(plan.grant));
          const isConnect = plan.operation === "initial_bind";
          const linked = isConnect
            ? undefined
            : yield* h.connected(opts("service", { subjectAccount: one.id }));
          const selected =
            plan.operation === "reconnect_change_subject"
              ? yield* upstream(h, "two")
              : isConnect
                ? one
                : undefined;
          const shown =
            plan.confirmation === "empty"
              ? notShown
              : plan.confirmation === "exact_match"
                ? endpoint
                : endpoint + "/wrong";
          const before = h.requestsTo(endpoint).length;
          const res = yield* outcome(
            h.connected(
              opts("service", {
                browserConsent: plan.browserConsent,
                confirmedTokenEndpoint: shown,
                subjectAccount: selected?.id,
                reconnectAccount: linked?.id,
              }),
            ),
          );
          observe("consent", {
            ok: res.ok,
            errorReason: res.reason ?? null,
            downstreamPostsOnOp: h.requestsTo(endpoint).length - before,
          });
        }),
    );
  },
  check: (_plan, observations, expected) => {
    const obs = observations.find((o) => o.checkpoint === "consent")?.value;
    return (
      differs(
        "consent",
        "obo-subject-account-consent-and-confirmation",
        obs,
        expected,
        "OBO SubjectAccountConsent or confirmedTokenEndpoint invariant violated",
      ) ?? pass
    );
  },
  calibrations: [
    {
      name: "catches-unconsented-bind-allowed",
      law: "obo-subject-account-consent-and-confirmation",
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
      law: "obo-subject-account-consent-and-confirmation",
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
