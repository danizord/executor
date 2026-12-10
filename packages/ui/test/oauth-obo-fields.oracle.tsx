// @vitest-environment happy-dom
/**
 * This oracle owns `OAuthFields` and `OAuthSetup`'s OAuth 2.0 On-Behalf-Of UI
 * invariants:
 * 1. Grant-mode invariants across all 4 grants (no Redirect URL, no "Who can
 *    use this client", no chooseAgain, no saved browser clients for OBO/machine).
 * 2. Full OBO subject-input state machine (masked `Subject token` input, real
 *    `Subject account` option selection & self-exclusion on reconnect,
 *    `__keep_current__` vs replacement, manual client ID/secret submission,
 *    `tokenEndpoint` disclosure, helper text & `"Unchanged"` placeholder).
 * 3. `OAuthSetup` warm-mount refresh (A6): refetches ONCE on warm mount ONLY
 *    for OBO `{ type: "account" }`, never for `authorization_code`,
 *    `client_credentials`, `self`, or `host`, and ignores a silent background
 *    refresh failure when cached setup data is already usable.
 *
 * It owns `packages/ui/src/implementation/dashboard/oauth-fields.tsx#OAuthFields`
 * and `packages/ui/src/implementation/dashboard/oauth-fields.tsx#OAuthSetup`.
 *
 * Limits: mocks Radix `select.tsx` with a native `<select>` so happy-dom can
 * exercise real option selection and `onValueChange`.
 */
import { act, createContext, useContext, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import { vi } from "vitest";
import { differs, oracleProperty, pass } from "@tanstack/oracles";
import {
  AccountId,
  OAuthClientId,
  OAuthSetupFailed,
  OwnerId,
  ProviderId,
  type OAuthConnectOptions,
} from "@executor-js/sdk";
import { Cause, Exit, Option, Redacted, Schema } from "effect";
import { AsyncResult } from "effect/reactivity";
import fc from "fast-check";

// Native <select> shim for Radix Select so happy-dom can inspect options and
// trigger real onValueChange transitions deterministically.
vi.mock("../src/implementation/components/select.tsx", () => {
  const SelectCtx = createContext<{
    readonly value?: string;
    readonly disabled?: boolean;
    readonly onValueChange?: (value: string) => void;
    readonly ariaLabel?: string;
    readonly setAriaLabel?: (label: string) => void;
  }>({});
  return {
    Select: ({
      value,
      disabled,
      onValueChange,
      children,
    }: {
      readonly value?: string;
      readonly disabled?: boolean;
      readonly onValueChange?: (value: string) => void;
      readonly children?: ReactNode;
    }) => (
      <SelectCtx value={{ value, disabled, onValueChange }}>
        <div data-mock-select="">{children}</div>
      </SelectCtx>
    ),
    SelectTrigger: ({
      "aria-label": ariaLabel,
      children,
    }: {
      readonly "aria-label"?: string;
      readonly children?: ReactNode;
    }) => {
      const ctx = useContext(SelectCtx);
      return (
        <span data-select-trigger={ariaLabel} data-disabled={ctx.disabled ? "" : undefined}>
          {children}
        </span>
      );
    },
    SelectValue: ({ placeholder }: { readonly placeholder?: string }) => (
      <span data-select-placeholder={placeholder ?? ""} />
    ),
    SelectContent: ({ children }: { readonly children?: ReactNode }) => {
      const ctx = useContext(SelectCtx);
      return (
        <select
          data-mock-select-input=""
          value={ctx.value ?? ""}
          disabled={ctx.disabled}
          onChange={(e) => ctx.onValueChange?.(e.target.value)}
        >
          <option value="">--empty--</option>
          {children}
        </select>
      );
    },
    SelectItem: ({
      value,
      children,
    }: {
      readonly value: string;
      readonly children?: ReactNode;
    }) => <option value={value}>{children}</option>,
  };
});

const mockUseQueryState = {
  result: AsyncResult.initial() as AsyncResult.AsyncResult<OAuthConnectOptions, unknown>,
  data: Option.none<OAuthConnectOptions>() as Option.Option<OAuthConnectOptions>,
  refreshCalls: 0,
};

vi.mock("../src/implementation/dashboard/context.tsx", () => ({
  useQuery: () => ({
    result: mockUseQueryState.result,
    data: mockUseQueryState.data,
    refresh: () => {
      mockUseQueryState.refreshCalls++;
    },
  }),
}));

import { OAuthFields, OAuthSetup } from "../src/implementation/dashboard/oauth-fields.tsx";
import type { OAuthSubmission } from "../src/contracts/credentials.ts";

(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

type Grant = "authorization_code" | "client_credentials" | "token_exchange" | "jwt_bearer";
type SourceType = "account" | "self" | "host";

const FAKE_CLIENT = {
  id: Schema.decodeSync(OAuthClientId)("client_ui_ora_1"),
  owner: Schema.decodeSync(OwnerId)("owner_ui_ora"),
  issuer: "https://as.ui-oracle.example" as OAuthConnectOptions["issuer"],
  clientId: "saved-browser-cid",
  source: "manual" as const,
  createdAt: new Date(1_700_000_000_000),
};

const ACC_SELF = Schema.decodeSync(AccountId)("acc_ui_self");
const ACC_OTHER = Schema.decodeSync(AccountId)("acc_ui_other");
const PROV_UP = Schema.decodeSync(ProviderId)("prv_ui_up");

function setNativeValue(input: HTMLInputElement, value: string) {
  const descriptor = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value");
  descriptor?.set?.call(input, value);
  input.dispatchEvent(new Event("input", { bubbles: true }));
}

function setSelectValue(select: HTMLSelectElement, value: string) {
  const descriptor = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value");
  descriptor?.set?.call(select, value);
  select.dispatchEvent(new Event("change", { bubbles: true }));
}

function DummyFailure() {
  return <div data-testid="failure">Failure</div>;
}

// ============================================================================
// Oracle 1: Grant-mode invariants across all 4 grants
// ============================================================================
type UiPlan = {
  readonly grant: Grant;
  readonly sourceType: SourceType;
  readonly reconnect: boolean;
  readonly registerClient: boolean;
  readonly chooseAgain: boolean;
  readonly fillClientId: boolean;
  readonly fillClientSecret: boolean;
};

const UI_ARBITRARY: fc.Arbitrary<UiPlan> = fc.record({
  grant: fc.constantFrom<Grant>(
    "authorization_code",
    "client_credentials",
    "token_exchange",
    "jwt_bearer",
  ),
  sourceType: fc.constantFrom<SourceType>("account", "self", "host"),
  reconnect: fc.boolean(),
  registerClient: fc.boolean(),
  chooseAgain: fc.boolean(),
  fillClientId: fc.boolean(),
  fillClientSecret: fc.boolean(),
});

function buildSetup(plan: UiPlan): OAuthConnectOptions {
  const base = {
    issuer: "https://as.ui-oracle.example" as OAuthConnectOptions["issuer"],
    scopes: ["read"],
    clients: plan.registerClient ? [] : [FAKE_CLIENT],
  };
  if (plan.grant === "authorization_code") {
    return {
      ...base,
      grant: "authorization_code",
      mode: plan.registerClient ? "client-required" : "automatic",
      ...(plan.chooseAgain ? { chooseAgain: true as const } : {}),
    };
  }
  if (plan.grant === "client_credentials") {
    return {
      ...base,
      grant: "client_credentials",
      tokenEndpointAuthMethod: "client_secret_post",
    };
  }
  return {
    ...base,
    grant: plan.grant,
    tokenEndpoint:
      "https://token-dest.ui-oracle.example/oauth/token" as OAuthConnectOptions["issuer"],
    tokenEndpointAuthMethod: "client_secret_post",
    subjectTokenSource: { type: plan.sourceType },
  };
}

function modelUi(plan: UiPlan) {
  const machine = plan.grant !== "authorization_code";
  const hasSavedAuthCodeChoices = !machine && !plan.registerClient;
  const manualShown = !plan.reconnect && !hasSavedAuthCodeChoices;
  const showsRedirectUrl = manualShown && !machine;
  const showsWhoCanUse = manualShown && !machine && plan.registerClient;
  const showsChooseAgain = plan.reconnect && !machine && plan.chooseAgain;
  const showsClientSelect = plan.reconnect || hasSavedAuthCodeChoices;
  const needsSecret = machine;
  const missingOboSubjectInput =
    !plan.reconnect &&
    (plan.grant === "token_exchange" || plan.grant === "jwt_bearer") &&
    (plan.sourceType === "self" || plan.sourceType === "account");
  const connectDisabled = manualShown
    ? !plan.fillClientId || (needsSecret && !plan.fillClientSecret) || missingOboSubjectInput
    : false;
  return {
    showsRedirectUrl,
    showsClientIdInput: manualShown,
    showsClientSecretInput: manualShown,
    showsClientSelect,
    showsWhoCanUse,
    showsChooseAgain,
    connectDisabled,
    buttonLabel: plan.reconnect ? "Reconnect TestService" : "Connect TestService",
  };
}

oracleProperty<UiPlan, ReturnType<typeof modelUi>>({
  id: "ui-oauth-fields-obo-grant-invariants",
  owns: ["packages/ui/src/implementation/dashboard/oauth-fields.tsx#OAuthFields"],
  law: {
    statement:
      "For every OAuth grant (authorization_code, client_credentials, token_exchange, jwt_bearer), OAuthFields never shows Redirect URL, saved browser clients, 'Who can use this client', or chooseAgain for machine/OBO grants, defaults reconnect to current credentials, and requires confidential clientId + clientSecret on initial manual OBO connect.",
    authority:
      "packages/ui/src/implementation/dashboard/oauth-fields.tsx and apps/docs/content/authoring/accounts.md.",
    limits: "Exercises OAuthFields DOM state in happy-dom.",
  },
  histories: {
    arbitrary: UI_ARBITRARY,
    runs: 24,
    fixedSeeds: [42],
    states: [
      "grant:authorization_code",
      "grant:client_credentials",
      "grant:token_exchange",
      "grant:jwt_bearer",
      "mode:connect",
      "mode:reconnect",
      "register:true",
      "chooseAgain:true",
    ],
    constructed: [
      {
        name: "token-exchange-connect-incomplete",
        enters: ["grant:token_exchange", "mode:connect", "register:true"],
        build: () => ({
          grant: "token_exchange",
          sourceType: "host",
          reconnect: false,
          registerClient: true,
          chooseAgain: false,
          fillClientId: true,
          fillClientSecret: false,
        }),
      },
      {
        name: "jwt-bearer-connect-complete",
        enters: ["grant:jwt_bearer", "mode:connect"],
        build: () => ({
          grant: "jwt_bearer",
          sourceType: "host",
          reconnect: false,
          registerClient: false,
          chooseAgain: false,
          fillClientId: true,
          fillClientSecret: true,
        }),
      },
      {
        name: "token-exchange-reconnect-no-choose-again",
        enters: ["grant:token_exchange", "mode:reconnect", "chooseAgain:true"],
        build: () => ({
          grant: "token_exchange",
          sourceType: "account",
          reconnect: true,
          registerClient: true,
          chooseAgain: true,
          fillClientId: false,
          fillClientSecret: false,
        }),
      },
      {
        name: "client-credentials-connect",
        enters: ["grant:client_credentials", "mode:connect"],
        build: () => ({
          grant: "client_credentials",
          sourceType: "host",
          reconnect: false,
          registerClient: true,
          chooseAgain: false,
          fillClientId: true,
          fillClientSecret: true,
        }),
      },
      {
        name: "auth-code-connect-register-and-redirect",
        enters: ["grant:authorization_code", "mode:connect", "register:true"],
        build: () => ({
          grant: "authorization_code",
          sourceType: "self",
          reconnect: false,
          registerClient: true,
          chooseAgain: false,
          fillClientId: true,
          fillClientSecret: false,
        }),
      },
      {
        name: "auth-code-reconnect-choose-again",
        enters: ["grant:authorization_code", "mode:reconnect", "chooseAgain:true"],
        build: () => ({
          grant: "authorization_code",
          sourceType: "self",
          reconnect: true,
          registerClient: false,
          chooseAgain: true,
          fillClientId: false,
          fillClientSecret: false,
        }),
      },
    ],
  },
  model: modelUi,
  reached: (plan) => [
    `grant:${plan.grant}`,
    plan.reconnect ? "mode:reconnect" : "mode:connect",
    ...(plan.registerClient ? ["register:true"] : []),
    ...(plan.chooseAgain ? ["chooseAgain:true"] : []),
  ],
  driver: async (plan, observe) => {
    const container = document.createElement("div");
    document.body.appendChild(container);
    const root = createRoot(container);

    try {
      await act(async () => {
        root.render(
          <OAuthFields<string, string>
            providerName="TestService"
            {...(plan.reconnect ? { account: { id: ACC_SELF, label: "Existing Account" } } : {})}
            redirectUri="https://app.ui-oracle.example/oauth/callback"
            setup={buildSetup(plan)}
            registerClient={plan.registerClient}
            Failure={DummyFailure}
            requiresClient={() => false}
            start={async () => Exit.succeed("ok")}
            onAuthorized={() => "done"}
          />,
        );
      });

      const findInputByLabel = (prefix: string): HTMLInputElement | null => {
        for (const lbl of container.querySelectorAll("label")) {
          if ((lbl.textContent ?? "").trim().startsWith(prefix)) {
            return lbl.querySelector("input");
          }
        }
        return null;
      };

      const clientIdInput = findInputByLabel("Client ID");
      const clientSecretInput = findInputByLabel("Client secret");

      if (clientIdInput && plan.fillClientId) {
        await act(async () => {
          setNativeValue(clientIdInput, "cid_oracle_123");
        });
      }
      if (clientSecretInput && plan.fillClientSecret) {
        await act(async () => {
          setNativeValue(clientSecretInput, "csec_oracle_456");
        });
      }

      const text = container.textContent ?? "";
      const buttons = Array.from(container.querySelectorAll("button"));
      const connectBtn = buttons.find((b) =>
        /^(Connect|Reconnect) TestService$/.test((b.textContent ?? "").trim()),
      );

      observe("dom", {
        showsRedirectUrl: text.includes("Redirect URL"),
        showsClientIdInput: clientIdInput !== null,
        showsClientSecretInput: clientSecretInput !== null,
        showsClientSelect: container.querySelector('[data-select-trigger="OAuth client"]') !== null,
        showsWhoCanUse: text.includes("Who can use this client"),
        showsChooseAgain: text.includes("Let me choose the TestService account"),
        connectDisabled: connectBtn ? connectBtn.disabled : true,
        buttonLabel: connectBtn ? (connectBtn.textContent ?? "").trim() : "",
      });
    } finally {
      await act(async () => {
        root.unmount();
      });
      container.remove();
    }
  },
  check: (_plan, observations, expected) => {
    const dom = observations.find((o) => o.checkpoint === "dom")?.value;
    return (
      differs(
        "dom",
        "ui-oauth-fields-obo-grant-invariants",
        dom,
        expected,
        "OAuthFields DOM state violated OBO grant invariants",
      ) ?? pass
    );
  },
  calibrations: [
    {
      name: "catches-redirect-url-leaked-on-obo",
      law: "ui-oauth-fields-obo-grant-invariants",
      history: { constructed: "jwt-bearer-connect-complete" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "dom"
            ? { ...o, value: { ...(o.value as Record<string, unknown>), showsRedirectUrl: true } }
            : o,
        ),
    },
    {
      name: "catches-obo-connect-enabled-without-secret",
      law: "ui-oauth-fields-obo-grant-invariants",
      history: { constructed: "token-exchange-connect-incomplete" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "dom"
            ? { ...o, value: { ...(o.value as Record<string, unknown>), connectDisabled: false } }
            : o,
        ),
    },
  ],
});

// ============================================================================
// Oracle 2: Full OBO subjectToken & subjectAccount selection, submission, and
//           tokenEndpoint disclosure and subject selection invariants
// ============================================================================
type OboUiPlan = {
  readonly grant: "token_exchange" | "jwt_bearer";
  readonly sourceType: SourceType;
  readonly reconnect: boolean;
  readonly subjectAccountPool: "empty" | "only_self" | "has_other";
  readonly pickAction: "none" | "pick_other" | "keep_current";
  readonly selfTokenInput: "empty" | "whitespace" | "valid";
};

const OBO_UI_ARBITRARY: fc.Arbitrary<OboUiPlan> = fc.record({
  grant: fc.constantFrom<"token_exchange" | "jwt_bearer">("token_exchange", "jwt_bearer"),
  sourceType: fc.constantFrom<SourceType>("account", "self", "host"),
  reconnect: fc.boolean(),
  subjectAccountPool: fc.constantFrom<"empty" | "only_self" | "has_other">(
    "empty",
    "only_self",
    "has_other",
  ),
  pickAction: fc.constantFrom<"none" | "pick_other" | "keep_current">(
    "none",
    "pick_other",
    "keep_current",
  ),
  selfTokenInput: fc.constantFrom<"empty" | "whitespace" | "valid">("empty", "whitespace", "valid"),
});

function modelOboUi(plan: OboUiPlan) {
  const isSelf = plan.sourceType === "self";
  const isAccount = plan.sourceType === "account";
  const isHost = plan.sourceType === "host";
  const hasValidSelfToken = plan.selfTokenInput === "valid";

  // Eligible accounts exclude ACC_SELF when reconnecting ACC_SELF
  const eligibleIds: Array<AccountId> = !isAccount
    ? []
    : plan.subjectAccountPool === "empty"
      ? []
      : plan.subjectAccountPool === "only_self"
        ? plan.reconnect
          ? []
          : [ACC_SELF]
        : plan.reconnect
          ? [ACC_OTHER]
          : [ACC_SELF, ACC_OTHER];

  const pickedId =
    isAccount && plan.pickAction === "pick_other" && eligibleIds.includes(ACC_OTHER)
      ? ACC_OTHER
      : undefined;

  const canSubmit = isHost
    ? true
    : isSelf
      ? plan.reconnect || hasValidSelfToken
      : plan.reconnect || pickedId !== undefined;

  return {
    showsSubjectTokenInput: isSelf,
    subjectTokenIsPassword: isSelf,
    subjectTokenPlaceholderUnchanged: isSelf && plan.reconnect,
    showsSubjectAccountSelect: isAccount,
    showsTokenEndpointDisclosure: isAccount,
    showsEmptyAccountHelper: isAccount && !plan.reconnect && eligibleIds.length === 0,
    eligibleOptionValues: isAccount
      ? [...(plan.reconnect ? ["__keep_current__"] : []), ...eligibleIds]
      : [],
    submittedCount: canSubmit ? 1 : 0,
    submittedManualClientId: canSubmit && !plan.reconnect ? "cid_obo_123" : undefined,
    submittedManualClientSecret: canSubmit && !plan.reconnect ? "csec_obo_456" : undefined,
    submittedSubjectToken:
      canSubmit && isSelf && hasValidSelfToken ? "obo_user_tok_999" : undefined,
    submittedSubjectAccount: canSubmit && isAccount ? pickedId : undefined,
    subjectTokenClearedAfterSuccess: isSelf && canSubmit,
  };
}

oracleProperty<OboUiPlan, ReturnType<typeof modelOboUi>>({
  id: "ui-oauth-fields-obo-subject-inputs",
  owns: ["packages/ui/src/implementation/dashboard/oauth-fields.tsx#OAuthFields"],
  law: {
    statement:
      "For every OBO grant and subjectTokenSource: self renders a masked input (with Unchanged placeholder on reconnect), trims/redacts/clears on submit; account renders eligible options (excluding self on reconnect), discloses the tokenEndpoint origin, blocks initial connect until picked, submits the picked subjectAccount or omits on keep-current; manual connect submits clientId and clientSecret; host renders neither.",
    authority: "packages/ui/src/implementation/dashboard/oauth-fields.tsx.",
    limits: "Uses native <select> shim for Radix Select in happy-dom.",
  },
  histories: {
    arbitrary: OBO_UI_ARBITRARY,
    runs: 28,
    fixedSeeds: [42],
    states: [
      "self-connect-blank",
      "self-connect-valid",
      "self-reconnect-blank",
      "account-connect-empty",
      "account-connect-pick-other",
      "account-reconnect-excludes-self-and-picks-other",
      "account-reconnect-keeps-current",
      "host-connect",
    ],
    constructed: [
      {
        name: "self-connect-whitespace-blocked",
        enters: ["self-connect-blank"],
        build: () => ({
          grant: "token_exchange",
          sourceType: "self",
          reconnect: false,
          subjectAccountPool: "empty",
          pickAction: "none",
          selfTokenInput: "whitespace",
        }),
      },
      {
        name: "self-connect-valid-submits-redacted-and-clears",
        enters: ["self-connect-valid"],
        build: () => ({
          grant: "jwt_bearer",
          sourceType: "self",
          reconnect: false,
          subjectAccountPool: "empty",
          pickAction: "none",
          selfTokenInput: "valid",
        }),
      },
      {
        name: "self-reconnect-blank-omits-token",
        enters: ["self-reconnect-blank"],
        build: () => ({
          grant: "token_exchange",
          sourceType: "self",
          reconnect: true,
          subjectAccountPool: "empty",
          pickAction: "none",
          selfTokenInput: "empty",
        }),
      },
      {
        name: "account-connect-empty-blocked",
        enters: ["account-connect-empty"],
        build: () => ({
          grant: "token_exchange",
          sourceType: "account",
          reconnect: false,
          subjectAccountPool: "empty",
          pickAction: "none",
          selfTokenInput: "empty",
        }),
      },
      {
        name: "account-connect-picks-other-and-submits",
        enters: ["account-connect-pick-other"],
        build: () => ({
          grant: "token_exchange",
          sourceType: "account",
          reconnect: false,
          subjectAccountPool: "has_other",
          pickAction: "pick_other",
          selfTokenInput: "empty",
        }),
      },
      {
        name: "account-reconnect-excludes-self-and-picks-other",
        enters: ["account-reconnect-excludes-self-and-picks-other"],
        build: () => ({
          grant: "jwt_bearer",
          sourceType: "account",
          reconnect: true,
          subjectAccountPool: "has_other",
          pickAction: "pick_other",
          selfTokenInput: "empty",
        }),
      },
      {
        name: "account-reconnect-keeps-current",
        enters: ["account-reconnect-keeps-current"],
        build: () => ({
          grant: "jwt_bearer",
          sourceType: "account",
          reconnect: true,
          subjectAccountPool: "only_self",
          pickAction: "keep_current",
          selfTokenInput: "empty",
        }),
      },
      {
        name: "host-connect-no-extra-fields",
        enters: ["host-connect"],
        build: () => ({
          grant: "token_exchange",
          sourceType: "host",
          reconnect: false,
          subjectAccountPool: "has_other",
          pickAction: "none",
          selfTokenInput: "empty",
        }),
      },
    ],
  },
  model: modelOboUi,
  reached: (plan) => {
    if (plan.sourceType === "self" && !plan.reconnect && plan.selfTokenInput !== "valid")
      return ["self-connect-blank"];
    if (plan.sourceType === "self" && !plan.reconnect && plan.selfTokenInput === "valid")
      return ["self-connect-valid"];
    if (plan.sourceType === "self" && plan.reconnect && plan.selfTokenInput !== "valid")
      return ["self-reconnect-blank"];
    if (plan.sourceType === "account" && !plan.reconnect && plan.subjectAccountPool === "empty")
      return ["account-connect-empty"];
    if (
      plan.sourceType === "account" &&
      !plan.reconnect &&
      plan.subjectAccountPool === "has_other" &&
      plan.pickAction === "pick_other"
    )
      return ["account-connect-pick-other"];
    if (
      plan.sourceType === "account" &&
      plan.reconnect &&
      plan.subjectAccountPool === "has_other" &&
      plan.pickAction === "pick_other"
    )
      return ["account-reconnect-excludes-self-and-picks-other"];
    if (plan.sourceType === "account" && plan.reconnect && plan.pickAction !== "pick_other")
      return ["account-reconnect-keeps-current"];
    if (plan.sourceType === "host" && !plan.reconnect) return ["host-connect"];
    return [];
  },
  driver: async (plan, observe) => {
    const container = document.createElement("div");
    document.body.appendChild(container);
    const root = createRoot(container);
    const submitted: Array<OAuthSubmission> = [];

    const subjectAccounts =
      plan.subjectAccountPool === "empty"
        ? []
        : plan.subjectAccountPool === "only_self"
          ? [{ id: ACC_SELF, label: "Self Account", provider: PROV_UP, providerName: "IdP" }]
          : [
              { id: ACC_SELF, label: "Self Account", provider: PROV_UP, providerName: "IdP" },
              { id: ACC_OTHER, label: "Other Account", provider: PROV_UP, providerName: "IdP" },
            ];

    const setup = {
      issuer: "https://as.ui-oracle.example" as OAuthConnectOptions["issuer"],
      tokenEndpoint: "https://token-dest.ui-oracle.example/oauth/token",
      grant: plan.grant,
      tokenEndpointAuthMethod: "client_secret_post" as const,
      subjectTokenSource: { type: plan.sourceType },
      scopes: ["read"],
      clients: [],
      ...(plan.sourceType === "account" ? { subjectAccounts } : {}),
    } as unknown as OAuthConnectOptions;

    try {
      await act(async () => {
        root.render(
          <OAuthFields<string, string>
            providerName="TestService"
            {...(plan.reconnect ? { account: { id: ACC_SELF, label: "Existing Account" } } : {})}
            redirectUri="https://app.ui-oracle.example/oauth/callback"
            setup={setup}
            Failure={DummyFailure}
            requiresClient={() => false}
            start={async (sub) => {
              submitted.push(sub);
              return Exit.succeed("ok");
            }}
            onAuthorized={() => "done"}
          />,
        );
      });

      const findInputByLabel = (prefix: string): HTMLInputElement | null => {
        for (const lbl of container.querySelectorAll("label")) {
          if ((lbl.textContent ?? "").trim().startsWith(prefix)) {
            return lbl.querySelector("input");
          }
        }
        return null;
      };

      const clientIdInput = findInputByLabel("Client ID");
      const clientSecretInput = findInputByLabel("Client secret");
      if (clientIdInput) {
        await act(async () => {
          setNativeValue(clientIdInput, "cid_obo_123");
        });
      }
      if (clientSecretInput) {
        await act(async () => {
          setNativeValue(clientSecretInput, "csec_obo_456");
        });
      }

      const subjectTokenInput = findInputByLabel("Subject token");
      const subjectSelectTrigger = container.querySelector(
        '[data-select-trigger="Subject account"]',
      );
      const subjectSelectEl =
        subjectSelectTrigger
          ?.closest("[data-mock-select]")
          ?.querySelector<HTMLSelectElement>("select[data-mock-select-input]") ?? null;

      const eligibleOptionValues = subjectSelectEl
        ? Array.from(subjectSelectEl.options)
            .map((opt) => opt.value)
            .filter((v) => v !== "")
        : [];

      if (
        subjectSelectEl &&
        plan.pickAction === "pick_other" &&
        eligibleOptionValues.includes(ACC_OTHER)
      ) {
        await act(async () => {
          setSelectValue(subjectSelectEl, ACC_OTHER);
        });
      } else if (
        subjectSelectEl &&
        plan.pickAction === "keep_current" &&
        eligibleOptionValues.includes("__keep_current__")
      ) {
        await act(async () => {
          setSelectValue(subjectSelectEl, "__keep_current__");
        });
      }

      if (subjectTokenInput) {
        const val =
          plan.selfTokenInput === "valid"
            ? "  obo_user_tok_999  "
            : plan.selfTokenInput === "whitespace"
              ? "   "
              : "";
        if (val !== "") {
          await act(async () => {
            setNativeValue(subjectTokenInput, val);
          });
        }
      }

      const text = container.textContent ?? "";
      const buttons = Array.from(container.querySelectorAll("button"));
      const connectBtn = buttons.find((b) =>
        /^(Connect|Reconnect) TestService$/.test((b.textContent ?? "").trim()),
      );

      if (connectBtn && !connectBtn.disabled) {
        await act(async () => {
          connectBtn.click();
          await Promise.resolve();
        });
      }

      const firstSub = submitted[0];
      const manualClient =
        firstSub?.client && "clientId" in firstSub.client ? firstSub.client : undefined;

      observe("oboUi", {
        showsSubjectTokenInput: subjectTokenInput !== null,
        subjectTokenIsPassword: subjectTokenInput !== null && subjectTokenInput.type === "password",
        subjectTokenPlaceholderUnchanged:
          subjectTokenInput !== null && subjectTokenInput.placeholder === "Unchanged",
        showsSubjectAccountSelect: subjectSelectTrigger !== null,
        showsTokenEndpointDisclosure: text.includes("https://token-dest.ui-oracle.example"),
        showsEmptyAccountHelper: text.includes("Connect another OAuth account first"),
        eligibleOptionValues,
        submittedCount: submitted.length,
        submittedManualClientId: manualClient?.clientId,
        submittedManualClientSecret:
          manualClient?.clientSecret !== undefined
            ? Redacted.value(manualClient.clientSecret)
            : undefined,
        submittedSubjectToken:
          firstSub?.subjectToken !== undefined ? Redacted.value(firstSub.subjectToken) : undefined,
        submittedSubjectAccount: firstSub?.subjectAccount,
        subjectTokenClearedAfterSuccess:
          subjectTokenInput !== null && submitted.length > 0
            ? subjectTokenInput.value === ""
            : false,
      });
    } finally {
      await act(async () => {
        root.unmount();
      });
      container.remove();
    }
  },
  check: (_plan, observations, expected) => {
    const obs = observations.find((o) => o.checkpoint === "oboUi")?.value;
    return (
      differs(
        "oboUi",
        "ui-oauth-fields-obo-subject-inputs",
        obs,
        expected,
        "OAuthFields OBO subject selection, disclosure, or submission payload violated",
      ) ?? pass
    );
  },
  calibrations: [
    {
      name: "catches-dropped-subject-account-on-submit",
      law: "ui-oauth-fields-obo-subject-inputs",
      history: { constructed: "account-connect-picks-other-and-submits" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "oboUi"
            ? {
                ...o,
                value: {
                  ...(o.value as Record<string, unknown>),
                  submittedSubjectAccount: undefined,
                },
              }
            : o,
        ),
    },
    {
      name: "catches-missing-token-endpoint-disclosure",
      law: "ui-oauth-fields-obo-subject-inputs",
      history: { constructed: "account-connect-picks-other-and-submits" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "oboUi"
            ? {
                ...o,
                value: {
                  ...(o.value as Record<string, unknown>),
                  showsTokenEndpointDisclosure: false,
                },
              }
            : o,
        ),
    },
  ],
});

// ============================================================================
// Oracle 3 (A6): OAuthSetup warm-mount refresh scoping & silent failure safety
// ============================================================================
type SetupMountPlan = {
  readonly grant: Grant;
  readonly sourceType: SourceType;
  readonly mountState: "cold_initial" | "warm_cached" | "warm_waiting" | "warm_refetch_failed";
};

const SETUP_MOUNT_ARBITRARY: fc.Arbitrary<SetupMountPlan> = fc.record({
  grant: fc.constantFrom<Grant>(
    "authorization_code",
    "client_credentials",
    "token_exchange",
    "jwt_bearer",
  ),
  sourceType: fc.constantFrom<SourceType>("account", "self", "host"),
  mountState: fc.constantFrom<SetupMountPlan["mountState"]>(
    "cold_initial",
    "warm_cached",
    "warm_waiting",
    "warm_refetch_failed",
  ),
});

function modelSetupMount(plan: SetupMountPlan) {
  const isOboAccount =
    (plan.grant === "token_exchange" || plan.grant === "jwt_bearer") &&
    plan.sourceType === "account";
  const shouldRefresh =
    isOboAccount &&
    (plan.mountState === "warm_cached" || plan.mountState === "warm_refetch_failed");
  const blocksWithErrorAction = plan.mountState === "warm_refetch_failed" ? !isOboAccount : false;
  return {
    refreshCallsAfterMountAndRerender: shouldRefresh ? 1 : 0,
    hasBlockingErrorAction: blocksWithErrorAction,
  };
}

oracleProperty<SetupMountPlan, ReturnType<typeof modelSetupMount>>({
  id: "ui-oauth-setup-warm-mount-refresh",
  owns: ["packages/ui/src/implementation/dashboard/oauth-fields.tsx#OAuthSetup"],
  law: {
    statement:
      "OAuthSetup triggers a warm-mount refresh exactly once (never on rerender, cold initial, or waiting mounts) ONLY when cached setup is OBO with subjectTokenSource.type === 'account', and never disables a usable cached setup if that background warm refresh fails.",
    authority: "packages/ui/src/implementation/dashboard/oauth-fields.tsx#OAuthSetup.",
    limits:
      "Exercises OAuthSetup directly with controlled useQuery AsyncResult states in happy-dom.",
  },
  histories: {
    arbitrary: SETUP_MOUNT_ARBITRARY,
    runs: 20,
    fixedSeeds: [42],
    states: [
      "obo-account-warm-refreshes-once",
      "obo-account-warm-refetch-failure-ignored",
      "auth-code-warm-no-refresh",
      "obo-self-warm-no-refresh",
      "obo-account-cold-no-refresh",
    ],
    constructed: [
      {
        name: "obo-account-warm-refreshes-once",
        enters: ["obo-account-warm-refreshes-once"],
        build: () => ({
          grant: "token_exchange",
          sourceType: "account",
          mountState: "warm_cached",
        }),
      },
      {
        name: "obo-account-warm-refetch-failure-keeps-usable",
        enters: ["obo-account-warm-refetch-failure-ignored"],
        build: () => ({
          grant: "jwt_bearer",
          sourceType: "account",
          mountState: "warm_refetch_failed",
        }),
      },
      {
        name: "auth-code-warm-never-refreshes",
        enters: ["auth-code-warm-no-refresh"],
        build: () => ({
          grant: "authorization_code",
          sourceType: "self",
          mountState: "warm_cached",
        }),
      },
      {
        name: "obo-self-warm-never-refreshes",
        enters: ["obo-self-warm-no-refresh"],
        build: () => ({
          grant: "token_exchange",
          sourceType: "self",
          mountState: "warm_cached",
        }),
      },
      {
        name: "obo-account-cold-never-refreshes",
        enters: ["obo-account-cold-no-refresh"],
        build: () => ({
          grant: "token_exchange",
          sourceType: "account",
          mountState: "cold_initial",
        }),
      },
    ],
  },
  model: modelSetupMount,
  reached: (plan) => {
    const isOboAccount =
      (plan.grant === "token_exchange" || plan.grant === "jwt_bearer") &&
      plan.sourceType === "account";
    if (isOboAccount && plan.mountState === "warm_cached")
      return ["obo-account-warm-refreshes-once"];
    if (isOboAccount && plan.mountState === "warm_refetch_failed")
      return ["obo-account-warm-refetch-failure-ignored"];
    if (plan.grant === "authorization_code" && plan.mountState === "warm_cached")
      return ["auth-code-warm-no-refresh"];
    if (
      (plan.grant === "token_exchange" || plan.grant === "jwt_bearer") &&
      plan.sourceType === "self" &&
      plan.mountState === "warm_cached"
    )
      return ["obo-self-warm-no-refresh"];
    if (isOboAccount && plan.mountState === "cold_initial") return ["obo-account-cold-no-refresh"];
    return [];
  },
  driver: async (plan, observe) => {
    const container = document.createElement("div");
    document.body.appendChild(container);
    const root = createRoot(container);

    const cachedSetup: OAuthConnectOptions =
      plan.grant === "authorization_code"
        ? {
            issuer: "https://as.ui-oracle.example" as OAuthConnectOptions["issuer"],
            grant: "authorization_code",
            mode: "client-required",
            scopes: ["read"],
            clients: [],
          }
        : plan.grant === "client_credentials"
          ? {
              issuer: "https://as.ui-oracle.example" as OAuthConnectOptions["issuer"],
              grant: "client_credentials",
              tokenEndpointAuthMethod: "client_secret_post",
              scopes: ["read"],
              clients: [],
            }
          : {
              issuer: "https://as.ui-oracle.example" as OAuthConnectOptions["issuer"],
              grant: plan.grant,
              tokenEndpoint:
                "https://token-dest.ui-oracle.example/oauth/token" as OAuthConnectOptions["issuer"],
              tokenEndpointAuthMethod: "client_secret_post",
              subjectTokenSource: { type: plan.sourceType },
              scopes: ["read"],
              clients: [],
            };

    mockUseQueryState.refreshCalls = 0;
    if (plan.mountState === "cold_initial") {
      mockUseQueryState.result = AsyncResult.initial(true);
      mockUseQueryState.data = Option.none();
    } else if (plan.mountState === "warm_waiting") {
      mockUseQueryState.result = AsyncResult.success(cachedSetup, { waiting: true });
      mockUseQueryState.data = Option.some(cachedSetup);
    } else {
      mockUseQueryState.result = AsyncResult.success(cachedSetup);
      mockUseQueryState.data = Option.some(cachedSetup);
    }

    let lastHasErrorAction = false;
    const renderTree = (tick: number) => (
      <OAuthSetup query={{} as never}>
        {({ action }) => {
          lastHasErrorAction = action !== undefined;
          return <div data-tick={tick}>{action}</div>;
        }}
      </OAuthSetup>
    );

    try {
      await act(async () => {
        root.render(renderTree(1));
      });
      // If simulating a failed warm background refresh, transition AsyncResult to Failure keeping cached data
      if (plan.mountState === "warm_refetch_failed") {
        mockUseQueryState.result = AsyncResult.failure(
          Cause.fail(new OAuthSetupFailed({ reason: "service_unavailable" })),
          {
            previousSuccess: Option.some(AsyncResult.success(cachedSetup)),
          },
        );
        mockUseQueryState.data = Option.some(cachedSetup);
      }
      // Rerender to confirm refresh is NOT re-fired and check action state
      await act(async () => {
        root.render(renderTree(2));
      });

      observe("setupMount", {
        refreshCallsAfterMountAndRerender: mockUseQueryState.refreshCalls,
        hasBlockingErrorAction: plan.mountState === "cold_initial" ? false : lastHasErrorAction,
      });
    } finally {
      await act(async () => {
        root.unmount();
      });
      container.remove();
    }
  },
  check: (_plan, observations, expected) => {
    const obs = observations.find((o) => o.checkpoint === "setupMount")?.value;
    return (
      differs(
        "setupMount",
        "ui-oauth-setup-warm-mount-refresh",
        obs,
        expected,
        "OAuthSetup warm-mount refresh scoping or silent-failure handling violated",
      ) ?? pass
    );
  },
  calibrations: [
    {
      name: "catches-auth-code-refreshed-on-warm-mount",
      law: "ui-oauth-setup-warm-mount-refresh",
      history: { constructed: "auth-code-warm-never-refreshes" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "setupMount"
            ? {
                ...o,
                value: {
                  ...(o.value as Record<string, unknown>),
                  refreshCallsAfterMountAndRerender: 1,
                },
              }
            : o,
        ),
    },
    {
      name: "catches-warm-refetch-failure-blocking-cached-setup",
      law: "ui-oauth-setup-warm-mount-refresh",
      history: { constructed: "obo-account-warm-refetch-failure-keeps-usable" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "setupMount"
            ? {
                ...o,
                value: {
                  ...(o.value as Record<string, unknown>),
                  hasBlockingErrorAction: true,
                },
              }
            : o,
        ),
    },
  ],
});
