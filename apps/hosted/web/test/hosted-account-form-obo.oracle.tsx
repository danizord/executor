// @vitest-environment happy-dom
/**
 * This oracle owns Hosted Web's OAuth 2.0 On-Behalf-Of form composition:
 * - `HostedAccountForm` (`apps/hosted/web/src/implementation/pages/connect-account.tsx`)
 *   forwards `subjectAccount` and redacted `subjectToken` into `start`, keeps
 *   client registration/update mutations (`savedClient`, `editClient`,
 *   `registerClient`) completely inert on OBO grants even for admins, and
 *   completes via `onSaved` (never `onAuthorized`) when `start` returns
 *   `status: "completed"`.
 * - `AppConnectionDialogContent` (`apps/hosted/web/src/implementation/pages/app-accounts.tsx`)
 *   filters out `{ type: "account" }` OBO methods on `scope: "app"` when any
 *   other auth method is available, while preserving `{ type: "host" }` /
 *   `{ type: "self" }` methods and preserving all methods on `scope: "user"`.
 *
 * Limits: renders real `HostedAccountForm` and `AppConnectionDialogContent` in
 * `happy-dom` with mocked router/atom contexts and a native `<select>` shim for
 * Radix Select.
 */
import type { ReactNode } from "react";
import { act } from "react";
import { createRoot } from "react-dom/client";
import { vi } from "vitest";
import { differs, oracleProperty, pass } from "@tanstack/oracles";
import {
  AccountId,
  AppId,
  HttpUrl,
  OAuthClientId,
  OwnerId,
  ProviderDefinition,
  ProviderId,
  type Account,
  type AccountRequirement,
  type AccountScope,
  type App,
  type OAuthConnectOptions,
  type Provider,
} from "@executor-js/sdk";
import { AsyncResult } from "effect/reactivity";
import { Exit, Option, Redacted, Schema } from "effect";
import fc from "fast-check";

(globalThis as Record<string, unknown>).IS_REACT_ACT_ENVIRONMENT = true;

// Shared controlled mock state
const mockState = {
  role: "admin" as "admin" | "member",
  setup: undefined as OAuthConnectOptions | undefined,
  registerCalls: 0,
  accountToNameCalls: 0,
};

vi.mock("@executor-js/ui/components/select", () => {
  const Select = ({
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
    <select
      data-slot="select-trigger"
      value={value ?? ""}
      disabled={disabled}
      onChange={(e) => onValueChange?.(e.target.value)}
    >
      <option value="" disabled hidden />
      {children}
    </select>
  );
  const SelectTrigger = () => null;
  const SelectValue = () => null;
  const SelectContent = ({ children }: { readonly children?: ReactNode }) => <>{children}</>;
  const SelectItem = ({
    value,
    children,
  }: {
    readonly value: string;
    readonly children?: ReactNode;
  }) => <option value={value}>{children}</option>;
  return { Select, SelectTrigger, SelectValue, SelectContent, SelectItem };
});

vi.mock("@executor-js/ui/components/dialog", () => ({
  Dialog: ({ children }: { readonly children?: ReactNode }) => <div>{children}</div>,
  DialogContent: ({ children }: { readonly children?: ReactNode }) => <div>{children}</div>,
  DialogHeader: ({ children }: { readonly children?: ReactNode }) => <div>{children}</div>,
  DialogTitle: ({ children }: { readonly children?: ReactNode }) => <h2>{children}</h2>,
  DialogDescription: ({ children }: { readonly children?: ReactNode }) => <p>{children}</p>,
  DialogFooter: ({ children }: { readonly children?: ReactNode }) => <div>{children}</div>,
}));

vi.mock("@executor-js/ui/dashboard/context", () => ({
  useOptionalDashboard: () => undefined,
  useQuery: () => ({
    result: mockState.setup ? AsyncResult.success(mockState.setup) : AsyncResult.initial(true),
    data: mockState.setup ? Option.some(mockState.setup) : Option.none(),
    refresh: () => {},
  }),
}));

vi.mock("@effect/atom-react", () => ({
  RegistryContext: { Provider: ({ children }: { readonly children?: ReactNode }) => children },
  useAtomValue: () => ({ byName: new Map(), byDomain: new Map() }),
  useAtomSet: (atom: unknown) => {
    return async (..._args: unknown[]) => {
      if (atom === "registerOAuthClientAtom") {
        mockState.registerCalls++;
      } else if (atom === "accountToNameAtom") {
        mockState.accountToNameCalls++;
      }
      return Exit.succeed({ client: { id: "client_reg_unused" } });
    };
  },
  useAtomMount: () => {},
}));

vi.mock("../src/implementation/components/organization.tsx", () => ({
  useOrganizationRoute: () => ({ organization: "org_web_ora", slug: "web-ora" }),
  useOrganizationDetails: () => ({ role: mockState.role }),
}));

vi.mock("../src/implementation/components/dashboard-bindings.tsx", () => ({
  HostedFailure: () => <div data-testid="hosted-failure" />,
}));

vi.mock("../src/contracts/accounts.ts", () => ({
  accountToNameAtom: "accountToNameAtom",
  checkCredentialsAtom: "checkCredentialsAtom",
  accountUsageAtom: () => "accountUsageAtom",
  checkAppAccountAtom: () => "checkAppAccountAtom",
  disconnectAccountAtom: () => "disconnectAccountAtom",
}));

vi.mock("../src/contracts/apps.ts", () => ({
  oauthSetupAtom: () => "oauthSetupAtom",
  startOAuthAtom: () => "startOAuthAtom",
  submitConnectionAtom: () => "submitConnectionAtom",
  appConnectionAtoms: () => ({
    connect: () => "connectAtom",
    startOAuth: () => "startOAuthAtom",
  }),
  PendingOAuth: {},
}));

vi.mock("../src/contracts/oauth-clients.ts", () => ({
  oauthClientsAtom: () => "oauthClientsAtom",
  registerOAuthClientAtom: () => "registerOAuthClientAtom",
  updateOAuthClientAtom: () => "updateOAuthClientAtom",
}));

vi.mock("../src/contracts/resource-access.ts", () => ({
  appAccessAtom: () => "appAccessAtom",
}));

vi.mock("../src/contracts/app-accounts.ts", () => ({
  linkAccountAtom: () => "linkAccountAtom",
  requirementChoicesAtom: () => "requirementChoicesAtom",
  unlinkAccountAtom: () => "unlinkAccountAtom",
}));

vi.mock("@tanstack/react-router", () => ({
  Link: ({ children }: { readonly children?: ReactNode }) => <a>{children}</a>,
}));

const { HostedAccountForm } = await import("../src/implementation/pages/connect-account.tsx");
const { AppConnectionDialogContent } = await import("../src/implementation/pages/app-accounts.tsx");

const OWNER = Schema.decodeSync(OwnerId)("organization:org_web_ora");
const APP_ID = Schema.decodeSync(AppId)("app_web_ora");
const PROV_ID = Schema.decodeSync(ProviderId)("prv_web_ora");
const UP_ACC_ID = Schema.decodeSync(AccountId)("acc_web_up_1");
const CREATED_ACC_ID = Schema.decodeSync(AccountId)("acc_web_created_1");
const EDIT_CLIENT_ID = Schema.decodeSync(OAuthClientId)("client_web_edit_1");

function setNativeValue(el: HTMLInputElement | HTMLSelectElement, value: string) {
  const proto =
    el instanceof HTMLSelectElement ? HTMLSelectElement.prototype : HTMLInputElement.prototype;
  const descriptor = Object.getOwnPropertyDescriptor(proto, "value");
  descriptor?.set?.call(el, value);
  el.dispatchEvent(
    new Event(el instanceof HTMLSelectElement ? "change" : "input", { bubbles: true }),
  );
}

function makeOboProvider(
  grant: "token_exchange" | "jwt_bearer",
  sourceType: "account" | "self" | "host",
): Provider {
  return {
    id: PROV_ID,
    definition: Schema.decodeUnknownSync(ProviderDefinition)({
      name: "HostedWebOBO",
      hosts: ["api.hosted-web.example"],
      auth: {
        obo: {
          type: "oauth2",
          grant,
          tokenUrl: "https://as.hosted-web.example/token",
          scopes: ["read"],
          tokenEndpointAuthMethod: "client_secret_post",
          subjectTokenSource: { type: sourceType },
          response: {
            type: "object",
            properties: { access_token: { type: "string" } },
            required: ["access_token"],
            additionalProperties: false,
          },
        },
      },
    }),
    createdAt: new Date(1_700_000_000_000),
  };
}

// ============================================================================
// Oracle 1: HostedAccountForm forwarding & savedClient/editClient inertia
// ============================================================================
type FormPlan = {
  readonly grant: "token_exchange" | "jwt_bearer";
  readonly sourceType: "account" | "self" | "host";
  readonly isAdmin: boolean;
  readonly hasEditClient: boolean;
};

const FORM_ARBITRARY: fc.Arbitrary<FormPlan> = fc.record({
  grant: fc.constantFrom<"token_exchange" | "jwt_bearer">("token_exchange", "jwt_bearer"),
  sourceType: fc.constantFrom<"account" | "self" | "host">("account", "self", "host"),
  isAdmin: fc.boolean(),
  hasEditClient: fc.boolean(),
});

function modelForm(plan: FormPlan) {
  return {
    startCalls: 1,
    forwardedSubjectAccount: plan.sourceType === "account" ? UP_ACC_ID : undefined,
    forwardedSubjectToken: plan.sourceType === "self" ? "web_self_tok_99" : undefined,
    registerClientCalls: 0,
    onSavedCalls: 1,
    onAuthorizedCalls: 0,
  };
}

oracleProperty<FormPlan, ReturnType<typeof modelForm>>({
  id: "hosted-account-form-obo-forwarding-and-client-inertia",
  owns: ["apps/hosted/web/src/implementation/pages/connect-account.tsx#HostedAccountForm"],
  law: {
    statement:
      "For every OBO grant and subjectTokenSource, HostedAccountForm forwards subjectAccount or redacted subjectToken into start, never registers or updates a shared OAuth client even when admin and editClient are set, and routes completed starts to onSaved rather than onAuthorized.",
    authority: "apps/hosted/web/src/implementation/pages/connect-account.tsx#HostedAccountForm.",
    limits: "Exercises HostedAccountForm in happy-dom with mocked atom hooks.",
  },
  histories: {
    arbitrary: FORM_ARBITRARY,
    runs: 20,
    fixedSeeds: [42],
    states: [
      "obo-account-admin-edit-client",
      "obo-self-forwards-redacted-token",
      "obo-host-completes-direct",
    ],
    constructed: [
      {
        name: "account-admin-with-edit-client-inert",
        enters: ["obo-account-admin-edit-client"],
        build: () => ({
          grant: "token_exchange",
          sourceType: "account",
          isAdmin: true,
          hasEditClient: true,
        }),
      },
      {
        name: "self-forwards-redacted-token",
        enters: ["obo-self-forwards-redacted-token"],
        build: () => ({
          grant: "jwt_bearer",
          sourceType: "self",
          isAdmin: true,
          hasEditClient: false,
        }),
      },
      {
        name: "host-completes-directly",
        enters: ["obo-host-completes-direct"],
        build: () => ({
          grant: "token_exchange",
          sourceType: "host",
          isAdmin: false,
          hasEditClient: false,
        }),
      },
    ],
  },
  model: modelForm,
  reached: (plan) => {
    if (plan.sourceType === "account" && plan.isAdmin && plan.hasEditClient)
      return ["obo-account-admin-edit-client"];
    if (plan.sourceType === "self") return ["obo-self-forwards-redacted-token"];
    if (plan.sourceType === "host") return ["obo-host-completes-direct"];
    return [];
  },
  driver: async (plan, observe) => {
    const container = document.createElement("div");
    document.body.appendChild(container);
    const root = createRoot(container);

    mockState.role = plan.isAdmin ? "admin" : "member";
    mockState.registerCalls = 0;
    mockState.accountToNameCalls = 0;
    mockState.setup = {
      issuer: HttpUrl.make("https://as.hosted-web.example"),
      grant: plan.grant,
      tokenEndpoint: HttpUrl.make("https://as.hosted-web.example/token"),
      tokenEndpointAuthMethod: "client_secret_post",
      subjectTokenSource: { type: plan.sourceType },
      scopes: ["read"],
      clients: [],
      ...(plan.sourceType === "account"
        ? {
            subjectAccounts: [
              {
                id: UP_ACC_ID,
                label: "Corporate SSO",
                provider: PROV_ID,
                providerName: "Okta",
              },
            ],
          }
        : {}),
    };

    const provider = makeOboProvider(plan.grant, plan.sourceType);
    const createdAccount: Account = {
      id: CREATED_ACC_ID,
      owner: OWNER,
      provider: PROV_ID,
      method: "obo",
      label: "HostedWebOBO",
      description: null,
      createdAt: new Date(1_700_000_000_000),
    };

    const startCalls: Array<{
      readonly subjectAccount?: AccountId;
      readonly subjectToken?: Redacted.Redacted<string>;
    }> = [];
    let onSavedCalls = 0;
    let onAuthorizedCalls = 0;

    try {
      await act(async () => {
        root.render(
          <HostedAccountForm
            provider={provider}
            redirectUri="https://app.hosted-web.example/api/oauth/callback"
            initialMethod="obo"
            {...(plan.hasEditClient ? { editClient: EDIT_CLIENT_ID } : {})}
            submit={async () => Exit.succeed(createdAccount)}
            start={async (input) => {
              startCalls.push(input);
              return Exit.succeed({ status: "completed" as const, account: createdAccount });
            }}
            onSaved={() => {
              onSavedCalls++;
            }}
            onAuthorized={() => {
              onAuthorizedCalls++;
            }}
          />,
        );
      });

      const findInput = (prefix: string): HTMLInputElement | null => {
        for (const lbl of container.querySelectorAll("label")) {
          if ((lbl.textContent ?? "").trim().startsWith(prefix)) return lbl.querySelector("input");
        }
        return null;
      };
      const clientIdInput = findInput("Client ID");
      const clientSecretInput = findInput("Client secret");
      await act(async () => {
        if (clientIdInput) setNativeValue(clientIdInput, "web_cid_1");
        if (clientSecretInput) setNativeValue(clientSecretInput, "web_csec_1");
      });

      if (plan.sourceType === "account") {
        const select = container.querySelector("select") as HTMLSelectElement | null;
        await act(async () => {
          if (select) setNativeValue(select, UP_ACC_ID);
        });
      } else if (plan.sourceType === "self") {
        const tokenInput = findInput("Subject token");
        await act(async () => {
          if (tokenInput) setNativeValue(tokenInput, "web_self_tok_99");
        });
      }

      const btn = Array.from(container.querySelectorAll("button")).find(
        (b) => (b.textContent ?? "").trim() === "Connect HostedWebOBO",
      );
      await act(async () => {
        btn?.click();
        await Promise.resolve();
      });

      const first = startCalls[0];
      observe("hostedForm", {
        startCalls: startCalls.length,
        forwardedSubjectAccount: first?.subjectAccount,
        forwardedSubjectToken:
          first?.subjectToken !== undefined ? Redacted.value(first.subjectToken) : undefined,
        registerClientCalls: mockState.registerCalls,
        onSavedCalls,
        onAuthorizedCalls,
      });
    } finally {
      await act(async () => {
        root.unmount();
      });
      container.remove();
    }
  },
  check: (_plan, observations, expected) => {
    const obs = observations.find((o) => o.checkpoint === "hostedForm")?.value;
    return (
      differs(
        "hostedForm",
        "hosted-account-form-obo-forwarding-and-client-inertia",
        obs,
        expected,
        "HostedAccountForm OBO forwarding or client registration inertia violated",
      ) ?? pass
    );
  },
  calibrations: [
    {
      name: "catches-obo-triggering-client-registration",
      law: "hosted-account-form-obo-forwarding-and-client-inertia",
      history: { constructed: "account-admin-with-edit-client-inert" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "hostedForm"
            ? {
                ...o,
                value: {
                  ...(o.value as Record<string, unknown>),
                  registerClientCalls: 1,
                },
              }
            : o,
        ),
    },
  ],
});

// ============================================================================
// Oracle 2: AppConnectionDialogContent filters account-sourced OBO on app scope
// ============================================================================
type DialogScopePlan = {
  readonly scope: AccountScope;
  readonly oboSource: "account" | "host" | "self";
  readonly hasFallbackMethod: boolean;
};

const DIALOG_SCOPE_ARBITRARY: fc.Arbitrary<DialogScopePlan> = fc.record({
  scope: fc.constantFrom<AccountScope>("app", "user"),
  oboSource: fc.constantFrom<"account" | "host" | "self">("account", "host", "self"),
  hasFallbackMethod: fc.boolean(),
});

function modelDialogScope(plan: DialogScopePlan) {
  const filtersOutOboAccount =
    plan.scope === "app" && plan.oboSource === "account" && plan.hasFallbackMethod;
  return {
    showsOboAccountForm: !filtersOutOboAccount && plan.oboSource === "account",
    showsSecretsFallbackForm: filtersOutOboAccount,
  };
}

oracleProperty<DialogScopePlan, ReturnType<typeof modelDialogScope>>({
  id: "hosted-app-connection-dialog-app-scope-obo-filter",
  owns: ["apps/hosted/web/src/implementation/pages/app-accounts.tsx#AppConnectionDialogContent"],
  law: {
    statement:
      "AppConnectionDialogContent filters out { type: 'account' } OBO auth methods when connecting an app-scoped requirement and another auth method exists, while preserving host/self OBO methods and preserving all methods on user-scoped requirements.",
    authority:
      "apps/hosted/web/src/implementation/pages/app-accounts.tsx#AppConnectionDialogContent.",
    limits: "Renders AppConnectionDialogContent in happy-dom.",
  },
  histories: {
    arbitrary: DIALOG_SCOPE_ARBITRARY,
    runs: 20,
    fixedSeeds: [42],
    states: [
      "app-scope-account-obo-filtered-to-fallback",
      "user-scope-account-obo-kept",
      "app-scope-host-obo-kept",
    ],
    constructed: [
      {
        name: "app-scope-filters-account-obo-to-fallback",
        enters: ["app-scope-account-obo-filtered-to-fallback"],
        build: () => ({ scope: "app", oboSource: "account", hasFallbackMethod: true }),
      },
      {
        name: "user-scope-keeps-account-obo",
        enters: ["user-scope-account-obo-kept"],
        build: () => ({ scope: "user", oboSource: "account", hasFallbackMethod: true }),
      },
      {
        name: "app-scope-keeps-host-obo",
        enters: ["app-scope-host-obo-kept"],
        build: () => ({ scope: "app", oboSource: "host", hasFallbackMethod: true }),
      },
    ],
  },
  model: modelDialogScope,
  reached: (plan) => {
    if (plan.scope === "app" && plan.oboSource === "account" && plan.hasFallbackMethod)
      return ["app-scope-account-obo-filtered-to-fallback"];
    if (plan.scope === "user" && plan.oboSource === "account")
      return ["user-scope-account-obo-kept"];
    if (plan.scope === "app" && plan.oboSource === "host") return ["app-scope-host-obo-kept"];
    return [];
  },
  driver: async (plan, observe) => {
    const container = document.createElement("div");
    document.body.appendChild(container);
    const root = createRoot(container);

    mockState.role = "admin";
    mockState.setup = {
      issuer: HttpUrl.make("https://as.hosted-web.example"),
      grant: "token_exchange",
      tokenEndpoint: HttpUrl.make("https://as.hosted-web.example/token"),
      tokenEndpointAuthMethod: "client_secret_post",
      subjectTokenSource: { type: plan.oboSource },
      scopes: ["read"],
      clients: [],
      ...(plan.oboSource === "account" ? { subjectAccounts: [] } : {}),
    };

    const definition = Schema.decodeUnknownSync(ProviderDefinition)({
      name: "ScopedSvc",
      hosts: ["api.hosted-web.example"],
      auth: {
        obo: {
          type: "oauth2",
          grant: "token_exchange",
          tokenUrl: "https://as.hosted-web.example/token",
          scopes: ["read"],
          tokenEndpointAuthMethod: "client_secret_post",
          subjectTokenSource: { type: plan.oboSource },
          response: {
            type: "object",
            properties: { access_token: { type: "string" } },
            required: ["access_token"],
            additionalProperties: false,
          },
        },
        ...(plan.hasFallbackMethod
          ? {
              apiKey: {
                type: "secrets",
                label: "API Key",
                fields: {
                  type: "object",
                  properties: { apiKey: { type: "string", title: "Fallback API Key" } },
                  required: ["apiKey"],
                },
              },
            }
          : {}),
      },
    });
    const requirement: AccountRequirement = {
      scope: plan.scope,
      provider: PROV_ID,
      definition,
    };
    const fakeApp = { id: APP_ID } as unknown as App;

    try {
      await act(async () => {
        root.render(
          <AppConnectionDialogContent
            app={fakeApp}
            scope={plan.scope}
            slot="downstream"
            requirement={requirement}
            method="obo"
            redirectUri="https://app.hosted-web.example/api/oauth/callback"
            onPendingChange={() => {}}
            onSaved={() => {}}
          />,
        );
      });

      const text = container.textContent ?? "";
      observe("dialogScope", {
        showsOboAccountForm: text.includes("Subject account"),
        showsSecretsFallbackForm: text.includes("Fallback API Key"),
      });
    } finally {
      await act(async () => {
        root.unmount();
      });
      container.remove();
    }
  },
  check: (_plan, observations, expected) => {
    const obs = observations.find((o) => o.checkpoint === "dialogScope")?.value;
    return (
      differs(
        "dialogScope",
        "hosted-app-connection-dialog-app-scope-obo-filter",
        obs,
        expected,
        "AppConnectionDialogContent app-scope OBO account method filtering violated",
      ) ?? pass
    );
  },
  calibrations: [
    {
      name: "catches-app-scope-exposing-account-obo-when-fallback-exists",
      law: "hosted-app-connection-dialog-app-scope-obo-filter",
      history: { constructed: "app-scope-filters-account-obo-to-fallback" },
      corrupt: (trace) =>
        trace.map((o) =>
          o.checkpoint === "dialogScope"
            ? {
                ...o,
                value: {
                  showsOboAccountForm: true,
                  showsSecretsFallbackForm: false,
                },
              }
            : o,
        ),
    },
  ],
});
