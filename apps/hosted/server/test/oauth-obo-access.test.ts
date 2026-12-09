import { expect } from "@effect/vitest";
import { fullAuthority } from "@executor-js/authorization";
import { property, tests } from "@executor-js/lab";
import {
  AccountConnectionId,
  AccountId,
  AppId,
  HttpUrl,
  ProviderId,
  SubjectAccountConsent,
  type Account,
  type AccountConnection,
  type Executor,
} from "@executor-js/sdk/core";
import { Cause, Effect, Exit, Option, Schema } from "effect";
import type { SqlClient } from "effect/sql";
import { HttpServerRequest } from "effect/http";
import { CurrentUserId } from "../src/contracts/auth.ts";
import { CurrentPolicy } from "../src/contracts/authorization.ts";
import { HostedExecutor } from "../src/contracts/executor.ts";
import { GroupDatabase } from "../src/contracts/groups.ts";
import {
  CurrentOrganization,
  OrganizationId,
  OrganizationMemberId,
  organizationOwner,
} from "../src/contracts/organization.ts";
import { ScheduleWakeup } from "../src/contracts/schedules.ts";
import { isAccountSourcedOboMethod, startOAuth } from "../src/implementation/accounts.ts";
import declarations from "./oauth-obo-access.verifies.ts";

const orgId = Schema.decodeUnknownSync(OrganizationId)("org-obo-test");
const owner = organizationOwner(orgId);
const appId = Schema.decodeUnknownSync(AppId)("app_obo_1");
const connectionId = Schema.decodeUnknownSync(AccountConnectionId)("con_obo_1");
const providerId = Schema.decodeUnknownSync(ProviderId)("prv_obo_1");
const redirectUri = Schema.decodeUnknownSync(HttpUrl)(
  "https://executor.example/api/oauth/callback",
);

const makeFakeSql = (
  memberId: typeof OrganizationMemberId.Type,
  callerUser: string,
  ownedByCaller: ReadonlySet<AccountId>,
  scope: "user" | "app" = "user",
) => {
  const inHelper = (_column: string, values: ReadonlyArray<unknown>) => ({
    __inValues: values,
  });
  const sql = ((strings: TemplateStringsArray, ...params: ReadonlyArray<unknown>) => {
    const query = strings.join(" ");
    if (query.includes("from hosted_connection_access"))
      return Effect.succeed([
        {
          connection: connectionId,
          creator: callerUser,
          target: { app: appId, requirement: "downstream", scope },
        },
      ]);
    if (query.includes("left join hosted_app_access"))
      return Effect.succeed([
        {
          id: memberId,
          role: "member",
          app: appId,
          creator: callerUser,
          audience: "everyone",
          revision: "rev-1",
          groups: [],
          granted: true,
        },
      ]);
    if (query.includes("from hosted_app_access"))
      return Effect.succeed([
        {
          app: appId,
          creator: callerUser,
          audience: "everyone",
          revision: "rev-1",
          groups: [],
          granted: true,
        },
      ]);
    if (query.includes("from hosted_account_access")) {
      const requested = params.flatMap((param) =>
        typeof param === "object" && param !== null && "__inValues" in param
          ? ((param as { readonly __inValues: ReadonlyArray<AccountId> }).__inValues ?? [])
          : [],
      );
      return Effect.succeed(
        requested.filter((id) => ownedByCaller.has(id)).map((account) => ({ account })),
      );
    }
    return Effect.succeed([]);
  }) as unknown as SqlClient.SqlClient;
  (sql as unknown as { in: typeof inHelper }).in = inHelper;
  return sql;
};

tests(declarations, {
  "cross-user-subject-account-refused": property(
    {
      callerIndex: Schema.Int.check(Schema.isBetween({ minimum: 1, maximum: 5 })),
    },
    ({ callerIndex }) =>
      Effect.gen(function* () {
        const callerUser = `user-caller-${callerIndex}`;
        const memberId = Schema.decodeUnknownSync(OrganizationMemberId)(
          `mem-caller-${callerIndex}`,
        );
        const callerAccount = Schema.decodeUnknownSync(AccountId)(`acc_caller_${callerIndex}`);
        const otherMemberAccount = Schema.decodeUnknownSync(AccountId)(`acc_other_${callerIndex}`);
        const sampleAccount: Account = {
          id: callerAccount,
          owner,
          provider: providerId,
          method: "oauth",
          label: "Downstream",
          description: null,
          createdAt: new Date("2026-01-01T00:00:00.000Z"),
        };
        const oboProviderDefinition = {
          name: "Downstream",
          auth: {
            oauth: {
              type: "oauth2" as const,
              grant: "token_exchange" as const,
              tokenUrl: HttpUrl.make("https://idp.example/oauth/token"),
              scopes: ["api:read"],
              tokenEndpointAuthMethod: "client_secret_post" as const,
              subjectTokenSource: { type: "account" as const },
              response: { access_token: { type: "string" } },
            },
          },
        };
        const sampleConnection: AccountConnection = {
          id: connectionId,
          owner,
          target: { app: appId, requirement: "downstream", name: "Bridge" },
          provider: {
            id: providerId,
            definition: oboProviderDefinition,
          },
          reconnectAccount: null,
          state: { status: "pending" },
          createdAt: new Date("2026-01-01T00:00:00.000Z"),
          expiresAt: new Date("2026-01-01T01:00:00.000Z"),
        };
        const startedSubjects: Array<{
          readonly subjectAccount: AccountId | undefined;
          readonly browserConsent: boolean;
        }> = [];
        let wakeups = 0;
        const fakeExecutor = {
          apps: {
            get: () => Effect.succeed({}),
          },
          accountConnections: {
            get: () => Effect.succeed(sampleConnection),
            startOAuth: (input: { readonly subjectAccount?: AccountId | undefined }) =>
              Effect.gen(function* () {
                const browserConsent = yield* SubjectAccountConsent;
                startedSubjects.push({ subjectAccount: input.subjectAccount, browserConsent });
                return {
                  status: "completed" as const,
                  account: sampleAccount,
                };
              }),
          },
        } as unknown as Executor;

        const provide = <A, E, R>(
          effect: Effect.Effect<A, E, R>,
          options: {
            readonly scope?: "user" | "app";
            readonly authorization?: string;
          } = {},
        ) =>
          effect.pipe(
            Effect.provideService(HostedExecutor, Effect.succeed(fakeExecutor)),
            Effect.provideService(
              GroupDatabase,
              Effect.succeed(
                makeFakeSql(
                  memberId,
                  callerUser,
                  new Set([callerAccount]),
                  options.scope ?? "user",
                ),
              ),
            ),
            Effect.provideService(CurrentOrganization, {
              organization: orgId,
              owner,
              role: "member",
              memberId,
            }),
            Effect.provideService(CurrentUserId, callerUser),
            Effect.provideService(CurrentPolicy, fullAuthority),
            Effect.provideService(HttpServerRequest.HttpServerRequest, {
              headers:
                options.authorization === undefined ? {} : { authorization: options.authorization },
            } as unknown as HttpServerRequest.HttpServerRequest),
            Effect.provideService(
              ScheduleWakeup,
              Effect.sync(() => {
                wakeups += 1;
              }),
            ),
          );

        expect(isAccountSourcedOboMethod(sampleConnection.provider, "oauth")).toBe(true);
        const appScopeRefused = yield* Effect.exit(
          provide(
            startOAuth(owner, {
              connection: connectionId,
              method: "oauth",
              redirectUri,
              subjectAccount: callerAccount,
            }),
            { scope: "app" },
          ),
        );
        expect(Exit.isFailure(appScopeRefused)).toBe(true);
        if (Exit.isFailure(appScopeRefused)) {
          const failure = Option.getOrUndefined(Cause.findErrorOption(appScopeRefused.cause));
          expect(failure, Cause.pretty(appScopeRefused.cause)).toMatchObject({
            _tag: "RequirementMismatch",
            scope: "app",
            reason: "subject_account",
          });
        }
        expect(startedSubjects).toEqual([]);
        expect(wakeups).toBe(0);

        const refused = yield* Effect.exit(
          provide(
            startOAuth(owner, {
              connection: connectionId,
              method: "oauth",
              redirectUri,
              subjectAccount: otherMemberAccount,
            }),
          ),
        );
        expect(Exit.isFailure(refused)).toBe(true);
        if (Exit.isFailure(refused)) {
          const failure = Option.getOrUndefined(Cause.findErrorOption(refused.cause));
          expect(failure, Cause.pretty(refused.cause)).toMatchObject({
            _tag: "OrganizationForbidden",
          });
        }
        expect(startedSubjects).toEqual([]);
        expect(wakeups).toBe(0);

        const allowedBrowser = yield* provide(
          startOAuth(owner, {
            connection: connectionId,
            method: "oauth",
            redirectUri,
            subjectAccount: callerAccount,
          }),
        );
        expect(allowedBrowser.status).toBe("completed");
        expect(startedSubjects).toEqual([{ subjectAccount: callerAccount, browserConsent: true }]);
        expect(wakeups).toBe(1);

        const bearerCall = yield* provide(
          startOAuth(owner, {
            connection: connectionId,
            method: "oauth",
            redirectUri,
            subjectAccount: callerAccount,
          }),
          { authorization: "Bearer pat_token" },
        );
        expect(bearerCall.status).toBe("completed");
        expect(startedSubjects).toEqual([
          { subjectAccount: callerAccount, browserConsent: true },
          { subjectAccount: callerAccount, browserConsent: false },
        ]);
        expect(wakeups).toBe(2);
      }),
    { runs: 5 },
  ),
});
