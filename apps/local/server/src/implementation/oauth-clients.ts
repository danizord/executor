import {
  OAuthAutomaticClient,
  OAuthClientReference,
  type AccountConnection,
  type AccountId,
  type Executor,
  type OAuthClientChoice,
  type OAuthClientSelection,
  type OAuthSubjectAccountOption,
} from "@executor-js/sdk/core";
import { Effect, Schema } from "effect";

export const connectOptions = (
  executor: Executor,
  input: Parameters<Executor["accountConnections"]["oauthSetup"]>[0],
  options?: {
    readonly excludeAccountIds?: ReadonlyArray<AccountId>;
    readonly includeSubjectAccounts?: boolean;
  },
) =>
  Effect.gen(function* () {
    const setup = yield* executor.accountConnections.oauthSetup(input);
    if (setup.grant === "authorization_code") {
      const clients = (yield* executor.oauthClients.list({
        owner: input.owner,
        issuer: setup.issuer,
      })).filter((client) => client.source === "manual");
      return { ...setup, clients };
    }
    if (
      (setup.grant === "token_exchange" || setup.grant === "jwt_bearer") &&
      setup.subjectTokenSource.type === "account"
    ) {
      if (options?.includeSubjectAccounts === false) return { ...setup, clients: [] };
      const excluded = new Set(options?.excludeAccountIds ?? []);
      const [accounts, providers] = yield* Effect.all(
        [
          executor.accounts.list({ owner: input.owner }),
          executor.accounts.providers({ owner: input.owner }),
        ],
        { concurrency: "unbounded" },
      );
      const providersById = new Map(providers.map((provider) => [provider.id, provider]));
      const subjectAccounts: Array<OAuthSubjectAccountOption> = accounts
        .filter((account) => {
          if (excluded.has(account.id)) return false;
          const provider = providersById.get(account.provider);
          if (provider === undefined || !Object.hasOwn(provider.definition.auth, account.method))
            return false;
          return provider.definition.auth[account.method]?.type === "oauth2";
        })
        .map((account) => ({
          id: account.id,
          label: account.label,
          provider: account.provider,
          providerName: providersById.get(account.provider)?.definition.name ?? account.provider,
        }));
      return { ...setup, clients: [], subjectAccounts };
    }
    return { ...setup, clients: [] };
  });

export const connectionClient = (
  connection: AccountConnection,
  input: { readonly method: string; readonly client?: OAuthClientSelection | undefined },
) =>
  Effect.sync((): OAuthClientChoice | undefined => {
    const selected = input.client;
    if (
      selected === undefined ||
      Schema.is(OAuthAutomaticClient)(selected) ||
      Schema.is(OAuthClientReference)(selected)
    )
      return selected;
    const method = Object.hasOwn(connection.provider.definition.auth, input.method)
      ? connection.provider.definition.auth[input.method]
      : undefined;
    const machine =
      method?.type === "oauth2" &&
      (method.grant === "client_credentials" ||
        method.grant === "token_exchange" ||
        method.grant === "jwt_bearer");
    return { ...selected, ...(machine ? {} : { save: true }) };
  });
