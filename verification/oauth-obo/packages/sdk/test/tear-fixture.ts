import { runProbe } from "./probe.ts";
import { Clock, Effect, Exit, Scope } from "effect";
import { TestClock } from "effect/testing";
import {
  appB,
  issued,
  oauthMethod,
  ownerB,
  providerDefinition,
  setupDb,
  withHarness,
  type Harness,
  type TokenServer,
} from "./oauth-obo-harness.ts";

export type Grant = "token_exchange" | "jwt_bearer";
export const endpoint = "https://api.example/token";
export const moved = "https://other.example/token";
export const client = (slot: string) => ({
  slot,
  method: "user",
  clientId: slot,
  clientSecret: "fixture-secret",
});
export const declare = (h: Harness, grant: Grant, url = endpoint, separator = " ") =>
  h.require(
    "service",
    providerDefinition("service", {
      user: oauthMethod({
        grant,
        tokenUrl: url,
        tokenEndpointAuthMethod: "client_secret_post",
        scopes: ["read", "list"],
        scopeSeparator: separator,
      }),
    }),
  );

const scope = Scope.makeUnsafe();
let database: Promise<Effect.Success<typeof setupDb>> | undefined;
process.once("beforeExit", () => runProbe(Scope.close(scope, Exit.void)));

export async function openTrial(server: TokenServer) {
  database ??= runProbe(setupDb.pipe(Effect.provideService(Scope.Scope, scope)));
  const { h, clock } = await runProbe(
    withHarness(
      await database,
      {
        server: (req) => {
          if (req.url === "https://idp.example/token")
            return issued({ access_token: "source-" + req.form.client_id, expires_in: 86400 });
          return server(req);
        },
      },
      (h) => Effect.clockWith((clock) => Effect.succeed({ h, clock })),
    ).pipe(Effect.provide(TestClock.layer()), Effect.scoped),
  );
  const run = <A, E>(effect: Effect.Effect<A, E>) =>
    runProbe(Effect.provideService(effect, Clock.Clock, clock));
  const source = async (slot: string, foreign = false) => {
    await run(
      h.require(
        slot,
        providerDefinition(slot, {
          user: oauthMethod({
            grant: "client_credentials",
            tokenUrl: "https://idp.example/token",
            tokenEndpointAuthMethod: "client_secret_post",
            scopes: ["read"],
          }),
        }),
        foreign ? appB : undefined,
      ),
    );
    const account = await run(
      h.connected({ ...client(slot), ...(foreign ? { owner: ownerB, app: appB } : {}) }),
    );
    return account.id;
  };
  return { h, run, source };
}
