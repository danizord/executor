import { runProbe } from "./probe.ts";
import { afterAll } from "vitest";
import { Effect, Scope, Exit, Redacted, Schema, Result } from "effect";
import { TestClock } from "effect/testing";
import { ProviderId } from "../src/contracts/shared.ts";
import {
  setupDb,
  withHarness,
  oauthMethod,
  providerDefinition,
  appA,
  type Harness,
  type TokenServer,
  issued,
} from "./oauth-obo-harness.ts";
const scope = Scope.makeUnsafe();
let database: Promise<Effect.Success<typeof setupDb>> | undefined;
afterAll(async () => {
  await runProbe(Scope.close(scope, Exit.void));
});
export async function scenario<R, E>(
  server: TokenServer,
  run: (h: Harness) => Effect.Effect<R, E>,
  options = {},
) {
  database ??= runProbe(setupDb.pipe(Effect.provideService(Scope.Scope, scope)));
  return await runProbe(
    withHarness(await database, { server, ...options }, run).pipe(
      Effect.provide(TestClock.layer()),
      Effect.scoped,
    ),
  );
}
export const basic = "client_secret_basic" as const,
  post = "client_secret_post" as const,
  idpUrl = "https://idp.oracle.example/token",
  endpoint = "https://service.oracle.example/token";
export const authCode = (scopes = ["openid", "offline_access"], url = idpUrl) => ({
  grant: "authorization_code" as const,
  authorizationUrl: new URL("/auth", url).href,
  tokenUrl: url,
  scopes,
  tokenEndpointAuthMethod: basic,
});
export const machine = (url = idpUrl) => ({
  grant: "client_credentials" as const,
  tokenEndpointAuthMethod: post,
  tokenUrl: url,
  scopes: ["caller"],
});
export const service = (grant: "token_exchange" | "jwt_bearer" = "token_exchange", extra = {}) => ({
  grant,
  tokenUrl: endpoint,
  scopes: ["api"],
  tokenEndpointAuthMethod: post,
  ...extra,
});
export const register = (
  h: Harness,
  slot: string,
  config: Parameters<typeof oauthMethod>[0],
  app = appA,
) => h.require(slot, providerDefinition(slot, { main: oauthMethod(config) }), app);
export const provider = (slot: string) => Schema.decodeSync(ProviderId)("prv_" + slot);
export const opts = (slot: string, extra = {}) => ({
  slot,
  method: "main",
  clientId: "cid_" + slot,
  clientSecret: "sec_" + slot,
  ...extra,
});
export const upstream = (
  h: Harness,
  slot = "idp",
  config: Parameters<typeof oauthMethod>[0] = authCode(),
  extra: Partial<Parameters<Harness["connected"]>[0]> = {},
) =>
  Effect.gen(function* () {
    yield* register(h, slot, config, extra.app);
    return config.grant === "client_credentials"
      ? yield* h.connected(opts(slot, extra))
      : yield* h.signIn(opts(slot, extra));
  });
export const fromIdp = (access = "accessFromIdP", id = "idFromIdP", expires = 3600) =>
  issued({
    access_token: access,
    id_token: id,
    refresh_token: "refreshFromIdP",
    token_type: "Bearer",
    expires_in: expires,
  });
export const inspect = (obj: unknown) => ({
  tag: obj && typeof obj === "object" && "_tag" in obj ? String(obj._tag) : "unknown",
  reason: obj && typeof obj === "object" && "reason" in obj ? obj.reason : undefined,
});
export const outcome = <A, E>(e: Effect.Effect<A, E>) =>
  Effect.result(e).pipe(
    Effect.map((x) =>
      Result.isSuccess(x)
        ? { ok: true as const, tag: undefined, reason: undefined }
        : { ok: false as const, ...inspect(x.failure) },
    ),
  );
export const reveal = <A>(r: Redacted.Redacted<A>) => Redacted.value(r);
