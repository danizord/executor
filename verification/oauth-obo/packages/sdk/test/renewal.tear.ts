import { choice, expect, host, test, type Choice } from "@anomaly/tear/mbt";
import { Redacted } from "effect";
import { issued, refused, unknownEndpoint } from "./oauth-obo-harness.ts";
import { client, declare, endpoint, openTrial } from "./tear-fixture.ts";

type Action = { op: "read" | "advance" | "expire" | "revoke" | "reject" | "stale"; ms: number };
type Reply = { outcome: string; token: unknown; posts: (string | undefined)[][] };
type State = { version: number; elapsed: number; lastRejection: number | null };
const grantFor = (seed: bigint) =>
  seed % 2n === 0n ? ("token_exchange" as const) : ("jwt_bearer" as const);
const withRefresh = (seed: bigint) => (seed & 2n) !== 0n;

async function open(seed: bigint) {
  const service = { version: 0, revoked: false };
  const { h, run, source } = await openTrial(({ url, form }) => {
    if (url !== endpoint) return unknownEndpoint;
    if (form.grant_type === "refresh_token" && service.revoked) return refused("invalid_grant");
    const version = ++service.version;
    return issued({
      access_token: "api-" + version,
      expires_in: 3600,
      ...(withRefresh(seed) ? { refresh_token: "refresh-" + version } : {}),
    });
  });
  const subjectAccount = await source("user");
  await run(declare(h, grantFor(seed)));
  const account = await run(h.connected({ ...client("service"), subjectAccount }));
  return { h, run, service, account };
}

const broker = host<Awaited<ReturnType<typeof open>>, Action, Reply, unknown>({
  open: ({ seed }) => open(seed),
  async act({ h, run, account, service }, action) {
    const before = h.requests.length;
    if (action.ms) await run(h.advance(action.ms));
    service.revoked = action.op === "revoke";
    let outcome = "read";
    let token: unknown;
    if (action.op === "reject" || action.op === "stale") {
      const n = service.version - (action.op === "stale" ? 1 : 0);
      const answer = await run(h.renewRejected(account.id, "api-" + n));
      outcome = answer.outcome;
      token =
        answer.outcome === "deferred"
          ? answer.retryAfterMs
          : Redacted.value(answer.credential.fields).access_token;
    } else {
      token = Redacted.value((await run(h.resolve(account.id))).fields).access_token;
    }
    const posts = h.requests
      .slice(before)
      .map(({ form }) => [
        form.grant_type,
        form.refresh_token ?? "",
        form.subject_token ?? "",
        form.assertion ?? "",
      ]);
    return { outcome, token, posts };
  },
  observe: ({ h, run, account }) => run(h.savedFields(account.id)),
});

export default test<Action, State, { broker: typeof broker }>({
  id: "oauth-token-renewal",
  maxSteps: 16,
  hosts: { broker },
  state: () => ({ version: 1, elapsed: 0, lastRejection: null }),
  choices(): Choice<Action>[] {
    return [
      choice<Action>({ op: "read", ms: 0 }, 2),
      choice<Action>({ op: "advance", ms: 1 }),
      choice<Action>({ op: "expire", ms: 3601000 }, 2),
      choice<Action>({ op: "revoke", ms: 3601000 }, 2),
      choice<Action>({ op: "stale", ms: 0 }, 2),
      ...[0, 1, 29999, 30000].map((ms) => choice<Action>({ op: "reject", ms }, 2)),
    ];
  },
  act(w, a) {
    w.hosts.broker.send(a);
  },
  reply(w, { action: a }, result) {
    const { state, seed } = w;
    state.elapsed += a.ms;
    const wait =
      state.lastRejection === null ? 0 : Math.max(0, 30000 - (state.elapsed - state.lastRejection));
    const posts: string[][] = [];
    let outcome = "read";
    if (a.op === "stale") outcome = "newer";
    if (a.op === "reject") {
      outcome = wait > 0 ? "deferred" : "renewed";
      if (wait === 0) state.lastRejection = state.elapsed;
    }
    if (outcome === "renewed" || a.op === "expire" || a.op === "revoke") {
      if (withRefresh(seed)) posts.push(["refresh_token", "refresh-" + state.version, "", ""]);
      if (!withRefresh(seed) || a.op === "revoke") {
        const exchange = grantFor(seed) === "token_exchange";
        posts.push(
          exchange
            ? ["urn:ietf:params:oauth:grant-type:token-exchange", "", "source-user", ""]
            : ["urn:ietf:params:oauth:grant-type:jwt-bearer", "", "", "source-user"],
        );
      }
      state.version++;
    }
    const token = outcome === "deferred" ? wait : "api-" + state.version;
    expect(result, "renewal-outcome-and-posts").toEqual({ outcome, token, posts });
  },
  check(w) {
    expect(w.snapshots.broker, "stored-access-only").toEqual({
      access_token: "api-" + w.state.version,
    });
  },
});
