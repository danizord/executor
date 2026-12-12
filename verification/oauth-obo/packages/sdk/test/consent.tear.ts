import { choice, expect, host, test, type Choice } from "@anomaly/tear/mbt";
import { Effect, Result } from "effect";
import { issued, unknownEndpoint } from "./oauth-obo-harness.ts";
import { client, declare, endpoint, moved, openTrial, type Grant } from "./tear-fixture.ts";

type Source = "first" | "second" | "foreign";
type Binding = { source: Source; url: string; separator: string; clientId: string };
type Action = Binding & { approval: "browser" | "none" | "wrong-url" };
type Reply = { status: string; posts: (string | undefined)[][] };
const initial: Binding = { source: "first", url: endpoint, separator: " ", clientId: "service" };
const grantFor = (seed: bigint): Grant => (seed % 2n === 0n ? "token_exchange" : "jwt_bearer");

async function open(seed: bigint) {
  const trial = await openTrial(({ url }) =>
    url === endpoint || url === moved ? issued({ access_token: "downstream" }) : unknownEndpoint,
  );
  const { h, run, source } = trial;
  const ids = {
    first: await source("first"),
    second: await source("second"),
    foreign: await source("foreign", true),
  };
  const grant = grantFor(seed);
  await run(declare(h, grant));
  const account = await run(h.connected({ ...client("service"), subjectAccount: ids.first }));
  return { h, run, grant, ids, account };
}

const account = host<Awaited<ReturnType<typeof open>>, Action, Reply, string>({
  open: ({ seed }) => open(seed),
  async act({ h, run, grant, ids, account }, a) {
    const before = h.requests.length;
    await run(declare(h, grant, a.url, a.separator));
    const result = await run(
      Effect.result(
        h.connect({
          ...client("service"),
          clientId: a.clientId,
          subjectAccount: ids[a.source],
          reconnectAccount: account.id,
          browserConsent: a.approval !== "none",
          ...(a.approval === "wrong-url"
            ? { confirmedTokenEndpoint: a.url === endpoint ? moved : endpoint }
            : {}),
        }),
      ),
    );
    const status = Result.isSuccess(result)
      ? result.success.status
      : result.failure._tag === "OAuthSetupFailed"
        ? result.failure.reason
        : result.failure._tag;
    return {
      status,
      posts: h.requests
        .slice(before)
        .map(({ url, form }) => [
          url,
          form.client_id,
          form.scope,
          form.subject_token ?? "",
          form.assertion ?? "",
        ]),
    };
  },
  async observe({ h, run, ids, account }) {
    const row = await run(
      h.db.findFirst("oauthGrants", { where: (b) => b("id", "=", account.id) }),
    );
    return Object.keys(ids).find((k) => ids[k as Source] === row?.subjectAccount) ?? "missing";
  },
});

export default test<Action, Binding, { account: typeof account }>({
  id: "oauth-subject-consent",
  maxSteps: 12,
  hosts: { account },
  state: () => ({ ...initial }),
  choices({ state: b }): Choice<Action>[] {
    const targets: Binding[] = [
      b,
      { ...b, source: b.source === "first" ? "second" : "first" },
      { ...b, url: b.url === endpoint ? moved : endpoint },
      { ...b, clientId: b.clientId === "service" ? "changed" : "service" },
      { ...b, separator: b.separator === " " ? "," : " " },
      { ...b, source: "foreign" },
    ];
    return targets.flatMap((t) => [
      choice<Action>({ ...t, approval: "none" }, 3),
      choice<Action>({ ...t, approval: "browser" }, 3),
      choice<Action>({ ...t, approval: "wrong-url" }),
    ]);
  },
  act(w, a) {
    w.hosts.account.send(a);
  },
  reply(w, { action: a }, result) {
    const { approval, ...target } = a;
    const unchanged = Object.keys(target).every(
      (key) => target[key as keyof Binding] === w.state[key as keyof Binding],
    );
    const authorized = approval === "browser" || (approval === "none" && unchanged);
    const accepted = authorized && a.source !== "foreign";
    const { status, posts } = result as Reply;
    const token = "source-" + a.source;
    const expected = grantFor(w.seed) === "token_exchange" ? [token, ""] : ["", token];
    expect(posts, "only-approved-destination").toEqual(
      accepted ? [[a.url, a.clientId, ["read", "list"].join(a.separator), ...expected]] : [],
    );
    expect(status, "connection-outcome").toEqual(
      !authorized
        ? "subject_token_endpoint_untrusted"
        : a.source === "foreign"
          ? "subject_token_unavailable"
          : "completed",
    );
    if (accepted) w.state = target;
  },
  check(w) {
    expect(w.snapshots.account, "saved-subject").toEqual(w.state.source);
  },
});
