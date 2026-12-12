import { expect, test, vi } from "vitest";
import { Effect, Schema } from "effect";
import { createAppHandler, hostContext, type ResolvedAccountsInput } from "apps/host";
import { networkRefusalStatus } from "apps/contracts";
import { ProviderDefinition } from "../src/contracts/provider.ts";
import {
  credentialFetch,
  credentialKey,
  sealAccounts,
} from "../src/implementation/credential-handles.ts";
import { appA, appB, issued, refused } from "./oauth-obo-harness.ts";
import { fromIdp, idpUrl, scenario, upstream } from "./oracle-base.ts";
import app from "./reports/index.ts";

const reportsUrl = "https://reports.example.com/reports";
const exchange = "https://login.example.com/oauth/token";
const handler = createAppHandler(app);
const invoke = async (body: unknown, accounts: ResolvedAccountsInput) => {
  const result = await handler(
    new Request("https://executor.example/app", { method: "POST", body: JSON.stringify(body) }),
    hostContext(accounts),
  );
  return await result.json();
};

test("one listReports tool uses only the selected account's permissions", async () => {
  const spec = await invoke({ operation: "requirements" }, { app: {}, user: {} });
  const definition = Schema.decodeUnknownSync(ProviderDefinition)(
    spec.value.accounts.user.reports.definition,
  );
  const visible = [
    [{ id: "R1", name: "Inventory" }],
    [
      { id: "R1", name: "Inventory" },
      { id: "R2", name: "Forecast" },
    ],
  ];
  const users = ["alpha", "beta"];
  const subject = users.map((key) => "source_" + key);
  const downstream = users.map((key) => "reports_" + key);
  const restricted = [
    ...subject,
    ...downstream,
    "refreshFromIdP",
    "source_id",
    "reports_refresh",
    "client_private",
    "sec_idp",
  ];
  const exchanges: number[] = [];
  const requests: number[] = [];
  let signedIn = 0;
  await scenario(
    ({ url, form }) => {
      if (url === idpUrl) return fromIdp(subject[signedIn++], "source_id");
      if (url !== exchange || form.grant_type !== "urn:ietf:params:oauth:grant-type:token-exchange")
        return refused("unsupported_grant_type");
      if (form.audience !== "https://reports.example.com" || form.scope !== "reports.read")
        return refused("invalid_target");
      const index = subject.indexOf(form.subject_token ?? "");
      if (index < 0) return refused("invalid_grant");
      exchanges.push(index);
      return issued({
        access_token: downstream[index],
        refresh_token: "reports_refresh",
        issued_token_type: "urn:ietf:params:oauth:token-type:access_token",
        expires_in: 1800,
      });
    },
    (h) =>
      Effect.gen(function* () {
        yield* h.require("reports", definition);
        const key = yield* credentialKey("03".repeat(32));
        const boundary = (request: Request, app = appA) =>
          credentialFetch(request, {
            app,
            key,
            egress: { refusePrivateAddresses: false, selfOrigin: undefined },
            send: async (sent) => {
              if (sent.url !== reportsUrl) throw new Error("Unexpected destination");
              const index = downstream.findIndex(
                (token) => sent.headers.get("authorization") === "Bearer " + token,
              );
              if (index < 0) return new Response("Unauthorized", { status: 401 });
              requests.push(index);
              return Response.json({ reports: visible[index] });
            },
          });
        for (const index of [0, 1]) {
          const identity = yield* upstream(h);
          const account = yield* h.connected({
            slot: "reports",
            method: "user",
            subjectAccount: identity.id,
            clientId: "reports",
            clientSecret: "client_private",
          });
          const [bind] = yield* h.use(account.id);
          if (!bind) throw new Error("The caller has no Reports account");
          const accounts = yield* sealAccounts(
            { app: {}, user: { reports: bind(definition) } },
            {
              app: appA,
              key: Effect.succeed(key),
            },
          );
          const slot = accounts.user?.reports;
          if (!slot || !("fields" in slot)) throw new Error("No personal Reports account");
          const handle = String(slot.fields.access_token);
          expect(handle).toMatch(/^exsec2_[0-9a-f]+_$/u);
          for (const token of restricted) expect(JSON.stringify(accounts)).not.toContain(token);
          const run = yield* Effect.promise(async () => {
            vi.stubGlobal("fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
              const outbound = new Request(input, init);
              if (outbound.headers.get("authorization") !== "Bearer " + handle)
                throw new Error("The app must use the opaque handle");
              return boundary(outbound);
            });
            try {
              const request = (url: string) =>
                new Request(url, { headers: { authorization: "Bearer " + handle } });
              const otherHost = await boundary(request("https://other.example.com/reports"));
              const otherApp = await boundary(request(reportsUrl), appB);
              expect(otherHost.status).toBe(networkRefusalStatus);
              expect(otherApp.status).toBe(networkRefusalStatus);
              const tool = await invoke(
                { operation: "call", tool: "listReports", input: {} },
                accounts,
              );
              return tool;
            } finally {
              vi.unstubAllGlobals();
            }
          });
          for (const token of restricted) expect(JSON.stringify(run)).not.toContain(token);
          expect(run).toEqual({ ok: true, value: { reports: visible[index] } });
        }
        expect(exchanges).toEqual([0, 1]);
        expect(requests).toEqual([0, 1]);
      }),
  );
});
