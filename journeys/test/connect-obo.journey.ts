import { expect } from "@effect/vitest";
import { fixedAnswer, startFixedServer, type CliDriver } from "@executor-js/lab";
import { Effect } from "effect";
import { frameworkVersion } from "../src/implementation/fixtures.ts";
import { journey } from "../src/implementation/harness.ts";
import { accountChain, rejected, selfToken } from "../src/journeys/connect-obo.ts";
import { openAppTab } from "./support/dashboard.ts";
import { addSource } from "./support/notebook.ts";
import { nameAccount } from "./support/oauth.ts";

const bridgeSource = (base: string) => `import {
  defineApp,
  defineProvider,
  oauth2,
  object,
  ProviderError,
  query,
  router,
} from "apps";

const identity = defineProvider({
  name: "Identity",
  auth: {
    oauth: oauth2({
      grant: "client_credentials",
      tokenUrl: ${JSON.stringify(`${base}/oauth/identity-token`)},
      scopes: ["identity.read"],
      tokenEndpointAuthMethod: "client_secret_post",
    }),
  },
  health: async ({ account }) => {
    if (!String(account.fields.access_token).startsWith("upstream-"))
      throw new ProviderError({ reason: "unauthorized", status: 401 });
  },
});

const downstream = defineProvider({
  name: "Downstream",
  auth: {
    oauth: oauth2({
      grant: "token_exchange",
      tokenUrl: ${JSON.stringify(`${base}/oauth/exchange`)},
      subjectTokenSource: { type: "account", field: "access_token" },
      audience: "https://downstream.example.test",
      scopes: ["downstream.read"],
      tokenEndpointAuthMethod: "client_secret_post",
    }),
  },
  health: async ({ account }) => {
    if (account.fields.access_token !== "exchanged-access-token")
      throw new ProviderError({ reason: "unauthorized", status: 401 });
  },
});

const ping = query(
  { description: "Call Downstream with the exchanged token", input: object({}) },
  async (ctx) => {
    const response = await fetch(${JSON.stringify(`${base}/downstream`)}, {
      headers: { Authorization: \`Bearer \${ctx.user.accounts.downstream.fields.access_token}\` },
    });
    if (!response.ok) throw new Error(\`Downstream answered \${response.status}\`);
    const body = await response.json();
    return {
      status: body.status,
      exchanged: ctx.user.accounts.downstream.fields.access_token === "exchanged-access-token",
    };
  },
);

export default defineApp(
  { user: { accounts: { identity, downstream } } },
  { tools: router({ ping }) },
);
`;

const relaySource = (tokenUrl: string) => `import {
  defineApp,
  defineProvider,
  oauth2,
  object,
  ProviderError,
  query,
  router,
} from "apps";

const delegated = defineProvider({
  name: "Delegated",
  auth: {
    oauth: oauth2({
      grant: "jwt_bearer",
      tokenUrl: ${JSON.stringify(tokenUrl)},
      subjectTokenSource: { type: "self" },
      requestedTokenUse: "on_behalf_of",
      scopes: ["files.read"],
      tokenEndpointAuthMethod: "client_secret_post",
    }),
  },
  health: async ({ account }) => {
    if (account.fields.access_token !== "delegated-access-token")
      throw new ProviderError({ reason: "unauthorized", status: 401 });
  },
});

const status = query(
  { description: "Check the delegated access token", input: object({}) },
  async (ctx) => ({
    delegated: ctx.user.accounts.delegated.fields.access_token === "delegated-access-token",
  }),
);

export default defineApp(
  { user: { accounts: { delegated } } },
  { tools: router({ status }) },
);
`;

const addApp = (cli: CliDriver, name: string, source: string) =>
  Effect.gen(function* () {
    const version = yield* frameworkVersion(cli);
    return yield* addSource(cli, {
      name,
      deploy: true,
      files: {
        "index.ts": source,
        "package.json": `${JSON.stringify({ name: name.toLowerCase(), private: true, type: "module", dependencies: { apps: version } }, null, 2)}\n`,
      },
    });
  });

journey(accountChain, ({ cli, local, web }) =>
  Effect.gen(function* () {
    const server = yield* startFixedServer(
      {
        "/oauth/identity-token": fixedAnswer(200, {
          access_token: "upstream-secret-token",
          token_type: "Bearer",
          expires_in: 3600,
        }),
        "/oauth/exchange": fixedAnswer(200, {
          access_token: "exchanged-access-token",
          token_type: "Bearer",
          expires_in: 3600,
        }),
        "/downstream": fixedAnswer(200, { status: "ok" }),
      },
      { recordBodies: true },
    );
    yield* addApp(cli, "Bridge", bridgeSource(server.url));
    yield* web.signIn(yield* local.signInLink);
    yield* openAppTab(web, local, "Bridge", "Accounts");

    yield* web.act("open Downstream before any upstream account exists", async (page) => {
      const card = page
        .locator("section, article, div")
        .filter({ has: page.getByText("Downstream", { exact: true }) })
        .filter({ has: page.getByRole("button", { name: "Connect new account" }) })
        .last();
      await card.getByRole("button", { name: "Connect new account" }).click();
      await page
        .getByRole("dialog", { name: "Connect Downstream" })
        .getByLabel("Client ID")
        .waitFor();
    });
    const emptySubject = yield* web.checkpoint("empty-subject");
    expect(emptySubject).toContain(
      "Connect another OAuth account first to use it as the subject token source.",
    );
    expect(emptySubject).toContain("This account’s access token is sent to http://<loopback>.");
    expect(emptySubject).not.toContain("Copy redirect URL");

    yield* web.act("close Downstream and connect Identity", async (page) => {
      await page
        .getByRole("dialog", { name: "Connect Downstream" })
        .getByRole("button", { name: "Close" })
        .click();
      await page.getByRole("dialog", { name: "Connect Downstream" }).waitFor({ state: "detached" });
      const card = page
        .locator("section, article, div")
        .filter({ has: page.getByText("Identity", { exact: true }) })
        .filter({ has: page.getByRole("button", { name: "Connect new account" }) })
        .last();
      await card.getByRole("button", { name: "Connect new account" }).click();
      const dialog = page.getByRole("dialog", { name: "Connect Identity" });
      await dialog.getByLabel("Client ID").fill("identity-client");
      await dialog.getByLabel("Client secret").fill("identity-secret");
      await dialog.getByRole("button", { name: "Connect Identity" }).click();
      await page.getByRole("dialog", { name: "Name this account" }).waitFor();
    });
    yield* nameAccount(web, "Identity primary");

    yield* web.act("connect Downstream on behalf of Identity primary", async (page) => {
      const card = page
        .locator("section, article, div")
        .filter({ has: page.getByText("Downstream", { exact: true }) })
        .filter({ has: page.getByRole("button", { name: "Connect new account" }) })
        .last();
      await card.getByRole("button", { name: "Connect new account" }).click();
      const dialog = page.getByRole("dialog", { name: "Connect Downstream" });
      const subjectSelect = dialog.getByRole("combobox", { name: "Subject account" });
      await subjectSelect.waitFor();
      await subjectSelect.click();
      await page.getByRole("option", { name: /Identity primary/u }).click();
      await dialog.getByLabel("Client ID").fill("bridge-client");
      await dialog.getByLabel("Client secret").fill("bridge-secret");
      await dialog.getByRole("button", { name: "Connect Downstream" }).click();
      await page.getByRole("dialog", { name: "Name this account" }).waitFor();
    });
    yield* nameAccount(web, "Downstream chained");

    const connected = yield* web.checkpoint("connected");
    expect(connected).toContain("Downstream chained");
    expect(connected).toContain("Identity primary");

    const result = yield* cli.run(["call", "tools.bridge.ping"]);
    expect(result.rawStdout).toContain('"exchanged": true');

    const exchanges = yield* server.exchanges;
    const tokenCall = exchanges.find((entry) => entry.path === "/oauth/exchange");
    expect(tokenCall?.requestBody).toMatchObject({
      grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
      subject_token: "upstream-secret-token",
      subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
      audience: "https://downstream.example.test",
    });
  }),
);

journey(selfToken, ({ cli, local, web }) =>
  Effect.gen(function* () {
    const server = yield* startFixedServer(
      {
        "/oauth/jwt-bearer": fixedAnswer(200, {
          access_token: "delegated-access-token",
          token_type: "Bearer",
          expires_in: 3600,
        }),
      },
      { recordBodies: true },
    );
    yield* addApp(cli, "Relay", relaySource(`${server.url}/oauth/jwt-bearer`));
    yield* web.signIn(yield* local.signInLink);
    yield* openAppTab(web, local, "Relay", "Accounts");

    yield* web.act("open the Delegated connection form", async (page) => {
      await page.getByRole("button", { name: "Connect new account" }).click();
      await page
        .getByRole("dialog", { name: "Connect Delegated" })
        .getByLabel("Client ID")
        .waitFor();
    });
    const tokenForm = yield* web.checkpoint("token-form");
    expect(tokenForm).toContain("Subject token");
    expect(tokenForm).not.toContain("Copy redirect URL");

    yield* web.act("connect Delegated with a supplied subject token", async (page) => {
      const dialog = page.getByRole("dialog", { name: "Connect Delegated" });
      await dialog.getByLabel("Subject token").fill("user-supplied-assertion-jwt");
      await dialog.getByLabel("Client ID").fill("relay-client");
      await dialog.getByLabel("Client secret").fill("relay-secret");
      await dialog.getByRole("button", { name: "Connect Delegated" }).click();
      await page.getByRole("dialog", { name: "Name this account" }).waitFor();
    });
    yield* nameAccount(web, "Delegated user");

    yield* web.act("reconnect Delegated without re-entering the subject token", async (page) => {
      await page.getByRole("button", { name: "Manage Delegated user" }).click();
      await page.getByRole("menuitem", { name: "Reconnect" }).click();
      const dialog = page.getByRole("dialog");
      const tokenInput = dialog.getByLabel("Subject token");
      await tokenInput.waitFor();
      expect(await tokenInput.getAttribute("placeholder")).toBe("Unchanged");
      await dialog.getByRole("button", { name: /^Reconnect/u }).click();
      await dialog.waitFor({ state: "detached" });
      await page.getByText("Checking…").waitFor({ state: "detached" });
    });

    const reconnected = yield* web.checkpoint("reconnected");
    expect(reconnected).toContain("Delegated user");

    const result = yield* cli.run(["call", "tools.relay.status"]);
    expect(result.rawStdout).toContain('"delegated": true');

    const exchanges = yield* server.exchanges;
    const bearerCalls = exchanges.filter((entry) => entry.path === "/oauth/jwt-bearer");
    expect(bearerCalls).toHaveLength(2);
    for (const call of bearerCalls)
      expect(call.requestBody).toMatchObject({
        grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
        assertion: "user-supplied-assertion-jwt",
        requested_token_use: "on_behalf_of",
      });
  }),
);

journey(rejected, ({ cli, local, web }) =>
  Effect.gen(function* () {
    const server = yield* startFixedServer(
      {
        "/oauth/rejected": fixedAnswer(400, {
          error: "invalid_grant",
          error_description: "Subject token rejected by authorization server",
        }),
      },
      { recordBodies: true },
    );
    yield* addApp(cli, "Refused", relaySource(`${server.url}/oauth/rejected`));
    yield* web.signIn(yield* local.signInLink);
    yield* openAppTab(web, local, "Refused", "Accounts");

    yield* web.act("submit a subject token that the authorization server refuses", async (page) => {
      await page.getByRole("button", { name: "Connect new account" }).click();
      const dialog = page.getByRole("dialog", { name: "Connect Delegated" });
      await dialog.getByLabel("Subject token").fill("expired-assertion-jwt");
      await dialog.getByLabel("Client ID").fill("relay-client");
      await dialog.getByLabel("Client secret").fill("relay-secret");
      await dialog.getByRole("button", { name: "Connect Delegated" }).click();
      await dialog.getByRole("alert").waitFor();
    });
    const refused = yield* web.checkpoint("refused");
    expect(refused).toContain("alert");

    yield* web.act("close the refused form", async (page) => {
      await page.getByRole("dialog").getByRole("button", { name: "Close" }).click();
      await page.getByText("Link an account to use this app.").waitFor();
    });
    yield* web.settled;
    const noAccount = yield* web.checkpoint("no-account");
    expect(noAccount).toContain("Link an account to use this app.");

    const accounts = yield* web.read("count the saved accounts", (page) =>
      page
        .getByRole("navigation", { name: "Main navigation" })
        .getByRole("link", { name: /^Accounts/u })
        .textContent(),
    );
    expect(accounts).toBe("Accounts1");
  }),
);
