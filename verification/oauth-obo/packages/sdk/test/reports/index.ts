import {
  array,
  decodeJson,
  defineApp,
  object,
  ProviderError,
  query,
  router,
  string,
  type QueryContext,
} from "apps";
import { reports } from "./reports.ts";

const requirements = { user: { accounts: { reports } } };
const result = object({ reports: array(object({ id: string(), name: string() })) });

const listReports = query(
  {
    description: "List the reports the caller can open",
    input: object({}),
    output: result,
  },
  async (ctx: QueryContext<typeof requirements>) => {
    const response = await ctx.fetch("https://reports.example.com/reports", {
      headers: ctx.user.accounts.reports.headers(),
      signal: ctx.signal,
    });
    if (response.status === 401)
      throw new ProviderError({ reason: "unauthorized", status: response.status });
    if (response.status === 403)
      throw new ProviderError({ reason: "forbidden", status: response.status });
    if (!response.ok) throw new ProviderError({ reason: "unavailable", status: response.status });
    return decodeJson(response, result);
  },
);

export default defineApp(requirements, { tools: router({ listReports }) });
