import { bearer, defineProvider, oauth2 } from "apps";

export const reports = defineProvider({
  name: "Reports",
  hosts: ["reports.example.com"],
  auth: {
    user: oauth2({
      grant: "token_exchange",
      tokenUrl: "https://login.example.com/oauth/token",
      tokenEndpointAuthMethod: "client_secret_basic",
      audience: "https://reports.example.com",
      scopes: ["reports.read"],
      request: ({ access_token }) => bearer(access_token),
    }),
  },
});
