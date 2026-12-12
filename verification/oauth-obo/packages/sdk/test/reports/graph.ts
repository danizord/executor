import { bearer, defineProvider, oauth2 } from "apps";

export const graph = defineProvider({
  name: "Microsoft Graph",
  hosts: ["graph.microsoft.com"],
  auth: {
    user: oauth2({
      grant: "jwt_bearer",
      tokenUrl: "https://login.microsoftonline.com/example.onmicrosoft.com/oauth2/v2.0/token",
      tokenEndpointAuthMethod: "client_secret_post",
      requestedTokenUse: "on_behalf_of",
      scopes: ["https://graph.microsoft.com/User.Read"],
      request: ({ access_token }) => bearer(access_token),
    }),
  },
});
