import type { TestFile } from "@executor-js/test-policy";

export default {
  id: "sdk-oauth-obo",
  kind: "invariant",
  tests: {
    "token-exchange-and-caching": {
      title:
        "RFC 8693 token_exchange exchanges subject tokens, caps cache at 1h, and silently renews via refresh_token or upstream subject account",
      invariant: "oauth-obo-token-exchange-and-caching",
    },
    "jwt-bearer-and-subject-sources": {
      title:
        "RFC 7523 jwt_bearer sends assertion and requested_token_use across account, self, and host subjectTokenSource modes",
      invariant: "oauth-obo-jwt-bearer-and-subject-sources",
    },
    "renew-rejected-window-and-taxonomy": {
      title:
        "BrokeredAccounts.renewRejected handles newer, renewed, 30s deferred window, transient OAuthRenewalFailed, and OAuthReconnectRequired",
      invariant: "oauth-obo-renew-rejected-window-and-taxonomy",
    },
    "failures-redaction-and-host-allowlist": {
      title:
        "OBO enforces missing/rejected subject token errors, unsupported_grant_type, serviceError redaction, and exsec2_ host allowlists",
      invariant: "oauth-obo-failures-redaction-and-host-allowlist",
    },
  },
} as const satisfies TestFile;
