import type { Journey } from "../contracts/journey.ts";

export const accountChain = {
  id: "connect-obo.account-chain",
  feature: "accounts.connect-oauth",
  surface: "local-web",
  title:
    "Connecting an account on behalf of another connected account exchanges credentials without leaving Executor",
  instance: "local",
  proves: ["accounts.connect-oauth/on-behalf-of-account"],
  checkpoints: [
    {
      id: "empty-subject",
      behavior: "accounts.connect-oauth/on-behalf-of-account",
      caption:
        "Before an upstream account is connected, the form says to connect another account first",
    },
    {
      id: "connected",
      behavior: "accounts.connect-oauth/on-behalf-of-account",
      caption:
        "After choosing the connected upstream account, the exchanged account connects and links to the app",
    },
  ],
} as const satisfies Journey;

export const selfToken = {
  id: "connect-obo.self-token",
  feature: "accounts.connect-oauth",
  surface: "local-web",
  title:
    "Connecting an account with a supplied subject token exchanges immediately and reconnects without re-entering the token",
  instance: "local",
  proves: ["accounts.connect-oauth/on-behalf-of-token"],
  checkpoints: [
    {
      id: "token-form",
      behavior: "accounts.connect-oauth/on-behalf-of-token",
      caption: "The form asks for the subject token in a masked field with no redirect URL",
    },
    {
      id: "reconnected",
      behavior: "accounts.connect-oauth/on-behalf-of-token",
      caption:
        "Reconnecting with the subject token left blank keeps the account connected and working",
    },
  ],
} as const satisfies Journey;

export const rejected = {
  id: "connect-obo.rejected",
  feature: "accounts.connect-oauth",
  surface: "local-web",
  title:
    "When the token exchange service refuses the subject token, the form says so and adds none",
  instance: "local",
  proves: ["accounts.connect-oauth/on-behalf-of-rejected"],
  checkpoints: [
    {
      id: "refused",
      behavior: "accounts.connect-oauth/on-behalf-of-rejected",
      caption: "The form displays the token exchange refusal instead of connecting",
    },
    {
      id: "no-account",
      behavior: "accounts.connect-oauth/on-behalf-of-rejected",
      caption: "The app still has no connected account for the refused provider",
    },
  ],
} as const satisfies Journey;
