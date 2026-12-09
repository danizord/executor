import type { TestFile } from "@executor-js/test-policy";

export default {
  id: "hosted-oauth-obo-access",
  kind: "invariant",
  tests: {
    "cross-user-subject-account-refused": {
      title:
        "hosted OAuth start refuses another member's private subject account and wakes schedules only on synchronous completion",
      invariant: "hosted-obo-subject-account-isolation",
    },
  },
} as const satisfies TestFile;
