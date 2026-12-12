import { Effect } from "effect";

export const runProbe = <A, E>(effect: Effect.Effect<A, E>) =>
  // oxlint-disable-next-line executor/no-manual-effect-runtime-in-tests -- Oracles and Tear invoke probes as Promise callbacks.
  Effect.runPromise(effect);
