// Entry point for the frontend unit tests' ESM loader hook:
//   node --import ./tests/register.mjs --test tests/**/*.test.ts
//
// The web sources are written for Next's bundler resolution (`@/lib/x` alias, extension-less
// relative imports). The hook in `./resolve-hooks.mjs` maps those onto real `.ts` files so
// `node:test` can import the pure modules (reducers, stream helpers) without a build step.
import { register } from "node:module";

register(new URL("./resolve-hooks.mjs", import.meta.url));
