// ESM loader hook body (registered by `./register.mjs`): resolves `@/…` and extension-less
// relative imports onto the TypeScript sources under `web/src`.
import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const SRC = path.resolve(import.meta.dirname, "..", "src");

/** First existing source file for a bundler-style specifier (`x` → `x.ts` / `x.tsx` / `x/index.ts`). */
function resolveSource(base) {
  for (const candidate of [`${base}.ts`, `${base}.tsx`, path.join(base, "index.ts")]) {
    if (existsSync(candidate)) return candidate;
  }
  return null;
}

export async function resolve(specifier, context, next) {
  if (specifier.startsWith("@/")) {
    const file = resolveSource(path.join(SRC, specifier.slice(2)));
    if (file) return next(pathToFileURL(file).href, context);
  }
  const parentIsTs = context.parentURL?.startsWith("file:") && context.parentURL.endsWith(".ts");
  if ((specifier.startsWith("./") || specifier.startsWith("../")) && parentIsTs) {
    const file = resolveSource(path.resolve(path.dirname(fileURLToPath(context.parentURL)), specifier));
    if (file) return next(pathToFileURL(file).href, context);
  }
  return next(specifier, context);
}
