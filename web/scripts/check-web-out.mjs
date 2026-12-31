#!/usr/bin/env node
// Verify the committed static export (`web/out`) is complete:
// 1. Every `/_next/static/*` reference in `web/out/**/*.html` resolves to an existing file.
// 2. Every static route under `web/src/app` (`page.tsx`) has `web/out/<route>/index.html`.
// Exits non-zero and lists missing artifacts when either check fails.

import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const webRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const outDir = join(webRoot, "out");
const appDir = join(webRoot, "src", "app");

function walkFiles(dir, predicate, out = []) {
  if (!existsSync(dir)) return out;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(full, predicate, out);
    } else if (predicate(full)) {
      out.push(full);
    }
  }
  return out;
}

function isFile(path) {
  return existsSync(path) && statSync(path).isFile();
}

if (!existsSync(outDir)) {
  console.error(`缺少静态产物目录：${relative(webRoot, outDir)}`);
  process.exit(1);
}

const htmlFiles = walkFiles(outDir, (file) => file.endsWith(".html"));
const staticRefPattern = /\/_next\/static\/[A-Za-z0-9._~%/-]+/g;
const referencedFiles = new Map();
let referenceOccurrences = 0;

for (const htmlFile of htmlFiles) {
  const html = readFileSync(htmlFile, "utf8");
  for (const match of html.matchAll(staticRefPattern)) {
    const rawRef = match[0].replace(/[.,;]+$/, "");
    const cleanRef = rawRef.split(/[?#]/)[0];
    if (!cleanRef?.startsWith("/_next/static/")) continue;
    referenceOccurrences += 1;
    if (!referencedFiles.has(cleanRef)) referencedFiles.set(cleanRef, new Set());
    referencedFiles.get(cleanRef).add(relative(outDir, htmlFile).split(sep).join("/"));
  }
}

const missingRefs = [];
for (const ref of referencedFiles.keys()) {
  let decoded;
  try {
    decoded = decodeURIComponent(ref);
  } catch {
    decoded = ref;
  }
  const target = resolve(outDir, decoded.replace(/^\/+/, ""));
  if (!target.startsWith(`${outDir}${sep}`) || !isFile(target)) {
    missingRefs.push(ref);
  }
}

const routePages = walkFiles(appDir, (file) => file.endsWith(`${sep}page.tsx`) || file === join(appDir, "page.tsx"));
const routes = [];
const skippedDynamic = [];
for (const pageFile of routePages) {
  const rel = relative(appDir, pageFile).split(sep);
  const segments = rel.slice(0, -1);
  if (segments.some((segment) => segment.startsWith("_") || segment.startsWith("@") || segment.includes("["))) {
    skippedDynamic.push(segments.join("/") || "(root)");
    continue;
  }
  const routeSegments = segments.filter((segment) => !(segment.startsWith("(") && segment.endsWith(")")));
  const route = routeSegments.join("/");
  const expected = route ? join(outDir, route, "index.html") : join(outDir, "index.html");
  routes.push({ route: route || "/", expected });
}

const missingRoutes = routes.filter(({ expected }) => !isFile(expected));

const summary = `web/out 校验：HTML ${htmlFiles.length} 个，引用 /_next/static 资源 ${referencedFiles.size} 个（共 ${referenceOccurrences} 处），静态路由 ${routes.length} 个`;
if (skippedDynamic.length > 0) {
  console.log(`${summary}（跳过动态路由 ${skippedDynamic.length} 个：${skippedDynamic.join(", ")}）`);
} else {
  console.log(summary);
}

if (missingRefs.length > 0 || missingRoutes.length > 0) {
  if (missingRefs.length > 0) {
    console.error(`\n缺少被引用的静态资源 ${missingRefs.length} 个：`);
    for (const ref of missingRefs.sort()) {
      const htmls = [...(referencedFiles.get(ref) ?? [])].slice(0, 3).join(", ");
      console.error(`  - ${ref}（引用自 ${htmls}）`);
    }
  }
  if (missingRoutes.length > 0) {
    console.error(`\n缺少静态路由页面 ${missingRoutes.length} 个：`);
    for (const { route, expected } of missingRoutes) {
      console.error(`  - ${route} → ${relative(webRoot, expected).split(sep).join("/")}`);
    }
  }
  process.exit(1);
}

console.log("校验通过：所有静态资源引用与静态路由页面均存在。");
