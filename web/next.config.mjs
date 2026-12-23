import { fileURLToPath } from "node:url";

// Static export: `NEXT_EXPORT=1 next build` (or `npm run build:static`) emits web/out,
// served same-origin by `oxsy web` (which also handles /api/*).
const isExport = process.env.NEXT_EXPORT === "1";
// Dev mode: proxy /api/* to the local backend (default :8080, override with OXSY_WEB_API).
const apiTarget = (process.env.OXSY_WEB_API ?? "http://127.0.0.1:8080").replace(/\/+$/, "");

/** @type {import('next').NextConfig} */
const nextConfig = {
  // Pin the Turbopack root so parent lockfiles don't affect module resolution.
  turbopack: { root: fileURLToPath(new URL(".", import.meta.url)) },
  reactStrictMode: true,
  // Next 16 writes auto-generated agent docs on dev; opt out of both generators.
  agentRules: false,
  experimental: { agentUpgrade: false },
  ...(isExport
    ? {
        output: "export",
        images: { unoptimized: true },
        trailingSlash: true,
      }
    : {
        async rewrites() {
          return [{ source: "/api/:path*", destination: `${apiTarget}/api/:path*` }];
        },
      }),
};

export default nextConfig;
