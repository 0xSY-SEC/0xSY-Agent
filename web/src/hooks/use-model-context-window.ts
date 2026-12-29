"use client";

import * as React from "react";
import { getModelLimits } from "@/lib/api";
import { CONFIG_SAVED_EVENT } from "@/lib/config-api";

const CACHE_TTL_MS = 30_000;
const cache = new Map<string, { contextWindow: number | null; expiresAt: number }>();

/**
 * Resolve a model's context window from `/api/model-limits?model=` (live backend metadata),
 * cached briefly and invalidated on settings save. Never falls back to another model's cached
 * window while loading — returns `undefined` until the current model's window is known.
 */
export function useModelContextWindow(modelId: string): number | undefined {
  const trimmed = modelId.trim();
  const [windowTokens, setWindowTokens] = React.useState<number | undefined>(() => {
    const hit = trimmed ? cache.get(trimmed) : undefined;
    return hit && hit.expiresAt > Date.now() ? (hit.contextWindow ?? undefined) : undefined;
  });

  React.useEffect(() => {
    let disposed = false;
    const readCache = (): number | undefined => {
      if (!trimmed) return undefined;
      const hit = cache.get(trimmed);
      if (hit && hit.expiresAt > Date.now()) return hit.contextWindow ?? undefined;
      return undefined;
    };

    // Reset immediately to THIS model's cached value (or undefined) on model switch.
    setWindowTokens(readCache());
    if (!trimmed) return;

    void getModelLimits(trimmed).then((info) => {
      if (disposed) return;
      const cw = info?.context_window && info.context_window > 0 ? info.context_window : null;
      cache.set(trimmed, { contextWindow: cw, expiresAt: Date.now() + CACHE_TTL_MS });
      setWindowTokens(cw ?? undefined);
    });

    const onConfigSaved = () => {
      cache.clear();
      // Re-fetch for current model after config save (model_limits / catalog overrides may change).
      void getModelLimits(trimmed).then((info) => {
        if (disposed) return;
        const cw = info?.context_window && info.context_window > 0 ? info.context_window : null;
        cache.set(trimmed, { contextWindow: cw, expiresAt: Date.now() + CACHE_TTL_MS });
        setWindowTokens(cw ?? undefined);
      });
    };
    window.addEventListener(CONFIG_SAVED_EVENT, onConfigSaved);

    return () => {
      disposed = true;
      window.removeEventListener(CONFIG_SAVED_EVENT, onConfigSaved);
    };
  }, [trimmed]);

  return windowTokens;
}
