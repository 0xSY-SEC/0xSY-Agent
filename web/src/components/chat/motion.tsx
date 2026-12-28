"use client";

import * as React from "react";
import { cn } from "@/lib/utils";

export function ShimmerLabel({
  children,
  active = true,
  className,
}: {
  children: React.ReactNode;
  active?: boolean;
  className?: string;
}) {
  return <span className={cn(active && "oxsy-shimmer-text", className)}>{children}</span>;
}

/**
 * Digit/label roll (Alma `mgRoll` simplified): right-aligned character cells keyed by place
 * from the right, glyph span keyed by its character so changed places slide up over 260ms.
 * Pure CSS keyframes on mount only — no timers, no state, zero work at rest.
 */
export const RollText = React.memo(function RollText({ text, className }: { text: string; className?: string }) {
  const chars = React.useMemo(() => Array.from(text), [text]);
  return (
    <span className={cn("oxsy-roll inline-flex items-baseline", className)}>
      <span className="sr-only">{text}</span>
      <span aria-hidden="true" className="inline-flex items-baseline">
        {chars.map((ch, idx) => {
          const place = chars.length - idx;
          return (
            <span key={place} className="oxsy-roll-cell">
              <span key={ch} className="oxsy-roll-in">
                {ch}
              </span>
            </span>
          );
        })}
      </span>
    </span>
  );
});

/** Cross-pop icon slot: when `iconKey` changes, the new glyph scales 0.65 -> 1 with fade over 260ms. */
export function IconSwap({
  iconKey,
  children,
  className,
}: {
  iconKey: string;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <span className={cn("oxsy-icon-host", className)}>
      <span key={iconKey} className="oxsy-icon-in">
        {children}
      </span>
    </span>
  );
}

/** 3x3 diagonal breathing dot grid for background/subagent activity (pure CSS staggered pulse). */
export function DotWave({ className }: { className?: string }) {
  return (
    <span className={cn("inline-grid shrink-0 grid-cols-3 gap-[2px]", className)} aria-hidden="true">
      {[0, 1, 2].flatMap((r) =>
        [0, 1, 2].map((c) => (
          <span
            key={`${r}-${c}`}
            className="size-[2px] rounded-full bg-current animate-pulse motion-reduce:animate-none"
            style={{ animationDelay: `${(r + c) * 0.16}s`, animationDuration: "2s" }}
          />
        )),
      )}
    </span>
  );
}

// --- LoadingOrb: 3D dotted "solving" sphere (rubik-slice motion, Alma thinking-orb preset) ---

const ORB_MOVES_COUNT = 14;
const ORB_RINGS = 4;
const ORB_LON = 12;
const ORB_STEP = 0.42;
const ORB_PAUSE = 1.2;
const ORB_SPEED = 1.95;

function orbHash(o: number, n: number): number {
  const s = Math.sin(o * 12.9898 + n * 78.233) * 43758.5453;
  return s - Math.floor(s);
}

const ORB_MOVES = Array.from({ length: ORB_MOVES_COUNT }, (_, i) => {
  const axis = Math.min(2, Math.floor(orbHash(i, 2.3) * 3));
  const lo = -1 + 0.5 * Math.min(3, Math.floor(orbHash(i, 5.9) * 4));
  const sign = orbHash(i, 7.7) < 0.5 ? -1 : 1;
  return { axis, lo, hi: lo + 0.5, ang: (sign * Math.PI) / 2 };
});

const ORB_BASE_POINTS = (() => {
  const pts: Array<[number, number, number]> = [];
  for (let k = 0; k <= ORB_RINGS; k += 1) {
    const D = -Math.PI / 2 + (k / ORB_RINGS) * Math.PI;
    const ci = Math.cos(D);
    const di = Math.sin(D);
    const cnt = Math.max(1, Math.round(Math.abs(ci) * ORB_LON));
    for (let q = 0; q < cnt && pts.length < 30; q += 1) {
      const f = (q / cnt) * 2 * Math.PI;
      pts.push([ci * Math.cos(f), di, ci * Math.sin(f)]);
    }
  }
  return pts;
})();

interface ProjectedDot {
  x: number;
  y: number;
  z: number;
  r: number;
  alpha: number;
}

function drawOrb(ctx: CanvasRenderingContext2D, size: number, color: string, elapsedSec: number) {
  ctx.clearRect(0, 0, size, size);
  ctx.fillStyle = color;
  const s = elapsedSec * ORB_SPEED;
  const half = 10;
  const radius = half * 0.82;
  const pitch = 0.35 + 0.1 * Math.sin(s * 0.9);
  const sinN = Math.sin(pitch);
  const cosN = Math.cos(pitch);
  const sinO = Math.sin(s * 0.55);
  const cosO = Math.cos(s * 0.55);

  const amount = new Array<number>(ORB_MOVES_COUNT).fill(0);
  let active = -1;
  const cycle = 2 * ORB_MOVES_COUNT * ORB_STEP + ORB_PAUSE;
  const e = ((s % cycle) + cycle) % cycle;
  if (e < 2 * ORB_MOVES_COUNT * ORB_STEP) {
    const l = Math.floor(e / ORB_STEP);
    const v = (e - l * ORB_STEP) / ORB_STEP;
    const x = 1 - (1 - Math.min(1, v / 0.7)) ** 3;
    if (l < ORB_MOVES_COUNT) {
      for (let g = 0; g < l; g += 1) amount[g] = 1;
      amount[l] = x;
      active = l;
    } else {
      const g0 = 2 * ORB_MOVES_COUNT - 1 - l;
      for (let u = 0; u < g0; u += 1) amount[u] = 1;
      amount[g0] = 1 - x;
      active = g0;
    }
  }

  const dots: ProjectedDot[] = [];
  for (const [ax, ay, az] of ORB_BASE_POINTS) {
    let a = ax;
    let t = ay;
    let z = az;
    let hot = false;
    for (let m = 0; m < ORB_MOVES.length; m += 1) {
      if (amount[m] <= 0) continue;
      const mv = ORB_MOVES[m];
      const coord = mv.axis === 0 ? a : mv.axis === 1 ? t : z;
      if (coord < mv.lo || coord >= mv.hi) continue;
      if (m === active) hot = true;
      const ang = mv.ang * amount[m];
      const cs = Math.cos(ang);
      const sn = Math.sin(ang);
      if (mv.axis === 0) {
        const nt = t * cs - z * sn;
        z = t * sn + z * cs;
        t = nt;
      } else if (mv.axis === 1) {
        const na = a * cs + z * sn;
        z = -a * sn + z * cs;
        a = na;
      } else {
        const na = a * cs - t * sn;
        t = a * sn + t * cs;
        a = na;
      }
    }
    const g = a * cosO + z * sinO;
    const u = -a * sinO + z * cosO;
    const h = t * cosN - u * sinN;
    const depth = t * sinN + u * cosN;
    const I = (depth + 1) / 2;
    const rr = 1.14 + 3.23 * I + (hot ? 0.57 : 0);
    const ink = 0.62 - 0.54 * I - (hot ? 0.14 : 0);
    dots.push({
      x: half + g * radius,
      y: half - h * radius,
      z: depth,
      r: Math.max(0.85, rr * 0.34),
      alpha: Math.min(0.96, Math.max(0.22, 1 - ink)),
    });
  }

  dots.sort((p, q) => p.z - q.z);
  const scale = size / 20;
  for (const d of dots) {
    ctx.globalAlpha = d.alpha;
    ctx.beginPath();
    ctx.arc(d.x * scale, d.y * scale, d.r * scale, 0, Math.PI * 2);
    ctx.fill();
  }
  ctx.globalAlpha = 1;
}

export function LoadingOrb({ size = 20, className }: { size?: number; className?: string }) {
  const canvasRef = React.useRef<HTMLCanvasElement>(null);

  React.useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    let raf = 0;
    let disposed = false;
    let color = "currentColor";
    let dpr = 1;
    let accumMs = 0;
    let lastTs: number | null = null;

    const applyColorAndSize = () => {
      dpr = window.devicePixelRatio || 1;
      canvas.width = Math.round(size * dpr);
      canvas.height = Math.round(size * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      color = window.getComputedStyle(canvas).color || "currentColor";
    };

    applyColorAndSize();
    const media = window.matchMedia("(prefers-reduced-motion: reduce)");
    let reduceMotion = media.matches;

    const frame = (ts: number) => {
      if (disposed) return;
      if (lastTs !== null && !document.hidden) {
        accumMs += Math.min(ts - lastTs, 250);
      }
      lastTs = ts;
      drawOrb(ctx, size, color, accumMs / 1000);
      if (!reduceMotion && !document.hidden) {
        raf = requestAnimationFrame(frame);
      } else {
        raf = 0;
        lastTs = null;
      }
    };

    const start = () => {
      if (!reduceMotion && !document.hidden && raf === 0) {
        lastTs = null;
        raf = requestAnimationFrame(frame);
      } else if (reduceMotion) {
        drawOrb(ctx, size, color, 0.4);
      }
    };

    const onVisibility = () => {
      if (document.hidden) {
        if (raf) cancelAnimationFrame(raf);
        raf = 0;
        lastTs = null;
      } else {
        start();
      }
    };

    const onMotionChange = () => {
      reduceMotion = media.matches;
      if (raf) cancelAnimationFrame(raf);
      raf = 0;
      lastTs = null;
      start();
    };

    const themeObserver = new MutationObserver(() => {
      applyColorAndSize();
      if (reduceMotion) drawOrb(ctx, size, color, 0.4);
    });
    themeObserver.observe(document.documentElement, { attributes: true, attributeFilter: ["class"] });
    document.addEventListener("visibilitychange", onVisibility);
    media.addEventListener("change", onMotionChange);

    start();

    return () => {
      disposed = true;
      if (raf) cancelAnimationFrame(raf);
      themeObserver.disconnect();
      document.removeEventListener("visibilitychange", onVisibility);
      media.removeEventListener("change", onMotionChange);
    };
  }, [size]);

  return (
    <canvas
      ref={canvasRef}
      tabIndex={-1}
      aria-hidden="true"
      style={{ width: size, height: size }}
      className={cn("shrink-0 text-foreground opacity-85", className)}
    />
  );
}
