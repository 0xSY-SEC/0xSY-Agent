// Session engagement mode helpers (red-team vs SRC security-review workflows).

import { readStorage, writeStorage } from "./models";
import type { EngagementMode } from "./types";

export const ENGAGEMENT_MODES: EngagementMode[] = ["red_team", "src"];

export const ENGAGEMENT_MODE_STORAGE_KEY = "oxsy.engagementMode";

const MODE_LABELS: Record<EngagementMode, string> = {
  red_team: "红队模式",
  src: "SRC 模式",
};

const MODE_SHORT_LABELS: Record<EngagementMode, string> = {
  red_team: "红队",
  src: "SRC",
};

const MODE_DESCRIPTIONS: Record<EngagementMode, string> = {
  red_team: "完整红队流程：漏洞利用、后渗透、横向移动与拿 flag",
  src: "逐路径安全评审：覆盖站点地图每个路径并验证 PoC，禁止后渗透与写入型利用",
};

const MODE_BADGE_CLASSES: Record<EngagementMode, string> = {
  red_team: "border-red-500/30 bg-red-500/10 text-red-600 dark:text-red-400",
  src: "border-sky-500/30 bg-sky-500/10 text-sky-600 dark:text-sky-400",
};

/** Normalize any backend/storage value into a known mode (`src` or legacy `sr`; otherwise red_team). */
export function normalizeEngagementMode(raw: unknown): EngagementMode {
  if (typeof raw !== "string") return "red_team";
  const value = raw.trim().toLowerCase();
  return value === "src" || value === "sr" ? "src" : "red_team";
}

export function engagementModeLabel(mode: EngagementMode): string {
  return MODE_LABELS[mode];
}

export function engagementModeShortLabel(mode: EngagementMode): string {
  return MODE_SHORT_LABELS[mode];
}

export function engagementModeDescription(mode: EngagementMode): string {
  return MODE_DESCRIPTIONS[mode];
}

export function engagementModeBadgeClass(mode: EngagementMode): string {
  return MODE_BADGE_CLASSES[mode];
}

/** Last mode the user picked for new sessions (localStorage); null when unset or unrecognized. */
export function readStoredEngagementMode(): EngagementMode | null {
  const raw = readStorage(ENGAGEMENT_MODE_STORAGE_KEY)?.trim().toLowerCase();
  if (raw === "src" || raw === "sr") return "src";
  if (raw === "red_team") return "red_team";
  return null;
}

export function writeStoredEngagementMode(mode: EngagementMode): void {
  writeStorage(ENGAGEMENT_MODE_STORAGE_KEY, mode);
}
