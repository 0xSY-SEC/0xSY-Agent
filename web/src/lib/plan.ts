// Helpers for the main agent's numbered task plan (`update_plan` tool / `plan` session event).

import type { PlanItem, PlanItemStatus, SessionPlan } from "./types";
import { collapseWhitespace, isRecord } from "./utils";

export const MAX_PLAN_ITEMS = 50;

/** Normalize the backend status (tolerant of legacy/alias strings). */
export function normalizePlanStatus(raw: unknown): PlanItemStatus {
  const value = typeof raw === "string" ? raw.trim().toLowerCase().replace(/-/g, "_") : "";
  if (value === "in_progress" || value === "active" || value === "doing" || value === "current") {
    return "in_progress";
  }
  if (value === "completed" || value === "complete" || value === "done" || value === "finished") {
    return "completed";
  }
  return "pending";
}

/** Normalize one raw plan item (`{step|title|content, status, note|detail|progress}` or string). */
export function normalizePlanItem(raw: unknown): PlanItem | null {
  if (typeof raw === "string") {
    const step = collapseWhitespace(raw);
    return step ? { step, status: "pending" } : null;
  }
  if (!isRecord(raw)) return null;
  const rawStep = raw.step ?? raw.title ?? raw.content;
  const step = typeof rawStep === "string" ? collapseWhitespace(rawStep) : "";
  if (!step) return null;
  const rawNote = raw.note ?? raw.detail ?? raw.progress;
  const note = typeof rawNote === "string" ? collapseWhitespace(rawNote) : "";
  return { step, status: normalizePlanStatus(raw.status), ...(note ? { note } : {}) };
}

/**
 * Normalize a raw plan (`{items: [...]}` / `{plan: [...]}` / array). Returns `null` when the
 * plan is missing, malformed or empty (`plan: []` clears the plan).
 */
export function normalizePlan(raw: unknown): SessionPlan | null {
  let rawItems: unknown = null;
  if (Array.isArray(raw)) rawItems = raw;
  else if (isRecord(raw)) rawItems = raw.items ?? raw.plan ?? null;
  if (!Array.isArray(rawItems)) return null;
  const items: PlanItem[] = [];
  for (const entry of rawItems.slice(0, MAX_PLAN_ITEMS)) {
    const item = normalizePlanItem(entry);
    if (item) items.push(item);
  }
  if (items.length === 0) return null;
  const updatedAt =
    isRecord(raw) && typeof raw.updated_at_ms === "number" && Number.isFinite(raw.updated_at_ms)
      ? raw.updated_at_ms
      : undefined;
  return { items, ...(updatedAt !== undefined ? { updated_at_ms: updatedAt } : {}) };
}

export interface PlanProgress {
  total: number;
  completed: number;
  inProgress: number;
  pending: number;
  /** 0-based index of the first `in_progress` step, or -1 when none. */
  currentIndex: number;
  /** Completion ratio in 0..100 (integer). */
  percent: number;
}

/** Aggregate progress numbers for rendering the plan checklist. */
export function planProgress(plan: SessionPlan | null | undefined): PlanProgress {
  const items = plan?.items ?? [];
  const total = items.length;
  let completed = 0;
  let inProgress = 0;
  let currentIndex = -1;
  for (let index = 0; index < items.length; index += 1) {
    const status = items[index].status;
    if (status === "completed") completed += 1;
    else if (status === "in_progress") {
      inProgress += 1;
      if (currentIndex < 0) currentIndex = index;
    }
  }
  const pending = Math.max(0, total - completed - inProgress);
  const percent = total > 0 ? Math.round((completed / total) * 100) : 0;
  return { total, completed, inProgress, pending, currentIndex, percent };
}
