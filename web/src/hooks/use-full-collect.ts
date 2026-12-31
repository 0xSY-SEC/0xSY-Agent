"use client";

import * as React from "react";
import {
  cancelFullCollectTask,
  type FullCollectTask,
  getFullCollectTask,
  isCollectTaskActive,
  type StartFullCollectInput,
  startFullCollect,
} from "@/lib/assets";
import { errorMessage, isAbortError } from "@/lib/utils";

const POLL_INTERVAL_MS = 1500;

export interface UseFullCollectOptions {
  projectId: string;
  sessionId?: string | null;
  /** Called whenever the task snapshot changes (progress tick / start / terminal). */
  onUpdate?: () => void;
}

export interface UseFullCollectResult {
  task: FullCollectTask | null;
  starting: boolean;
  cancelling: boolean;
  error: string | null;
  active: boolean;
  start: (input: Omit<StartFullCollectInput, "project_id" | "session_id">) => Promise<boolean>;
  cancel: () => Promise<void>;
  clearError: () => void;
}

/** Local state + polling for the one-click full collection task (project scoped). */
export function useFullCollect({ projectId, sessionId = null, onUpdate }: UseFullCollectOptions): UseFullCollectResult {
  const [task, setTask] = React.useState<FullCollectTask | null>(null);
  const [starting, setStarting] = React.useState(false);
  const [cancelling, setCancelling] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const onUpdateRef = React.useRef(onUpdate);
  onUpdateRef.current = onUpdate;
  const taskId = task?.id ?? null;
  const active = Boolean(task && isCollectTaskActive(task.status));
  const taskStatus = task?.status ?? null;

  // Project switch: drop the previous project's task.
  // biome-ignore lint/correctness/useExhaustiveDependencies: projectId/sessionId are deliberate resets
  React.useEffect(() => {
    setTask(null);
    setError(null);
    setStarting(false);
    setCancelling(false);
  }, [projectId, sessionId]);

  const start = React.useCallback(
    async (input: Omit<StartFullCollectInput, "project_id" | "session_id">): Promise<boolean> => {
      if (starting) return false;
      setStarting(true);
      setError(null);
      try {
        const next = await startFullCollect({
          ...input,
          project_id: projectId,
          session_id: sessionId,
        });
        setTask(next);
        onUpdateRef.current?.();
        return true;
      } catch (err) {
        setError(errorMessage(err));
        return false;
      } finally {
        setStarting(false);
      }
    },
    [projectId, sessionId, starting],
  );

  const cancel = React.useCallback(async () => {
    if (!taskId || cancelling) return;
    setCancelling(true);
    setError(null);
    try {
      const next = await cancelFullCollectTask(taskId, { project_id: projectId, session_id: sessionId });
      setTask((prev) => (prev && prev.id === taskId ? next : prev));
      onUpdateRef.current?.();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setCancelling(false);
    }
  }, [cancelling, projectId, sessionId, taskId]);

  React.useEffect(() => {
    if (!taskId || !taskStatus || !isCollectTaskActive(taskStatus)) return;
    let disposed = false;
    let inFlight = false;
    const timer = window.setInterval(() => {
      if (disposed || inFlight) return;
      if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
      inFlight = true;
      getFullCollectTask(taskId, { project_id: projectId, session_id: sessionId })
        .then((next) => {
          if (disposed) return;
          setTask(next);
          onUpdateRef.current?.();
        })
        .catch((err: unknown) => {
          if (disposed || isAbortError(err)) return;
          setError(errorMessage(err));
        })
        .finally(() => {
          inFlight = false;
        });
    }, POLL_INTERVAL_MS);
    return () => {
      disposed = true;
      window.clearInterval(timer);
    };
  }, [projectId, sessionId, taskId, taskStatus]);

  return {
    task,
    starting,
    cancelling,
    error,
    active,
    start,
    cancel,
    clearError: React.useCallback(() => setError(null), []),
  };
}
