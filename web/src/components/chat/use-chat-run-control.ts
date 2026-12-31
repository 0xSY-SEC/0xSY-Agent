"use client";

import * as React from "react";
import { toast } from "sonner";
import { abortSession, stopTask } from "@/lib/api";
import { isStaleScopeError } from "@/lib/api-scope";
import type { SubagentEntry } from "@/lib/subagent";
import { errorMessage } from "@/lib/utils";

export interface UseChatRunControlParams {
  activeIdRef: React.RefObject<string | null>;
  activeSessionProjectRef: React.RefObject<string | null>;
  userStopRef: React.RefObject<string | null>;
  resumedRunSessionRef: React.RefObject<string | null>;
  interruptedSigRef: React.RefObject<string | null>;
  autoContinueCancelledSigRef: React.RefObject<string | null>;
  setAutoContinue: React.Dispatch<React.SetStateAction<{ sig: string; secondsLeft: number } | null>>;
  stoppingRef: React.RefObject<boolean>;
  setStopping: React.Dispatch<React.SetStateAction<boolean>>;
  clearPendingPermissions: (sessionId?: string) => void;
  stoppingTaskIdRef: React.RefObject<string | null>;
  setStoppingTaskId: React.Dispatch<React.SetStateAction<string | null>>;
  refreshTasks: (sessionId: string) => Promise<void>;
}

export function useChatRunControl({
  activeIdRef,
  activeSessionProjectRef,
  userStopRef,
  resumedRunSessionRef,
  interruptedSigRef,
  autoContinueCancelledSigRef,
  setAutoContinue,
  stoppingRef,
  setStopping,
  clearPendingPermissions,
  stoppingTaskIdRef,
  setStoppingTaskId,
  refreshTasks,
}: UseChatRunControlParams) {
  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
  const stop = React.useCallback(async () => {
    const id = activeIdRef.current;
    if (!id) return;
    // Repeated clicks while stopping deliberately re-send the abort request (the composer keeps
    // the stop button enabled while `stopping` is true).
    // Explicit user stop suppresses auto-continue for this session until a new user run.
    userStopRef.current = id;
    resumedRunSessionRef.current = null;
    const sig = interruptedSigRef.current;
    if (sig) autoContinueCancelledSigRef.current = sig;
    setAutoContinue(null);
    stoppingRef.current = true;
    setStopping(true);
    const requestedProjectId = activeSessionProjectRef.current;
    try {
      const res = await abortSession(id, requestedProjectId);
      // Abort cancels every pending approval waiter for this session on the backend.
      clearPendingPermissions(id);
      if (activeIdRef.current !== id) return;
      if (!res.was_running) {
        // Nothing to cancel on the server: don't leave the stop button stuck.
        stoppingRef.current = false;
        setStopping(false);
      }
      // Otherwise keep stop disabled until the `done` (cancelled) event closes the run.
    } catch (error) {
      if (activeIdRef.current !== id) return;
      stoppingRef.current = false;
      setStopping(false);
      // 403 for a superseded project scope is expected after a project switch: drop silently.
      if (
        isStaleScopeError(
          error,
          { projectId: requestedProjectId, sessionId: id },
          { projectId: activeSessionProjectRef.current, sessionId: id },
        )
      ) {
        return;
      }
      toast.error("停止失败", { description: errorMessage(error) });
    }
  }, [clearPendingPermissions]);
  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
  const handleStopTask = React.useCallback(
    async (entry: SubagentEntry) => {
      const sessionId = activeIdRef.current;
      const taskId = entry.task?.id ?? entry.agentId;
      if (!sessionId || !taskId || stoppingTaskIdRef.current) return;
      stoppingTaskIdRef.current = taskId;
      setStoppingTaskId(taskId);
      try {
        await stopTask(sessionId, taskId);
        if (activeIdRef.current === sessionId) void refreshTasks(sessionId);
      } catch (error) {
        toast.error("停止子智能体失败", { description: errorMessage(error) });
      } finally {
        if (stoppingTaskIdRef.current === taskId) {
          stoppingTaskIdRef.current = null;
          setStoppingTaskId(null);
        }
      }
    },
    [refreshTasks],
  );

  return { stop, handleStopTask };
}
