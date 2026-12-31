"use client";

import * as React from "react";
import { toast } from "sonner";
import { continueSession } from "@/lib/api";
import { isStaleScopeError } from "@/lib/api-scope";
import { errorMessage } from "@/lib/utils";
import { AUTO_CONTINUE_COUNTDOWN_SECONDS, AUTO_CONTINUE_MAX_ATTEMPTS, autoContinueEnabled } from "./chat-page-helpers";

export interface UseChatAutoContinueParams {
  activeId: string | null;
  activeIdRef: React.RefObject<string | null>;
  activeSessionProjectRef: React.RefObject<string | null>;
  interruptionSig: string | null;
  interruptedSigRef: React.RefObject<string | null>;
  running: boolean;
  loadingSession: boolean;
  continuing: boolean;
  setContinuing: React.Dispatch<React.SetStateAction<boolean>>;
  autoContinuing: boolean;
  setAutoContinuing: React.Dispatch<React.SetStateAction<boolean>>;
  autoContinue: { sig: string; secondsLeft: number } | null;
  setAutoContinue: React.Dispatch<React.SetStateAction<{ sig: string; secondsLeft: number } | null>>;
  setInterrupted: React.Dispatch<React.SetStateAction<{ reason: string | null; at: number } | null>>;
  continuingRef: React.RefObject<boolean>;
  userStopRef: React.RefObject<string | null>;
  autoContinueInFlightRef: React.RefObject<boolean>;
  autoContinueAttemptsRef: React.RefObject<{ sig: string | null; count: number }>;
  autoContinueCancelledSigRef: React.RefObject<string | null>;
  autoContinueFailedSigRef: React.RefObject<string | null>;
  autoContinueStartedSigRef: React.RefObject<string | null>;
}

export function useChatAutoContinue({
  activeId,
  activeIdRef,
  activeSessionProjectRef,
  interruptionSig,
  interruptedSigRef,
  running,
  loadingSession,
  continuing,
  setContinuing,
  autoContinuing,
  setAutoContinuing,
  autoContinue,
  setAutoContinue,
  setInterrupted,
  continuingRef,
  userStopRef,
  autoContinueInFlightRef,
  autoContinueAttemptsRef,
  autoContinueCancelledSigRef,
  autoContinueFailedSigRef,
  autoContinueStartedSigRef,
}: UseChatAutoContinueParams) {
  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
  const continueRun = React.useCallback(async (auto: boolean) => {
    const id = activeIdRef.current;
    if (!id || continuingRef.current) return;
    continuingRef.current = true;
    if (auto) setAutoContinuing(true);
    else setContinuing(true);
    const requestedProjectId = activeSessionProjectRef.current;
    try {
      await continueSession(id, requestedProjectId);
      if (activeIdRef.current !== id) return;
      // `run_start` on the SSE stream will also clear this and mark the session running.
      setInterrupted(null);
    } catch (error) {
      if (activeIdRef.current !== id) return;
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
      if (auto) {
        // Stop the auto path on failure: keep the manual banner (and its toast) instead.
        const sig = interruptedSigRef.current;
        if (sig) autoContinueFailedSigRef.current = sig;
        setAutoContinue(null);
      }
      toast.error(auto ? "自动续跑失败" : "继续运行失败", { description: errorMessage(error) });
    } finally {
      continuingRef.current = false;
      if (activeIdRef.current === id) {
        if (auto) setAutoContinuing(false);
        else setContinuing(false);
      }
    }
  }, []);

  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
  const handleContinue = React.useCallback(() => {
    // Manual action takes over: cancel any pending countdown and do not re-arm it for this interruption.
    const sig = interruptedSigRef.current;
    if (sig) autoContinueCancelledSigRef.current = sig;
    setAutoContinue(null);
    void continueRun(false);
  }, [continueRun]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
  const handleCancelAutoContinue = React.useCallback(() => {
    const sig = interruptedSigRef.current;
    if (sig) autoContinueCancelledSigRef.current = sig;
    setAutoContinue(null);
  }, []);

  // Start an auto-continue countdown once per interruption when the session is idle and eligible.
  // Auto-continue is opt-in (default off); the manual "继续运行" banner stays available always.
  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
  React.useEffect(() => {
    if (!autoContinueEnabled()) return;
    if (!interruptionSig || !activeId || running || loadingSession) return;
    if (continuing || autoContinuing || continuingRef.current || autoContinueInFlightRef.current) return;
    if (userStopRef.current === activeId) return;
    if (autoContinueStartedSigRef.current === interruptionSig) return;
    if (autoContinueCancelledSigRef.current === interruptionSig) return;
    if (autoContinueFailedSigRef.current === interruptionSig) return;
    const attempts = autoContinueAttemptsRef.current;
    if (attempts.sig === interruptionSig && attempts.count >= AUTO_CONTINUE_MAX_ATTEMPTS) return;
    autoContinueStartedSigRef.current = interruptionSig;
    setAutoContinue({ sig: interruptionSig, secondsLeft: AUTO_CONTINUE_COUNTDOWN_SECONDS });
  }, [interruptionSig, activeId, running, loadingSession, continuing, autoContinuing]);

  // Drop any stale countdown once the interruption resolves or the session changes.
  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
  React.useEffect(() => {
    if (!interruptionSig) setAutoContinue(null);
  }, [interruptionSig]);

  const autoContinueCounting = Boolean(
    autoContinue && interruptionSig && autoContinue.sig === interruptionSig && !running,
  );
  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
  React.useEffect(() => {
    if (!autoContinueCounting) return;
    const timer = window.setInterval(() => {
      setAutoContinue((prev) => {
        if (!prev) return prev;
        return prev.secondsLeft > 0 ? { ...prev, secondsLeft: prev.secondsLeft - 1 } : prev;
      });
    }, 1000);
    return () => window.clearInterval(timer);
  }, [autoContinueCounting]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; dependency lists are preserved verbatim from the original component.
  React.useEffect(() => {
    if (!autoContinue || autoContinue.secondsLeft > 0) return;
    if (autoContinue.sig !== interruptionSig) {
      setAutoContinue(null);
      return;
    }
    if (running || continuingRef.current || autoContinueInFlightRef.current) return;
    if (userStopRef.current && userStopRef.current === activeIdRef.current) {
      setAutoContinue(null);
      return;
    }
    const sig = autoContinue.sig;
    const attempts = autoContinueAttemptsRef.current;
    const count = attempts.sig === sig ? attempts.count : 0;
    if (count >= AUTO_CONTINUE_MAX_ATTEMPTS) {
      autoContinueFailedSigRef.current = sig;
      setAutoContinue(null);
      return;
    }
    autoContinueAttemptsRef.current = { sig, count: count + 1 };
    autoContinueInFlightRef.current = true;
    setAutoContinue(null);
    void continueRun(true).finally(() => {
      autoContinueInFlightRef.current = false;
    });
  }, [autoContinue, interruptionSig, running, continueRun]);

  return { continueRun, handleContinue, handleCancelAutoContinue };
}
