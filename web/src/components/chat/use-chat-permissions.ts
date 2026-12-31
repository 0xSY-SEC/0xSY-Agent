"use client";

import * as React from "react";
import { toast } from "sonner";
import { isPermissionGoneError, postPermissionDecision } from "@/lib/api";
import { isStaleScopeError } from "@/lib/api-scope";
import type { PermissionDecision } from "@/lib/types";
import { errorMessage } from "@/lib/utils";
import { PERMISSION_DISMISS_DELAY_MS, patchPendingPermission, removePendingPermission } from "./chat-page-helpers";
import type { PendingPermission } from "./permission-approval-card";

export interface UseChatPermissionsParams {
  activeId: string | null;
  activeSessionProjectRef: React.RefObject<string | null>;
}

export function useChatPermissions({ activeId, activeSessionProjectRef }: UseChatPermissionsParams) {
  // Pending interactive tool-permission approvals keyed by session id; only the active session renders.
  const [pendingPermissions, setPendingPermissions] = React.useState<Record<string, PendingPermission[]>>({});
  /** Request ids with an in-flight `POST /permission` (double-submit guard). */
  const permissionSubmittingRef = React.useRef<Set<string>>(new Set());
  /** Timeout ids scheduled to remove locally-expired permission cards after a 409/404. */
  const permissionDismissTimersRef = React.useRef<Set<number>>(new Set());
  /** Latest pending-permission map mirrored for async decision handlers. */
  const pendingPermissionsRef = React.useRef<Record<string, PendingPermission[]>>(pendingPermissions);
  pendingPermissionsRef.current = pendingPermissions;
  /** Drop pending permission cards (all sessions, or one session) and cancel their removal timers. */
  const clearPendingPermissions = React.useCallback((sessionId?: string) => {
    if (sessionId) {
      setPendingPermissions((prev) => {
        if (!(sessionId in prev)) return prev;
        const copy = { ...prev };
        delete copy[sessionId];
        return copy;
      });
      return;
    }
    for (const timer of permissionDismissTimersRef.current) window.clearTimeout(timer);
    permissionDismissTimersRef.current.clear();
    setPendingPermissions((prev) => (Object.keys(prev).length === 0 ? prev : {}));
  }, []);

  const activePendingPermissions = React.useMemo(
    () => (activeId ? (pendingPermissions[activeId] ?? []).filter((item) => item.sessionId === activeId) : []),
    [pendingPermissions, activeId],
  );

  // biome-ignore lint/correctness/useExhaustiveDependencies: hook params are stable refs/setters from ChatPage; project refs are read at call time.
  const handlePermissionDecide = React.useCallback(async (request: PendingPermission, decision: PermissionDecision) => {
    const { sessionId, requestId } = request;
    if (!sessionId || !requestId) return;
    if (permissionSubmittingRef.current.has(requestId)) return;
    permissionSubmittingRef.current.add(requestId);
    setPendingPermissions((prev) =>
      patchPendingPermission(prev, sessionId, requestId, {
        submitting: true,
        submittingDecision: decision,
        error: undefined,
      }),
    );
    const requestedProjectId = activeSessionProjectRef.current;
    try {
      await postPermissionDecision(sessionId, requestId, decision, undefined, requestedProjectId);
      permissionSubmittingRef.current.delete(requestId);
      // The matching `permission_resolved` event may already have removed the card.
      setPendingPermissions((prev) => removePendingPermission(prev, sessionId, requestId));
    } catch (error) {
      permissionSubmittingRef.current.delete(requestId);
      // The card was already removed (abort, timeout or another tab resolved it): skip stale errors.
      const stillPresent = (pendingPermissionsRef.current[sessionId] ?? []).some(
        (item) => item.requestId === requestId,
      );
      if (!stillPresent) return;
      if (
        isStaleScopeError(
          error,
          { projectId: requestedProjectId, sessionId },
          { projectId: activeSessionProjectRef.current, sessionId },
        )
      ) {
        // 403 from a superseded project/session scope: drop silently without sticking the card.
        setPendingPermissions((prev) =>
          patchPendingPermission(prev, sessionId, requestId, {
            submitting: false,
            submittingDecision: undefined,
            error: undefined,
          }),
        );
        return;
      }
      if (isPermissionGoneError(error)) {
        // 409 (expired / already resolved) or 404 (unknown request): show 已过期, then close.
        toast.error("权限请求已过期", {
          id: `permission-gone-${requestId}`,
          description: "该请求已超时、被取消或已处理，卡片将自动关闭",
        });
        setPendingPermissions((prev) =>
          patchPendingPermission(prev, sessionId, requestId, {
            submitting: false,
            submittingDecision: undefined,
            error: undefined,
            expired: true,
          }),
        );
        const timer = window.setTimeout(() => {
          permissionDismissTimersRef.current.delete(timer);
          setPendingPermissions((prev) => removePendingPermission(prev, sessionId, requestId));
        }, PERMISSION_DISMISS_DELAY_MS);
        permissionDismissTimersRef.current.add(timer);
      } else {
        const message = errorMessage(error);
        setPendingPermissions((prev) =>
          patchPendingPermission(prev, sessionId, requestId, {
            submitting: false,
            submittingDecision: undefined,
            error: `提交失败：${message}`,
          }),
        );
        toast.error("提交权限决定失败", { description: message });
      }
    }
  }, []);

  const handlePermissionDismiss = React.useCallback((request: PendingPermission) => {
    permissionSubmittingRef.current.delete(request.requestId);
    setPendingPermissions((prev) => removePendingPermission(prev, request.sessionId, request.requestId));
  }, []);

  return {
    setPendingPermissions,
    activePendingPermissions,
    clearPendingPermissions,
    handlePermissionDecide,
    handlePermissionDismiss,
    permissionSubmittingRef,
    permissionDismissTimersRef,
  };
}
