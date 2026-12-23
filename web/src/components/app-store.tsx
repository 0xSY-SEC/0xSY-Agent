"use client";

import * as React from "react";
import { toast } from "sonner";
import { getMeta, listSessions } from "@/lib/api";
import {
  clampReasoningLevel,
  defaultEffortFor,
  isValidReasoningLevel,
  normalizeReasoningLevels,
  REASONING_STORAGE_KEYS,
  readStorage,
  writeStorage,
} from "@/lib/models";
import type { Meta, ModelInfo, SessionSummary } from "@/lib/types";

interface AppStoreValue {
  meta: Meta | null;
  sessions: SessionSummary[];
  /** True until the first meta + sessions load settles. */
  loading: boolean;
  /** Non-null when the backend could not be reached. */
  error: string | null;
  refreshMeta: () => Promise<Meta | null>;
  refreshSessions: () => Promise<SessionSummary[] | null>;
  refreshAll: () => Promise<void>;
  /** Locally update a session's title in the cached sessions list (rename / `session_meta` SSE). */
  updateSessionTitle: (id: string, title: string) => void;
  /** Session currently open in /chat (drives sidebar highlighting + breadcrumbs). */
  activeChatSessionId: string | null;
  setActiveChatSessionId: React.Dispatch<React.SetStateAction<string | null>>;
  /** Files handed off to the next chat page view (e.g. "发给 Agent 分析" from /traffic/). */
  pendingChatFiles: File[];
  addPendingChatFiles: (files: File[]) => void;
  clearPendingChatFiles: () => void;
  /** Draft prompt handed off with pendingChatFiles: prefilled into the composer, never auto-sent. */
  pendingChatDraft: string | null;
  setPendingChatDraft: (draft: string | null) => void;
  /** Session with an in-flight run (drives delete disabled state). */
  runningSessionId: string | null;
  setRunningSessionId: React.Dispatch<React.SetStateAction<string | null>>;
  /** Currently selected chat model id (persisted in localStorage; defaults to meta.model). */
  selectedModel: string;
  selectedModelInfo: ModelInfo | null;
  /** Currently effective reasoning effort for the selected model (valid for its levels). */
  selectedEffort: string;
  selectModel: (id: string) => void;
  selectEffort: (level: string) => void;
}

const AppStoreContext = React.createContext<AppStoreValue | null>(null);

export function AppStoreProvider({ children }: { children: React.ReactNode }) {
  const [meta, setMeta] = React.useState<Meta | null>(null);
  const [sessions, setSessions] = React.useState<SessionSummary[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [metaError, setMetaError] = React.useState(false);
  const [sessionsError, setSessionsError] = React.useState(false);
  const [activeChatSessionId, setActiveChatSessionId] = React.useState<string | null>(null);
  const [runningSessionId, setRunningSessionId] = React.useState<string | null>(null);
  const [storedModel, setStoredModel] = React.useState<string | null>(null);
  const [storedEffort, setStoredEffort] = React.useState<string | null>(null);

  const metaSeqRef = React.useRef(0);
  const sessionsSeqRef = React.useRef(0);
  const startedRef = React.useRef(false);

  // Hydrate persisted chat model/effort after mount (keeps SSR output deterministic).
  React.useEffect(() => {
    setStoredModel(readStorage(REASONING_STORAGE_KEYS.model));
    setStoredEffort(readStorage(REASONING_STORAGE_KEYS.effort));
  }, []);

  const refreshMeta = React.useCallback(async (): Promise<Meta | null> => {
    const seq = ++metaSeqRef.current;
    try {
      const next = await getMeta();
      if (seq !== metaSeqRef.current) return null;
      setMeta(next);
      setMetaError(false);
      return next;
    } catch {
      if (seq === metaSeqRef.current) setMetaError(true);
      return null;
    }
  }, []);

  const refreshSessions = React.useCallback(async (): Promise<SessionSummary[] | null> => {
    const seq = ++sessionsSeqRef.current;
    try {
      const next = await listSessions();
      if (seq !== sessionsSeqRef.current) return null;
      setSessions(next);
      setSessionsError(false);
      return next;
    } catch {
      if (seq === sessionsSeqRef.current) setSessionsError(true);
      return null;
    }
  }, []);

  const load = React.useCallback(
    async (notify: boolean): Promise<void> => {
      const [nextMeta, nextSessions] = await Promise.all([refreshMeta(), refreshSessions()]);
      setLoading(false);
      if (notify && (nextMeta === null || nextSessions === null)) {
        toast.error("无法连接后端服务", {
          id: "oxsy-api-unreachable",
          description: "请确认 0xSY Agent 后端（oxsy web）已启动",
        });
      }
    },
    [refreshMeta, refreshSessions],
  );

  const refreshAll = React.useCallback(async (): Promise<void> => {
    await load(true);
  }, [load]);

  const updateSessionTitle = React.useCallback((id: string, title: string) => {
    const clean = title.trim();
    if (!id || !clean) return;
    setSessions((prev) => {
      let changed = false;
      const next = prev.map((session) => {
        if (session.id !== id || session.title === clean) return session;
        changed = true;
        return { ...session, title: clean };
      });
      return changed ? next : prev;
    });
  }, []);

  const [pendingChatFiles, setPendingChatFiles] = React.useState<File[]>([]);
  const addPendingChatFiles = React.useCallback((files: File[]) => {
    if (!files || files.length === 0) return;
    setPendingChatFiles((prev) => [...prev, ...files]);
  }, []);
  const clearPendingChatFiles = React.useCallback(() => {
    setPendingChatFiles((prev) => (prev.length === 0 ? prev : []));
  }, []);
  const [pendingChatDraft, setPendingChatDraftState] = React.useState<string | null>(null);
  const setPendingChatDraft = React.useCallback((draft: string | null) => {
    setPendingChatDraftState(draft);
  }, []);

  // Initial fetch: once, even under React StrictMode's double effect invocation.
  React.useEffect(() => {
    if (startedRef.current) return;
    startedRef.current = true;
    void load(true);
  }, [load]);

  const selectedModelInfo = React.useMemo<ModelInfo | null>(() => {
    if (!meta) return null;
    if (storedModel) {
      const found = meta.models.find((entry) => entry.id === storedModel);
      if (found) return found;
    }
    return meta.models.find((entry) => entry.id === meta.model) ?? meta.models[0] ?? null;
  }, [meta, storedModel]);

  const selectedModel = selectedModelInfo?.id ?? meta?.model ?? "";
  const selectedLevels = React.useMemo(
    () => normalizeReasoningLevels(selectedModelInfo?.reasoning_levels),
    [selectedModelInfo],
  );

  const selectedEffort = React.useMemo(() => {
    if (!meta) return "";
    if (storedEffort) {
      return selectedLevels.includes(storedEffort) ? storedEffort : clampReasoningLevel(storedEffort, selectedLevels);
    }
    return defaultEffortFor(meta.reasoning_effort, selectedLevels);
  }, [meta, storedEffort, selectedLevels]);

  const selectModel = React.useCallback(
    (id: string) => {
      if (!meta) return;
      const next = meta.models.find((entry) => entry.id === id);
      if (!next) return;
      const nextLevels = normalizeReasoningLevels(next.reasoning_levels);
      const current = storedEffort ?? selectedEffort ?? meta.reasoning_effort ?? "none";
      const nextEffort = nextLevels.includes(current) ? current : clampReasoningLevel(current, nextLevels);
      setStoredModel(id);
      setStoredEffort(nextEffort);
      writeStorage(REASONING_STORAGE_KEYS.model, id);
      writeStorage(REASONING_STORAGE_KEYS.effort, nextEffort);
    },
    [meta, storedEffort, selectedEffort],
  );

  const selectEffort = React.useCallback(
    (level: string) => {
      if (!meta || !isValidReasoningLevel(level) || !selectedLevels.includes(level)) return;
      setStoredEffort(level);
      writeStorage(REASONING_STORAGE_KEYS.effort, level);
    },
    [meta, selectedLevels],
  );

  const error = metaError || sessionsError ? "无法连接后端服务" : null;

  const value = React.useMemo<AppStoreValue>(
    () => ({
      meta,
      sessions,
      loading,
      error,
      refreshMeta,
      refreshSessions,
      refreshAll,
      updateSessionTitle,
      activeChatSessionId,
      setActiveChatSessionId,
      pendingChatFiles,
      addPendingChatFiles,
      clearPendingChatFiles,
      pendingChatDraft,
      setPendingChatDraft,
      runningSessionId,
      setRunningSessionId,
      selectedModel,
      selectedModelInfo,
      selectedEffort,
      selectModel,
      selectEffort,
    }),
    [
      meta,
      sessions,
      loading,
      error,
      refreshMeta,
      refreshSessions,
      refreshAll,
      updateSessionTitle,
      activeChatSessionId,
      pendingChatFiles,
      addPendingChatFiles,
      clearPendingChatFiles,
      pendingChatDraft,
      setPendingChatDraft,
      runningSessionId,
      selectedModel,
      selectedModelInfo,
      selectedEffort,
      selectModel,
      selectEffort,
    ],
  );

  return <AppStoreContext.Provider value={value}>{children}</AppStoreContext.Provider>;
}

export function useAppStore(): AppStoreValue {
  const context = React.useContext(AppStoreContext);
  if (!context) throw new Error("useAppStore must be used within <AppStoreProvider>");
  return context;
}
