"use client";

import * as React from "react";
import { toast } from "sonner";
import {
  createProject as apiCreateProject,
  deleteProject as apiDeleteProject,
  updateProject as apiUpdateProject,
  getMeta,
  listProjects,
  listSessions,
} from "@/lib/api";
import { CONFIG_SAVED_EVENT } from "@/lib/config-api";
import {
  ENGAGEMENT_MODES,
  normalizeEngagementMode,
  readStoredEngagementMode,
  writeStoredEngagementMode,
} from "@/lib/engagement";
import {
  clampReasoningLevel,
  defaultEffortFor,
  isValidReasoningLevel,
  normalizeReasoningLevels,
  REASONING_STORAGE_KEYS,
  readStorage,
  writeStorage,
} from "@/lib/models";
import {
  ACTIVE_PROJECT_STORAGE_KEY,
  pickFallbackProject,
  readUrlProjectId,
  resolveActiveProjectId,
} from "@/lib/projects";
import type {
  EngagementMode,
  Meta,
  ModelInfo,
  ProjectInput,
  ProjectSummary,
  SessionSummary,
  UpdateProjectInput,
} from "@/lib/types";
import { errorMessage } from "@/lib/utils";

export interface SetActiveProjectOptions {
  /** Mirror the selection into `?project=` via history.replaceState (default true). */
  syncUrl?: boolean;
  /** Keep an existing `?session=` param when syncing the URL (default false: switching projects closes the session). */
  preserveSession?: boolean;
}

interface AppStoreValue {
  meta: Meta | null;
  sessions: SessionSummary[];
  /** True until the first meta + projects + sessions load settles. */
  loading: boolean;
  /** True while a `GET /api/projects` fetch is in flight. */
  projectsLoading: boolean;
  /** True while the current project's session list is being fetched. */
  sessionsLoading: boolean;
  /** Non-null when the backend could not be reached. */
  error: string | null;
  /** Backend-provided reason for the latest failed project session-list request (400/403 etc.). */
  sessionsErrorDetail: string | null;
  /** True when the latest `/api/meta` fetch failed (even if an older `meta` snapshot is kept). */
  metaError: boolean;
  /** Error detail from the latest failed `/api/meta` fetch. */
  metaErrorDetail: string | null;
  refreshMeta: () => Promise<Meta | null>;
  refreshSessions: () => Promise<SessionSummary[] | null>;
  refreshProjects: () => Promise<ProjectSummary[] | null>;
  refreshAll: () => Promise<void>;
  /** All projects known to the backend (from `GET /api/projects`). */
  projects: ProjectSummary[];
  activeProjectId: string | null;
  activeProject: ProjectSummary | null;
  /** Switch the active project (localStorage + URL `?project=`) and reload its sessions. */
  setActiveProject: (id: string | null, options?: SetActiveProjectOptions) => void;
  createProject: (input: ProjectInput) => Promise<ProjectSummary>;
  updateProject: (id: string, input: UpdateProjectInput) => Promise<ProjectSummary>;
  deleteProject: (id: string, options?: { force?: boolean; purge?: boolean }) => Promise<void>;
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
  /**
   * True when the user explicitly picked a model (persisted). False = following the global
   * `meta.model`; ChatPage should only send a per-message `model` override when this is true.
   */
  modelExplicit: boolean;
  /**
   * True when the user explicitly picked a reasoning effort (persisted). False = following the
   * global default; ChatPage should only send `reasoning_effort` when this is true.
   */
  effortExplicit: boolean;
  selectModel: (id: string) => void;
  selectEffort: (level: string) => void;
  /** Modes supported by the connected backend (falls back to red_team on older backends). */
  engagementModes: EngagementMode[];
  /** Engagement mode for the next new session (persisted; defaults to meta.engagement_mode). */
  engagementMode: EngagementMode;
  selectEngagementMode: (mode: EngagementMode) => void;
}

const AppStoreContext = React.createContext<AppStoreValue | null>(null);

export function AppStoreProvider({ children }: { children: React.ReactNode }) {
  const [meta, setMeta] = React.useState<Meta | null>(null);
  const [sessions, setSessions] = React.useState<SessionSummary[]>([]);
  const [projects, setProjects] = React.useState<ProjectSummary[]>([]);
  const [activeProjectId, setActiveProjectId] = React.useState<string | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [projectsLoading, setProjectsLoading] = React.useState(false);
  const [sessionsLoading, setSessionsLoading] = React.useState(false);
  const [metaError, setMetaError] = React.useState(false);
  const [metaErrorDetail, setMetaErrorDetail] = React.useState<string | null>(null);
  const [sessionsError, setSessionsError] = React.useState(false);
  const [sessionsErrorDetail, setSessionsErrorDetail] = React.useState<string | null>(null);
  const [projectsError, setProjectsError] = React.useState(false);
  const [activeChatSessionId, setActiveChatSessionId] = React.useState<string | null>(null);
  const [runningSessionId, setRunningSessionId] = React.useState<string | null>(null);
  const [storedModel, setStoredModel] = React.useState<string | null>(null);
  const [storedEffort, setStoredEffort] = React.useState<string | null>(null);
  const [storedEngagementMode, setStoredEngagementMode] = React.useState<EngagementMode | null>(null);
  const storedModelRef = React.useRef<string | null>(null);
  const storedEffortRef = React.useRef<string | null>(null);
  const metaRef = React.useRef<Meta | null>(null);

  const metaSeqRef = React.useRef(0);
  const sessionsSeqRef = React.useRef(0);
  const projectsSeqRef = React.useRef(0);
  // Latest in-flight request per resource. A superseded caller awaits the newest request and
  // receives its result instead of `null` (callers such as `load` treat `null` as a real
  // connection failure). The newest request still wins, so stale responses never overwrite state.
  const metaRequestRef = React.useRef<{ seq: number; promise: Promise<Meta | null> } | null>(null);
  const projectsRequestRef = React.useRef<{ seq: number; promise: Promise<ProjectSummary[] | null> } | null>(null);
  const sessionsRequestRef = React.useRef<{
    seq: number;
    projectId: string;
    promise: Promise<SessionSummary[] | null>;
  } | null>(null);
  const activeProjectIdRef = React.useRef<string | null>(null);
  const projectsRef = React.useRef<ProjectSummary[]>([]);
  projectsRef.current = projects;
  const projectsLoadedRef = React.useRef(false);
  const startedRef = React.useRef(false);

  // Hydrate persisted chat model/effort after mount (keeps SSR output deterministic).
  React.useEffect(() => {
    const model = readStorage(REASONING_STORAGE_KEYS.model);
    const effort = readStorage(REASONING_STORAGE_KEYS.effort);
    storedModelRef.current = model;
    storedEffortRef.current = effort;
    setStoredModel(model);
    setStoredEffort(effort);
    setStoredEngagementMode(readStoredEngagementMode());
  }, []);

  const clearStoredSelection = React.useCallback((key: "model" | "effort") => {
    try {
      window.localStorage.removeItem(REASONING_STORAGE_KEYS[key]);
    } catch {
      // Storage unavailable — ignore.
    }
    if (key === "model") {
      storedModelRef.current = null;
      setStoredModel(null);
    } else {
      storedEffortRef.current = null;
      setStoredEffort(null);
    }
  }, []);

  /**
   * Store a fresh `/api/meta` snapshot and drop persisted chat overrides that no longer make
   * sense. A stored model/effort that vanished from the catalog, or that merely mirrored the
   * previous global default, falls back to following the new global default ("explicit" only
   * when the user's choice still differs from what the backend is configured with).
   */
  const applyMeta = React.useCallback(
    (next: Meta) => {
      const prev = metaRef.current;
      metaRef.current = next;
      setMeta(next);
      if (typeof window === "undefined") return;

      const nextModels = next.models ?? [];
      const prevModels = prev?.models ?? [];
      const defaultModelChanged = Boolean(prev) && prev?.model !== next.model;
      const prevStoredModel = storedModelRef.current;
      let keptModel = prevStoredModel;
      if (prevStoredModel) {
        const inCatalog = nextModels.some((entry) => entry.id === prevStoredModel);
        const wasOldDefault = Boolean(prev?.model) && prevStoredModel === (prev?.model ?? "");
        if (!inCatalog || (wasOldDefault && defaultModelChanged)) {
          keptModel = null;
          clearStoredSelection("model");
        }
      }

      const savedEffort = storedEffortRef.current;
      if (savedEffort) {
        const effectiveModelId = keptModel ?? next.model ?? nextModels[0]?.id ?? "";
        const effectiveModel = nextModels.find((entry) => entry.id === effectiveModelId) ?? null;
        const levels = normalizeReasoningLevels(effectiveModel?.reasoning_levels);
        const nextDefaultEffort = defaultEffortFor(next.reasoning_effort, levels);

        const prevModelId = prevStoredModel ?? prev?.model ?? prevModels[0]?.id ?? "";
        const prevModel = prevModels.find((entry) => entry.id === prevModelId) ?? null;
        const prevDefaultEffort = prev
          ? defaultEffortFor(prev.reasoning_effort, normalizeReasoningLevels(prevModel?.reasoning_levels))
          : null;

        const invalid = !levels.includes(savedEffort);
        const mirroredOldDefault = prevDefaultEffort !== null && savedEffort === prevDefaultEffort;
        const globalDefaultMoved = nextDefaultEffort !== prevDefaultEffort || defaultModelChanged;
        if (invalid || (mirroredOldDefault && globalDefaultMoved)) {
          clearStoredSelection("effort");
        }
      }
    },
    [clearStoredSelection],
  );

  const refreshMeta = React.useCallback(async (): Promise<Meta | null> => {
    const seq = ++metaSeqRef.current;
    const run = async (): Promise<Meta | null> => {
      const joinLatest = (): Promise<Meta | null> => {
        const latest = metaRequestRef.current;
        return latest && latest.seq > seq ? latest.promise : Promise.resolve(null);
      };
      try {
        const next = await getMeta();
        if (seq !== metaSeqRef.current) return joinLatest();
        applyMeta(next);
        setMetaError(false);
        setMetaErrorDetail(null);
        return next;
      } catch (err) {
        if (seq !== metaSeqRef.current) return joinLatest();
        setMetaError(true);
        setMetaErrorDetail(errorMessage(err));
        return null;
      }
    };
    const promise = run();
    metaRequestRef.current = { seq, promise };
    return promise;
  }, [applyMeta]);

  const refreshProjects = React.useCallback(async (): Promise<ProjectSummary[] | null> => {
    const seq = ++projectsSeqRef.current;
    setProjectsLoading(true);
    const run = async (): Promise<ProjectSummary[] | null> => {
      const joinLatest = (): Promise<ProjectSummary[] | null> => {
        const latest = projectsRequestRef.current;
        return latest && latest.seq > seq ? latest.promise : Promise.resolve(null);
      };
      try {
        const next = await listProjects();
        if (seq !== projectsSeqRef.current) return joinLatest();
        projectsLoadedRef.current = true;
        setProjects(next);
        setProjectsError(false);
        return next;
      } catch {
        if (seq !== projectsSeqRef.current) return joinLatest();
        setProjectsError(true);
        return null;
      } finally {
        if (seq === projectsSeqRef.current) setProjectsLoading(false);
      }
    };
    const promise = run();
    projectsRequestRef.current = { seq, promise };
    return promise;
  }, []);

  const refreshSessions = React.useCallback(async (): Promise<SessionSummary[] | null> => {
    const seq = ++sessionsSeqRef.current;
    const projectId = activeProjectIdRef.current;
    if (!projectId) {
      setSessions([]);
      setSessionsError(false);
      setSessionsErrorDetail(null);
      setSessionsLoading(false);
      return [];
    }
    setSessionsLoading(true);
    const run = async (): Promise<SessionSummary[] | null> => {
      const joinLatest = (): Promise<SessionSummary[] | null> => {
        const latest = sessionsRequestRef.current;
        // Only join a newer request for the same still-active project; a response from a
        // project the user left behind must be discarded (returns null).
        if (latest && latest.seq > seq && latest.projectId === projectId && activeProjectIdRef.current === projectId) {
          return latest.promise;
        }
        return Promise.resolve(null);
      };
      try {
        const next = await listSessions(projectId);
        if (seq !== sessionsSeqRef.current || activeProjectIdRef.current !== projectId) {
          return joinLatest();
        }
        setSessions(next);
        // Keep the project card's session count in sync with the sidebar immediately (session
        // create/delete/fork), even before the user revisits `/projects/`.
        setProjects((prev) =>
          prev.map((project) =>
            project.id === projectId && project.session_count !== next.length
              ? { ...project, session_count: next.length }
              : project,
          ),
        );
        setSessionsError(false);
        setSessionsErrorDetail(null);
        return next;
      } catch (err) {
        if (seq !== sessionsSeqRef.current) return joinLatest();
        // A 400/403 for the project the user already switched away from is stale: discard it
        // silently instead of showing an error for the new project.
        if (activeProjectIdRef.current !== projectId) return null;
        setSessionsError(true);
        setSessionsErrorDetail(errorMessage(err));
        return null;
      } finally {
        if (seq === sessionsSeqRef.current) setSessionsLoading(false);
      }
    };
    const promise = run();
    sessionsRequestRef.current = { seq, projectId, promise };
    return promise;
  }, []);

  /** Mirror the active project into `?project=` (and drop `?session=` unless preserved). */
  const syncProjectUrl = React.useCallback((id: string | null, preserveSession: boolean) => {
    if (typeof window === "undefined") return;
    try {
      const url = new URL(window.location.href);
      if (id) url.searchParams.set("project", id);
      else url.searchParams.delete("project");
      if (!preserveSession) url.searchParams.delete("session");
      const next = `${url.pathname}${url.search}${url.hash}`;
      const current = `${window.location.pathname}${window.location.search}${window.location.hash}`;
      if (next !== current) window.history.replaceState(window.history.state, "", next);
    } catch {
      // History API unavailable — ignore.
    }
  }, []);

  const applyActiveProject = React.useCallback(
    (id: string | null, options?: { persist?: boolean; syncUrl?: boolean; preserveSession?: boolean }) => {
      const prev = activeProjectIdRef.current;
      activeProjectIdRef.current = id;
      setActiveProjectId(id);
      if (options?.persist !== false) {
        if (id) {
          writeStorage(ACTIVE_PROJECT_STORAGE_KEY, id);
        } else {
          try {
            window.localStorage.removeItem(ACTIVE_PROJECT_STORAGE_KEY);
          } catch {
            // Storage unavailable — ignore.
          }
        }
      }
      if (options?.syncUrl !== false) syncProjectUrl(id, Boolean(options?.preserveSession));
      if (prev !== id) {
        sessionsSeqRef.current += 1;
        setSessions([]);
        setSessionsError(false);
        setSessionsErrorDetail(null);
        setSessionsLoading(Boolean(id));
      }
    },
    [syncProjectUrl],
  );

  const setActiveProject = React.useCallback(
    (id: string | null, options?: SetActiveProjectOptions) => {
      if (id && projectsLoadedRef.current && !projectsRef.current.some((project) => project.id === id)) {
        // Unknown project (e.g. deep link for a project missing from the cached list): refresh in background.
        void refreshProjects();
      }
      if (activeProjectIdRef.current === id) {
        if (options?.syncUrl !== false) syncProjectUrl(id, Boolean(options?.preserveSession));
        return;
      }
      applyActiveProject(id, { syncUrl: options?.syncUrl, preserveSession: options?.preserveSession });
      void refreshSessions();
    },
    [applyActiveProject, refreshProjects, refreshSessions, syncProjectUrl],
  );

  const createProject = React.useCallback(
    async (input: ProjectInput): Promise<ProjectSummary> => {
      const project = await apiCreateProject(input);
      await refreshProjects();
      if (!activeProjectIdRef.current) {
        applyActiveProject(project.id, { syncUrl: true });
        void refreshSessions();
      }
      return project;
    },
    [applyActiveProject, refreshProjects, refreshSessions],
  );

  const updateProject = React.useCallback(
    async (id: string, input: UpdateProjectInput): Promise<ProjectSummary> => {
      const project = await apiUpdateProject(id, input);
      await refreshProjects();
      return project;
    },
    [refreshProjects],
  );

  const deleteProject = React.useCallback(
    async (id: string, options?: { force?: boolean; purge?: boolean }): Promise<void> => {
      await apiDeleteProject(id, options);
      const next = await refreshProjects();
      if (activeProjectIdRef.current === id) {
        const remaining = (next ?? projectsRef.current).filter((project) => project.id !== id);
        const fallback = pickFallbackProject(remaining);
        applyActiveProject(fallback?.id ?? null, { syncUrl: true });
        void refreshSessions();
      }
    },
    [applyActiveProject, refreshProjects, refreshSessions],
  );

  const load = React.useCallback(
    async (notify: boolean): Promise<void> => {
      const [nextMeta, nextProjects] = await Promise.all([refreshMeta(), refreshProjects()]);
      if (nextProjects === null) {
        setLoading(false);
        if (notify) {
          toast.error("无法连接后端服务", {
            id: "oxsy-api-unreachable",
            description: "请确认 0xSY Agent 后端（oxsy web）已启动",
          });
        }
        return;
      }
      const stored = readStorage(ACTIVE_PROJECT_STORAGE_KEY);
      // A legacy `?session=` deep link may have already adopted its session's project while we were
      // loading; keep that selection instead of overriding it with the stored/default project.
      const adoptedId = activeProjectIdRef.current;
      const chosenId =
        adoptedId && nextProjects.some((project) => project.id === adoptedId)
          ? adoptedId
          : resolveActiveProjectId(nextProjects, readUrlProjectId(), stored);
      activeProjectIdRef.current = chosenId;
      setActiveProjectId(chosenId);
      if (chosenId) writeStorage(ACTIVE_PROJECT_STORAGE_KEY, chosenId);
      const nextSessions = await refreshSessions();
      setLoading(false);
      if (notify && (nextMeta === null || (nextSessions === null && activeProjectIdRef.current === chosenId))) {
        toast.error(nextMeta === null ? "无法连接后端服务" : "无法加载会话列表", {
          id: "oxsy-api-unreachable",
          description: "请确认 0xSY Agent 后端（oxsy web）已启动",
        });
      }
    },
    [refreshMeta, refreshProjects, refreshSessions],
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

  // Settings saved in this tab: refresh `/api/meta` right away so `meta.model` / `models` (and
  // ContextMeter window) never lag behind a global default model change.
  React.useEffect(() => {
    const onConfigSaved = () => {
      void refreshMeta();
    };
    window.addEventListener(CONFIG_SAVED_EVENT, onConfigSaved);
    return () => window.removeEventListener(CONFIG_SAVED_EVENT, onConfigSaved);
  }, [refreshMeta]);

  // Browser back/forward: when the URL carries a different valid `?project=`, follow it.
  React.useEffect(() => {
    if (typeof window === "undefined") return;
    const handlePopState = () => {
      const urlProject = readUrlProjectId();
      if (!urlProject || urlProject === activeProjectIdRef.current) return;
      if (!projectsRef.current.some((project) => project.id === urlProject)) return;
      applyActiveProject(urlProject, { syncUrl: false });
      void refreshSessions();
    };
    window.addEventListener("popstate", handlePopState);
    return () => window.removeEventListener("popstate", handlePopState);
  }, [applyActiveProject, refreshSessions]);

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

  const modelExplicit = Boolean(storedModel && meta?.models.some((entry) => entry.id === storedModel));
  const effortExplicit = Boolean(storedEffort && selectedLevels.includes(storedEffort));
  const engagementModes = React.useMemo<EngagementMode[]>(() => {
    const raw = meta?.engagement_modes;
    if (!Array.isArray(raw) || raw.length === 0) return ["red_team"];
    const supported = new Set(raw.map((entry) => normalizeEngagementMode(entry)));
    const ordered = ENGAGEMENT_MODES.filter((mode) => supported.has(mode));
    return ordered.length > 0 ? ordered : ["red_team"];
  }, [meta]);
  const backendDefaultMode = normalizeEngagementMode(meta?.engagement_mode);
  const engagementMode: EngagementMode =
    storedEngagementMode && engagementModes.includes(storedEngagementMode)
      ? storedEngagementMode
      : engagementModes.includes(backendDefaultMode)
        ? backendDefaultMode
        : engagementModes[0];

  const selectModel = React.useCallback(
    (id: string) => {
      if (!meta) return;
      const next = meta.models.find((entry) => entry.id === id);
      if (!next) return;
      const nextLevels = normalizeReasoningLevels(next.reasoning_levels);
      const current = storedEffort ?? selectedEffort ?? meta.reasoning_effort ?? "none";
      const nextEffort = nextLevels.includes(current) ? current : clampReasoningLevel(current, nextLevels);
      storedModelRef.current = id;
      storedEffortRef.current = nextEffort;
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
      storedEffortRef.current = level;
      setStoredEffort(level);
      writeStorage(REASONING_STORAGE_KEYS.effort, level);
    },
    [meta, selectedLevels],
  );

  const selectEngagementMode = React.useCallback((mode: EngagementMode) => {
    const next = normalizeEngagementMode(mode);
    setStoredEngagementMode(next);
    writeStoredEngagementMode(next);
  }, []);

  const activeProject = React.useMemo<ProjectSummary | null>(
    () => (activeProjectId ? (projects.find((project) => project.id === activeProjectId) ?? null) : null),
    [projects, activeProjectId],
  );

  const error = metaError || sessionsError || projectsError ? "无法连接后端服务" : null;

  const value = React.useMemo<AppStoreValue>(
    () => ({
      meta,
      sessions,
      loading,
      projectsLoading,
      sessionsLoading,
      error,
      sessionsErrorDetail,
      metaError,
      metaErrorDetail,
      refreshMeta,
      refreshSessions,
      refreshProjects,
      refreshAll,
      projects,
      activeProjectId,
      activeProject,
      setActiveProject,
      createProject,
      updateProject,
      deleteProject,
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
      modelExplicit,
      effortExplicit,
      selectModel,
      selectEffort,
      engagementModes,
      engagementMode,
      selectEngagementMode,
    }),
    [
      meta,
      sessions,
      loading,
      projectsLoading,
      sessionsLoading,
      error,
      sessionsErrorDetail,
      metaError,
      metaErrorDetail,
      refreshMeta,
      refreshSessions,
      refreshProjects,
      refreshAll,
      projects,
      activeProjectId,
      activeProject,
      setActiveProject,
      createProject,
      updateProject,
      deleteProject,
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
      modelExplicit,
      effortExplicit,
      selectModel,
      selectEffort,
      engagementModes,
      engagementMode,
      selectEngagementMode,
    ],
  );

  return <AppStoreContext.Provider value={value}>{children}</AppStoreContext.Provider>;
}

export function useAppStore(): AppStoreValue {
  const context = React.useContext(AppStoreContext);
  if (!context) throw new Error("useAppStore must be used within <AppStoreProvider>");
  return context;
}
