"use client";

import * as React from "react";
import { type FileChangeEvent, type FileEntry, fetchFileList, openFileEvents } from "@/lib/files";
import { errorMessage, isAbortError } from "@/lib/utils";

export interface FileDirState {
  entries: FileEntry[];
  loading: boolean;
  loaded: boolean;
  error: string | null;
}

export interface UseProjectFileTreeOptions {
  projectId: string | null;
  /** Called immediately for every `/api/files/events` change notification. */
  onChange?: (event: FileChangeEvent) => void;
}

export interface UseProjectFileTreeResult {
  dirs: Record<string, FileDirState>;
  expanded: Set<string>;
  rootInfo: { root: string; projectName: string } | null;
  refreshing: boolean;
  loadDir: (path: string, silent?: boolean) => Promise<void>;
  toggleDir: (path: string) => void;
  refreshTree: () => Promise<void>;
  forgetPath: (path: string) => void;
}

/** Lazy file tree state for one project + live `/api/files/events` refresh subscription. */
export function useProjectFileTree({ projectId, onChange }: UseProjectFileTreeOptions): UseProjectFileTreeResult {
  const [dirs, setDirs] = React.useState<Record<string, FileDirState>>({});
  const [expanded, setExpanded] = React.useState<Set<string>>(() => new Set([""]));
  const [rootInfo, setRootInfo] = React.useState<{ root: string; projectName: string } | null>(null);
  const [refreshing, setRefreshing] = React.useState(false);

  const mountedRef = React.useRef(true);
  const projectRef = React.useRef(projectId);
  projectRef.current = projectId;
  const dirsRef = React.useRef(dirs);
  dirsRef.current = dirs;
  const expandedRef = React.useRef(expanded);
  expandedRef.current = expanded;
  const onChangeRef = React.useRef(onChange);
  onChangeRef.current = onChange;
  const seqRef = React.useRef<Map<string, number>>(new Map());
  const abortRef = React.useRef<Map<string, AbortController>>(new Map());
  const loadDirRef = React.useRef<(path: string, silent?: boolean) => Promise<void>>(async () => {});
  const refreshTreeRef = React.useRef<() => Promise<void>>(async () => {});

  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      for (const controller of abortRef.current.values()) controller.abort();
      abortRef.current.clear();
    };
  }, []);

  const loadDir = React.useCallback(async (path: string, silent = false): Promise<void> => {
    const targetProject = projectRef.current;
    if (!targetProject) return;
    abortRef.current.get(path)?.abort();
    const controller = new AbortController();
    abortRef.current.set(path, controller);
    const seq = (seqRef.current.get(path) ?? 0) + 1;
    seqRef.current.set(path, seq);
    if (!silent) {
      setDirs((prev) => ({
        ...prev,
        [path]: {
          entries: prev[path]?.entries ?? [],
          loading: true,
          loaded: prev[path]?.loaded ?? false,
          error: null,
        },
      }));
    }
    try {
      const data = await fetchFileList(targetProject, path, controller.signal);
      if (!mountedRef.current || controller.signal.aborted || projectRef.current !== targetProject) return;
      if (seqRef.current.get(path) !== seq) return;
      if (data.root || data.project_name) {
        setRootInfo((prev) => ({
          root: data.root || prev?.root || "",
          projectName: data.project_name || prev?.projectName || "",
        }));
      }
      setDirs((prev) => ({
        ...prev,
        [path]: { entries: data.entries, loading: false, loaded: true, error: null },
      }));
    } catch (err) {
      if (
        !mountedRef.current ||
        controller.signal.aborted ||
        isAbortError(err) ||
        projectRef.current !== targetProject ||
        seqRef.current.get(path) !== seq
      ) {
        return;
      }
      setDirs((prev) => ({
        ...prev,
        [path]: {
          entries: prev[path]?.entries ?? [],
          loading: false,
          loaded: prev[path]?.loaded ?? false,
          error: errorMessage(err),
        },
      }));
    } finally {
      if (abortRef.current.get(path) === controller) abortRef.current.delete(path);
    }
  }, []);
  loadDirRef.current = loadDir;

  const refreshTree = React.useCallback(async (): Promise<void> => {
    const targetProject = projectRef.current;
    if (!targetProject) return;
    const paths = new Set<string>(["", ...Object.keys(dirsRef.current), ...expandedRef.current]);
    setRefreshing(true);
    try {
      await Promise.all(Array.from(paths).map((path) => loadDirRef.current(path, true)));
    } finally {
      if (mountedRef.current && projectRef.current === targetProject) setRefreshing(false);
    }
  }, []);
  refreshTreeRef.current = refreshTree;

  // Reset state and subscribe to `/api/files/events?project_id=` when the project changes.
  React.useEffect(() => {
    projectRef.current = projectId;
    for (const controller of abortRef.current.values()) controller.abort();
    abortRef.current.clear();
    seqRef.current.clear();
    setDirs({});
    setExpanded(new Set([""]));
    setRootInfo(null);
    setRefreshing(false);
    if (!projectId) return;
    void loadDirRef.current("");
    let disposed = false;
    let openedOnce = false;
    let refreshTimer: number | null = null;
    const scheduleRefresh = (delayMs = 150) => {
      if (disposed) return;
      if (refreshTimer !== null) window.clearTimeout(refreshTimer);
      refreshTimer = window.setTimeout(() => {
        refreshTimer = null;
        if (disposed) return;
        void refreshTreeRef.current();
      }, delayMs);
    };
    const disposeEvents = openFileEvents(
      projectId,
      {
        onEvent: (event) => {
          if (disposed) return;
          onChangeRef.current?.(event);
          scheduleRefresh();
        },
        onOpen: () => {
          if (disposed) return;
          if (openedOnce) scheduleRefresh(50);
          openedOnce = true;
        },
        onError: () => {
          // Shared wrapper reconnects automatically; tree refreshes again on reopen.
        },
      },
      undefined,
    );
    return () => {
      disposed = true;
      if (refreshTimer !== null) window.clearTimeout(refreshTimer);
      disposeEvents();
    };
  }, [projectId]);

  const toggleDir = React.useCallback((path: string) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(path)) {
        next.delete(path);
      } else {
        next.add(path);
        const state = dirsRef.current[path];
        if (!state?.loaded && !state?.loading) void loadDirRef.current(path);
      }
      return next;
    });
  }, []);

  const forgetPath = React.useCallback((path: string) => {
    const prefix = path ? `${path}/` : "";
    abortRef.current.get(path)?.abort();
    abortRef.current.delete(path);
    seqRef.current.delete(path);
    setExpanded((prev) => {
      const next = new Set<string>();
      for (const entry of prev) {
        if (entry === path || (prefix && entry.startsWith(prefix))) continue;
        next.add(entry);
      }
      next.add("");
      return next;
    });
    setDirs((prev) => {
      const next: Record<string, FileDirState> = {};
      for (const [key, value] of Object.entries(prev)) {
        if (key === path || (prefix && key.startsWith(prefix))) continue;
        next[key] = value;
      }
      return next;
    });
  }, []);

  return { dirs, expanded, rootInfo, refreshing, loadDir, toggleDir, refreshTree, forgetPath };
}
