// Shared per-session topology store: lets ChatPage's already-open session stream / session
// snapshot feed the topology panel without a second SSE stream or repeated MB-sized GETs.

import { fetchSessionTopology, normalizeTopology, normalizeTopologyEvent, type SessionTopology } from "./topology";
import { errorMessage, isAbortError, isRecord } from "./utils";

export interface SessionTopologySnapshot {
  topology: SessionTopology | null;
  /** True once at least one persisted snapshot or live `topology` event has been applied. */
  loaded: boolean;
  loading: boolean;
  error: string | null;
  /** Number of active session-SSE providers (e.g. ChatPage's `useSessionEvents`) for this session. */
  providerCount: number;
  /** True when a registered provider's session SSE stream is currently connected. */
  providerConnected: boolean;
}

interface InternalMeta {
  inFlight: Promise<void> | null;
  /** Bumped on every fetch so a superseded (older) response never overwrites a newer one. */
  fetchToken: number;
  /** Bumped on every applied live `topology` event so an older in-flight GET never wins. */
  eventRevision: number;
  /** Last `topology` event sequence applied from the session event log (dedupes replays). */
  lastEventSeq: number | null;
}

const EMPTY_SNAPSHOT: SessionTopologySnapshot = {
  topology: null,
  loaded: false,
  loading: false,
  error: null,
  providerCount: 0,
  providerConnected: false,
};

const snapshots = new Map<string, SessionTopologySnapshot>();
const meta = new Map<string, InternalMeta>();
const listeners = new Set<() => void>();

function getMeta(sessionId: string): InternalMeta {
  let m = meta.get(sessionId);
  if (!m) {
    m = { inFlight: null, fetchToken: 0, eventRevision: 0, lastEventSeq: null };
    meta.set(sessionId, m);
  }
  return m;
}

function getEntry(sessionId: string): SessionTopologySnapshot {
  return snapshots.get(sessionId) ?? { ...EMPTY_SNAPSHOT };
}

function patchEntry(sessionId: string, update: Partial<SessionTopologySnapshot>): void {
  const prev = getEntry(sessionId);
  let changed = false;
  for (const key of Object.keys(update) as Array<keyof SessionTopologySnapshot>) {
    if (prev[key] !== update[key]) {
      changed = true;
      break;
    }
  }
  if (!changed) return;
  if (!snapshots.has(sessionId) && snapshots.size >= 30) {
    for (const key of snapshots.keys()) {
      if (key === sessionId) continue;
      if (getEntry(key).providerCount === 0) {
        snapshots.delete(key);
        if (!meta.get(key)?.inFlight) meta.delete(key);
        break;
      }
    }
  }
  snapshots.set(sessionId, { ...prev, ...update });
  for (const listener of listeners) listener();
}

export function subscribeSessionTopologyStore(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function getSessionTopologySnapshot(sessionId: string | null): SessionTopologySnapshot {
  if (!sessionId) return EMPTY_SNAPSHOT;
  return snapshots.get(sessionId) ?? EMPTY_SNAPSHOT;
}

/**
 * Apply one live `topology` SSE event. Exact duplicate `seq` replays are ignored; a lower seq is
 * accepted as a fresh event log (backend epoch reset), so providers that do not call
 * `resetTopologyEventSeq` still recover after a restart.
 */
export function applyTopologyEvent(sessionId: string, rawEvent: unknown): void {
  if (!sessionId) return;
  if (!isRecord(rawEvent) || rawEvent.type !== "topology") return;
  const m = getMeta(sessionId);
  const rawSeq = rawEvent.seq;
  if (typeof rawSeq === "number" && Number.isFinite(rawSeq)) {
    const seq = Math.floor(rawSeq);
    if (m.lastEventSeq !== null && seq === m.lastEventSeq) return;
    m.lastEventSeq = seq;
  }
  // An empty `{ type: "topology", nodes: [], edges: [] }` event clears the graph.
  const next = normalizeTopologyEvent(rawEvent);
  m.eventRevision += 1;
  patchEntry(sessionId, { topology: next, loaded: true, loading: false, error: null });
}

/** Forget the last applied event sequence (call when the backend event log was reset/restarted). */
export function resetTopologyEventSeq(sessionId: string): void {
  if (!sessionId) return;
  getMeta(sessionId).lastEventSeq = null;
}

/** Seed from an already-fetched `GET /api/sessions/{id}` payload's `topology` field. */
export function applySessionDetailTopology(sessionId: string, rawTopology: unknown): void {
  if (!sessionId) return;
  const next = rawTopology == null ? null : normalizeTopology(rawTopology);
  const prev = getEntry(sessionId);
  // Never overwrite a newer live topology snapshot with a stale `null` / older detail snapshot.
  if (prev.topology && next) {
    if (prev.topology.updated_at_ms > next.updated_at_ms) return;
  } else if (prev.topology && !next && prev.topology.updated_at_ms > 0) {
    // A non-empty live topology was observed via SSE; only clear it via a non-empty authoritative
    // detail fetch (explicit refresh) rather than an incidental `getSession` mid-stream.
    patchEntry(sessionId, { loaded: true, loading: false });
    return;
  }
  patchEntry(sessionId, { topology: next, loaded: true, loading: false, error: null });
}

async function runFetch(sessionId: string, projectId?: string | null): Promise<void> {
  const m = getMeta(sessionId);
  const token = ++m.fetchToken;
  const eventsAtStart = m.eventRevision;
  patchEntry(sessionId, { loading: true, error: null });
  try {
    const fetched = await fetchSessionTopology(sessionId, undefined, projectId);
    if (token !== m.fetchToken) return;
    const prev = getEntry(sessionId);
    let nextTopology: SessionTopology | null;
    if (eventsAtStart !== m.eventRevision) {
      // A live topology event arrived while GET was in flight; the stream is at least as fresh.
      nextTopology = prev.topology;
    } else if (prev.topology && prev.topology.updated_at_ms > (fetched?.updated_at_ms ?? 0)) {
      nextTopology = prev.topology;
    } else {
      nextTopology = fetched;
    }
    patchEntry(sessionId, { topology: nextTopology, loaded: true, loading: false, error: null });
  } catch (err) {
    if (token !== m.fetchToken) return;
    if (isAbortError(err)) return;
    patchEntry(sessionId, { loading: false, error: errorMessage(err) });
  }
}

/**
 * Ensure a persisted topology snapshot is loaded once per session (deduped in-flight).
 * Pass `force: true` only for explicit user refresh / retry buttons or `hello.reset` recovery.
 */
export function ensureSessionTopology(
  sessionId: string | null,
  options?: { force?: boolean; projectId?: string | null },
): Promise<void> {
  if (!sessionId) return Promise.resolve();
  const existing = snapshots.get(sessionId);
  if (!options?.force && existing?.loaded) return Promise.resolve();
  const m = getMeta(sessionId);
  if (!options?.force && m.inFlight) return m.inFlight;
  const task = runFetch(sessionId, options?.projectId).finally(() => {
    if (m.inFlight === task) m.inFlight = null;
  });
  m.inFlight = task;
  return task;
}

/** Mark a shared session stream (ChatPage's `useSessionEvents`) as topology provider. */
export function setTopologyStreamProvider(sessionId: string, active: boolean): void {
  if (!sessionId) return;
  const prev = getEntry(sessionId);
  const providerCount = Math.max(0, prev.providerCount + (active ? 1 : -1));
  patchEntry(sessionId, {
    providerCount,
    ...(providerCount === 0 ? { providerConnected: false } : {}),
  });
}

export function setTopologyStreamProviderConnected(sessionId: string, connected: boolean): void {
  if (!sessionId) return;
  patchEntry(sessionId, { providerConnected: connected });
}
