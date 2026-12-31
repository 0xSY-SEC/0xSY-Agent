// Shared EventSource wrapper with explicit reconnection.
//
// Native EventSource automatically retries network errors, but a non-200 HTTP response (or a
// wrong content type) "fails the connection" (`readyState === CLOSED`) and the browser never
// retries. Those failures (backend restart behind a proxy returning 502, transient 500/401/404)
// would otherwise leave live panels permanently dead with no resync. This wrapper reopens the
// EventSource with exponential backoff whenever it reaches CLOSED.

export interface ReconnectingEventSourceHandlers {
  /** Called for every message frame (`onmessage` and each named event in `eventNames`). */
  onMessage: (data: string) => void;
  onOpen?: () => void;
  onError?: () => void;
}

const RECONNECT_BASE_MS = 1000;
const RECONNECT_MAX_MS = 8000;
/** `EventSource.CLOSED` (constant shared by every EventSource instance). */
const EVENT_SOURCE_CLOSED = 2;

/**
 * Open a same-origin EventSource at `url` and keep it alive across HTTP-level failures.
 * Returns a disposer that closes the current connection and cancels any pending reconnect.
 */
export function openReconnectingEventSource(
  url: string,
  handlers: ReconnectingEventSourceHandlers,
  eventNames: string[] = [],
): () => void {
  if (typeof EventSource === "undefined") {
    handlers.onError?.();
    return () => {};
  }

  let disposed = false;
  let source: EventSource | null = null;
  let retryTimer: number | null = null;
  let attempt = 0;

  const clearRetryTimer = () => {
    if (retryTimer !== null) {
      window.clearTimeout(retryTimer);
      retryTimer = null;
    }
  };

  const closeSource = (es: EventSource | null) => {
    if (!es) return;
    es.onopen = null;
    es.onerror = null;
    es.onmessage = null;
    es.close();
  };

  const scheduleReconnect = () => {
    if (disposed || retryTimer !== null) return;
    attempt += 1;
    const delay = Math.min(RECONNECT_BASE_MS * 2 ** Math.min(attempt - 1, 4), RECONNECT_MAX_MS);
    retryTimer = window.setTimeout(() => {
      retryTimer = null;
      connect();
    }, delay);
  };

  const connect = () => {
    if (disposed) return;
    const es = new EventSource(url);
    source = es;
    const handleMessage = (event: MessageEvent<string>) => {
      if (disposed || es !== source) return;
      if (typeof event.data !== "string") return;
      handlers.onMessage(event.data);
    };
    es.onopen = () => {
      if (disposed || es !== source) return;
      attempt = 0;
      handlers.onOpen?.();
    };
    es.onerror = () => {
      if (disposed || es !== source) return;
      handlers.onError?.();
      // CLOSED means the connection was failed (non-200 / bad content type) and the browser will
      // not retry it; network drops stay CONNECTING and are retried natively.
      if (es.readyState === EVENT_SOURCE_CLOSED) {
        closeSource(es);
        source = null;
        scheduleReconnect();
      }
    };
    es.onmessage = handleMessage;
    for (const name of eventNames) es.addEventListener(name, handleMessage as EventListener);
  };

  connect();

  return () => {
    disposed = true;
    clearRetryTimer();
    const es = source;
    source = null;
    closeSource(es);
  };
}
