"""JavaScript page/worker guard injected over CDP for connection types the SOCKS proxy cannot cover.

Self-launched Chromium routes every TCP connection (HTTP, WebSocket, EventSource, worker fetch)
through :class:`oxsy_browser.netguard.SocksPolicyProxy`. External CDP targets (``start.cdp_url``)
cannot be launched with a proxy, and WebTransport/WebRTC do not use the TCP proxy path. This
script is injected into every page/frame/worker target:

* **WebSocket (external CDP only, ``guard_websocket=True``)**: replaces the global ``WebSocket``
  constructor with a facade. Every construction asks the sidecar over a CDP ``Runtime`` binding
  (``__oxsyWsCheck``), which runs the same :class:`DomainPolicy.validate_url` check (scope, IPs,
  CIDRs, ports, allow/block lists, metadata, DNS/private checks, pinned to the exact handshake
  URL). Only after the sidecar answers ``allowed`` is a native ``WebSocket`` created; the native
  constructor is kept in a closure so page code cannot recover it through the prototype chain.
  Denied URLs never open a TCP connection; the sidecar logs the same message format as CDP Fetch.
* **WebTransport / RTCPeerConnection (all modes)**: these bypass the TCP proxy (QUIC/UDP). While a
  URL/SSRF policy is active, their constructors throw ``SecurityError`` so pages cannot use them to
  reach out-of-scope hosts. The active flag can be toggled at runtime via
  ``__oxsyGuardSetPolicyActive`` when ``set_policy`` changes the policy.
"""

from __future__ import annotations

_WS_GUARD_JS = r"""
(() => {
  const GLOBAL = globalThis;
  if (GLOBAL.__oxsyGuardInstalled) {
    if (typeof GLOBAL.__oxsyGuardSetPolicyActive === 'function') {
      GLOBAL.__oxsyGuardSetPolicyActive(__OXSY_POLICY_ACTIVE__);
    }
    return;
  }
  GLOBAL.__oxsyGuardInstalled = true;
  GLOBAL.__oxsyPolicyActive = __OXSY_POLICY_ACTIVE__;
  GLOBAL.__oxsyGuardSetPolicyActive = (value) => {
    GLOBAL.__oxsyPolicyActive = !!value;
  };

  const policyActive = () => GLOBAL.__oxsyPolicyActive === true;
  const blockedError = (what) => new DOMException(
    what + ' is blocked by the browser URL policy',
    'SecurityError'
  );

  // Replace a constructor with a wrapper that refuses to run while a policy is active. The
  // native prototype's `constructor` is repointed at the wrapper so page code cannot retrieve
  // the original constructor through `Object.getPrototypeOf(instance).constructor`.
  const wrapWhenActive = (name) => {
    const Native = GLOBAL[name];
    if (typeof Native !== 'function') return;
    const Wrapped = function(...args) {
      if (policyActive()) throw blockedError(name);
      return new Native(...args);
    };
    Wrapped.prototype = Native.prototype;
    try { Object.defineProperty(Wrapped, 'name', { value: name }); } catch (e) {}
    try {
      Object.defineProperty(Wrapped.prototype, 'constructor', {
        value: Wrapped,
        writable: true,
        configurable: true,
      });
    } catch (e) {}
    try {
      Object.defineProperty(GLOBAL, name, { value: Wrapped, writable: true, configurable: true });
    } catch (e) {
      try { GLOBAL[name] = Wrapped; } catch (e2) {}
    }
  };
  wrapWhenActive('RTCPeerConnection');
  wrapWhenActive('webkitRTCPeerConnection');
  wrapWhenActive('WebTransport');

  if (!__OXSY_GUARD_WS__ || typeof GLOBAL.WebSocket !== 'function') return;

  // WebSocketStream is a second WebSocket entry point. External CDP mode cannot verify it
  // synchronously/allow it without a separate facade, so it is refused fail-closed while the
  // injected guard is active (self-launched Chrome's SOCKS proxy covers it at the TCP layer).
  if (typeof GLOBAL.WebSocketStream === 'function') {
    const NativeWebSocketStream = GLOBAL.WebSocketStream;
    const WrappedStream = function(url) {
      const reason = 'WebSocketStream is blocked by browser URL policy (use WebSocket or self-launched proxy mode)';
      const text = String(url);
      try {
        if (typeof GLOBAL.__oxsyWsLog === 'function') {
          GLOBAL.__oxsyWsLog(JSON.stringify({ url: text, reason }));
        }
      } catch (e) {}
      throw new DOMException(reason, 'SecurityError');
    };
    WrappedStream.prototype = NativeWebSocketStream.prototype;
    try { Object.defineProperty(WrappedStream, 'name', { value: 'WebSocketStream' }); } catch (e) {}
    try {
      Object.defineProperty(WrappedStream.prototype, 'constructor', {
        value: WrappedStream,
        writable: true,
        configurable: true,
      });
    } catch (e) {}
    try {
      Object.defineProperty(GLOBAL, 'WebSocketStream', {
        value: WrappedStream,
        writable: true,
        configurable: true,
      });
    } catch (e) {
      try { GLOBAL.WebSocketStream = WrappedStream; } catch (e2) {}
    }
  }

  const NativeWebSocket = GLOBAL.WebSocket;
  const pending = new Map();
  let seq = 0;

  const makeCloseEvent = (code, reason, wasClean) => {
    try {
      if (typeof GLOBAL.CloseEvent === 'function') {
        return new CloseEvent('close', { code, reason, wasClean });
      }
    } catch (e) {}
    const ev = new Event('close');
    try {
      Object.defineProperties(ev, {
        code: { value: code },
        reason: { value: reason },
        wasClean: { value: wasClean },
      });
    } catch (e) {}
    return ev;
  };

  GLOBAL.__oxsyWsResult = (input) => {
    try {
      const result = typeof input === 'string' ? JSON.parse(input) : input;
      if (!result || typeof result.id !== 'string') return;
      const socket = pending.get(result.id);
      if (!socket) return;
      pending.delete(result.id);
      socket._onResult(result.allowed === true);
    } catch (e) {}
  };

  class OxsyWebSocket extends EventTarget {
    constructor(url, protocols) {
      super();
      let text;
      try {
        text = String(url);
      } catch (e) {
        throw new TypeError("Failed to construct 'WebSocket': invalid URL");
      }
      let parsed;
      try {
        const base = GLOBAL.location && GLOBAL.location.href ? GLOBAL.location.href : undefined;
        parsed = new URL(text, base);
      } catch (e) {
        throw new DOMException(
          "Failed to construct 'WebSocket': The URL '" + text + "' is invalid.",
          'SyntaxError'
        );
      }
      const scheme = parsed.protocol.toLowerCase();
      if (scheme !== 'ws:' && scheme !== 'wss:' && scheme !== 'http:' && scheme !== 'https:') {
        const reason = 'URL scheme `' + scheme.replace(':', '') + '` is not allowed (only ws/wss)';
        try {
          if (typeof GLOBAL.__oxsyWsLog === 'function') {
            GLOBAL.__oxsyWsLog(JSON.stringify({ url: parsed.href, reason }));
          }
        } catch (e) {}
        throw new DOMException("Failed to construct 'WebSocket': " + reason, 'SyntaxError');
      }
      this._native = null;
      this._args = protocols === undefined ? [parsed.href] : [parsed.href, protocols];
      this._url = parsed.href;
      this._readyState = 0;
      this._binaryType = 'blob';
      this._protocol = '';
      this._extensions = '';
      this._handlers = { open: null, message: null, error: null, close: null };
      this._closedByUser = false;
      this._closeCode = undefined;
      this._closeReason = '';
      this._settled = false;
      this._id = String(++seq) + ':' + Math.random().toString(36).slice(2);
      this._timer = null;
      pending.set(this._id, this);
      this._startCheck(parsed.href);
    }

    _startCheck(url) {
      const self = this;
      let tries = 0;
      const attempt = () => {
        if (self._settled || self._closedByUser) return;
        if (typeof GLOBAL.__oxsyWsCheck === 'function') {
          try {
            GLOBAL.__oxsyWsCheck(JSON.stringify({ id: self._id, url }));
            self._timer = setTimeout(() => {
              if (!self._settled) self._fail();
            }, 10000);
            return;
          } catch (e) {}
        }
        tries += 1;
        if (tries >= 300) {
          self._fail();
          return;
        }
        setTimeout(attempt, 10);
      };
      attempt();
    }

    _clearTimer() {
      if (this._timer !== null) {
        clearTimeout(this._timer);
        this._timer = null;
      }
    }

    _dispatch(type, event) {
      const handler = this._handlers[type];
      if (typeof handler === 'function') {
        try { handler.call(this, event); } catch (e) {
          setTimeout(() => { throw e; }, 0);
        }
      }
      try { this.dispatchEvent(event); } catch (e) {}
    }

    _fail() {
      if (this._settled) return;
      this._settled = true;
      pending.delete(this._id);
      this._clearTimer();
      this._readyState = 3;
      const self = this;
      setTimeout(() => {
        self._dispatch('error', new Event('error'));
        self._dispatch('close', makeCloseEvent(1006, '', false));
      }, 0);
    }

    _onResult(allowed) {
      if (this._settled) return;
      this._settled = true;
      this._clearTimer();
      if (!allowed) {
        this._readyState = 3;
        const self = this;
        setTimeout(() => {
          self._dispatch('error', new Event('error'));
          self._dispatch('close', makeCloseEvent(1006, '', false));
        }, 0);
        return;
      }
      if (this._closedByUser) {
        this._readyState = 3;
        const self = this;
        setTimeout(() => {
          self._dispatch('close', makeCloseEvent(
            this._closeCode === undefined ? 1000 : this._closeCode,
            this._closeReason,
            true
          ));
        }, 0);
        return;
      }
      let native;
      try {
        native = new NativeWebSocket(...this._args);
      } catch (e) {
        this._readyState = 3;
        const self = this;
        setTimeout(() => {
          self._dispatch('error', new Event('error'));
          self._dispatch('close', makeCloseEvent(1006, '', false));
        }, 0);
        return;
      }
      this._native = native;
      try { native.binaryType = this._binaryType; } catch (e) {}
      const self = this;
      native.addEventListener('open', () => {
        if (self._readyState === 0) self._readyState = 1;
        try {
          self._protocol = native.protocol || '';
          self._extensions = native.extensions || '';
        } catch (e) {}
        self._dispatch('open', new Event('open'));
      });
      native.addEventListener('message', (event) => {
        let copy;
        try {
          copy = new MessageEvent('message', {
            data: event.data,
            origin: event.origin,
            lastEventId: event.lastEventId,
            source: event.source,
            ports: event.ports,
          });
        } catch (e) {
          copy = new Event('message');
          try { Object.defineProperty(copy, 'data', { value: event.data }); } catch (e2) {}
        }
        self._dispatch('message', copy);
      });
      native.addEventListener('error', () => {
        self._dispatch('error', new Event('error'));
      });
      native.addEventListener('close', (event) => {
        self._readyState = 3;
        self._dispatch('close', makeCloseEvent(event.code, event.reason, event.wasClean));
      });
      if (this._closedByUser) {
        try { native.close(this._closeCode, this._closeReason); } catch (e) {}
      }
    }

    send(data) {
      if (this._readyState === 0) {
        throw new DOMException('Still in CONNECTING state.', 'InvalidStateError');
      }
      if (this._readyState === 2 || this._readyState === 3) {
        throw new DOMException('Still in CLOSING or CLOSED state.', 'InvalidStateError');
      }
      if (this._native) this._native.send(data);
    }

    close(code, reason) {
      if (this._readyState === 2 || this._readyState === 3) return;
      if (code !== undefined) {
        if (code !== 1000 && !(code >= 3000 && code <= 4999)) {
          throw new DOMException(
            "Failed to execute 'close' on 'WebSocket': The code must be either 1000, or between 3000 and 4999. " + code + " is neither.",
            'InvalidAccessError'
          );
        }
      }
      if (reason !== undefined && String(reason).length > 123) {
        throw new DOMException(
          "Failed to execute 'close' on 'WebSocket': The message must not be greater than 123 bytes.",
          'SyntaxError'
        );
      }
      this._closeCode = code;
      this._closeReason = reason === undefined ? '' : String(reason);
      this._closedByUser = true;
      if (this._native) {
        this._readyState = 2;
        try { this._native.close(code, reason); } catch (e) {}
      } else {
        this._readyState = 2;
      }
    }

    get url() { return this._url; }
    get readyState() { return this._readyState; }
    get bufferedAmount() { return this._native ? this._native.bufferedAmount : 0; }
    get protocol() { return this._native ? (this._native.protocol || '') : this._protocol; }
    get extensions() { return this._native ? (this._native.extensions || '') : this._extensions; }
    get binaryType() { return this._binaryType; }
    set binaryType(value) {
      const normalized = value === 'arraybuffer' ? 'arraybuffer' : 'blob';
      this._binaryType = normalized;
      if (this._native) {
        try { this._native.binaryType = normalized; } catch (e) {}
      }
    }
    get onopen() { return this._handlers.open; }
    set onopen(value) { this._handlers.open = typeof value === 'function' ? value : null; }
    get onmessage() { return this._handlers.message; }
    set onmessage(value) { this._handlers.message = typeof value === 'function' ? value : null; }
    get onerror() { return this._handlers.error; }
    set onerror(value) { this._handlers.error = typeof value === 'function' ? value : null; }
    get onclose() { return this._handlers.close; }
    set onclose(value) { this._handlers.close = typeof value === 'function' ? value : null; }
  }

  for (const [name, value] of [['CONNECTING', 0], ['OPEN', 1], ['CLOSING', 2], ['CLOSED', 3]]) {
    try { Object.defineProperty(OxsyWebSocket, name, { value, enumerable: true }); } catch (e) {}
    try { Object.defineProperty(OxsyWebSocket.prototype, name, { value, enumerable: true }); } catch (e) {}
  }
  try {
    Object.defineProperty(GLOBAL, 'WebSocket', {
      value: OxsyWebSocket,
      writable: true,
      configurable: true,
    });
  } catch (e) {
    try { GLOBAL.WebSocket = OxsyWebSocket; } catch (e2) {}
  }
})();
"""


def page_guard_script(*, guard_websocket: bool, policy_active: bool) -> str:
    """Render the injected guard script for one target."""
    script = _WS_GUARD_JS
    script = script.replace("__OXSY_POLICY_ACTIVE__", "true" if policy_active else "false")
    script = script.replace("__OXSY_GUARD_WS__", "true" if guard_websocket else "false")
    return script
