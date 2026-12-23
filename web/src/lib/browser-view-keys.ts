// Virtual-key code mapping and CDP key event payloads for browser HITL takeover.

import type { BrowserInputEvent } from "./browser-view";

/** CDP modifier bitmask: Alt=1, Ctrl=2, Meta=4, Shift=8. */
export function keyModifiers(e: {
  altKey?: boolean;
  ctrlKey?: boolean;
  metaKey?: boolean;
  shiftKey?: boolean;
}): number {
  return (e.altKey ? 1 : 0) | (e.ctrlKey ? 2 : 0) | (e.metaKey ? 4 : 0) | (e.shiftKey ? 8 : 0);
}

const SPECIAL_VK: Record<string, number> = {
  Backspace: 8,
  Tab: 9,
  Enter: 13,
  Shift: 16,
  ShiftLeft: 16,
  ShiftRight: 16,
  Control: 17,
  ControlLeft: 17,
  ControlRight: 17,
  Alt: 18,
  AltLeft: 18,
  AltRight: 18,
  Meta: 91,
  MetaLeft: 91,
  MetaRight: 92,
  Pause: 19,
  CapsLock: 20,
  Escape: 27,
  Esc: 27,
  " ": 32,
  Space: 32,
  Spacebar: 32,
  PageUp: 33,
  PageDown: 34,
  End: 35,
  Home: 36,
  ArrowLeft: 37,
  ArrowUp: 38,
  ArrowRight: 39,
  ArrowDown: 40,
  PrintScreen: 44,
  Insert: 45,
  Delete: 46,
  ContextMenu: 93,
  NumLock: 144,
  ScrollLock: 145,
  NumpadMultiply: 106,
  NumpadAdd: 107,
  NumpadSubtract: 109,
  NumpadDecimal: 110,
  NumpadDivide: 111,
  Semicolon: 186,
  Equal: 187,
  Comma: 188,
  Minus: 189,
  Period: 190,
  Slash: 191,
  Backquote: 192,
  BracketLeft: 219,
  Backslash: 220,
  BracketRight: 221,
  Quote: 222,
};

for (let f = 1; f <= 12; f += 1) {
  SPECIAL_VK[`F${f}`] = 111 + f;
}

/** Resolve Windows virtual key code from `key`, falling back to physical `code`. */
export function virtualKeyCodeFor(key: string, code = ""): number | undefined {
  const direct = SPECIAL_VK[key];
  if (direct !== undefined) return direct;
  if (/^[a-zA-Z]$/.test(key) || /^[0-9]$/.test(key)) return key.toUpperCase().charCodeAt(0);

  if (code in SPECIAL_VK) return SPECIAL_VK[code];
  if (/^Key[A-Z]$/.test(code)) return code.charCodeAt(3);
  if (/^Digit[0-9]$/.test(code)) return code.charCodeAt(5);
  if (/^Numpad[0-9]$/.test(code)) return 96 + Number(code.slice(6));
  if (code === "NumpadEnter") return 13;
  return undefined;
}

export interface KeyEventLike {
  key: string;
  code?: string;
  altKey?: boolean;
  ctrlKey?: boolean;
  metaKey?: boolean;
  shiftKey?: boolean;
}

/**
 * Build a CDP-compatible `kind: "key"` payload with VK codes.
 * Only keyDown carries `text` (Enter -> "\r") and never for Ctrl/Alt/Meta chords
 * (so Ctrl+A / C / X / Z never insert literal letters).
 */
export function keyEventPayload(
  e: KeyEventLike,
  type: "keyDown" | "keyUp" = "keyDown",
): Extract<BrowserInputEvent, { kind: "key" }> {
  const modifiers = keyModifiers(e);
  const vk = virtualKeyCodeFor(e.key, e.code || "");
  const payload: Extract<BrowserInputEvent, { kind: "key" }> = {
    kind: "key",
    type,
    key: e.key,
    ...(e.code ? { code: e.code } : {}),
    modifiers,
  };
  if (vk !== undefined) {
    payload.windowsVirtualKeyCode = vk;
    payload.nativeVirtualKeyCode = vk;
  }
  if (e.code?.startsWith("Numpad")) {
    payload.isKeypad = true;
  }
  if (type === "keyDown" && (modifiers & (1 | 2 | 4)) === 0) {
    if (e.key === "Enter") {
      payload.text = "\r";
    } else if (e.key === " ") {
      payload.text = " ";
    }
  }
  return payload;
}
