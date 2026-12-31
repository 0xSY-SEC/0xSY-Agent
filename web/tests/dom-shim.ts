// Minimal DOM shim so React 19 hooks can be rendered under `node:test` without jsdom.
// Only implements what `react-dom/client` touches for a trivial div tree + `act`.

type Listener = (event: unknown) => void;

class FakeNode {
  nodeType: number;
  nodeName: string;
  ownerDocument: FakeNode | null;
  parentNode: FakeNode | null = null;
  childNodes: FakeNode[] = [];
  namespaceURI: string | null = null;
  nodeValue: string | null = null;
  style: Record<string, unknown> = {
    setProperty() {},
    removeProperty() {},
    getPropertyValue() {
      return "";
    },
    cssText: "",
  };
  private listeners: Record<string, Listener[]> = {};

  constructor(nodeType: number, nodeName: string, ownerDocument: FakeNode | null) {
    this.nodeType = nodeType;
    this.nodeName = nodeName;
    this.ownerDocument = ownerDocument;
  }

  get tagName(): string | undefined {
    return this.nodeType === 1 ? this.nodeName : undefined;
  }

  get firstChild(): FakeNode | null {
    return this.childNodes[0] ?? null;
  }

  get lastChild(): FakeNode | null {
    return this.childNodes[this.childNodes.length - 1] ?? null;
  }

  get nextSibling(): FakeNode | null {
    const parent = this.parentNode;
    if (!parent) return null;
    return parent.childNodes[parent.childNodes.indexOf(this) + 1] ?? null;
  }

  get previousSibling(): FakeNode | null {
    const parent = this.parentNode;
    if (!parent) return null;
    const index = parent.childNodes.indexOf(this);
    return index > 0 ? parent.childNodes[index - 1] : null;
  }

  get textContent(): string {
    if (this.nodeType === 3) return this.nodeValue ?? "";
    return this.childNodes.map((child) => child.textContent).join("");
  }

  set textContent(value: string) {
    this.childNodes = [];
    if (this.nodeType === 3) {
      this.nodeValue = String(value);
    } else if (value !== "") {
      const text = new FakeNode(3, "#text", this.ownerDocument);
      text.nodeValue = String(value);
      this.appendChild(text);
    }
  }

  appendChild(child: FakeNode): FakeNode {
    if (child.parentNode) child.parentNode.removeChild(child);
    child.parentNode = this;
    this.childNodes.push(child);
    return child;
  }

  insertBefore(child: FakeNode, ref: FakeNode | null): FakeNode {
    if (!ref) return this.appendChild(child);
    if (child.parentNode) child.parentNode.removeChild(child);
    child.parentNode = this;
    const index = this.childNodes.indexOf(ref);
    if (index < 0) this.childNodes.push(child);
    else this.childNodes.splice(index, 0, child);
    return child;
  }

  removeChild(child: FakeNode): FakeNode {
    const index = this.childNodes.indexOf(child);
    if (index >= 0) {
      this.childNodes.splice(index, 1);
      child.parentNode = null;
    }
    return child;
  }

  replaceChild(next: FakeNode, prev: FakeNode): FakeNode {
    this.insertBefore(next, prev);
    this.removeChild(prev);
    return prev;
  }

  addEventListener(type: string, fn: Listener): void {
    this.listeners[type] ??= [];
    this.listeners[type].push(fn);
  }

  removeEventListener(type: string, fn: Listener): void {
    const list = this.listeners[type];
    if (list) this.listeners[type] = list.filter((entry) => entry !== fn);
  }

  dispatchEvent(): boolean {
    return true;
  }

  setAttribute(key: string, value: string): void {
    Reflect.set(this, `__attr_${key}`, String(value));
  }

  removeAttribute(key: string): void {
    Reflect.deleteProperty(this, `__attr_${key}`);
  }

  getAttribute(key: string): string | null {
    const value = Reflect.get(this, `__attr_${key}`);
    return typeof value === "string" ? value : null;
  }

  hasAttribute(key: string): boolean {
    return Reflect.has(this, `__attr_${key}`);
  }

  remove(): void {
    this.parentNode?.removeChild(this);
  }

  focus(): void {}

  blur(): void {}

  contains(node: FakeNode | null): boolean {
    let current: FakeNode | null = node;
    while (current) {
      if (current === this) return true;
      current = current.parentNode;
    }
    return false;
  }
}

class FakeDocument extends FakeNode {
  defaultView: unknown = null;
  documentElement: FakeNode;
  head: FakeNode;
  body: FakeNode;
  activeElement: FakeNode;
  visibilityState = "visible";
  hidden = false;

  constructor() {
    super(9, "#document", null);
    this.ownerDocument = this;
    this.documentElement = new FakeNode(1, "HTML", this);
    this.head = new FakeNode(1, "HEAD", this);
    this.body = new FakeNode(1, "BODY", this);
    this.documentElement.appendChild(this.head);
    this.documentElement.appendChild(this.body);
    this.appendChild(this.documentElement);
    this.activeElement = this.body;
  }

  createElement(tag: string): FakeNode {
    return new FakeNode(1, String(tag).toUpperCase(), this);
  }

  createElementNS(_ns: string, tag: string): FakeNode {
    return this.createElement(tag);
  }

  createTextNode(text: string): FakeNode {
    const node = new FakeNode(3, "#text", this);
    node.nodeValue = text;
    return node;
  }

  createComment(text: string): FakeNode {
    const node = new FakeNode(8, "#comment", this);
    node.nodeValue = text;
    return node;
  }
}

/** Install minimal `window` / `document` globals. Safe to call multiple times. */
export function installDomShim(): void {
  const globals = globalThis as unknown as Record<string, unknown>;
  if (globals.document) return;
  const document = new FakeDocument();
  const nav = (() => {
    const descriptor = Object.getOwnPropertyDescriptor(globalThis, "navigator");
    const value = descriptor?.get?.call(globalThis);
    return value ?? { userAgent: "node", platform: "linux" };
  })();
  const windowObj: Record<string, unknown> = {
    document,
    navigator: nav,
    event: undefined,
    setTimeout: globalThis.setTimeout,
    clearTimeout: globalThis.clearTimeout,
    requestAnimationFrame: (cb: (ts: number) => void) => setTimeout(() => cb(Date.now()), 16),
    cancelAnimationFrame: (id: ReturnType<typeof setTimeout>) => clearTimeout(id),
    addEventListener() {},
    removeEventListener() {},
    getComputedStyle() {
      return { getPropertyValue: () => "" };
    },
    innerWidth: 1280,
    innerHeight: 800,
    HTMLIFrameElement: class {},
    Node: FakeNode,
  };
  document.defaultView = windowObj;
  globals.window = windowObj;
  globals.document = document;
  globals.requestAnimationFrame = windowObj.requestAnimationFrame;
  globals.cancelAnimationFrame = windowObj.cancelAnimationFrame;
  globals.IS_REACT_ACT_ENVIRONMENT = true;
}
