/**
 * Zero-dependency, strictly linear-time syntax tokenizer.
 * Palette roles mirror Alma's calm 4-color highlight scheme:
 * kw (keywords/functions/tags), str (strings), num (numbers/constants), com (comments), text.
 *
 * Uses only `startsWith` / `indexOf` and single-pass char scans (no regex backtracking), so
 * pathological input like thousands of unclosed `/*` markers stays O(n). Inputs larger than
 * MAX_HIGHLIGHT_CHARS fall back to plain text so huge tool outputs never freeze the main thread.
 */

export type CodeTokenKind = "text" | "kw" | "str" | "num" | "com";

export interface CodeToken {
  text: string;
  kind: CodeTokenKind;
}

const MAX_HIGHLIGHT_CHARS = 20_000;

type Family =
  | "python"
  | "js"
  | "rust"
  | "go"
  | "bash"
  | "json"
  | "yaml"
  | "sql"
  | "http"
  | "html"
  | "css"
  | "c"
  | "plain"
  | "generic";

const FAMILY_BY_LANG: Record<string, Family> = {
  py: "python",
  python: "python",
  pyw: "python",
  js: "js",
  jsx: "js",
  javascript: "js",
  mjs: "js",
  cjs: "js",
  ts: "js",
  tsx: "js",
  typescript: "js",
  rs: "rust",
  rust: "rust",
  go: "go",
  sh: "bash",
  bash: "bash",
  shell: "bash",
  zsh: "bash",
  ps1: "bash",
  powershell: "bash",
  json: "json",
  jsonc: "json",
  yaml: "yaml",
  yml: "yaml",
  toml: "yaml",
  sql: "sql",
  http: "http",
  html: "html",
  xml: "html",
  svg: "html",
  vue: "html",
  css: "css",
  scss: "css",
  c: "c",
  h: "c",
  cpp: "c",
  "c++": "c",
  hpp: "c",
  java: "c",
  kt: "c",
  kotlin: "c",
  cs: "c",
  "c#": "c",
  php: "c",
  swift: "c",
  dart: "c",
  text: "plain",
  txt: "plain",
  plaintext: "plain",
  plain: "plain",
  log: "plain",
  markdown: "plain",
  md: "plain",
};

const KEYWORDS: Record<Family, string[]> = {
  python: [
    "False",
    "None",
    "True",
    "and",
    "as",
    "assert",
    "async",
    "await",
    "break",
    "class",
    "continue",
    "def",
    "del",
    "elif",
    "else",
    "except",
    "finally",
    "for",
    "from",
    "global",
    "if",
    "import",
    "in",
    "is",
    "lambda",
    "nonlocal",
    "not",
    "or",
    "pass",
    "raise",
    "return",
    "try",
    "while",
    "with",
    "yield",
    "self",
    "cls",
    "print",
    "len",
  ],
  js: [
    "abstract",
    "any",
    "as",
    "async",
    "await",
    "boolean",
    "break",
    "case",
    "catch",
    "class",
    "const",
    "continue",
    "debugger",
    "declare",
    "default",
    "delete",
    "do",
    "else",
    "enum",
    "export",
    "extends",
    "false",
    "finally",
    "for",
    "from",
    "function",
    "if",
    "implements",
    "import",
    "in",
    "instanceof",
    "interface",
    "is",
    "keyof",
    "let",
    "new",
    "never",
    "null",
    "number",
    "object",
    "of",
    "private",
    "protected",
    "public",
    "readonly",
    "return",
    "set",
    "static",
    "string",
    "super",
    "switch",
    "this",
    "throw",
    "true",
    "try",
    "type",
    "typeof",
    "undefined",
    "unknown",
    "var",
    "void",
    "while",
    "yield",
    "console",
  ],
  rust: [
    "as",
    "async",
    "await",
    "break",
    "const",
    "continue",
    "crate",
    "dyn",
    "else",
    "enum",
    "extern",
    "false",
    "fn",
    "for",
    "if",
    "impl",
    "in",
    "let",
    "loop",
    "match",
    "mod",
    "move",
    "mut",
    "pub",
    "ref",
    "return",
    "self",
    "Self",
    "static",
    "struct",
    "super",
    "trait",
    "true",
    "type",
    "unsafe",
    "use",
    "where",
    "while",
  ],
  go: [
    "break",
    "case",
    "chan",
    "const",
    "continue",
    "default",
    "defer",
    "else",
    "fallthrough",
    "for",
    "func",
    "go",
    "goto",
    "if",
    "import",
    "interface",
    "map",
    "package",
    "range",
    "return",
    "select",
    "struct",
    "switch",
    "type",
    "var",
    "true",
    "false",
    "nil",
    "string",
    "int",
    "error",
  ],
  bash: [
    "if",
    "then",
    "else",
    "elif",
    "fi",
    "for",
    "while",
    "until",
    "in",
    "do",
    "done",
    "case",
    "esac",
    "function",
    "select",
    "export",
    "local",
    "readonly",
    "declare",
    "return",
    "echo",
    "printf",
    "curl",
    "cd",
    "grep",
    "find",
    "awk",
    "sed",
    "cat",
    "ls",
    "python",
    "python3",
    "chmod",
    "chown",
    "sudo",
    "set",
  ],
  json: ["true", "false", "null"],
  yaml: ["true", "false", "null", "yes", "no", "on", "off"],
  sql: [
    "SELECT",
    "FROM",
    "WHERE",
    "INSERT",
    "INTO",
    "VALUES",
    "UPDATE",
    "SET",
    "DELETE",
    "CREATE",
    "TABLE",
    "DROP",
    "ALTER",
    "ADD",
    "INDEX",
    "JOIN",
    "LEFT",
    "RIGHT",
    "INNER",
    "OUTER",
    "ON",
    "GROUP",
    "BY",
    "ORDER",
    "HAVING",
    "LIMIT",
    "OFFSET",
    "AND",
    "OR",
    "NOT",
    "NULL",
    "AS",
    "DISTINCT",
    "COUNT",
    "SUM",
    "AVG",
    "MAX",
    "MIN",
    "LIKE",
    "IN",
    "IS",
    "EXISTS",
    "UNION",
    "ALL",
  ],
  http: [
    "GET",
    "POST",
    "PUT",
    "DELETE",
    "PATCH",
    "HEAD",
    "OPTIONS",
    "CONNECT",
    "HTTP",
    "Content-Type",
    "Authorization",
    "Cookie",
    "Host",
  ],
  html: [],
  css: [],
  c: [
    "auto",
    "break",
    "case",
    "char",
    "class",
    "const",
    "constexpr",
    "continue",
    "default",
    "delete",
    "do",
    "double",
    "else",
    "enum",
    "extern",
    "false",
    "float",
    "for",
    "if",
    "inline",
    "int",
    "long",
    "namespace",
    "new",
    "nullptr",
    "private",
    "protected",
    "public",
    "return",
    "short",
    "signed",
    "sizeof",
    "static",
    "struct",
    "switch",
    "template",
    "this",
    "throw",
    "true",
    "try",
    "typedef",
    "typename",
    "union",
    "unsigned",
    "using",
    "virtual",
    "void",
    "while",
  ],
  plain: [],
  generic: [
    "if",
    "else",
    "elif",
    "for",
    "while",
    "do",
    "return",
    "break",
    "continue",
    "function",
    "def",
    "fn",
    "func",
    "class",
    "struct",
    "import",
    "from",
    "package",
    "const",
    "let",
    "var",
    "true",
    "false",
    "null",
    "True",
    "False",
    "None",
    "nil",
    "and",
    "or",
    "not",
    "in",
    "is",
    "new",
  ],
};

function familyFor(language: string): Family {
  const key = language.trim().toLowerCase().replace(/^\./, "");
  return FAMILY_BY_LANG[key] ?? (key ? "generic" : "plain");
}

interface LexerCfg {
  caseInsensitive: boolean;
  kw: Set<string>;
  lineComments: string[];
  blockComments: Array<[string, string]>;
  quotes: string[];
  tripleStrings: boolean;
  hashNeedsBoundary: boolean;
  htmlTags: boolean;
  yamlKeys: boolean;
}

const cfgCache = new Map<Family, LexerCfg>();

function cfgFor(fam: Family): LexerCfg {
  const cached = cfgCache.get(fam);
  if (cached) return cached;

  const caseInsensitive = fam === "sql" || fam === "http";
  const words = KEYWORDS[fam];
  const kw = new Set(caseInsensitive ? words.map((w) => w.toUpperCase()) : words);

  let lineComments: string[] = [];
  let blockComments: Array<[string, string]> = [];
  switch (fam) {
    case "python":
      lineComments = ["#"];
      break;
    case "bash":
      lineComments = ["#"];
      break;
    case "yaml":
      lineComments = ["#"];
      break;
    case "sql":
      lineComments = ["--"];
      blockComments = [["/*", "*/"]];
      break;
    case "http":
      lineComments = ["#"];
      break;
    case "html":
      blockComments = [["<!--", "-->"]];
      break;
    case "css":
      blockComments = [["/*", "*/"]];
      break;
    case "json":
      break;
    case "c":
    case "js":
    case "rust":
    case "go":
      lineComments = ["//"];
      blockComments = [["/*", "*/"]];
      break;
    default:
      lineComments = ["//", "#"];
      blockComments = [["/*", "*/"]];
  }

  const quotes: string[] = ['"', "'"];
  if (fam === "js" || fam === "bash" || fam === "generic") quotes.push("`");
  if (fam === "yaml" || fam === "http") quotes.length = 0;

  const cfg: LexerCfg = {
    caseInsensitive,
    kw,
    lineComments,
    blockComments,
    quotes,
    tripleStrings: fam === "python",
    hashNeedsBoundary: fam === "yaml",
    htmlTags: fam === "html",
    yamlKeys: fam === "yaml",
  };
  cfgCache.set(fam, cfg);
  return cfg;
}

function isDigit(c: number): boolean {
  return c >= 48 && c <= 57;
}
function isLetter(c: number): boolean {
  return (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
}
function isIdentStart(c: number): boolean {
  return isLetter(c) || c === 95 || c === 36;
}
function isIdentPart(c: number, hyphen: boolean): boolean {
  return isIdentStart(c) || isDigit(c) || (hyphen && c === 45);
}
function isNumChar(c: number): boolean {
  return (
    isDigit(c) ||
    (c >= 97 && c <= 102) ||
    (c >= 65 && c <= 70) ||
    c === 46 || // .
    c === 95 || // _
    c === 120 || // x
    c === 88 || // X
    c === 111 || // o
    c === 98 // b
  );
}

/** Tokenize a code string in O(n) time. Pure and deterministic (no shared mutable cursor state). */
export function tokenizeCode(code: string, language: string): CodeToken[] {
  if (!code) return [];
  const fam = familyFor(language);
  if (fam === "plain" || code.length > MAX_HIGHLIGHT_CHARS) {
    return [{ text: code, kind: "text" }];
  }

  const cfg = cfgFor(fam);
  const n = code.length;
  const out: CodeToken[] = [];
  let cursor = 0;

  const emit = (start: number, end: number, kind: CodeTokenKind) => {
    if (end <= start) return;
    out.push({ text: code.slice(start, end), kind });
  };

  let i = 0;
  while (i < n) {
    // 1. Line comments.
    let matched = false;
    for (const lc of cfg.lineComments) {
      if (!code.startsWith(lc, i)) continue;
      if (cfg.hashNeedsBoundary && i > 0) {
        const prev = code.charCodeAt(i - 1);
        if (prev !== 32 && prev !== 9 && prev !== 10 && prev !== 13) continue;
      }
      const nl = code.indexOf("\n", i + lc.length);
      const end = nl === -1 ? n : nl;
      emit(cursor, i, "text");
      emit(i, end, "com");
      i = end;
      cursor = end;
      matched = true;
      break;
    }
    if (matched) continue;

    // 2. Block comments (indexOf jumps past the whole comment: strictly O(n)).
    for (const [open, close] of cfg.blockComments) {
      if (!code.startsWith(open, i)) continue;
      const closeAt = code.indexOf(close, i + open.length);
      const end = closeAt === -1 ? n : closeAt + close.length;
      emit(cursor, i, "text");
      emit(i, end, "com");
      i = end;
      cursor = end;
      matched = true;
      break;
    }
    if (matched) continue;

    // 3. Triple-quoted strings (Python).
    if (cfg.tripleStrings && (code.startsWith('"""', i) || code.startsWith("'''", i))) {
      const marker = code.slice(i, i + 3);
      const closeAt = code.indexOf(marker, i + 3);
      const end = closeAt === -1 ? n : closeAt + 3;
      emit(cursor, i, "text");
      emit(i, end, "str");
      i = end;
      cursor = end;
      continue;
    }

    // 4. Quoted strings.
    const ch = code[i];
    if (cfg.quotes.includes(ch)) {
      const isTemplate = ch === "`";
      let j = i + 1;
      while (j < n) {
        const c = code.charCodeAt(j);
        if (c === 92) {
          j += 2;
          continue;
        }
        if (!isTemplate && (c === 10 || c === 13)) break;
        if (code[j] === ch) {
          j += 1;
          break;
        }
        j += 1;
      }
      const end = Math.min(j, n);
      emit(cursor, i, "text");
      emit(i, end, "str");
      i = end;
      cursor = end;
      continue;
    }

    // 5. HTML tag openers (`<div`, `</span`).
    if (cfg.htmlTags && ch === "<" && i + 1 < n) {
      let j = i + 1;
      if (code[j] === "/") j += 1;
      if (j < n && isLetter(code.charCodeAt(j))) {
        j += 1;
        while (
          j < n &&
          (isLetter(code.charCodeAt(j)) || isDigit(code.charCodeAt(j)) || code[j] === "-" || code[j] === ":")
        ) {
          j += 1;
        }
        emit(cursor, i, "text");
        emit(i, j, "kw");
        i = j;
        cursor = j;
        continue;
      }
    }

    // 6. Identifiers & keywords.
    if (isIdentStart(code.charCodeAt(i))) {
      const hyphen = fam === "http";
      let j = i + 1;
      while (j < n && isIdentPart(code.charCodeAt(j), hyphen)) j += 1;
      const word = code.slice(i, j);
      const key = cfg.caseInsensitive ? word.toUpperCase() : word;
      const isKey =
        cfg.yamlKeys &&
        code[j] === ":" &&
        (j + 1 === n || code[j + 1] === " " || code[j + 1] === "\n" || code[j + 1] === "\t");
      if (cfg.kw.has(key) || isKey) {
        emit(cursor, i, "text");
        emit(i, j, "kw");
        cursor = j;
      }
      i = j;
      continue;
    }

    // 7. Numbers.
    if (isDigit(code.charCodeAt(i))) {
      let j = i + 1;
      while (j < n && isNumChar(code.charCodeAt(j))) j += 1;
      emit(cursor, i, "text");
      emit(i, j, "num");
      i = j;
      cursor = j;
      continue;
    }

    i += 1;
  }

  emit(cursor, n, "text");
  return out;
}
