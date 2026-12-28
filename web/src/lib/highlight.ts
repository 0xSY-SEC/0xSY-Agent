/**
 * Zero-dependency lightweight syntax tokenizer.
 * Palette roles mirror Alma's calm 4-color highlight scheme:
 * kw (keywords/functions/tags), str (strings), num (numbers/constants), com (comments), text.
 */

export type CodeTokenKind = "text" | "kw" | "str" | "num" | "com";

export interface CodeToken {
  text: string;
  kind: CodeTokenKind;
}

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

const regexCache = new Map<string, { pattern: RegExp; kinds: CodeTokenKind[] }>();

function buildLexer(language: string): { pattern: RegExp; kinds: CodeTokenKind[] } | null {
  const fam = familyFor(language);
  if (fam === "plain") return null;
  const cacheKey = fam;
  const cached = regexCache.get(cacheKey);
  if (cached) return cached;

  const parts: string[] = [];
  const kinds: CodeTokenKind[] = [];
  const add = (pattern: string, kind: CodeTokenKind) => {
    parts.push(`(${pattern})`);
    kinds.push(kind);
  };

  // 1. Block comments first (longest delimiters so `/**/` never steals `//`).
  if (fam === "html") {
    add("<!--[\\s\\S]*?-->", "com");
  } else if (fam === "css") {
    add("\\/\\*[\\s\\S]*?\\*\\/", "com");
  } else if (fam === "python" || fam === "bash" || fam === "yaml") {
    if (fam === "python") {
      add("\"\"\"[\\s\\S]*?\"\"\"|'''[\\s\\S]*?'''", "str");
    }
  } else if (fam === "sql") {
    add("\\/\\*[\\s\\S]*?\\*\\/", "com");
  } else if (fam !== "http" && fam !== "json") {
    add("\\/\\*[\\s\\S]*?\\*\\/", "com");
  }

  // 2. Line comments.
  if (fam === "python" || fam === "bash" || fam === "yaml" || fam === "http") {
    if (fam === "http") add("^#[^\\n]*", "com");
    else add("#[^\\n]*", "com");
  } else if (fam === "sql") {
    add("--[^\\n]*", "com");
  } else if (fam !== "json" && fam !== "css" && fam !== "html") {
    add("\\/\\/[^\\n]*", "com");
  }

  // 3. Strings (single, double, template).
  if (fam === "bash" || fam === "js" || fam === "python") {
    add('"(?:\\\\.|[^"\\\\\\n])*"?', "str");
    add("'(?:\\\\.|[^'\\\\\\n])*'?", "str");
    add("`(?:\\\\.|[^`\\\\])*`?", "str");
  } else if (fam !== "html" && fam !== "css") {
    add('"(?:\\\\.|[^"\\\\\\n])*"?', "str");
    if (fam !== "yaml" && fam !== "http") {
      add("'(?:\\\\.|[^'\\\\\\n])*'?", "str");
    }
  }

  // 4. HTML tags / YAML keys light coloring as `kw` (matches Alma grouping TokenTag/Meta with kw).
  if (fam === "html") {
    add("<\\/?[A-Za-z][\\w:-]*|\\/?>", "kw");
    add("=\"[^\"]*\"|='[^']*'", "str");
  }
  if (fam === "yaml") {
    add("^[ \\t]*[A-Za-z0-9_.-]+(?=:)", "kw");
  }

  // 5. Numbers (hex, floats, ints).
  add("\\b0[xX][0-9a-fA-F_]+\\b|\\b\\d+(?:\\.\\d+)?(?:[eE][+-]?\\d+)?\\b", "num");

  // 6. Keywords.
  const kws = KEYWORDS[fam];
  if (kws.length > 0) {
    const escaped = [...kws]
      .sort((a, b) => b.length - a.length)
      .map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))
      .join("|");
    add(`\\b(?:${escaped})\\b`, "kw");
  }

  const source = parts.join("|");
  const flags = fam === "sql" ? "gmi" : "gm";
  const regex = new RegExp(source, flags);
  const entry = { pattern: regex, kinds };
  if (regexCache.size > 64) regexCache.clear();
  regexCache.set(cacheKey, entry);
  return entry;
}

/** Tokenize a code string. Pure function (regex lastIndex always reset before exec loop). */
export function tokenizeCode(code: string, language: string): CodeToken[] {
  const lexer = buildLexer(language);
  if (!lexer || !code) return [{ text: code, kind: "text" }];
  const { pattern, kinds } = lexer;
  pattern.lastIndex = 0;
  const tokens: CodeToken[] = [];
  let lastIndex = 0;
  let match: RegExpExecArray | null = pattern.exec(code);
  while (match !== null) {
    const index = match.index;
    if (index > lastIndex) {
      tokens.push({ text: code.slice(lastIndex, index), kind: "text" });
    }
    // Group 0 is the full match; capture group k + 1 belongs to lexer part k.
    let kind: CodeTokenKind = "text";
    for (let g = 1; g < match.length; g += 1) {
      if (match[g] !== undefined) {
        kind = kinds[g - 1] ?? "text";
        break;
      }
    }
    if (match[0].length === 0) {
      pattern.lastIndex += 1;
      lastIndex = pattern.lastIndex;
      match = pattern.exec(code);
      continue;
    }
    tokens.push({ text: match[0], kind });
    lastIndex = pattern.lastIndex;
    match = pattern.exec(code);
  }
  if (lastIndex < code.length) {
    tokens.push({ text: code.slice(lastIndex), kind: "text" });
  }
  return tokens;
}
