// Small syntax highlighters. They only build text nodes, so code taken from an
// untrusted binary can never become markup.

const C_KEYWORDS = new Set([
  "break", "case", "const", "continue", "default", "do", "else", "enum", "extern",
  "for", "goto", "if", "return", "sizeof", "static", "struct", "switch", "typedef",
  "union", "volatile", "while", "true", "false", "NULL",
]);
const C_TYPES = new Set([
  "void", "char", "short", "int", "long", "float", "double", "signed", "unsigned",
  "bool", "byte", "word", "dword", "qword", "uchar", "ushort", "uint", "ulong",
  "longlong", "ulonglong", "code", "size_t", "ssize_t", "wchar_t", "pointer",
  "undefined", "BOOL", "BYTE", "WORD", "DWORD", "HANDLE", "HMODULE", "LPVOID",
  "LPCSTR", "LPCWSTR", "LPSTR", "LPWSTR", "LPDWORD", "FARPROC",
]);
const C_TOKEN =
  /(\/\*[\s\S]*?(?:\*\/|$)|\/\/[^\n]*)|("(?:\\.|[^"\\\n])*"?|'(?:\\.|[^'\\\n])*'?)|(0x[0-9a-fA-F]+\w*|\b\d[\w.]*)|([A-Za-z_]\w*)/g;

const REGISTER =
  /^(?:[re]?(?:ax|bx|cx|dx|si|di|bp|sp|ip)|[abcd][hl]|(?:si|di|bp|sp)l|r(?:[89]|1[0-5])[dwb]?|[xyz]mm\d+|st|[cdefgs]s|[cd]r\d+|k[0-7])$/;
const ASM_TOKEN = /(-?0x[0-9a-f]+|-?\b\d+\b)|([a-z_][a-z0-9_]*)/gi;

function span(className, text) {
  const element = document.createElement("span");
  if (className) element.className = className;
  element.textContent = text;
  return element;
}

function classifyWord(word, source, end) {
  if (C_KEYWORDS.has(word)) return "tok-keyword";
  if (C_TYPES.has(word) || /^undefined\d$/.test(word) || /_t$/.test(word)) return "tok-type";
  if (/^\s*\(/.test(source.slice(end, end + 8))) return "tok-function";
  return "";
}

// Returns one element per source line so that CSS can number the lines.
export function highlightC(source) {
  const fragment = document.createDocumentFragment();
  let line = span("code-line", "");
  const push = (className, text) => {
    const parts = text.split("\n");
    parts.forEach((part, index) => {
      if (index > 0) {
        fragment.append(line);
        line = span("code-line", "");
      }
      if (part) line.append(className ? span(className, part) : part);
    });
  };
  let last = 0;
  for (const match of source.matchAll(C_TOKEN)) {
    push("", source.slice(last, match.index));
    last = match.index + match[0].length;
    if (match[1]) push("tok-comment", match[0]);
    else if (match[2]) push("tok-string", match[0]);
    else if (match[3]) push("tok-number", match[0]);
    else push(classifyWord(match[0], source, last), match[0]);
  }
  push("", source.slice(last));
  fragment.append(line);
  return fragment;
}

export function highlightOperands(source) {
  const fragment = document.createDocumentFragment();
  let last = 0;
  for (const match of source.matchAll(ASM_TOKEN)) {
    fragment.append(source.slice(last, match.index));
    last = match.index + match[0].length;
    if (match[1]) fragment.append(span("tok-number", match[0]));
    else if (REGISTER.test(match[0].toLowerCase())) fragment.append(span("tok-register", match[0]));
    else fragment.append(match[0]);
  }
  fragment.append(source.slice(last));
  return fragment;
}

export function mnemonicClass(mnemonic) {
  const name = mnemonic.toLowerCase();
  if (name.startsWith("call") || name.startsWith("ret") || name === "syscall") return "tok-function";
  if (name.startsWith("j") || name.startsWith("loop")) return "tok-jump";
  if (name === "nop" || name === "int3") return "tok-comment";
  return "tok-keyword";
}
