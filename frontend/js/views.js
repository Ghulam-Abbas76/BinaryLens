// Turns API responses into the module views. Nothing here invents a value: a
// field that the API did not return is left out or shown as unavailable.

import { highlightC, highlightOperands, mnemonicClass } from "./highlight.js";
import {
  callout, copyButton, dataTable, disclosure, emptyState, factGrid, formatHex, formatNumber,
  helpTip, humanize, icon, isRecord, makeElement, plural, safeArray, safeText, searchBox,
  selectBox, severityBadge, statusLabel, statusPill, statusTone, tabbedView,
} from "./ui.js";

export const SEVERITIES = ["Critical", "High", "Medium", "Low", "Informational"];
const MAX_DISPLAY_PSEUDOCODE_CHARS = 20_000;

const SEVERITY_MEANINGS = {
  Critical: "Very serious. Review it first.",
  High: "Serious. Review it soon.",
  Medium: "Worth fixing. It can make other problems easier to exploit.",
  Low: "A minor weakness.",
  Informational: "Useful to know. It is not a problem by itself.",
};
const SOURCE_NAMES = {
  module_2_static_analysis: "Static analysis",
  module_3_reverse_engineering: "Reverse engineering",
  module_4_security_protections: "Security protections",
};
const PROTECTIONS = {
  aslr: ["Address randomization (ASLR)", "Loads the program at a different address each time, so attackers cannot predict where code is."],
  dep_nx: ["Data execution prevention (DEP/NX)", "Stops the processor from running data as if it were code."],
  cfg: ["Control Flow Guard (CFG)", "Windows checks that indirect calls only go to valid functions."],
  safeseh: ["Safe exception handlers (SafeSEH)", "Only lets 32-bit Windows programs use exception handlers from an approved list."],
  stack_cookies: ["Stack cookies", "A secret value on the stack that reveals a buffer overflow before it can be used."],
  high_entropy_va: ["High-entropy ASLR", "Gives 64-bit programs many more possible load addresses."],
  cet_compatibility: ["CET shadow stack", "Hardware protection against changed return addresses."],
  pie: ["Position-independent executable (PIE)", "Lets Linux load the program at a random address."],
  nx_stack: ["Non-executable stack (NX)", "Stops the processor from running code placed on the stack."],
  relro: ["Read-only relocations (RELRO)", "Makes linker tables read-only after the program loads."],
  stack_canaries: ["Stack canaries", "A secret value on the stack that reveals a buffer overflow before it can be used."],
  rpath: ["Library search path (RPATH)", "A library folder stored in the file. An unsafe folder could load the wrong library."],
  runpath: ["Library search path (RUNPATH)", "A library folder stored in the file. An unsafe folder could load the wrong library."],
  w_x_segments: ["Separate write and execute memory (W^X)", "Memory should not be writable and executable at the same time."],
};
const FUNCTION_EVIDENCE = {
  symbol_name: "Named in file",
  tool_detected: "Detected by Ghidra",
  import_stub: "Import stub",
};

const record = (value) => (isRecord(value) ? value : {});
const records = (value, limit) => safeArray(value).slice(0, limit).map(record);

function functionEvidence(item) {
  return FUNCTION_EVIDENCE[item.identification] || humanize(item.classification);
}

function issueText(item) {
  if (!isRecord(item)) return safeText(item);
  const place = item.component ? `${SOURCE_NAMES[item.component] || humanize(item.component)}: ` : "";
  const code = item.code ? ` (${safeText(item.code)})` : "";
  return `${place}${safeText(item.message, "Some results are unavailable.")}${code}`;
}

function resultHeader(container, facts) {
  const header = makeElement("div", "result-header");
  header.append(factGrid(facts));
  container.append(header);
}

// Shows the state of one analyzer, including why it is incomplete.
function analyzerState(panel, result, label) {
  if (!isRecord(result)) {
    panel.append(callout([`${label} results were not included in the API response.`]));
    return false;
  }
  const truncated = result.results_truncated === true || result.truncated === true || result.output_truncated === true;
  const status = safeText(result.status, "unknown");
  const error = isRecord(result.error) ? result.error.message : result.error;
  const messages = [];
  if (error) messages.push(safeText(error));
  if (result.missing_file_data === true) messages.push("Part of the file is missing, so this list is incomplete.");
  else if (truncated) messages.push("The results were cut short by an analysis limit.");
  if (statusTone(status) !== "good" || messages.length) {
    const row = makeElement("div", "analyzer-state");
    row.append(statusPill(status));
    if (truncated && status !== "truncated") row.append(statusPill("truncated", "Results truncated"));
    if (messages.length) row.append(makeElement("p", "", messages.join(" ")));
    panel.append(row);
  }
  return true;
}

// --- Module 2 -------------------------------------------------------------------

export function renderStatic(response, container) {
  const results = record(response.results);
  resultHeader(container, [["Format", response.file_format]]);
  if (response.status === "partial" || response.status === "failed") {
    container.append(callout([
      "Some static checks did not finish. Missing data is not the same as an empty result, so check the status in each tab.",
    ]));
  }
  const imports = record(results.imported_functions);
  container.append(tabbedView("Static analysis results", [
    { label: "Strings", count: record(results.strings).count, render: (panel) => renderStrings(panel, results.strings) },
    {
      label: "Imports",
      count: Array.isArray(imports.imports) ? imports.imports.length : null,
      render: (panel) => renderImports(panel, results.imported_functions),
    },
    {
      label: "Sections",
      count: record(results.sections).count,
      render: (panel) => renderSections(panel, results.sections, response.file_format),
    },
    { label: "Entropy", count: record(results.entropy).count, render: (panel) => renderEntropy(panel, results.entropy) },
  ]));
}

function renderStrings(panel, result) {
  panel.append(makeElement("p", "panel-lead", "Readable text stored in the file, such as messages, file names and web addresses."));
  if (!analyzerState(panel, result, "Strings")) return;
  panel.append(dataTable({
    caption: "Extracted strings",
    columns: [
      { label: "Text", value: (item) => item.text, kind: "mono" },
      { label: "File offset", value: (item) => item.offset, kind: "hex", tip: "Where the text starts in the file." },
      { label: "Encoding", value: (item) => item.encoding },
      { label: "Length", value: (item) => item.length, kind: "number" },
    ],
    records: records(result.strings, 4_000),
    search: "Search strings or offsets",
    filters: [{ label: "Encoding", value: (item) => item.encoding }],
    noun: "string",
    emptyMessage: "No strings were returned.",
    className: "wide-first",
  }));
}

function renderImports(panel, result) {
  panel.append(makeElement("p", "panel-lead", "Functions that the program borrows from the operating system and other libraries."));
  if (!analyzerState(panel, result, "Imports")) return;
  const libraries = safeArray(result.shared_libraries);
  if (libraries.length) {
    const box = makeElement("div", "chip-row");
    box.append(makeElement("span", "chip-label", "Shared libraries"));
    for (const library of libraries.slice(0, 200)) box.append(makeElement("span", "chip mono", library));
    panel.append(box);
  }
  panel.append(dataTable({
    caption: "Imported functions and symbols",
    columns: [
      { label: "Symbol", value: (item) => item.name, kind: "mono" },
      { label: "Library", value: (item) => item.library, tip: "Linux files often do not say which library a symbol comes from." },
      { label: "Ordinal", value: (item) => item.ordinal, kind: "number", tip: "A number used instead of a name to find the function in its library." },
      { label: "Table", value: (item) => record(item.metadata).table },
    ],
    records: records(result.imports, 2_000),
    search: "Search symbols or libraries",
    filters: [{ label: "Library", value: (item) => item.library }],
    noun: "symbol",
    emptyMessage: "No imported symbols were returned.",
  }));
}

function permissionChips(item) {
  const permissions = record(item.permissions);
  const box = makeElement("span", "permissions");
  for (const [key, short] of [["read", "R"], ["write", "W"], ["execute", "X"]]) {
    if (permissions[key] !== true) continue;
    const chip = makeElement("span", `permission permission-${key}`, short);
    chip.title = humanize(key);
    box.append(chip);
  }
  if (!box.childElementCount) box.textContent = "—";
  return box;
}

function renderSections(panel, result, format) {
  panel.append(makeElement("p", "panel-lead", "The parts of the file, where they are loaded in memory, and what each part is allowed to do."));
  if (!analyzerState(panel, result, "Sections")) return;
  panel.append(dataTable({
    caption: "Sections",
    columns: [
      { label: "Name", value: (item) => item.name, kind: "mono" },
      {
        label: "Virtual address", value: (item) => item.virtual_address, kind: "hex",
        tip: format === "PE" ? "Address in memory, counted from the start of the loaded program." : "Address in memory, as stored in the file.",
      },
      { label: "Virtual size", value: (item) => item.virtual_size, kind: "number", tip: "Size in memory, in bytes." },
      { label: "Raw size", value: (item) => item.raw_size, kind: "number", tip: "Size in the file, in bytes." },
      {
        label: "Permissions",
        value: (item) => ["read", "write", "execute"].filter((key) => record(item.permissions)[key] === true).join(" "),
        render: permissionChips,
        tip: "R: can be read. W: can be changed. X: can run as code.",
      },
      {
        label: "Indicators",
        value: (item) => safeArray(item.indicators)
          .map((entry) => (isRecord(entry) ? safeText(entry.message || entry.code) : safeText(entry)))
          .join("; ") || "None reported",
      },
    ],
    records: records(result.sections, 1_000),
    search: safeArray(result.sections).length > 10 ? "Search sections" : null,
    noun: "section",
    emptyMessage: "No section records were returned.",
    className: "wide-last",
  }));
}

function renderEntropy(panel, result) {
  panel.append(makeElement("p", "panel-lead", "How random the bytes are, from 0 to 8 bits per byte. High values can mean compressed or encrypted data, but they do not prove packing or malware."));
  if (!analyzerState(panel, result, "Entropy")) return;
  const rows = records(result.sections, 1_000);
  if (!rows.length) {
    panel.append(emptyState("No section entropy values were returned."));
    return;
  }
  const chart = makeElement("ul", "entropy-chart");
  for (const item of rows) {
    const known = typeof item.entropy_bits_per_byte === "number" && Number.isFinite(item.entropy_bits_per_byte);
    const score = known ? Math.max(0, Math.min(8, item.entropy_bits_per_byte)) : 0;
    const row = makeElement("li", "entropy-row");
    const track = makeElement("span", "entropy-track");
    const fill = makeElement("span", "entropy-fill");
    fill.style.width = `${(score / 8) * 100}%`;
    track.append(fill);
    const bytes = Number.isFinite(item.analyzed_bytes) ? `${plural(item.analyzed_bytes, "byte")} analyzed` : "Bytes analyzed unavailable";
    row.append(
      makeElement("span", "entropy-name mono", safeText(item.name)),
      track,
      makeElement("strong", "entropy-score", known ? score.toFixed(3) : "—"),
      makeElement("span", "entropy-meta", `${bytes} · ${statusLabel(item.status)}`),
    );
    chart.append(row);
  }
  panel.append(chart);
}

// --- Module 3 -------------------------------------------------------------------

export function renderReverse(response, container) {
  resultHeader(container, [
    ["Format", response.file_format],
    ["Architecture", response.architecture],
    ["Bitness", Number.isInteger(response.bitness) ? `${response.bitness}-bit` : null],
    ["Endianness", response.endianness ? humanize(response.endianness) : null, { tip: "The order in which the bytes of a number are stored." }],
  ]);
  const issues = [...safeArray(response.errors), ...safeArray(response.warnings)].slice(0, 12).map(issueText);
  if (issues.length) container.append(callout(issues, { title: "Some results are incomplete" }));

  const size = (value) => (Array.isArray(value) ? value.length : null);
  container.append(tabbedView("Reverse engineering results", [
    {
      label: "Functions",
      count: size(record(response.function_analysis).functions),
      render: (panel) => renderFunctions(panel, response.function_analysis),
    },
    {
      label: "Disassembly",
      count: record(response.disassembly).instruction_count,
      render: (panel) => renderDisassembly(panel, response.disassembly),
    },
    {
      label: "Pseudocode",
      count: size(record(response.decompilation).functions),
      render: (panel) => renderPseudocode(panel, response.decompilation),
    },
    { label: "Ghidra", count: size(record(response.ghidra).functions), render: (panel) => renderGhidra(panel, response.ghidra) },
  ]));
}

const FUNCTION_TIP = "Named in file: the name is stored in the program. Detected by Ghidra: Ghidra found the function and made up the name. Import stub: a short jump to a library function.";

function renderFunctions(panel, result) {
  panel.append(makeElement("p", "panel-lead", "Functions found in the program, and functions it takes from or gives to other programs."));
  if (!analyzerState(panel, result, "Functions")) return;
  panel.append(dataTable({
    caption: "Function and symbol metadata",
    columns: [
      { label: "Name", value: (item) => item.name, kind: "mono" },
      { label: "Start address", value: (item) => item.start_address, kind: "hex" },
      { label: "Size", value: (item) => item.size_bytes, kind: "number", tip: "Size in bytes." },
      { label: "Section", value: (item) => item.section, kind: "mono" },
      { label: "Instructions", value: (item) => item.instruction_count, kind: "number" },
      { label: "Evidence", value: functionEvidence, tip: FUNCTION_TIP },
      { label: "Source", value: (item) => item.source, kind: "mono" },
    ],
    records: records(result.functions, 2_000),
    search: "Search names or addresses",
    filters: [
      { label: "Evidence", value: functionEvidence },
      { label: "Source", value: (item) => item.source },
    ],
    noun: "function",
    emptyMessage: "No function records were returned. Code regions are not confirmed functions.",
  }));
  const regions = records(result.heuristic_code_regions, 200);
  if (!regions.length) return;
  const heading = makeElement("h4", "panel-subtitle", "Code regions");
  heading.append(helpTip("Parts of the file that can hold code. BinaryLens does not claim that they are functions.", "Code regions"));
  panel.append(heading, dataTable({
    caption: "Executable code regions, not confirmed functions",
    columns: [
      { label: "Name", value: (item) => item.name, kind: "mono" },
      { label: "Start address", value: (item) => item.start_address, kind: "hex" },
      { label: "End address", value: (item) => item.end_address, kind: "hex" },
      { label: "Basis", value: (item) => humanize(item.basis) },
    ],
    records: regions,
    noun: "region",
  }));
}

function renderDisassembly(panel, result) {
  panel.append(makeElement("p", "panel-lead", "The processor instructions stored in the file, decoded with Capstone."));
  if (!analyzerState(panel, result, "Disassembly")) return;
  const number = (value) => (Number.isFinite(value) ? formatNumber(value) : null);
  panel.append(factGrid([
    ["Instructions", number(result.instruction_count)],
    ["Processed bytes", number(result.processed_bytes)],
    ["Instruction limit", number(result.max_instructions)],
  ]));
  panel.append(dataTable({
    caption: "Disassembly",
    columns: [
      { label: "Address", value: (item) => item.address, kind: "hex" },
      { label: "Bytes", value: (item) => item.bytes, kind: "mono" },
      {
        label: "Instruction", value: (item) => item.mnemonic, kind: "mono",
        render: (item) => makeElement("span", mnemonicClass(safeText(item.mnemonic, "")), safeText(item.mnemonic, "???")),
      },
      {
        label: "Operands", value: (item) => item.operands, kind: "mono",
        render: (item) => highlightOperands(safeText(item.operands, "")),
      },
    ],
    records: safeArray(result.instructions).map(record),
    search: "Search an address or instruction",
    noun: "instruction",
    pageSize: 200,
    emptyMessage: "No decoded instructions were returned.",
    className: "code-table",
  }));
}

function renderPseudocode(panel, result) {
  panel.append(makeElement("p", "panel-lead", "Approximate C-like code made by Ghidra. It is not the original source code."));
  if (!analyzerState(panel, result, "Decompilation")) return;
  const functions = records(result.functions, 1_000);
  if (!functions.length) {
    panel.append(emptyState("No pseudocode was returned. It needs Ghidra and a supported file.", "code"));
    return;
  }
  const layout = makeElement("div", "code-browser");
  const side = makeElement("div", "code-browser-side");
  const { wrap, input } = searchBox("Search functions");
  const list = makeElement("ul", "function-list");
  const viewer = makeElement("div", "code-viewer");
  let selected = functions[0];

  const show = () => {
    viewer.replaceChildren();
    const name = safeText(selected.name, "Unnamed function");
    const header = makeElement("div", "code-header");
    const title = makeElement("div", "code-title");
    title.append(makeElement("strong", "mono", name), makeElement("span", "mono", formatHex(selected.start_address)));
    header.append(title, statusPill(selected.status));
    viewer.append(header);
    if (typeof selected.pseudocode !== "string" || !selected.pseudocode.length) {
      viewer.append(emptyState("No pseudocode is available for this function.", "code"));
      return;
    }
    const source = selected.pseudocode.replaceAll("\r\n", "\n").trim();
    const shown = source.slice(0, MAX_DISPLAY_PSEUDOCODE_CHARS);
    header.append(copyButton(source, "pseudocode"));
    const code = makeElement("pre", "code-block");
    code.tabIndex = 0;
    code.setAttribute("aria-label", `Pseudocode of ${name}`);
    code.append(highlightC(shown));
    viewer.append(code);
    if (shown.length < source.length) {
      viewer.append(makeElement("p", "code-note", "This function is too long to show in full. Copy it to see the rest."));
    }
  };
  const draw = () => {
    const query = input.value.trim().toLowerCase();
    list.replaceChildren();
    for (const item of functions) {
      const address = formatHex(item.start_address);
      if (query && !`${safeText(item.name, "")} ${address}`.toLowerCase().includes(query)) continue;
      const button = makeElement("button", "function-item");
      button.type = "button";
      button.setAttribute("aria-pressed", String(item === selected));
      button.append(
        makeElement("span", "mono", safeText(item.name, "Unnamed function")),
        makeElement("small", "mono", address),
      );
      button.addEventListener("click", () => {
        selected = item;
        for (const other of list.querySelectorAll("button")) {
          other.setAttribute("aria-pressed", String(other === button));
        }
        show();
      });
      const row = makeElement("li");
      row.append(button);
      list.append(row);
    }
    if (!list.childElementCount) list.append(makeElement("li", "no-match", "No function matches."));
  };
  input.addEventListener("input", draw);
  side.append(wrap, list);
  layout.append(side, viewer);
  panel.append(layout);
  draw();
  show();
}

function renderGhidra(panel, result) {
  panel.append(makeElement("p", "panel-lead", "Functions found by Ghidra, a reverse engineering tool that runs in the background."));
  if (!analyzerState(panel, result, "Ghidra")) return;
  panel.append(factGrid([["Ghidra available", safeText(result.available)]]));
  panel.append(dataTable({
    caption: "Functions found by Ghidra",
    columns: [
      { label: "Name", value: (item) => item.name, kind: "mono" },
      { label: "Address", value: (item) => item.start_address, kind: "hex" },
      { label: "Size", value: (item) => item.size_bytes, kind: "number", tip: "Size in bytes." },
      { label: "Evidence", value: functionEvidence, tip: FUNCTION_TIP },
      { label: "Source", value: (item) => item.source, kind: "mono" },
    ],
    records: records(result.functions, 1_000),
    search: "Search names or addresses",
    filters: [{ label: "Evidence", value: functionEvidence }],
    noun: "function",
    emptyMessage: "No Ghidra function records were returned.",
  }));
}

// --- Module 4 -------------------------------------------------------------------

// A stored library path is reported as "enabled", but finding one is not a protection.
function protectionStatus(item) {
  if (["rpath", "runpath"].includes(item.name) && item.status === "enabled") return "path_present";
  return safeText(item.status, "unknown");
}

export function renderProtections(response, container) {
  resultHeader(container, [["Format", response.file_format]]);
  const errors = safeArray(response.errors).slice(0, 12).map(issueText);
  if (errors.length) container.append(callout(errors, { title: "Some checks are unavailable" }));

  const protections = records(response.protections, 64);
  if (!protections.length) {
    container.append(emptyState("No protection results were included in the API response.", "shield"));
    return;
  }
  const counts = new Map();
  for (const item of protections) {
    const status = protectionStatus(item);
    counts.set(status, (counts.get(status) || 0) + 1);
  }
  const bar = makeElement("div", "filter-chips");
  bar.setAttribute("role", "group");
  bar.setAttribute("aria-label", "Filter protections by status");
  const grid = makeElement("div", "protection-grid");
  const draw = (filter) => {
    for (const button of bar.querySelectorAll("button")) {
      button.setAttribute("aria-pressed", String(button.dataset.status === filter));
    }
    grid.replaceChildren(
      ...protections.filter((item) => !filter || protectionStatus(item) === filter).map(protectionCard),
    );
  };
  for (const [status, count] of [["", protections.length], ...counts]) {
    const button = makeElement("button", `filter-chip tone-${status ? statusTone(status) : "info"}`);
    button.type = "button";
    button.dataset.status = status;
    button.append(makeElement("span", "", status ? statusLabel(status) : "All"), makeElement("strong", "", count));
    button.addEventListener("click", () => draw(status));
    bar.append(button);
  }
  container.append(bar, grid, makeElement("p", "footnote",
    "Unknown, not present and not applicable do not mean disabled. These checks only read the file, so they cannot show how it behaves when it runs."));
  draw("");
}

function protectionCard(item) {
  const [name, meaning] = Object.hasOwn(PROTECTIONS, item.name)
    ? PROTECTIONS[item.name]
    : [humanize(item.name), null];
  const card = makeElement("article", "protection-card");
  const head = makeElement("div", "card-head");
  head.append(makeElement("h4", "", name), statusPill(protectionStatus(item)));
  card.append(head);
  // The API explains each check in general words that do not depend on its result.
  const explanation = item.explanation;
  if (meaning || explanation) card.append(makeElement("p", "", meaning || explanation));
  const { details, body } = disclosure("Evidence and limits");
  appendDetail(body, "Evidence", safeArray(item.evidence));
  if (meaning) appendDetail(body, "About this check", explanation);
  appendDetail(body, "Why it matters", item.security_significance);
  appendDetail(body, "Limits of this check", safeArray(item.limitations));
  appendDetail(body, "Check code", item.error_code);
  card.append(details);
  return card;
}

function appendDetail(container, label, value) {
  if (value === null || value === undefined || value === "") return;
  const block = makeElement("div", "detail");
  block.append(makeElement("h5", "", label));
  if (Array.isArray(value) && value.length) {
    const list = makeElement("ul");
    for (const entry of value.slice(0, 24)) list.append(makeElement("li", "", safeText(entry)));
    block.append(list);
  } else {
    block.append(makeElement("p", "", Array.isArray(value) ? "None reported." : value));
  }
  container.append(block);
}

// --- Module 5 -------------------------------------------------------------------

export function renderIntelligence(response, container, assessed) {
  const summary = record(response.summary);
  const number = (value) => (Number.isInteger(value) ? formatNumber(value) : null);
  resultHeader(container, [
    ["Overall risk", assessed ? severityBadge(response.overall_risk) : "Not assessed"],
    ["Findings", number(summary.total_findings)],
    ["Need manual review", number(summary.manual_review_count)],
    ["Format", response.file_format],
  ]);
  const components = Object.entries(record(response.components));
  if (components.length) {
    const row = makeElement("div", "chip-row");
    row.append(makeElement("span", "chip-label", "Based on"));
    for (const [name, component] of components) {
      const { status } = record(component);
      row.append(statusPill(status, `${SOURCE_NAMES[name] || humanize(name)}: ${statusLabel(status).toLowerCase()}`));
    }
    container.append(row);
  }
  const errors = safeArray(response.errors).slice(0, 12).map(issueText);
  if (errors.length) container.append(callout(errors, { title: "Some results are unavailable" }));
  const limitations = safeArray(response.limitations).slice(0, 8).map((item) => safeText(item));
  if (limitations.length) container.append(callout(limitations, { tone: "info", title: "How to read these findings" }));

  const findings = safeArray(response.findings).map(record);
  if (!findings.length) {
    container.append(assessed
      ? emptyState("No findings were returned. This does not prove that the file is safe.", "check")
      : emptyState("The assessment did not complete, so there are no findings to show.", "alert"));
    return;
  }
  const toolbar = makeElement("div", "toolbar");
  const { wrap, input } = searchBox("Search title, CWE or function");
  const countOf = (key, value) => findings.filter((item) => item[key] === value).length;
  const severity = selectBox("Severity", [
    ["", "All severities"],
    ...SEVERITIES.map((name) => [name, `${name} (${countOf("severity", name)})`]),
  ]);
  const statuses = [...new Set(findings.map((item) => item.status).filter((value) => typeof value === "string"))];
  const status = selectBox("Status", [
    ["", "All statuses"],
    ...statuses.map((name) => [name, `${statusLabel(name)} (${countOf("status", name)})`]),
  ]);
  const count = makeElement("span", "toolbar-count");
  toolbar.append(wrap, severity.wrap, status.wrap, count);
  const list = makeElement("div", "finding-list");
  container.append(toolbar, list);

  const draw = () => {
    const query = input.value.trim().toLowerCase();
    const filtered = findings.filter((item) => {
      if (severity.select.value && item.severity !== severity.select.value) return false;
      if (status.select.value && item.status !== status.select.value) return false;
      const text = [item.title, item.cwe_id, item.cwe_name, item.affected_function]
        .map((value) => safeText(value, "")).join(" ");
      return !query || text.toLowerCase().includes(query);
    });
    count.textContent = `${filtered.length} of ${plural(findings.length, "finding")}`;
    list.replaceChildren(...filtered.slice(0, 200).map(findingCard));
    if (!filtered.length) list.append(emptyState("No findings match these filters."));
    if (filtered.length > 200) {
      list.append(makeElement("p", "footnote", `${filtered.length - 200} more findings are not shown. Use the filters to narrow the list.`));
    }
  };
  input.addEventListener("input", draw);
  severity.select.addEventListener("change", draw);
  status.select.addEventListener("change", draw);
  draw();
}

function evidenceText(item) {
  if (!isRecord(item)) return safeText(item);
  const place = [];
  if (item.function_name) place.push(`function ${safeText(item.function_name)}`);
  if (Number.isInteger(item.address)) {
    place.push(`${item.address_kind ? `${safeText(item.address_kind)} address` : "address"} ${formatHex(item.address)}`);
  }
  if (item.section_name) place.push(`section ${safeText(item.section_name)}`);
  const source = SOURCE_NAMES[item.source_module] || humanize(item.source_module);
  const where = place.length ? ` [${place.join(", ")}]` : "";
  return `${source}, ${humanize(item.evidence_type).toLowerCase()}: ${safeText(item.detail)}${where}`;
}

function cweValue(item) {
  if (!item.cwe_id) return "Not assigned";
  const text = `${safeText(item.cwe_id)}: ${safeText(item.cwe_name, "name unavailable")}`;
  const match = /^CWE-(\d{1,6})$/.exec(safeText(item.cwe_id));
  if (!match) return text;
  const link = makeElement("a", "text-link", text);
  link.href = `https://cwe.mitre.org/data/definitions/${match[1]}.html`;
  link.target = "_blank";
  link.rel = "noopener noreferrer";
  return link;
}

function confidenceMeter(value) {
  const meter = makeElement("span", "confidence");
  if (!Number.isFinite(value)) {
    meter.textContent = "Unavailable";
    return meter;
  }
  const track = makeElement("span", "confidence-track");
  const fill = makeElement("span");
  fill.style.width = `${Math.max(0, Math.min(100, value))}%`;
  track.append(fill);
  meter.append(track, makeElement("span", "", `${value}%`));
  return meter;
}

function findingCard(item) {
  const name = safeText(item.severity, "Unknown");
  const card = makeElement("article", `finding-card edge-${name.toLowerCase().replace(/[^a-z]/g, "")}`);
  const head = makeElement("div", "card-head");
  const badge = severityBadge(name);
  if (Object.hasOwn(SEVERITY_MEANINGS, name)) badge.dataset.tip = SEVERITY_MEANINGS[name];
  head.append(makeElement("h4", "", safeText(item.title, "Untitled finding")), badge);
  card.append(head);
  if (item.description) card.append(makeElement("p", "", item.description));
  card.append(factGrid([
    ["Confidence", confidenceMeter(item.confidence), { tip: "How strongly the evidence supports this finding. It is set by the rule and is not a measured probability." }],
    ["CWE", cweValue(item), { tip: "A public catalogue number for a type of software weakness." }],
    ["Status", statusLabel(item.status)],
    ["Category", humanize(item.category)],
    ["Function", item.affected_function, { mono: true }],
    ["Address", Number.isInteger(item.instruction_address) ? formatHex(item.instruction_address) : null, { mono: true }],
  ]));
  if (item.recommendation) {
    const advice = makeElement("div", "recommendation");
    const text = makeElement("div");
    text.append(makeElement("h5", "", "What to do"), makeElement("p", "", item.recommendation));
    advice.append(icon("check"), text);
    card.append(advice);
  }
  const evidence = safeArray(item.evidence).map(evidenceText);
  const { details, body } = disclosure(`Technical evidence (${evidence.length})`);
  appendDetail(body, "Evidence", evidence);
  appendDetail(body, "Possible impact", item.impact);
  appendDetail(body, "Why this severity", item.severity_reason);
  appendDetail(body, "Limits of this finding", safeArray(item.limitations));
  appendDetail(body, "Found by", safeArray(item.source_modules).map((value) => SOURCE_NAMES[value] || humanize(value)));
  appendDetail(body, "Evidence quality", item.evidence_quality ? humanize(item.evidence_quality) : null);
  appendDetail(body, "Manual review", item.requires_manual_review === true ? "Required" : "Not flagged");
  appendDetail(body, "Rule", item.rule_id);
  card.append(details);
  return card;
}

// --- Overview chart ----------------------------------------------------------------

const SVG = "http://www.w3.org/2000/svg";

function ring(radius, className) {
  const circle = document.createElementNS(SVG, "circle");
  for (const [key, value] of Object.entries({ cx: 60, cy: 60, r: radius, class: className })) {
    circle.setAttribute(key, String(value));
  }
  return circle;
}

export function severityChart(counts) {
  const values = SEVERITIES
    .filter((name) => Number.isInteger(counts[name]) && counts[name] >= 0)
    .map((name) => [name, counts[name]]);
  if (!values.length) return emptyState("The response did not include severity counts.", "gauge");
  const total = values.reduce((sum, [, count]) => sum + count, 0);
  const radius = 48;
  const length = 2 * Math.PI * radius;
  const root = makeElement("div", "severity-chart");
  const figure = makeElement("div", "donut");
  const svg = document.createElementNS(SVG, "svg");
  svg.setAttribute("viewBox", "0 0 120 120");
  svg.setAttribute("aria-hidden", "true");
  svg.append(ring(radius, "donut-track"));
  const parts = values.filter(([, count]) => count > 0);
  const gap = parts.length > 1 ? 3 : 0;
  let start = 0;
  for (const [name, count] of parts) {
    const share = (count / total) * length;
    const arc = ring(radius, `donut-arc fill-${name.toLowerCase()}`);
    arc.setAttribute("stroke-dasharray", `${Math.max(1, share - gap)} ${length}`);
    arc.setAttribute("stroke-dashoffset", String(-start));
    arc.dataset.tip = `${name}: ${plural(count, "finding")}`;
    svg.append(arc);
    start += share;
  }
  const center = makeElement("div", "donut-center");
  center.append(makeElement("strong", "", total), makeElement("span", "", total === 1 ? "finding" : "findings"));
  figure.append(svg, center);
  const legend = makeElement("ul", "severity-legend");
  for (const [name, count] of values) {
    const row = makeElement("li", count ? "" : "is-zero");
    row.append(
      makeElement("span", `swatch fill-${name.toLowerCase()}`),
      makeElement("span", "", name),
      makeElement("strong", "", count),
    );
    legend.append(row);
  }
  root.append(figure, legend);
  return root;
}

// --- Module 8 -------------------------------------------------------------------

const VERDICTS = {
  detected: ["bad", "Flagged by security engines"],
  suspicious: ["warn", "Called suspicious"],
  no_detections: ["info", "No detections"],
  unknown: ["info", "Not known to VirusTotal"],
  unavailable: ["warn", "No result"],
};
const VT_LINK_PREFIX = "https://www.virustotal.com/gui/file/";

// Only the hash result is shown. "No detections" and "unknown" are never styled as safe.
export function renderThreat(response, container) {
  const [tone, title] = Object.hasOwn(VERDICTS, response.verdict) ? VERDICTS[response.verdict] : VERDICTS.unavailable;
  container.append(callout([safeText(response.summary, "No summary was returned.")], { tone, title }));

  const stats = isRecord(response.stats) ? response.stats : null;
  if (stats) {
    container.append(factGrid([
      ["Malicious", formatNumber(stats.malicious)],
      ["Suspicious", formatNumber(stats.suspicious)],
      ["Harmless", formatNumber(stats.harmless)],
      ["Undetected", formatNumber(stats.undetected)],
      ["Engines counted", formatNumber(response.engines_total)],
    ]));
    container.append(factGrid([
      ["File type", response.file_type],
      ["Common name", response.meaningful_name],
      ["Threat label", response.threat_label, { tip: "A name suggested by VirusTotal. It is a label, not proof." }],
      ["First seen", response.first_submission],
      ["Last scanned", response.last_analysis],
      ["Times submitted", response.times_submitted === null ? null : formatNumber(response.times_submitted)],
    ]));
  }

  const flagged = records(response.flagged_engines, 25);
  if (flagged.length) {
    container.append(dataTable({
      caption: "Engines that flagged this file",
      columns: [
        { label: "Engine", value: (item) => item.engine },
        { label: "Verdict", value: (item) => humanize(item.category) },
        { label: "Result", value: (item) => item.result || "No name given", kind: "mono" },
      ],
      records: flagged,
      noun: "engine",
      emptyMessage: "No engines flagged this file.",
    }));
  }

  const notes = safeArray(response.notes).slice(0, 6).map((note) => safeText(note));
  if (notes.length) container.append(callout(notes, { tone: "info" }));

  const hashes = record(response.hashes);
  container.append(factGrid([
    ["MD5", hashes.md5, { mono: true, copy: true, wide: true }],
    ["SHA-1", hashes.sha1, { mono: true, copy: true, wide: true }],
    ["SHA-256", hashes.sha256, { mono: true, copy: true, wide: true }],
    ["Import hash", hashes.imphash, { mono: true, copy: true, wide: true, tip: "A fingerprint of the functions a Windows program imports. Similar programs often share it." }],
  ]));

  if (typeof response.permalink === "string" && response.permalink.startsWith(VT_LINK_PREFIX)) {
    const link = makeElement("a", "button button-secondary", "Open on VirusTotal");
    link.href = response.permalink;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    container.append(link);
  }
  container.append(makeElement("p", "footnote",
    "BinaryLens sends only the SHA-256 hash to VirusTotal. The file is never uploaded or run. This is a reputation check, not a BinaryLens finding."));
}
