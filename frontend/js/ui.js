// Shared interface pieces. Every value is written as text, never as HTML.

export function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function safeArray(value) {
  return Array.isArray(value) ? value : [];
}

export function safeText(value, fallback = "—", limit = 2_000) {
  if (typeof value === "string") return value.slice(0, limit);
  if (typeof value === "number" && Number.isFinite(value)) return String(value);
  if (typeof value === "boolean") return value ? "Yes" : "No";
  if (value === null || value === undefined) return fallback;
  if (Array.isArray(value) || isRecord(value)) {
    try {
      return JSON.stringify(value).slice(0, limit);
    } catch {
      return fallback;
    }
  }
  return fallback;
}

export function makeElement(tag, className = "", value = null) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (value !== null && value !== undefined) element.textContent = safeText(value);
  return element;
}

export function icon(name, className = "") {
  const element = makeElement("span", `icon i-${name} ${className}`.trim());
  element.setAttribute("aria-hidden", "true");
  return element;
}

// --- Values -------------------------------------------------------------------

export function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) return "Size unavailable";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatNumber(value) {
  return Number.isFinite(value) ? value.toLocaleString("en-US") : safeText(value);
}

export function formatHex(value) {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0) return safeText(value);
  // JSON numbers above 2^53 lose their last digits, so mark them as rounded.
  const prefix = Number.isSafeInteger(value) ? "0x" : "≈0x";
  return prefix + BigInt(value).toString(16).toUpperCase().padStart(8, "0");
}

export function plural(count, word, words = `${word}s`) {
  return `${formatNumber(count)} ${count === 1 ? word : words}`;
}

const STATUS_LABELS = {
  ok: "Completed",
  no_imports: "No imports",
  not_applicable: "Not applicable",
  not_present: "Not present",
  requires_manual_review: "Needs manual review",
  request_failed: "Request failed",
  path_present: "Present",
};
const STATUS_TONES = {
  completed: "good", ok: "good", enabled: "good",
  partial: "warn", truncated: "warn", malformed: "warn", requires_manual_review: "warn",
  path_present: "warn",
  failed: "bad", disabled: "bad", request_failed: "bad",
  running: "info",
};
const TONE_ICONS = { good: "check", warn: "alert", bad: "error", info: "clock", neutral: "minus" };

export function humanize(value) {
  const text = safeText(value, "unknown").replaceAll("_", " ").trim();
  return text ? text[0].toUpperCase() + text.slice(1) : "Unknown";
}

export function statusLabel(status) {
  return Object.hasOwn(STATUS_LABELS, status) ? STATUS_LABELS[status] : humanize(status);
}

export function statusTone(status) {
  return Object.hasOwn(STATUS_TONES, status) ? STATUS_TONES[status] : "neutral";
}

export function statusPill(status, label = statusLabel(status)) {
  const tone = statusTone(status);
  const pill = makeElement("span", `pill tone-${tone}`);
  pill.append(icon(TONE_ICONS[tone]), makeElement("span", "", label));
  return pill;
}

export function severityBadge(severity) {
  const name = safeText(severity, "Unknown");
  return makeElement("span", `severity-badge severity-${name.toLowerCase().replace(/[^a-z]/g, "")}`, name);
}

// --- Explanations ----------------------------------------------------------------

export function helpTip(text, label = "Explain this") {
  const button = makeElement("button", "help-tip");
  button.type = "button";
  button.dataset.tip = text;
  button.setAttribute("aria-label", `${label}: ${text}`);
  button.append(icon("help"));
  return button;
}

export function bindTooltips(root, tooltip) {
  let current = null;
  const hide = () => {
    current = null;
    tooltip.classList.remove("visible");
  };
  const show = (event) => {
    const target = event.target.closest?.("[data-tip]");
    if (!target || target === current) return;
    current = target;
    tooltip.textContent = target.dataset.tip;
    const box = target.getBoundingClientRect();
    const width = tooltip.offsetWidth;
    const left = Math.min(Math.max(12, box.left + box.width / 2 - width / 2), window.innerWidth - width - 12);
    const above = box.top - tooltip.offsetHeight - 8;
    tooltip.style.left = `${left}px`;
    tooltip.style.top = `${above > 8 ? above : box.bottom + 8}px`;
    tooltip.classList.add("visible");
  };
  root.addEventListener("mouseover", (event) => {
    if (event.target.closest?.("[data-tip]")) show(event);
    else hide();
  });
  root.addEventListener("focusin", (event) => {
    if (event.target.closest?.("[data-tip]")) show(event);
    else hide();
  });
  root.addEventListener("focusout", hide);
  root.addEventListener("mouseleave", hide);
  return hide;
}

// --- Messages -------------------------------------------------------------------

const TOAST_LIMIT = 3;

export function showToast(region, message, type = "info") {
  const toast = makeElement("div", `toast toast-${type}`);
  const close = makeElement("button", "icon-button");
  close.type = "button";
  close.setAttribute("aria-label", "Dismiss message");
  close.append(icon("close"));
  toast.append(
    icon({ success: "check", error: "error", warning: "alert" }[type] || "info"),
    makeElement("p", "", message),
    close,
  );
  const remove = () => toast.remove();
  close.addEventListener("click", remove);
  region.append(toast);
  while (region.childElementCount > TOAST_LIMIT) region.firstElementChild.remove();
  window.setTimeout(remove, type === "error" ? 9_000 : 4_000);
}

export function callout(messages, { tone = "warn", title = null } = {}) {
  const box = makeElement("div", `callout tone-${tone}`);
  const body = makeElement("div");
  if (title) body.append(makeElement("strong", "", title));
  if (messages.length === 1) {
    body.append(makeElement("p", "", messages[0]));
  } else if (messages.length) {
    const list = makeElement("ul");
    for (const message of messages) list.append(makeElement("li", "", message));
    body.append(list);
  }
  box.append(icon(tone === "info" ? "info" : "alert"), body);
  return box;
}

export function emptyState(message, iconName = "search") {
  const box = makeElement("div", "empty-state");
  box.append(icon(iconName), makeElement("p", "", message));
  return box;
}

export function skeleton() {
  const box = makeElement("div", "skeleton");
  box.setAttribute("aria-hidden", "true");
  const tiles = makeElement("div", "skeleton-tiles");
  for (let index = 0; index < 4; index += 1) tiles.append(makeElement("span"));
  box.append(tiles);
  for (let index = 0; index < 5; index += 1) box.append(makeElement("span", "skeleton-line"));
  return box;
}

export function copyButton(text, label) {
  const button = makeElement("button", "icon-button");
  button.type = "button";
  button.dataset.copy = text;
  button.dataset.copyLabel = label;
  button.dataset.tip = `Copy ${label}`;
  button.setAttribute("aria-label", `Copy ${label}`);
  button.append(icon("copy"));
  return button;
}

export function disclosure(title, className = "") {
  const details = makeElement("details", `disclosure ${className}`.trim());
  const summary = makeElement("summary");
  summary.append(icon("chevron"), makeElement("span", "", title));
  const body = makeElement("div", "disclosure-body");
  details.append(summary, body);
  return { details, body };
}

// --- Data views -------------------------------------------------------------------

export function factGrid(items) {
  const list = makeElement("dl", "fact-grid");
  for (const [label, value, options = {}] of items) {
    if (value === null || value === undefined || value === "") continue;
    const item = makeElement("div", options.wide ? "fact wide" : "fact");
    const term = makeElement("dt", "", label);
    if (options.tip) term.append(helpTip(options.tip, label));
    const detail = makeElement("dd", options.mono ? "mono" : "");
    detail.append(value instanceof Node ? value : makeElement("span", "", value));
    if (options.copy) detail.append(copyButton(safeText(value), label));
    item.append(term, detail);
    list.append(item);
  }
  return list;
}

let tabGroup = 0;

// tabs: [{ label, count, tip, render(panel) }]. Panels render when first opened.
export function tabbedView(label, tabs) {
  tabGroup += 1;
  const group = tabGroup;
  const wrap = makeElement("div", "tabs");
  const bar = makeElement("div", "tab-bar");
  bar.setAttribute("role", "tablist");
  bar.setAttribute("aria-label", label);
  const buttons = [];
  const panels = [];
  const select = (index, focus = false) => {
    buttons.forEach((button, position) => {
      const active = position === index;
      button.setAttribute("aria-selected", String(active));
      button.tabIndex = active ? 0 : -1;
      panels[position].hidden = !active;
    });
    if (!panels[index].childElementCount) tabs[index].render(panels[index]);
    if (focus) buttons[index].focus();
  };
  tabs.forEach((tab, index) => {
    const button = makeElement("button", "tab");
    button.type = "button";
    button.id = `tab-${group}-${index}`;
    button.setAttribute("role", "tab");
    button.setAttribute("aria-controls", `panel-${group}-${index}`);
    button.append(makeElement("span", "", tab.label));
    if (Number.isInteger(tab.count)) button.append(makeElement("span", "tab-count", formatNumber(tab.count)));
    button.addEventListener("click", () => select(index));
    const panel = makeElement("div", "tab-panel");
    panel.id = `panel-${group}-${index}`;
    panel.setAttribute("role", "tabpanel");
    panel.setAttribute("aria-labelledby", button.id);
    buttons.push(button);
    panels.push(panel);
  });
  bar.addEventListener("keydown", (event) => {
    const current = buttons.indexOf(event.target);
    const target = {
      ArrowRight: (current + 1) % tabs.length,
      ArrowLeft: (current - 1 + tabs.length) % tabs.length,
      Home: 0,
      End: tabs.length - 1,
    }[event.key];
    if (current < 0 || target === undefined) return;
    event.preventDefault();
    select(target, true);
  });
  bar.append(...buttons);
  wrap.append(bar, ...panels);
  select(0);
  return wrap;
}

export function searchBox(placeholder) {
  const wrap = makeElement("label", "search-box");
  const input = makeElement("input");
  input.type = "search";
  input.placeholder = placeholder;
  input.autocomplete = "off";
  input.spellcheck = false;
  input.setAttribute("aria-label", placeholder);
  wrap.append(icon("search"), input);
  return { wrap, input };
}

export function selectBox(label, options) {
  const wrap = makeElement("label", "select-box");
  const select = makeElement("select");
  for (const [value, text] of options) {
    const option = makeElement("option", "", text);
    option.value = value;
    select.append(option);
  }
  wrap.append(makeElement("span", "", label), select);
  return { wrap, select };
}

function cellText(column, record) {
  const value = column.value(record);
  if (column.kind === "hex") return formatHex(value);
  if (column.kind === "number") return formatNumber(value);
  return safeText(value);
}

// Addresses can be searched as shown, without leading zeros, or in decimal.
function searchText(columns, record) {
  const parts = [];
  for (const column of columns) {
    const value = column.value(record);
    parts.push(cellText(column, record));
    if (column.kind === "hex" && Number.isInteger(value) && value >= 0) {
      parts.push(`0x${BigInt(value).toString(16)}`, String(value));
    } else if (column.kind === "number" && Number.isFinite(value)) {
      parts.push(String(value));
    }
  }
  return parts.join(" ").toLowerCase();
}

// columns: [{ label, value(record), kind?: "hex"|"number"|"mono", tip?, render?(record) }]
export function dataTable({
  caption, columns, records, search = null, filters = [], noun = "record", pageSize = 50,
  emptyMessage = "Nothing was returned.", className = "",
}) {
  if (!records.length) return emptyState(emptyMessage);
  const root = makeElement("div", "data-view");
  const toolbar = makeElement("div", "toolbar");
  const count = makeElement("span", "toolbar-count");
  const searchControl = search ? searchBox(search) : null;
  if (searchControl) toolbar.append(searchControl.wrap);
  const filterControls = filters.flatMap((filter) => {
    const values = [...new Set(records.map((record) => filter.value(record)).filter(Boolean))].sort();
    if (values.length < 2) return [];
    const control = selectBox(filter.label, [
      ["", `All (${values.length})`],
      ...values.slice(0, 200).map((value) => [value, value]),
    ]);
    toolbar.append(control.wrap);
    return [{ ...control, value: filter.value }];
  });
  toolbar.append(count);

  const scroll = makeElement("div", "table-scroll");
  scroll.tabIndex = 0;
  scroll.setAttribute("role", "region");
  scroll.setAttribute("aria-label", caption);
  const table = makeElement("table", `data-table ${className}`.trim());
  const header = makeElement("tr");
  for (const column of columns) {
    const cell = makeElement("th", column.kind === "number" ? "align-end" : "", column.label);
    cell.scope = "col";
    if (column.tip) cell.append(helpTip(column.tip, column.label));
    header.append(cell);
  }
  const head = makeElement("thead");
  head.append(header);
  const body = makeElement("tbody");
  table.append(makeElement("caption", "visually-hidden", caption), head, body);
  scroll.append(table);

  const pager = makeElement("div", "pager");
  const previous = makeElement("button", "button button-quiet button-small", "Previous");
  const next = makeElement("button", "button button-quiet button-small", "Next");
  previous.type = "button";
  next.type = "button";
  const position = makeElement("span");
  pager.append(previous, position, next);
  root.append(toolbar, scroll, pager);

  const index = new Map();
  let filtered = records;
  let page = 0;
  const draw = () => {
    const pages = Math.max(1, Math.ceil(filtered.length / pageSize));
    page = Math.min(page, pages - 1);
    const rows = filtered.slice(page * pageSize, (page + 1) * pageSize);
    body.replaceChildren();
    for (const record of rows) {
      const row = makeElement("tr");
      for (const column of columns) {
        const mono = column.kind === "hex" || column.kind === "mono";
        const cell = makeElement("td", mono ? "mono" : column.kind === "number" ? "align-end" : "");
        if (column.render) cell.append(column.render(record));
        else cell.textContent = cellText(column, record);
        row.append(cell);
      }
      body.append(row);
    }
    if (!rows.length) {
      const cell = makeElement("td", "no-match", "Nothing matches this search. Try a shorter word or clear the filter.");
      cell.colSpan = columns.length;
      const row = makeElement("tr");
      row.append(cell);
      body.append(row);
    }
    count.textContent = filtered.length === records.length
      ? plural(records.length, noun)
      : `${formatNumber(filtered.length)} of ${plural(records.length, noun)}`;
    pager.hidden = pages < 2;
    position.textContent = `Page ${page + 1} of ${formatNumber(pages)}`;
    previous.disabled = page === 0;
    next.disabled = page >= pages - 1;
    scroll.scrollTop = 0;
  };
  const apply = () => {
    const query = searchControl ? searchControl.input.value.trim().toLowerCase() : "";
    const active = filterControls.filter((control) => control.select.value);
    filtered = !query && !active.length ? records : records.filter((record) => {
      if (active.some((control) => control.value(record) !== control.select.value)) return false;
      if (!query) return true;
      if (!index.has(record)) index.set(record, searchText(columns, record));
      return index.get(record).includes(query);
    });
    page = 0;
    draw();
  };
  searchControl?.input.addEventListener("input", apply);
  for (const control of filterControls) control.select.addEventListener("change", apply);
  previous.addEventListener("click", () => { page -= 1; draw(); });
  next.addEventListener("click", () => { page += 1; draw(); });
  draw();
  return root;
}
