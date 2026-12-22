import { ApiError, BinaryLensAPI } from "./api.js";
import {
  bindTooltips, copyButton, emptyState, factGrid, formatBytes, humanize, icon, isRecord, makeElement,
  plural, safeText, showToast, skeleton, statusLabel, statusPill, statusTone,
} from "./ui.js";
import {
  SEVERITIES, renderIntelligence, renderProtections, renderReverse, renderStatic, renderThreat, severityChart,
} from "./views.js";

const SESSION_KEY = "binarylens.session.v2";
const MAX_FILE_BYTES = 25 * 1024 * 1024;
const MAX_SAVED_SAMPLES = 100;
const MAX_SAVED_ACTIVITY = 50;
const MAX_DISPLAY_ACTIVITY = 6;
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const MODULES = {
  static: {
    label: "Static analysis",
    request: (sampleId) => BinaryLensAPI.analyzeStatic(sampleId),
    render: renderStatic,
  },
  reverse: {
    label: "Reverse engineering",
    request: (sampleId) => BinaryLensAPI.reverseEngineer(sampleId),
    render: renderReverse,
  },
  protections: {
    label: "Security protections",
    request: (sampleId) => BinaryLensAPI.analyzeProtections(sampleId),
    render: renderProtections,
  },
  intelligence: {
    label: "Vulnerability intelligence",
    request: (sampleId) => BinaryLensAPI.analyzeIntelligence(sampleId),
    render: (response, container) => renderIntelligence(response, container, isRiskAssessed(response)),
  },
  // Optional: it needs the internet and a VirusTotal key, so it is not part of the progress count.
  threat: {
    label: "Threat intelligence",
    optional: true,
    request: (sampleId) => BinaryLensAPI.lookupThreat(sampleId),
    render: renderThreat,
  },
};
const MODULE_COUNT = Object.values(MODULES).filter((module) => !module.optional).length;

const byId = (id) => document.getElementById(id);
const elements = {
  shell: byId("app-shell"),
  sidebar: byId("sidebar"),
  sidebarBackdrop: byId("sidebar-backdrop"),
  sidebarSample: byId("sidebar-sample"),
  navToggle: byId("nav-toggle"),
  topbarTitle: byId("topbar-title"),
  toasts: byId("toast-region"),
  tooltip: byId("tooltip"),
  announcer: byId("announcer"),
  sampleId: byId("sample-id"),
  sampleForm: byId("sample-form"),
  healthDot: byId("health-dot"),
  healthLabel: byId("health-label"),
  fileInput: byId("file-input"),
  dropzone: byId("dropzone"),
  fileSelection: byId("file-selection"),
  uploadButton: byId("upload-button"),
  uploadProgressWrap: byId("upload-progress-wrap"),
  uploadProgress: byId("upload-progress"),
  uploadProgressLabel: byId("upload-progress-label"),
  uploadProgressValue: byId("upload-progress-value"),
  uploadMessage: byId("upload-message"),
  uploadResult: byId("upload-result"),
  reportButton: byId("report-button"),
  reportButtonLabel: byId("report-button-label"),
  reportState: byId("report-state"),
  reportProgress: byId("report-progress"),
  reportProgressTime: byId("report-progress-time"),
  heroText: byId("hero-text"),
  metricTotal: byId("metric-total"),
  metricPe: byId("metric-pe"),
  metricElf: byId("metric-elf"),
  metricProgress: byId("metric-progress"),
  metricProgressCaption: byId("metric-progress-caption"),
  metricSteps: byId("metric-steps"),
  metricFindings: byId("metric-findings"),
  metricFindingsCaption: byId("metric-findings-caption"),
  metricRisk: byId("metric-risk"),
  metricRiskCaption: byId("metric-risk-caption"),
  overviewSeverities: byId("overview-severities"),
  severityTotal: byId("severity-total"),
  activityList: byId("activity-list"),
};

const sessionState = loadSessionState();
let selectedFile = null;
let requestActive = false;
let runningModule = null;

// --- Session ------------------------------------------------------------------------
// Only facts returned by the API are saved, and only for this browser session.

function savedText(value, limit) {
  return typeof value === "string" ? value.slice(0, limit) : null;
}

function savedCount(value) {
  return Number.isInteger(value) && value >= 0 ? value : null;
}

function cleanAssessment(value) {
  if (!isRecord(value)) return null;
  return {
    risk: SEVERITIES.includes(value.risk) ? value.risk : null,
    findingCount: savedCount(value.findingCount),
    reviewCount: savedCount(value.reviewCount),
    severityCounts: isRecord(value.severityCounts)
      ? Object.fromEntries(SEVERITIES
        .filter((name) => savedCount(value.severityCounts[name]) !== null)
        .map((name) => [name, value.severityCounts[name]]))
      : null,
  };
}

function cleanSample(value) {
  const modules = isRecord(value.modules) ? value.modules : {};
  return {
    format: value.format === "PE" || value.format === "ELF" ? value.format : null,
    architecture: savedText(value.architecture, 64),
    filename: savedText(value.filename, 255),
    size: savedCount(value.size),
    sha256: savedText(value.sha256, 64),
    uploadedAt: savedText(value.uploadedAt, 40),
    modules: Object.fromEntries(Object.keys(MODULES)
      .filter((key) => isRecord(modules[key]) && typeof modules[key].status === "string")
      .map((key) => [key, {
        status: modules[key].status.slice(0, 32),
        timestamp: savedText(modules[key].timestamp, 40),
      }])),
    assessment: cleanAssessment(value.assessment),
  };
}

function loadSessionState() {
  try {
    const parsed = JSON.parse(sessionStorage.getItem(SESSION_KEY) || "{}");
    const samples = isRecord(parsed.samples) ? parsed.samples : {};
    const activity = Array.isArray(parsed.activity) ? parsed.activity : [];
    return {
      currentSampleId: UUID_PATTERN.test(parsed.currentSampleId) ? parsed.currentSampleId : "",
      samples: Object.fromEntries(Object.entries(samples)
        .filter(([id, item]) => UUID_PATTERN.test(id) && isRecord(item))
        .slice(-MAX_SAVED_SAMPLES)
        .map(([id, item]) => [id, cleanSample(item)])),
      activity: activity
        .filter((item) => isRecord(item) && UUID_PATTERN.test(item.sampleId) && typeof item.label === "string")
        .slice(-MAX_SAVED_ACTIVITY)
        .map((item) => ({
          sampleId: item.sampleId,
          label: item.label.slice(0, 64),
          status: savedText(item.status, 32) || "unknown",
          timestamp: savedText(item.timestamp, 40),
        })),
    };
  } catch {
    return { currentSampleId: "", samples: {}, activity: [] };
  }
}

function saveSessionState() {
  try {
    sessionStorage.setItem(SESSION_KEY, JSON.stringify(sessionState));
  } catch {
    notify("This browser does not allow session storage. Results stay visible until you close or reload the page.", "warning");
  }
}

function recordActivity(sampleId, label, status) {
  sessionState.activity = [
    ...sessionState.activity,
    { sampleId, label, status, timestamp: new Date().toISOString() },
  ].slice(-MAX_SAVED_ACTIVITY);
}

function activeSample() {
  return sessionState.samples[sessionState.currentSampleId] || null;
}

// --- Messages -------------------------------------------------------------------------

function announce(message) {
  elements.announcer.textContent = message;
}

function notify(message, type = "info") {
  showToast(elements.toasts, message, type);
  announce(message);
}

function setState(element, message, state = "idle") {
  element.className = `analysis-state ${state}`;
  element.textContent = message;
}

function setModuleState(moduleKey, message, state = "idle") {
  setState(byId(`${moduleKey}-state`), message, state);
}

function formatTime(timestamp) {
  const date = new Date(timestamp);
  return timestamp && !Number.isNaN(date.getTime())
    ? date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })
    : "time unavailable";
}

// Counts the seconds of a running request. Returns a function that stops it.
function startTimer(show) {
  const started = Date.now();
  const tick = () => {
    const seconds = Math.floor((Date.now() - started) / 1_000);
    show(`${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`);
  };
  tick();
  const timer = window.setInterval(tick, 1_000);
  return () => window.clearInterval(timer);
}

// --- Active sample ----------------------------------------------------------------------

// Results belong to one sample, so they must not stay visible for another one.
function clearSampleResults() {
  for (const moduleKey of Object.keys(MODULES)) {
    const resultElement = byId(`${moduleKey}-results`);
    resultElement.replaceChildren();
    resultElement.classList.add("hidden");
  }
  showSavedStates();
  setState(elements.reportState, "No report downloaded yet for this sample.");
}

function showSavedStates() {
  const modules = activeSample()?.modules || {};
  for (const moduleKey of Object.keys(MODULES)) {
    const saved = modules[moduleKey];
    setModuleState(moduleKey, saved
      ? `Last run at ${formatTime(saved.timestamp)}: ${statusLabel(saved.status).toLowerCase()}. Run it again to see the results.`
      : "Not run yet for the active sample.");
  }
}

function setCurrentSample(sampleId) {
  const changed = sampleId !== sessionState.currentSampleId;
  sessionState.currentSampleId = sampleId;
  elements.sampleId.value = sampleId;
  if (changed) {
    hideUploadMessage();
    clearSampleResults();
  }
  saveSessionState();
  renderSampleDetails();
  renderOverview();
}

function canonicalSampleId() {
  const sampleId = elements.sampleId.value.trim();
  if (!UUID_PATTERN.test(sampleId)) {
    throw new ApiError("Upload a file first, or paste a full sample ID at the top of the page.", 400, "invalid_sample_id");
  }
  setCurrentSample(sampleId);
  return sampleId;
}

function sampleName(sampleId) {
  return sessionState.samples[sampleId]?.filename || `Sample ${sampleId.slice(0, 8)}`;
}

function renderSampleDetails() {
  const sampleId = sessionState.currentSampleId;
  const sample = activeSample();
  elements.sidebarSample.replaceChildren();
  elements.uploadResult.replaceChildren();
  elements.uploadResult.classList.add("hidden");
  if (!sampleId) {
    elements.sidebarSample.append(makeElement("p", "muted", "No sample selected"));
    return;
  }
  const facts = [sample?.format, sample?.architecture, sample?.size ? formatBytes(sample.size) : null].filter(Boolean);
  const id = makeElement("div", "sample-card-id");
  id.append(makeElement("span", "mono", `${sampleId.slice(0, 8)}…`), copyButton(sampleId, "sample ID"));
  elements.sidebarSample.append(
    makeElement("strong", "sample-card-name", sampleName(sampleId)),
    makeElement("p", "muted", facts.join(" · ") || "Details appear after an upload or analysis"),
    id,
  );
  if (!sample?.sha256) return;
  elements.uploadResult.append(
    makeElement("h3", "", "Sample details"),
    factGrid([
      ["File name", sample.filename],
      ["Format", sample.format],
      ["Architecture", sample.architecture],
      ["File size", sample.size === null ? null : formatBytes(sample.size)],
      ["SHA-256", sample.sha256, { mono: true, copy: true, wide: true, tip: "A fingerprint of the file. It changes if any byte changes." }],
      ["Sample ID", sampleId, { mono: true, copy: true, wide: true, tip: "BinaryLens uses this ID for every analysis of this file." }],
    ]),
  );
  elements.uploadResult.classList.remove("hidden");
}

// --- Overview -----------------------------------------------------------------------------

function renderOverview() {
  const samples = Object.values(sessionState.samples);
  const sample = activeSample();
  const selected = Boolean(sessionState.currentSampleId);
  elements.metricTotal.textContent = String(samples.filter((item) => item.uploadedAt).length);
  elements.metricPe.textContent = String(samples.filter((item) => item.format === "PE").length);
  elements.metricElf.textContent = String(samples.filter((item) => item.format === "ELF").length);
  if (selected) {
    elements.heroText.textContent = `Active sample: ${sampleName(sessionState.currentSampleId)}. Run any analysis below, or download the full report.`;
  }
  renderProgress(sample, selected);
  renderRisk(sample, selected);
  renderActivity();
}

function renderProgress(sample, selected) {
  const modules = sample?.modules || {};
  const run = Object.entries(modules).filter(([key]) => !MODULES[key]?.optional).map(([, value]) => value);
  elements.metricSteps.replaceChildren();
  for (const [moduleKey, module] of Object.entries(MODULES)) {
    const status = moduleKey === runningModule ? "running" : modules[moduleKey]?.status;
    const tone = status ? statusTone(status) : "none";
    if (!module.optional) elements.metricSteps.append(makeElement("span", `step-${tone}`));
    const marker = byId(`nav-${moduleKey}`);
    marker.className = `nav-status status-${tone}`;
    const label = status ? `${module.label}: ${statusLabel(status).toLowerCase()}` : "";
    marker.title = label;
    marker.replaceChildren(makeElement("span", "visually-hidden", label));
  }
  if (!selected) {
    elements.metricProgress.textContent = "—";
    elements.metricProgressCaption.textContent = "Select a sample first";
    return;
  }
  elements.metricProgress.textContent = `${run.length} of ${MODULE_COUNT}`;
  const groups = ["good", "warn", "bad", "neutral"]
    .map((tone) => [tone, run.filter((item) => statusTone(item.status) === tone).length])
    .filter(([, count]) => count);
  const names = { good: "completed", warn: "partial", bad: "failed", neutral: "unavailable" };
  elements.metricProgressCaption.textContent = groups.length
    ? groups.map(([tone, count]) => `${count} ${names[tone]}`).join(" · ")
    : "No analysis run yet";
}

function renderRisk(sample, selected) {
  const assessment = sample?.assessment;
  elements.severityTotal.textContent = "";
  elements.metricRisk.className = "metric-value";
  elements.metricFindings.textContent = "—";
  elements.metricRisk.textContent = "—";
  if (!assessment) {
    const hint = selected ? "Run vulnerability intelligence" : "Select a sample first";
    elements.metricFindingsCaption.textContent = hint;
    elements.metricRiskCaption.textContent = hint;
    elements.overviewSeverities.replaceChildren(emptyState(selected
      ? "Run vulnerability intelligence to see findings for this sample."
      : "Upload a sample to see its findings here.", "gauge"));
    return;
  }
  if (!assessment.risk) {
    elements.metricRisk.textContent = "Not assessed";
    elements.metricRiskCaption.textContent = "The assessment did not complete";
    elements.metricFindingsCaption.textContent = "The assessment did not complete";
    elements.overviewSeverities.replaceChildren(emptyState("The assessment did not complete, so there are no results to show.", "alert"));
    return;
  }
  elements.metricRisk.textContent = assessment.risk;
  elements.metricRisk.className = `metric-value text-${assessment.risk.toLowerCase()}`;
  elements.metricRiskCaption.textContent = "Highest severity found, not proof of an attack";
  elements.metricFindings.textContent = assessment.findingCount === null ? "—" : String(assessment.findingCount);
  elements.metricFindingsCaption.textContent = assessment.reviewCount === null
    ? "For the active sample"
    : `${assessment.reviewCount} need manual review`;
  elements.severityTotal.textContent = sampleName(sessionState.currentSampleId);
  elements.overviewSeverities.replaceChildren(severityChart(assessment.severityCounts || {}));
}

function renderActivity() {
  const items = sessionState.activity.slice(-MAX_DISPLAY_ACTIVITY).reverse();
  if (!items.length) {
    elements.activityList.replaceChildren(emptyState("No activity yet. Uploads and analyses appear here.", "clock"));
    return;
  }
  const list = makeElement("ul", "activity");
  for (const item of items) {
    const row = makeElement("li");
    const text = makeElement("div");
    text.append(
      makeElement("strong", "", item.label),
      makeElement("span", "muted", `${sampleName(item.sampleId)} · ${formatTime(item.timestamp)}`),
    );
    row.append(text, statusPill(item.status));
    list.append(row);
  }
  elements.activityList.replaceChildren(list);
}

// --- Upload -------------------------------------------------------------------------------

function showUploadMessage(message, type) {
  elements.uploadMessage.textContent = message;
  elements.uploadMessage.className = `inline-message ${type}`;
}

function hideUploadMessage() {
  elements.uploadMessage.textContent = "";
  elements.uploadMessage.className = "inline-message hidden";
}

function validateFile(file) {
  const extension = file.name.includes(".") ? file.name.slice(file.name.lastIndexOf(".")).toLowerCase() : "";
  if (![".exe", ".dll", ".sys", ".elf"].includes(extension)) {
    return "This file type is not supported. Choose an .exe, .dll, .sys or .elf file.";
  }
  if (file.size === 0) return "This file is empty. Choose another file.";
  if (file.size > MAX_FILE_BYTES) return "This file is larger than the 25 MB limit.";
  return null;
}

function chooseFile(file) {
  if (!file || requestActive) return;
  hideUploadMessage();
  elements.uploadProgressWrap.classList.add("hidden");
  const problem = validateFile(file);
  selectedFile = problem ? null : file;
  elements.fileSelection.replaceChildren(icon("file"), makeElement("span", "", `${file.name} · ${formatBytes(file.size)}`));
  elements.fileSelection.classList.remove("hidden");
  elements.uploadButton.disabled = Boolean(problem);
  if (problem) {
    showUploadMessage(problem, "error");
    announce(problem);
  }
}

function setProgress(percent, label = "Uploading…") {
  elements.uploadProgressWrap.classList.remove("hidden");
  elements.uploadProgress.value = percent;
  elements.uploadProgressLabel.textContent = percent === 100 ? "Checking the file…" : label;
  elements.uploadProgressValue.textContent = `${percent}%`;
}

function recordUpload(response) {
  sessionState.samples[response.sample_id] = cleanSample({
    format: response.detected_format,
    architecture: response.architecture,
    filename: response.original_filename,
    size: response.size_bytes,
    sha256: response.sha256,
    uploadedAt: new Date().toISOString(),
  });
  recordActivity(response.sample_id, "Upload", "completed");
  setCurrentSample(response.sample_id);
}

async function uploadSelectedFile() {
  if (requestActive || !selectedFile) return;
  requestActive = true;
  updateBusyState();
  hideUploadMessage();
  setProgress(0);
  try {
    const response = await BinaryLensAPI.uploadFile(selectedFile, (percent) => setProgress(percent));
    recordUpload(response);
    elements.uploadProgressLabel.textContent = "Upload complete";
    showUploadMessage("Upload complete. You can now run the analyses below.", "success");
    notify(`${safeText(response.original_filename, "File")} uploaded.`, "success");
  } catch (error) {
    const message = error instanceof Error ? error.message : "The upload could not be completed.";
    elements.uploadProgressWrap.classList.add("hidden");
    showUploadMessage(message, "error");
    notify(message, "error");
  } finally {
    requestActive = false;
    updateBusyState();
  }
}

// --- Analysis ------------------------------------------------------------------------------

function updateBusyState() {
  for (const button of document.querySelectorAll(".run-analysis")) {
    const isActive = button.dataset.module === runningModule;
    const label = button.querySelector(".button-label");
    button.dataset.label ||= label.textContent;
    label.textContent = isActive ? "Analyzing…" : button.dataset.label;
    button.disabled = requestActive;
    button.setAttribute("aria-busy", String(isActive));
  }
  elements.uploadButton.disabled = requestActive || !selectedFile;
  elements.reportButton.disabled = requestActive || !UUID_PATTERN.test(elements.sampleId.value.trim());
  elements.fileInput.disabled = requestActive;
  for (const input of document.querySelectorAll("#sample-id, #sample-form button")) input.disabled = requestActive;
}

// A failed assessment returns no findings, which is not a low risk.
function isRiskAssessed(response) {
  return !["failed", "unsupported"].includes(response.status) && SEVERITIES.includes(response.overall_risk);
}

function recordAnalysis(moduleKey, sampleId, status, response = null) {
  // An ID that the server rejected is not a sample, so it gets no record.
  if (!response && !sessionState.samples[sampleId]) return;
  const sample = sessionState.samples[sampleId] ||= cleanSample({});
  if (response) {
    if (response.file_format === "PE" || response.file_format === "ELF") sample.format = response.file_format;
    sample.architecture ||= savedText(response.architecture, 64);
  }
  sample.modules[moduleKey] = { status, timestamp: new Date().toISOString() };
  if (moduleKey === "intelligence") {
    const summary = response && isRecord(response.summary) ? response.summary : {};
    sample.assessment = cleanAssessment({
      risk: response && isRiskAssessed(response) ? response.overall_risk : null,
      findingCount: summary.total_findings,
      reviewCount: summary.manual_review_count,
      severityCounts: summary.findings_by_severity,
    });
  }
  recordActivity(sampleId, MODULES[moduleKey].label, status);
  saveSessionState();
}

async function runAnalysis(moduleKey) {
  const module = MODULES[moduleKey];
  if (!module || requestActive) return;
  let sampleId;
  try {
    sampleId = canonicalSampleId();
  } catch (error) {
    setModuleState(moduleKey, error.message, "error");
    notify(error.message, "error");
    return;
  }

  requestActive = true;
  runningModule = moduleKey;
  const resultElement = byId(`${moduleKey}-results`);
  resultElement.replaceChildren(skeleton());
  resultElement.classList.remove("hidden");
  announce(`${module.label} is running.`);
  updateBusyState();
  renderOverview();
  const stopTimer = startTimer((time) => setModuleState(moduleKey, `${module.label} is running. ${time}`, "loading"));
  try {
    const response = await module.request(sampleId);
    if (!isRecord(response)) throw new ApiError("The API returned an unexpected response shape.");
    stopTimer();
    resultElement.replaceChildren();
    module.render(response, resultElement);
    const status = safeText(response.status, "unknown");
    const tone = statusTone(status);
    recordAnalysis(moduleKey, sampleId, status, response);
    const message = `${module.label}: ${statusLabel(status).toLowerCase()}`;
    setModuleState(moduleKey, `${message}.`, { good: "success", warn: "warning", bad: "error" }[tone] || "idle");
    notify(`${message}.`, { good: "success", warn: "warning", bad: "error" }[tone] || "info");
  } catch (error) {
    stopTimer();
    resultElement.replaceChildren();
    resultElement.classList.add("hidden");
    const code = error instanceof ApiError && error.status ? ` (HTTP ${error.status})` : "";
    const message = `${error instanceof Error ? error.message : "The analysis request failed."}${code}`;
    recordAnalysis(moduleKey, sampleId, "request_failed");
    setModuleState(moduleKey, message, "error");
    notify(`${module.label} failed. ${message}`, "error");
  } finally {
    requestActive = false;
    runningModule = null;
    updateBusyState();
    renderSampleDetails();
    renderOverview();
  }
}

// --- Report ---------------------------------------------------------------------------------

function reportErrorText(error) {
  if (!(error instanceof ApiError)) {
    return "The report could not be saved. Try again, and check that your browser allows downloads.";
  }
  if (error.code === "network_error") {
    return "BinaryLens could not be reached. Check that the server is running, then try again.";
  }
  if (error.code === "timeout") {
    return "The report took too long and was stopped. Try again; large files need the most time.";
  }
  if (error.status === 400) {
    return "This is not a valid sample ID. Upload the file again or copy its full sample ID.";
  }
  if (error.status === 404) {
    return "This sample is not stored on the server. Upload the file again, then download the report.";
  }
  if (error.status === 413) {
    return "This file is larger than BinaryLens can analyze, so no report was made.";
  }
  if (error.status >= 500) {
    return "The server could not create the report. Try again; if it keeps failing, check the server log.";
  }
  return error.message;
}

async function downloadSecurityReport() {
  if (requestActive) return;
  let sampleId;
  try {
    sampleId = canonicalSampleId();
  } catch (error) {
    setState(elements.reportState, error.message, "error");
    return;
  }

  requestActive = true;
  elements.reportButtonLabel.textContent = "Creating PDF…";
  elements.reportButton.setAttribute("aria-busy", "true");
  setState(elements.reportState, "Analyzing the file and writing the report. This can take a minute or more.", "loading");
  announce("Creating the report.");
  elements.reportProgress.classList.remove("hidden");
  updateBusyState();
  const stopTimer = startTimer((time) => { elements.reportProgressTime.textContent = `${time} elapsed`; });

  try {
    const report = await BinaryLensAPI.downloadReport(sampleId);
    const objectUrl = URL.createObjectURL(report.blob);
    const link = document.createElement("a");
    link.href = objectUrl;
    link.download = report.filename;
    link.hidden = true;
    document.body.append(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(objectUrl), 1_000);
    setState(elements.reportState, `Report downloaded: ${report.filename} (${formatBytes(report.blob.size)})`, "success");
    notify("Security report downloaded.", "success");
    if (sessionState.samples[sampleId]) {
      recordActivity(sampleId, "Security report", "completed");
      saveSessionState();
    }
  } catch (error) {
    const message = reportErrorText(error);
    setState(elements.reportState, message, "error");
    notify(message, "error");
  } finally {
    stopTimer();
    elements.reportProgress.classList.add("hidden");
    requestActive = false;
    elements.reportButtonLabel.textContent = "Download security report";
    elements.reportButton.removeAttribute("aria-busy");
    updateBusyState();
    renderOverview();
  }
}

// --- Navigation and events ---------------------------------------------------------------------

function activateNavigation() {
  const links = [...document.querySelectorAll(".nav-link")];
  const sections = links.map((link) => document.querySelector(link.getAttribute("href"))).filter(Boolean);
  if (!sections.length) return;
  let queued = false;
  const update = () => {
    queued = false;
    const atEnd = window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 4;
    const current = atEnd && window.scrollY > 0
      ? sections.at(-1)
      : sections.findLast((section) => section.getBoundingClientRect().top <= 160) || sections[0];
    elements.topbarTitle.textContent = current.dataset.title;
    for (const link of links) {
      const active = link.getAttribute("href") === `#${current.id}`;
      link.classList.toggle("active", active);
      if (active) link.setAttribute("aria-current", "location");
      else link.removeAttribute("aria-current");
    }
  };
  const queue = () => {
    if (queued) return;
    queued = true;
    window.requestAnimationFrame(update);
  };
  window.addEventListener("scroll", queue, { passive: true });
  window.addEventListener("resize", queue);
  for (const link of links) link.addEventListener("click", () => toggleSidebar(false));
  update();
}

function toggleSidebar(open) {
  const wasOpen = elements.sidebar.classList.contains("open");
  elements.sidebar.classList.toggle("open", open);
  elements.sidebarBackdrop.classList.toggle("visible", open);
  elements.navToggle.setAttribute("aria-expanded", String(open));
  if (open) elements.sidebar.querySelector(".nav-link")?.focus();
  else if (wasOpen) elements.navToggle.focus({ preventScroll: true });
}

async function copyText(button) {
  const label = button.dataset.copyLabel;
  try {
    await navigator.clipboard.writeText(button.dataset.copy);
    notify(`${humanize(label)} copied.`, "success");
  } catch {
    notify(`The browser did not allow copying. Select the ${label} and copy it yourself.`, "error");
  }
}

function bindEvents() {
  elements.sampleForm.addEventListener("submit", (event) => {
    event.preventDefault();
    const value = elements.sampleId.value.trim();
    if (!UUID_PATTERN.test(value)) {
      notify("This is not a full sample ID. Copy the whole ID, or upload the file first.", "error");
      return;
    }
    setCurrentSample(value);
    updateBusyState();
    notify("Sample selected. Choose an analysis to run.", "success");
  });
  elements.sampleId.addEventListener("input", updateBusyState);

  elements.dropzone.addEventListener("click", (event) => {
    if (event.target !== elements.fileInput) elements.fileInput.click();
  });
  elements.dropzone.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      elements.fileInput.click();
    }
  });
  elements.fileInput.addEventListener("change", () => {
    chooseFile(elements.fileInput.files?.[0]);
    // Lets the same file be chosen again.
    elements.fileInput.value = "";
  });
  for (const eventName of ["dragenter", "dragover"]) {
    elements.dropzone.addEventListener(eventName, (event) => {
      event.preventDefault();
      elements.dropzone.classList.add("drag-over");
    });
  }
  for (const eventName of ["dragleave", "drop"]) {
    elements.dropzone.addEventListener(eventName, (event) => {
      event.preventDefault();
      elements.dropzone.classList.remove("drag-over");
    });
  }
  elements.dropzone.addEventListener("drop", (event) => chooseFile(event.dataTransfer?.files?.[0]));
  elements.uploadButton.addEventListener("click", uploadSelectedFile);
  elements.reportButton.addEventListener("click", downloadSecurityReport);
  for (const button of document.querySelectorAll(".run-analysis")) {
    button.addEventListener("click", () => runAnalysis(button.dataset.module));
  }

  const hideTooltip = bindTooltips(elements.shell, elements.tooltip);
  elements.navToggle.addEventListener("click", () => toggleSidebar(true));
  elements.sidebarBackdrop.addEventListener("click", () => toggleSidebar(false));
  elements.shell.addEventListener("keydown", (event) => {
    if (event.key !== "Escape") return;
    hideTooltip();
    toggleSidebar(false);
  });
  elements.shell.addEventListener("click", (event) => {
    const button = event.target.closest("[data-copy]");
    if (button) copyText(button);
  });
}

function setHealth(online) {
  elements.healthDot.classList.toggle("online", online);
  elements.healthDot.classList.toggle("offline", !online);
  elements.healthLabel.textContent = online ? "API connected" : "API unavailable";
}

async function initialize() {
  if (sessionState.currentSampleId) {
    elements.sampleId.value = sessionState.currentSampleId;
    showSavedStates();
  }
  renderSampleDetails();
  renderOverview();
  bindEvents();
  activateNavigation();
  updateBusyState();
  try {
    const health = await BinaryLensAPI.checkHealth();
    setHealth(isRecord(health) && health.status === "ok");
  } catch {
    setHealth(false);
  }
}

initialize();
