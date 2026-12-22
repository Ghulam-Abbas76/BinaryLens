const REQUEST_TIMEOUT_MS = 180_000;
// Longer than the highest Ghidra limit (600 s), so the server always answers first.
const ANALYSIS_TIMEOUT_MS = 660_000;
const UPLOAD_TIMEOUT_MS = 120_000;
const REPORT_TIMEOUT_MS = 660_000;
const SAMPLE_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export class ApiError extends Error {
  constructor(message, status = 0, code = "request_failed") {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

function isSampleId(sampleId) {
  return typeof sampleId === "string" && SAMPLE_ID_PATTERN.test(sampleId);
}

function safeErrorMessage(payload, status) {
  const detail = payload && typeof payload === "object" ? payload.detail : null;
  if (typeof detail === "string" && detail.length > 0) return detail.slice(0, 500);
  if (detail && typeof detail === "object") {
    const message = detail.message;
    if (typeof message === "string" && message.length > 0) return message.slice(0, 500);
  }
  if (status === 400) return "The sample ID or request was not accepted.";
  if (status === 404) return "The requested sample was not found.";
  if (status === 413) return "The sample exceeds the backend analysis size limit.";
  if (status >= 500) return "The server could not complete this request.";
  return "The request was not successful.";
}

async function requestJson(path, options = {}, timeoutMs = REQUEST_TIMEOUT_MS) {
  const controller = new AbortController();
  const timeout = window.setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(path, {
      ...options,
      headers: { Accept: "application/json", ...(options.headers || {}) },
      signal: controller.signal,
    });
    const contentType = response.headers.get("content-type") || "";
    let payload = null;
    if (contentType.includes("application/json")) {
      try {
        payload = await response.json();
      } catch {
        throw new ApiError("The server returned an unreadable JSON response.", response.status);
      }
    } else if (response.ok) {
      throw new ApiError("The server response was not JSON.", response.status);
    }
    if (!response.ok) {
      throw new ApiError(
        safeErrorMessage(payload, response.status),
        response.status,
        "http_error",
      );
    }
    return payload;
  } catch (error) {
    if (error instanceof ApiError) throw error;
    if (error && error.name === "AbortError") {
      throw new ApiError("The request timed out. Try again when the service is available.", 0, "timeout");
    }
    throw new ApiError("Could not reach the BinaryLens API. Check that the server is running.", 0, "network_error");
  } finally {
    window.clearTimeout(timeout);
  }
}

function postForSample(route, sampleId) {
  if (!isSampleId(sampleId)) {
    return Promise.reject(
      new ApiError("Enter a canonical sample UUID returned by BinaryLens upload.", 400, "invalid_sample_id"),
    );
  }
  return requestJson(
    `/samples/${encodeURIComponent(sampleId)}/${route}`,
    { method: "POST" },
    ANALYSIS_TIMEOUT_MS,
  );
}

function uploadFile(file, onProgress) {
  return new Promise((resolve, reject) => {
    const request = new XMLHttpRequest();
    request.open("POST", "/upload");
    request.responseType = "text";
    request.timeout = UPLOAD_TIMEOUT_MS;
    request.setRequestHeader("Accept", "application/json");

    request.upload.addEventListener("progress", (event) => {
      if (event.lengthComputable && typeof onProgress === "function") {
        onProgress(Math.max(0, Math.min(100, Math.round((event.loaded / event.total) * 100))));
      }
    });
    request.addEventListener("load", () => {
      let payload = null;
      try {
        payload = request.responseText ? JSON.parse(request.responseText) : null;
      } catch {
        reject(new ApiError("The server returned an unreadable upload response.", request.status));
        return;
      }
      if (request.status < 200 || request.status >= 300) {
        reject(new ApiError(safeErrorMessage(payload, request.status), request.status, "http_error"));
        return;
      }
      if (!payload || typeof payload !== "object" || typeof payload.sample_id !== "string") {
        reject(new ApiError("The server response did not contain a sample ID.", request.status));
        return;
      }
      if (typeof onProgress === "function") onProgress(100);
      resolve(payload);
    });
    request.addEventListener("error", () => {
      reject(new ApiError("The upload failed because the server could not be reached.", 0, "network_error"));
    });
    request.addEventListener("timeout", () => {
      reject(new ApiError("The upload timed out. Try again when the service is available.", 0, "timeout"));
    });
    request.addEventListener("abort", () => {
      reject(new ApiError("The upload was cancelled.", 0, "aborted"));
    });

    const body = new FormData();
    body.append("file", file, file.name);
    request.send(body);
  });
}

function reportDownloadFilename(header, sampleId) {
  const fallback = `BinaryLens_Security_Report_${sampleId}.pdf`;
  if (typeof header !== "string") return fallback;

  const utf8Filename = header.match(/filename\*=UTF-8''([^;]+)/i);
  const standardFilename = header.match(/filename="?([^";]+)"?/i);
  let filename = standardFilename ? standardFilename[1] : "";
  if (utf8Filename) {
    try {
      filename = decodeURIComponent(utf8Filename[1]);
    } catch {
      filename = "";
    }
  }
  filename = filename
    .replace(/[\\/\u0000-\u001f\u007f]/g, "_")
    .replace(/^\.+/, "")
    .slice(0, 180);
  return filename.toLowerCase().endsWith(".pdf") ? filename : fallback;
}

async function downloadReport(sampleId) {
  if (!isSampleId(sampleId)) {
    throw new ApiError(
      "Enter a canonical sample UUID returned by BinaryLens upload.",
      400,
      "invalid_sample_id",
    );
  }
  const controller = new AbortController();
  const timeout = window.setTimeout(() => controller.abort(), REPORT_TIMEOUT_MS);
  try {
    const response = await fetch(
      `/samples/${encodeURIComponent(sampleId)}/report`,
      {
        method: "GET",
        headers: { Accept: "application/pdf, application/json" },
        signal: controller.signal,
      },
    );
    if (!response.ok) {
      const contentType = response.headers.get("content-type") || "";
      let payload = null;
      if (contentType.includes("application/json")) {
        try {
          payload = await response.json();
        } catch {
          throw new ApiError(
            "The server returned an unreadable error response.",
            response.status,
          );
        }
      }
      throw new ApiError(
        safeErrorMessage(payload, response.status),
        response.status,
        "http_error",
      );
    }
    const contentType = response.headers.get("content-type") || "";
    if (!contentType.toLowerCase().includes("application/pdf")) {
      throw new ApiError("The server response was not a PDF.", response.status);
    }
    const blob = await response.blob();
    if (blob.size < 5) {
      throw new ApiError("The server returned an incomplete PDF.", response.status);
    }
    return {
      blob,
      filename: reportDownloadFilename(
        response.headers.get("content-disposition"),
        sampleId,
      ),
    };
  } catch (error) {
    if (error instanceof ApiError) throw error;
    if (error && error.name === "AbortError") {
      throw new ApiError(
        "Report generation timed out. Try again when the service is available.",
        0,
        "timeout",
      );
    }
    throw new ApiError(
      "Could not reach the BinaryLens API. Check that the server is running.",
      0,
      "network_error",
    );
  } finally {
    window.clearTimeout(timeout);
  }
}

export const BinaryLensAPI = Object.freeze({
  checkHealth() {
    return requestJson("/health", { method: "GET" });
  },
  uploadFile,
  analyzeStatic(sampleId) {
    return postForSample("analysis", sampleId);
  },
  reverseEngineer(sampleId) {
    return postForSample("reverse-engineering", sampleId);
  },
  analyzeProtections(sampleId) {
    return postForSample("security-protections", sampleId);
  },
  analyzeIntelligence(sampleId) {
    return postForSample("vulnerability-intelligence", sampleId);
  },
  lookupThreat(sampleId) {
    return postForSample("threat-intelligence", sampleId);
  },
  downloadReport,
});
