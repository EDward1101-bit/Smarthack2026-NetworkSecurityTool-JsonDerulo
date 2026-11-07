// All calls to the Python server live here, so pages never call fetch() directly.

async function request(url, options) {
  const response = await fetch(url, options);
  if (!response.ok) {
    throw new Error(`Server answered ${response.status}`);
  }
  return response.json();
}

export function getNetwork() {
  return request("/api/network");
}

export function getExplanations() {
  return request("/api/explanations");
}

export function getExamples() {
  return request("/api/examples");
}

export function analyseExample(name) {
  return request(`/api/examples/${encodeURIComponent(name)}`);
}

export function analyseFiles(fileList) {
  const form = new FormData();
  for (const file of fileList) {
    form.append("files", file);
  }
  return request("/api/analyse", { method: "POST", body: form });
}

export function getHistory() {
  return request("/api/history");
}

export function compareScans(oldId, newId) {
  return request(`/api/history/compare?old=${oldId}&new=${newId}`);
}

export function deleteHistory() {
  return request("/api/history", { method: "DELETE" });
}

// FR-14: link to the one-page PDF report of a saved scan, in the page's language.
export function reportUrl(scanId, lang) {
  return `/api/report/${encodeURIComponent(scanId)}?lang=${lang === "ro" ? "ro" : "en"}`;
}

// { ai_available, presets: [{ id, text: { en, ro } }] }
export function getAssistantInfo() {
  return request("/api/assistant");
}

// Ask about the scan on screen. Send either { question } or { preset }.
export function askAboutScan(scan, lang, { question = "", preset = "" }) {
  const body = {
    file: scan.file,
    score: scan.score,
    findings: scan.findings.map((f) => ({ ip: f.ip, port: f.port, code: f.code, severity: f.severity })),
    question,
    preset,
    lang,
  };
  return request("/api/ask", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

// ---------- "Scan now" ----------

// { ready, reason, setup_command, network: { interface, ip, gateway, target, addresses }, refused, job }
export function getScanInfo() {
  return request("/api/scan/info");
}

// Starts a live scan of the connected network. confirm=true is the user's "Start scan" click.
export function startScan() {
  return request("/api/scan", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ confirm: true }),
  });
}

// { state: idle|running|done|error|cancelled, stage, percent, result?, reason?, message? }
export function getScanStatus() {
  return request("/api/scan/status");
}

export function cancelScan() {
  return request("/api/scan/cancel", { method: "POST" });
}
