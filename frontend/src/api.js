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
