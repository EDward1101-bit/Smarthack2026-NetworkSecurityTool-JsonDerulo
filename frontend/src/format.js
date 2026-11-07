// Small helpers for showing things in a friendly way.

// "ipcam", "Samsung" or "Unknown device"
export function deviceName(device, t) {
  return device.hostname || device.vendor || t.unknownDevice;
}

// "Living room TV (192.168.1.40)" or "Samsung (192.168.1.40)" or "Unknown device (192.168.1.40)"
export function deviceLabel(device, t) {
  return `${deviceName(device, t)} (${device.ip})`;
}

// Score 80-100 = good, 50-79 = needs attention, below 50 = at risk.
export function scoreRating(score, t) {
  if (score >= 80) {
    return { key: "good", label: t.ratingGood, text: t.ratingGoodText };
  }
  if (score >= 50) {
    return { key: "fair", label: t.ratingFair, text: t.ratingFairText };
  }
  return { key: "bad", label: t.ratingBad, text: t.ratingBadText };
}

// The most serious severity among a device's findings ("high", "medium", ...), or null.
export const SEVERITIES = ["high", "medium", "low", "info"];
export function worstSeverity(findings) {
  for (const level of SEVERITIES) {
    if (findings.some((f) => f.severity === level)) {
      return level;
    }
  }
  return null;
}

// How many findings of each severity: { high: 2, medium: 1, low: 0, info: 1 }
export function countBySeverity(findings) {
  const counts = { high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) {
    counts[f.severity] += 1;
  }
  return counts;
}

// One stable id per finding of a scan, used for the Fix step and its checkboxes.
export function findingKey(f) {
  return `${f.ip}|${f.port === null ? "" : f.port}|${f.code}`;
}

// The order of the Fix step. "Fix this first" (the worst problem of the most dangerous
// device, chosen by the server) is always number 1, so the Results and Fix steps agree.
// Then the most points first; on a tie the riskier device first, then the export order.
export function orderFindings(scan) {
  const deviceRank = new Map(scan.devices.map((d, i) => [d.ip, i]));
  const first = scan.fix_first ? findingKey(scan.fix_first.finding) : null;
  return scan.findings
    .map((f, i) => ({ f, i, isFirst: findingKey(f) === first }))
    .sort(
      (a, b) =>
        Number(b.isFirst) - Number(a.isFirst) ||
        b.f.points - a.f.points ||
        (deviceRank.get(a.f.ip) ?? 1e6) - (deviceRank.get(b.f.ip) ?? 1e6) ||
        a.i - b.i
    )
    .map((x) => x.f);
}

// A history group name, readable for anyone:
//   "10.194.74.251/32" -> "One device: 10.194.74.251"
//   "192.168.1.0/24"   -> "Network 192.168.1.0/24"
//   "example V6"       -> "Practice file: V6"
//   "file lab"         -> "Uploaded file: lab"
//   "lab"              -> "lab" (a label someone typed with --network)
export function networkLabel(name, t) {
  if (name.startsWith("example ")) {
    return `${t.netExample} ${name.slice("example ".length)}`;
  }
  if (name.startsWith("file ")) {
    return `${t.netUploaded} ${name.slice("file ".length)}`;
  }
  const cidr = name.match(/^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/);
  if (cidr && cidr[2] === "32") {
    return `${t.netOneDevice} ${cidr[1]}`;
  }
  if (cidr) {
    return `${t.netNetwork} ${name}`;
  }
  return name;
}

// "1 check", "6 checks" / "1 verificare", "6 verificări"
export function scanCount(n, t) {
  return `${n} ${n === 1 ? t.scanOne : t.scanMany}`;
}

// FR-03: "Printer", "Phone or tablet", ... (a guess made by netchecks/devicetype.py)
export function deviceTypeKey(device) {
  return device.device_type ? device.device_type.type : "unknown";
}

export function deviceTypeLabel(device, t) {
  return t.deviceTypes[deviceTypeKey(device)] || t.deviceTypes.unknown;
}

// Why we guessed that type: "name: router.lan; maker: TP-Link; open port: tcp/53 domain"
export function deviceTypeReason(device, t) {
  const signals = device.device_type ? device.device_type.signals : [];
  return signals
    .map((s) => (s.kind === "random_mac" ? t.signalKinds.random_mac : `${t.signalKinds[s.kind] || s.kind}: ${s.value}`))
    .join("; ");
}

// "7 Nov 2026, 14:08" / "7 nov. 2026, 14:08"
export function formatDateTime(iso, lang) {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return iso;
  }
  return date.toLocaleString(lang === "ro" ? "ro-RO" : "en-GB", {
    day: "numeric",
    month: "short",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

// "7 Nov" / "7 nov."
export function formatShortDate(iso, lang) {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return iso;
  }
  return date.toLocaleDateString(lang === "ro" ? "ro-RO" : "en-GB", { day: "numeric", month: "short" });
}

// Which computer is this page open on? Picks the first tab of the OS-specific steps.
export function detectSystem() {
  const platform = (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || "";
  if (/win/i.test(platform)) {
    return "windows";
  }
  if (/mac/i.test(platform)) {
    return "macos";
  }
  return "linux";
}
