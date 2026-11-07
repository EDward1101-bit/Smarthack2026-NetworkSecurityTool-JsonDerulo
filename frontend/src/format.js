// Small helpers for showing things in a friendly way.

// "Living room TV (192.168.1.40)" or "Samsung (192.168.1.40)" or "Unknown device (192.168.1.40)"
export function deviceLabel(device, t) {
  const name = device.hostname || device.vendor || t.unknownDevice;
  return `${name} (${device.ip})`;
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
const ORDER = ["high", "medium", "low", "info"];
export function worstSeverity(findings) {
  for (const level of ORDER) {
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

// A history group name, readable for anyone:
//   "10.194.74.251/32" -> "One device: 10.194.74.251"
//   "192.168.1.0/24"   -> "Network 192.168.1.0/24"
//   "example V6"       -> "Example files: V6"
//   "file lab"         -> "Uploaded files: lab"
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

// "1 scan", "6 scans" / "1 scanare", "6 scanări"
export function scanCount(n, t) {
  return `${n} ${n === 1 ? t.scanOne : t.scanMany}`;
}

// FR-03: "Printer", "Phone or tablet", ... (a guess made by netchecks/devicetype.py)
export function deviceTypeLabel(device, t) {
  const type = device.device_type ? device.device_type.type : "unknown";
  return t.deviceTypes[type] || t.deviceTypes.unknown;
}

// Why we guessed that type: "name: router.lan; maker: TP-Link; open port: tcp/53 domain"
export function deviceTypeReason(device, t) {
  const signals = device.device_type ? device.device_type.signals : [];
  return signals
    .map((s) => (s.kind === "random_mac" ? t.signalKinds.random_mac : `${t.signalKinds[s.kind] || s.kind}: ${s.value}`))
    .join("; ");
}
