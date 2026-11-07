// Step 2: how safe is the network (FR-09), what to fix first, what changed since the
// last check (FR-13) and every device with its open doors (FR-03, FR-04).
import { useEffect, useState } from "react";
import {
  ArrowRight, BellRing, ChevronDown, CircleCheck, DoorOpen, Download, Equal, PartyPopper, ShieldCheck, Siren,
  TrendingDown, TrendingUp, TriangleAlert, X,
} from "lucide-react";
import { reportUrl } from "../api.js";
import { useApp } from "../context.js";
import { useCountUp } from "../hooks.js";
import { PROBLEM_TITLES } from "../text.js";
import {
  countBySeverity, deviceLabel, deviceName, deviceTypeLabel, deviceTypeReason, findingKey, scoreRating, SEVERITIES,
  worstSeverity,
} from "../format.js";
import { ViewingBar } from "../components/Shell.jsx";
import {
  Callout, DeviceIcon, Dialog, Disclosure, SectionTitle, SeverityChip, SeverityMark, SEVERITY_STYLE,
} from "../ui.jsx";

const RATING_STYLE = {
  good: { bg: "bg-mint", Icon: ShieldCheck },
  fair: { bg: "bg-sun", Icon: TriangleAlert },
  bad: { bg: "bg-coral", Icon: Siren },
};

export default function ResultsStep() {
  const { t, scan, goStep, ordered, fixFirstShown } = useApp();
  const [fixFirstOpen, setFixFirstOpen] = useState(false);

  // "Fix this first" pops up by itself the first time a scan's results are shown,
  // just after the score has counted up. The button under the score opens it again.
  useEffect(() => {
    if (!scan.fix_first || fixFirstShown.has(scan.file)) {
      return undefined;
    }
    const timer = setTimeout(() => {
      fixFirstShown.add(scan.file);
      setFixFirstOpen(true);
    }, 900);
    return () => clearTimeout(timer);
  }, [scan, fixFirstShown]);

  return (
    <>
      <ViewingBar />
      <ScoreHero onOpenFixFirst={() => setFixFirstOpen(true)} />
      <Changes />
      <Devices />
      {ordered.length > 0 && (
        <div className="mt-12 flex justify-center">
          <button type="button" className="btn btn-primary" onClick={() => goStep("fix")}>
            {t.startFixing}
            <ArrowRight className="h-5 w-5" aria-hidden="true" />
          </button>
        </div>
      )}
      {scan.fix_first && <FixFirstDialog open={fixFirstOpen} onClose={() => setFixFirstOpen(false)} />}
    </>
  );
}

// ---------- the score ----------
function ScoreHero({ onOpenFixFirst }) {
  const { t, lang, scan } = useApp();
  const shown = useCountUp(scan.score);
  const rating = scoreRating(scan.score, t);
  const style = RATING_STYLE[rating.key];
  const counts = countBySeverity(scan.findings);
  const devicesWithProblems = new Set(scan.findings.map((f) => f.ip)).size;
  const delta = scan.changes ? scan.score - scan.changes.previous_score : null;
  const marker = Math.min(98, Math.max(2, scan.score));

  return (
    <section className="mx-auto max-w-3xl text-center" aria-labelledby="score-title">
      <h1 id="score-title" className="text-base font-bold uppercase tracking-wide">
        {t.yourResult}
      </h1>
      <div className="mt-1 flex flex-wrap items-end justify-center gap-3">
        <p className="score-big text-8xl font-bold leading-none tabular-nums">
          <span aria-hidden="true">{shown}</span>
          <span className="sr-only">{scan.score}</span>
          <span className="text-4xl">{t.scoreOutOf}</span>
        </p>
        {delta !== null && (
          <span
            className={`mb-2 flex items-center gap-1 rounded-xl border-[3px] border-black px-2 py-0.5 text-base font-bold ${
              delta > 0 ? "bg-mint-soft" : delta < 0 ? "bg-[#ffe1e1]" : "bg-zinc-100"
            }`}
          >
            {delta > 0 && <TrendingUp className="h-4 w-4" aria-hidden="true" />}
            {delta < 0 && <TrendingDown className="h-4 w-4" aria-hidden="true" />}
            {delta === 0 && <Equal className="h-4 w-4" aria-hidden="true" />}
            {delta === 0 ? t.sameAsLast : t.sinceLast(delta)}
          </span>
        )}
      </div>

      <p className={`chip mt-4 ${style.bg}`}>
        <style.Icon className="h-5 w-5" aria-hidden="true" />
        {rating.label}
      </p>

      {/* Traffic light: red 0-49, yellow 50-79, green 80-100, with a marker at the score. */}
      <div className="mx-auto mt-4 max-w-xl text-left" role="img" aria-label={`${t.scoreBarLabel(scan.score)}: ${rating.label}`}>
        <div className="flex h-6 overflow-hidden rounded-full border-[3px] border-black">
          <span className="flex-[50] bg-coral" />
          <span className="flex-[30] border-x-[3px] border-black bg-sun" />
          <span className="flex-[20] bg-mint" />
        </div>
        <div className="relative h-6">
          <span
            className="absolute -translate-x-1/2 text-2xl leading-none transition-[left] duration-700"
            style={{ left: `${marker}%` }}
            aria-hidden="true"
          >
            ▲
          </span>
        </div>
        <div className="flex text-base font-bold" aria-hidden="true">
          <span className="flex-[50]">
            {t.ratingBad}
            <span className="block font-mono font-normal">0–49</span>
          </span>
          <span className="flex-[30] text-center">
            {t.ratingFair}
            <span className="block font-mono font-normal">50–79</span>
          </span>
          <span className="flex-[20] text-right">
            {t.ratingGood}
            <span className="block font-mono font-normal">80–100</span>
          </span>
        </div>
      </div>

      <p className="mx-auto mt-5 max-w-2xl text-pretty text-xl font-semibold">
        {t.summarySentence(scan.findings.length, devicesWithProblems, counts.high)}{" "}
        <span className="font-normal">{rating.text}</span>
      </p>

      <FixFirstTeaser onOpen={onOpenFixFirst} />

      <ul className="mt-6 flex flex-wrap justify-center gap-2">
        {SEVERITIES.map((level) => (
          <li key={level}>
            <SeverityChip severity={level} t={t} className={counts[level] === 0 ? "opacity-60" : ""}>
              : {counts[level]}
            </SeverityChip>
          </li>
        ))}
      </ul>

      <Disclosure className="mx-auto mt-4 max-w-xl" summaryClassName="justify-center" summary={t.scoreHelpTitle}>
        <p className="mt-2 text-pretty text-base">{t.scoreHelpText}</p>
      </Disclosure>

      {scan.scan_id != null && (
        <div className="mt-6 flex flex-col items-center gap-2">
          <a className="btn btn-secondary btn-sm" href={reportUrl(scan.scan_id, lang)} download>
            <Download className="h-5 w-5" aria-hidden="true" />
            {t.downloadReport}
          </a>
          <span className="max-w-sm text-base">{t.downloadReportHint}</span>
        </div>
      )}
    </section>
  );
}

// ---------- the button that opens "Fix this first" (or "nothing to fix") ----------
function FixFirstTeaser({ onOpen }) {
  const { t, lang, scan, goStep } = useApp();
  const fixFirst = scan.fix_first;

  if (!fixFirst) {
    const notes = scan.findings.filter((f) => f.severity === "info").length;
    return (
      <div className="card mx-auto mt-6 max-w-xl bg-mint-soft p-5 shadow-hard">
        <PartyPopper className="mx-auto h-9 w-9" aria-hidden="true" />
        <p className="mt-2 text-xl font-bold">{scan.findings.length === 0 ? t.nothingToFix : t.nothingUrgent}</p>
        {notes > 0 && (
          <div className="mt-3 flex flex-wrap items-center justify-center gap-3">
            <p>{t.infoNotes(notes)}</p>
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => goStep("fix")}>
              {t.readNotes}
              <ArrowRight className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        )}
      </div>
    );
  }

  const { device, finding } = fixFirst;
  const style = SEVERITY_STYLE[finding.severity] || SEVERITY_STYLE.info;
  return (
    <button
      type="button"
      onClick={onOpen}
      aria-haspopup="dialog"
      className={`group mx-auto mt-6 flex w-full max-w-xl items-center gap-4 rounded-2xl border-[3px] border-black p-4 text-left shadow-hard transition-[transform,box-shadow] hover:-translate-x-0.5 hover:-translate-y-0.5 hover:shadow-hard-lg active:translate-x-1 active:translate-y-1 active:shadow-none ${style.bg}`}
    >
      <span className="grid h-12 w-12 shrink-0 place-items-center rounded-xl border-[3px] border-black bg-white">
        <style.Icon className="h-7 w-7" aria-hidden="true" />
      </span>
      <span className="min-w-0 flex-1">
        <span className="block text-xl font-bold">{t.fixFirstButton}</span>
        <span className="block text-base">
          {deviceName(device, t)} · {PROBLEM_TITLES[lang][finding.code] || finding.code}
        </span>
      </span>
      <ArrowRight className="h-6 w-6 shrink-0 transition-transform group-hover:translate-x-1" aria-hidden="true" />
    </button>
  );
}

// ---------- "Fix this first" pop-up: which device is the most dangerous, and what do I do first? ----------
function FixFirstDialog({ open, onClose }) {
  const { t, lang, scan, explanations, openFix, showDevice } = useApp();
  const { device, finding } = scan.fix_first;
  const text = explanations[finding.code];
  const style = SEVERITY_STYLE[finding.severity] || SEVERITY_STYLE.info;

  return (
    <Dialog open={open} onClose={onClose} labelledBy="fixfirst-title" wide>
      <div className="text-lg">
        <div className={`flex items-center justify-between gap-3 border-b-[3px] border-black px-5 py-3 ${style.bg}`}>
          <h2 id="fixfirst-title" className="flex items-center gap-2 text-xl font-bold uppercase tracking-wide">
            <style.Icon className="h-6 w-6 shrink-0" aria-hidden="true" />
            {t.fixFirstTitle}
          </h2>
          <button
            type="button"
            onClick={onClose}
            className="rounded-xl border-[3px] border-black bg-white p-1 hover:bg-lemon"
            aria-label={t.close}
          >
            <X className="h-6 w-6" aria-hidden="true" />
          </button>
        </div>

        <div className="p-5 text-center md:p-6">
          <p className="text-base font-semibold">{t.fixFirstIntro}</p>
          <div className="mt-2 inline-flex max-w-full items-center gap-3 text-left">
            <span className="icon-tile h-14 w-14 bg-white">
              <DeviceIcon device={device} className="h-8 w-8" />
            </span>
            <span className="min-w-0">
              <span className="block break-words text-2xl font-bold">{deviceName(device, t)}</span>
              <span className="block text-base">
                <span className="font-mono">{device.ip}</span> · {deviceTypeLabel(device, t)}
              </span>
            </span>
          </div>

          <h3 className="mt-4 text-balance text-2xl font-bold">{PROBLEM_TITLES[lang][finding.code] || finding.code}</h3>
          <div className="mt-2 flex flex-wrap justify-center gap-2">
            <SeverityChip severity={finding.severity} t={t} />
            {finding.port !== null && (
              <span className="chip bg-white">
                <DoorOpen className="h-5 w-5" aria-hidden="true" />
                {t.port} {finding.port}
              </span>
            )}
          </div>
          {text && <p className="mt-3 text-pretty">{text.description[lang]}</p>}
          {text && text.fixes[lang].length > 0 && (
            <div className="mt-4 flex gap-3 rounded-2xl border-[3px] border-black bg-lemon p-4 text-left">
              <span className="grid h-9 w-9 shrink-0 place-items-center rounded-full border-[3px] border-black bg-black font-bold text-sun">
                1
              </span>
              <p>
                <b className="block">{t.firstStep}</b>
                {text.fixes[lang][0]}
              </p>
            </div>
          )}
          <div className="mt-5 flex flex-wrap justify-center gap-3">
            <button
              type="button"
              className="btn btn-primary"
              data-autofocus
              onClick={() => {
                onClose();
                openFix(findingKey(finding));
              }}
            >
              {t.showMeHow}
              <ArrowRight className="h-5 w-5" aria-hidden="true" />
            </button>
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => {
                onClose();
                showDevice(device.ip);
              }}
            >
              {t.seeDevice}
            </button>
          </div>
        </div>
      </div>
    </Dialog>
  );
}

// ---------- FR-13: what is new since the previous check of this network ----------
function Changes() {
  const { t, scan, showDevice } = useApp();
  const [answers, setAnswers] = useState({}); // "Is this yours?" per alert
  const changes = scan.changes;
  if (!changes) {
    return null;
  }

  function label(ip, fallbackName) {
    const device = scan.devices.find((d) => d.ip === ip);
    return device ? deviceLabel(device, t) : `${fallbackName || t.unknownDevice} (${ip})`;
  }

  return (
    <section className="mt-12" aria-labelledby="changes-title">
      <SectionTitle className="text-center text-2xl">
        <span id="changes-title">{t.changesTitle}</span>
      </SectionTitle>
      <p className="mt-1 text-center text-base">
        {t.previousScore} <b>{changes.previous_score}/100</b> (<span className="font-mono">{changes.previous_file}</span>).
      </p>

      {changes.alerts.length === 0 ? (
        <Callout tone="ok" icon={CircleCheck} className="mx-auto mt-3 max-w-3xl">
          <p className="font-semibold">{t.noNewChanges}</p>
        </Callout>
      ) : (
        <ul className="mx-auto mt-3 grid max-w-4xl gap-3 md:grid-cols-2">
          {changes.alerts.map((a, i) => (
            <li key={i} className="card bg-sky p-4" role="status">
              <p className="flex items-center gap-2 font-bold">
                {a.type === "new_device" ? (
                  <BellRing className="h-6 w-6 shrink-0" aria-hidden="true" />
                ) : (
                  <DoorOpen className="h-6 w-6 shrink-0" aria-hidden="true" />
                )}
                {a.type === "new_device" ? t.alertNewDevice : t.alertNewPort}
              </p>
              <p className="mt-1">
                {a.type === "new_device" ? (
                  <b>{label(a.ip, a.name)}</b>
                ) : (
                  <>
                    <b className="font-mono">
                      {a.port}/{a.protocol} {a.service}
                    </b>{" "}
                    · {label(a.ip, a.name)}
                  </>
                )}
              </p>

              {a.type === "new_device" ? (
                answers[i] === undefined ? (
                  <>
                    <p className="mt-3 font-semibold">{t.isThisYours}</p>
                    <div className="mt-2 flex flex-wrap gap-2">
                      <button type="button" className="btn btn-secondary btn-sm" onClick={() => setAnswers({ ...answers, [i]: "yes" })}>
                        {t.yesMine}
                      </button>
                      <button type="button" className="btn btn-secondary btn-sm" onClick={() => setAnswers({ ...answers, [i]: "no" })}>
                        {t.notMine}
                      </button>
                    </div>
                  </>
                ) : (
                  <p className="mt-3 font-semibold" role="status">
                    {answers[i] === "yes" ? t.mineThanks : t.notMineAdvice}
                  </p>
                )
              ) : (
                <p className="mt-2 text-base">{t.newPortAdvice}</p>
              )}

              {scan.devices.some((d) => d.ip === a.ip) && (
                <button type="button" className="link mt-3 text-base" onClick={() => showDevice(a.ip)}>
                  {t.seeDevice}
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

// ---------- every device, most risky first; tap one for the details ----------
function Devices() {
  const { t, scan, openDevice, setOpenDevice } = useApp();

  return (
    <section className="mt-12" aria-labelledby="devices-title">
      <SectionTitle className="text-center text-2xl" note={t.tapForMore}>
        <span id="devices-title">{t.devicesTitle}</span>
      </SectionTitle>
      <ul className="mt-4 flex flex-wrap justify-center gap-4">
        {scan.devices.map((device) => (
          <DeviceCard
            key={device.ip}
            device={device}
            open={openDevice === device.ip}
            onToggle={() => setOpenDevice(openDevice === device.ip ? null : device.ip)}
          />
        ))}
      </ul>
    </section>
  );
}

function DeviceCard({ device, open, onToggle }) {
  const { t, lang, openFix } = useApp();
  const n = device.findings.length;
  const worst = worstSeverity(device.findings);
  const counted = device.findings.filter((f) => f.severity !== "info").length;
  const panelId = `device-panel-${device.ip}`;

  return (
    <li
      id={`device-${device.ip}`}
      className={`card scroll-mt-40 overflow-hidden transition-shadow ${counted ? "" : "bg-mint-soft"} ${
        open ? "w-full shadow-hard" : "w-full hover:shadow-hard sm:w-[calc(50%-0.5rem)] xl:w-[calc((100%-2rem)/3)]"
      }`}
    >
      <button
        type="button"
        onClick={onToggle}
        aria-expanded={open}
        aria-controls={panelId}
        className="flex w-full items-center gap-3 p-4 text-left"
      >
        <span className={`icon-tile h-12 w-12 ${worst ? SEVERITY_STYLE[worst].bg : "bg-mint"}`}>
          <DeviceIcon device={device} className="h-7 w-7" />
        </span>
        <span className="min-w-0 flex-1">
          <span className="block break-words font-bold">{deviceName(device, t)}</span>
          <span className="block text-base leading-snug">{deviceTypeLabel(device, t)}</span>
          <span className="block text-base font-semibold">
            {n ? t.problemsCount(n) : t.noProblems} · <span className="font-mono font-normal">{device.ip}</span>
          </span>
        </span>
        {worst ? <SeverityMark severity={worst} t={t} /> : <CircleCheck className="h-7 w-7 shrink-0" aria-label={t.noProblems} />}
        <ChevronDown className={`h-6 w-6 shrink-0 transition-transform ${open ? "rotate-180" : ""}`} aria-hidden="true" />
      </button>

      {open && (
        <div id={panelId} className="grid gap-6 border-t-[3px] border-black bg-white p-4 text-base md:grid-cols-2 md:p-5">
          <dl className="grid grid-cols-1 content-start gap-x-4 sm:grid-cols-[auto,minmax(0,1fr)] sm:gap-y-2 [&>dd]:mb-2 [&>dd]:break-words sm:[&>dd]:mb-0">
            <dt className="font-semibold">{t.maker}</dt>
            <dd>{device.vendor || "-"}</dd>
            <dt className="font-semibold">{t.deviceType}</dt>
            <dd>{deviceTypeLabel(device, t)}</dd>
            <dt className="font-semibold">{t.deviceTypeWhy}</dt>
            {/* Names come from the scan file: untrusted, React shows them as plain text. */}
            <dd>{deviceTypeReason(device, t) || t.deviceTypeNoClue}</dd>
            <dt className="font-semibold">{t.ipAddress}</dt>
            <dd className="font-mono">{device.ip}</dd>
            <dt className="font-semibold">{t.macAddress}</dt>
            <dd className="font-mono">{device.mac_masked || "-"}</dd>
            <dt className="font-semibold">{t.riskPoints}</dt>
            <dd className="font-bold">{device.risk_points}</dd>
          </dl>

          <div>
            <h3 className="flex items-center gap-2 font-bold">
              <DoorOpen className="h-5 w-5" aria-hidden="true" />
              {t.portsTitle}
            </h3>
            {device.open_ports === null && <p className="mt-2">{t.portsUnknown}</p>}
            {device.open_ports !== null && device.open_ports.length === 0 && <p className="mt-2">{t.noOpenPorts}</p>}
            {device.open_ports !== null && device.open_ports.length > 0 && (
              <div className="mt-2 overflow-x-auto rounded-xl border-2 border-black">
                <table className="w-full text-left">
                  <thead className="border-b-2 border-black bg-zinc-100">
                    <tr>
                      <th scope="col" className="p-2">{t.port}</th>
                      <th scope="col" className="p-2">{t.service}</th>
                      <th scope="col" className="p-2">{t.software}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-black">
                    {device.open_ports.map((p) => (
                      <tr key={`${p.protocol}-${p.port}`}>
                        <td className="whitespace-nowrap p-2 font-mono font-semibold">
                          {p.port}/{p.protocol}
                        </td>
                        <td className="p-2">{p.service || "-"}</td>
                        <td className="p-2">{[p.product, p.version].filter(Boolean).join(" ") || "-"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div className="md:col-span-2">
            <h3 className="font-bold">{t.problemsOnDevice}</h3>
            {n === 0 ? (
              <p className="mt-2">{t.nothingHere}</p>
            ) : (
              <ul className="mt-2 grid gap-2 lg:grid-cols-2">
                {device.findings.map((f) => (
                  <li key={findingKey(f)}>
                    <button
                      type="button"
                      onClick={() => openFix(findingKey(f))}
                      className="group flex w-full items-center gap-3 rounded-xl border-2 border-black bg-white p-3 text-left transition-colors hover:bg-lemon"
                    >
                      <SeverityMark severity={f.severity} t={t} />
                      <span className="min-w-0 flex-1 font-semibold">
                        {PROBLEM_TITLES[lang][f.code] || f.code}
                        <span className="block font-mono text-base font-normal">
                          {f.port === null ? t.noPort : `${t.port} ${f.port}`}
                        </span>
                      </span>
                      <span className="flex shrink-0 items-center gap-1 font-bold">
                        {t.fixThis}
                        <ArrowRight className="h-4 w-4 transition-transform group-hover:translate-x-0.5" aria-hidden="true" />
                      </span>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      )}
    </li>
  );
}
