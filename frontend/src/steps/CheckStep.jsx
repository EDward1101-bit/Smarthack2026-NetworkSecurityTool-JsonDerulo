// Step 1: start a check. A speedometer shows the score of the latest check; the big
// button under it scans the network this computer is on (FR-01, FR-02), next to the
// network's details. Scan files and practice files can be opened too (FR-05), and every
// file checked so far is listed with the same rows as findings.csv / scores.csv (FR-15).
import { useEffect, useState } from "react";
import { ArrowRight, CircleCheck, CircleX, FlaskConical, Lock, Radar, Router, Upload, Wifi, WifiOff } from "lucide-react";
import { analyseExample, analyseFiles, getExamples } from "../api.js";
import { useApp } from "../context.js";
import { formatDateTime } from "../format.js";
import ScoreGauge from "../components/ScoreGauge.jsx";
import { Callout, Disclosure, SectionTitle, Spinner } from "../ui.jsx";

export default function CheckStep() {
  const { t } = useApp();

  return (
    <>
      <h1 className="text-balance text-center text-3xl font-bold md:text-5xl">{t.checkTitle}</h1>
      <p className="mx-auto mt-3 max-w-2xl text-pretty text-center text-xl">{t.checkIntro}</p>
      <ScoreCard />
      <FilesSection />
      <CheckedFiles />
    </>
  );
}

// ---------- the score of the latest check, the scan button and the network ----------
function ScoreCard() {
  const { t, lang, scan, history, scanJob, openScan, goStep } = useApp();

  // What the speedometer shows: the scan on screen, else the newest saved check.
  let shown = null;
  if (scan) {
    const saved = history && history.scans.find((s) => s.scan_id === scan.scan_id);
    shown = { score: scan.score, file: scan.file, date: saved ? saved.imported_at : null, onScreen: true };
  } else if (history && history.scans.length) {
    const last = [...history.scans].sort((a, b) => a.imported_at.localeCompare(b.imported_at)).pop();
    shown = { score: last.score, file: last.source_file, date: last.imported_at, onScreen: false };
  }

  const job = scanJob.job;
  const running = scanJob.running;

  return (
    <section className="card mx-auto mt-8 max-w-3xl p-5 text-center shadow-hard-lg md:p-8" aria-labelledby="gauge-title">
      <h2 id="gauge-title" className="text-base font-bold uppercase tracking-wide">
        {t.gaugeTitle}
      </h2>
      <div className="mt-4">
        <ScoreGauge score={shown ? shown.score : null} t={t} />
      </div>

      <p className="mx-auto mt-4 max-w-md text-base">
        {shown ? (
          <>
            {shown.date && <span className="block font-semibold">{t.lastUpdate(formatDateTime(shown.date, lang))}</span>}
            <span className="block break-all font-mono">{shown.file}</span>
          </>
        ) : (
          t.gaugeEmpty
        )}
      </p>

      <div className="mt-6 flex flex-col items-center gap-3">
        <button type="button" className="btn btn-primary whitespace-nowrap px-6 py-4 text-lg sm:px-8 sm:text-xl" onClick={openScan} aria-haspopup="dialog">
          {running ? <Spinner className="h-6 w-6" /> : <Radar className="h-6 w-6" aria-hidden="true" />}
          {running ? t.scanning(job.percent) : t.scanStart}
        </button>

        {running && (
          <div className="w-full max-w-sm">
            <div
              className="h-4 overflow-hidden rounded-full border-[3px] border-black bg-white"
              role="progressbar"
              aria-label={t.scanProgress}
              aria-valuemin={0}
              aria-valuemax={100}
              aria-valuenow={job.percent}
            >
              <div
                className="progress-stripes h-full animate-stripes bg-sun transition-[width] duration-700"
                style={{ width: `${Math.max(job.percent, 4)}%` }}
              />
            </div>
            <p className="mt-2 text-base" aria-live="polite">
              {t.scanStages[job.stage] || t.scanStages.tcp}
            </p>
          </div>
        )}
        {job && job.state === "error" && (
          <p className="flex items-center gap-2 text-base font-semibold" role="alert">
            <CircleX className="h-5 w-5 shrink-0" aria-hidden="true" />
            {t.scanFailed} {job.message}
          </p>
        )}

        {shown && (
          <button type="button" className="link text-base" onClick={() => goStep(shown.onScreen ? "results" : "progress")}>
            {shown.onScreen ? t.seeResults : t.seeProgress}
            <ArrowRight className="ml-1 inline h-4 w-4" aria-hidden="true" />
          </button>
        )}
      </div>

      <NetworkStats />
    </section>
  );
}

// ---------- FR-01: the network this computer is on (found without any input) ----------
function NetworkStats() {
  const { t, network, scanJob } = useApp();
  const target = scanJob.info && scanJob.info.network;

  return (
    <div className="mt-8 border-t-[3px] border-dashed border-black pt-6">
      {network === null && (
        <p className="flex items-center justify-center gap-2">
          <Spinner /> {t.loading}
        </p>
      )}
      {network && network.error && (
        <div className="flex flex-col items-center gap-1">
          <WifiOff className="h-7 w-7" aria-hidden="true" />
          <p className="font-bold">{t.notConnected}</p>
          <p className="text-base">{t.notConnectedText}</p>
        </div>
      )}
      {network && !network.error && (
        <>
          <p className="flex items-center justify-center gap-2 font-bold">
            <Wifi className="h-6 w-6" aria-hidden="true" />
            {t.networkFound}
          </p>
          <dl className="mx-auto mt-4 grid max-w-xl grid-cols-1 gap-2 min-[420px]:grid-cols-2 min-[420px]:gap-3">
            <Stat label={t.connection} value={network.interface || "-"} />
            <Stat label={t.thisComputer} value={network.ip} mono />
            <Stat
              label={t.addresses}
              value={target ? target.target : network.subnet}
              note={target ? `${target.addresses} ${t.scanAddresses}` : null}
              mono
            />
            <Stat label={t.router} value={network.gateway || "-"} mono icon={Router} />
          </dl>
        </>
      )}
      <p className="mx-auto mt-4 max-w-lg text-base">
        <Lock className="mr-1.5 inline h-5 w-5 align-[-4px]" aria-hidden="true" />
        {t.onlyThisNetwork}
      </p>
    </div>
  );
}

// Narrow phones: one compact row "label ... value". Wider: a small tile.
function Stat({ label, value, note, mono, icon: Icon }) {
  return (
    <div className="flex items-center justify-between gap-3 rounded-xl border-2 border-black bg-zinc-50 px-3 py-2 text-left min-[420px]:flex-col min-[420px]:justify-center min-[420px]:gap-0 min-[420px]:px-2 min-[420px]:py-3 min-[420px]:text-center">
      <dt className="flex shrink-0 items-center gap-1 text-base">
        {Icon && <Icon className="h-4 w-4" aria-hidden="true" />}
        {label}
      </dt>
      <dd className="min-w-0 text-right min-[420px]:mt-1 min-[420px]:text-center">
        <span className={`block break-words font-bold min-[420px]:text-lg ${mono ? "font-mono" : ""}`}>{value}</span>
        {note && <span className="block text-base">({note})</span>}
      </dd>
    </div>
  );
}

// ---------- open scan files or practice files ----------
function FilesSection() {
  const { t, addResults } = useApp();
  const [examples, setExamples] = useState([]);
  const [busy, setBusy] = useState(""); // "upload" or the name of the practice file being opened
  const [dragging, setDragging] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    getExamples().then(setExamples).catch(() => setExamples([]));
  }, []);

  async function checkFiles(fileList) {
    const files = Array.from(fileList || []);
    if (files.length === 0) {
      return;
    }
    setBusy("upload");
    setError("");
    try {
      const results = await analyseFiles(files);
      // One good file: go straight to its results. Several: stay and show the table.
      addResults(results, { show: results.length === 1 && results[0].ok });
    } catch {
      setError(t.serverError);
    }
    setBusy("");
  }

  async function openExample(name) {
    setBusy(name);
    setError("");
    try {
      const result = await analyseExample(name);
      addResults([result], { show: result.ok });
    } catch {
      setError(t.serverError);
    }
    setBusy("");
  }

  return (
    <section className="mt-14" aria-labelledby="files-title">
      <h2 id="files-title" className="text-center text-2xl font-bold">
        {t.filesTitle}
      </h2>
      <p className="mx-auto mt-2 max-w-2xl text-center text-base">{t.analyseIntro}</p>

      <div className="mt-6 grid items-stretch gap-6 lg:grid-cols-2">
        <label
          className={`flex min-h-56 cursor-pointer flex-col items-center justify-center gap-2 rounded-2xl border-[3px] border-dashed border-black p-6 text-center transition-colors focus-within:outline focus-within:outline-4 focus-within:outline-offset-2 focus-within:outline-blue-600 ${
            dragging ? "bg-lemon" : "bg-zinc-50 hover:bg-lemon"
          }`}
          onDragOver={(e) => {
            e.preventDefault();
            setDragging(true);
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragging(false);
            checkFiles(e.dataTransfer.files);
          }}
        >
          <input
            type="file"
            accept=".xml"
            multiple
            className="sr-only"
            disabled={busy !== ""}
            onChange={(e) => {
              checkFiles(e.target.files);
              e.target.value = ""; // the same file can be chosen again
            }}
          />
          {busy === "upload" ? <Spinner className="h-10 w-10" /> : <Upload className="h-10 w-10" aria-hidden="true" />}
          <span className="text-lg font-bold">{busy === "upload" ? t.checking : t.dropHere}</span>
          <span className="text-base">{t.or}</span>
          <span className="btn btn-secondary btn-sm pointer-events-none">{t.chooseFiles}</span>
        </label>

        {examples.length > 0 && (
          <div className="card p-5">
            <h3 className="text-center text-lg font-bold">{t.examplesTitle}</h3>
            <p className="text-center text-base">{t.examplesIntro}</p>
            {["validation", "lab"].map((group) => {
              const list = examples.filter((e) => e.group === group);
              if (list.length === 0) {
                return null;
              }
              return (
                <div key={group} className="mt-4">
                  <h4 className="flex items-center gap-1.5 text-base font-bold">
                    <FlaskConical className="h-4 w-4" aria-hidden="true" />
                    {t.exampleGroups[group]}
                  </h4>
                  <ul className="mt-2 grid gap-2 sm:grid-cols-2">
                    {list.map((e) => (
                      <li key={e.name}>
                        <button
                          type="button"
                          disabled={busy !== ""}
                          onClick={() => openExample(e.name)}
                          className="group flex w-full items-center justify-between gap-2 rounded-xl border-2 border-black bg-white px-3 py-2 text-left text-base transition-colors hover:bg-lemon disabled:opacity-50"
                        >
                          <span className="min-w-0 break-all font-mono font-semibold">{e.name}</span>
                          <span className="flex shrink-0 items-center gap-1 font-bold">
                            {busy === e.name ? <Spinner className="h-4 w-4" /> : null}
                            <span className="sr-only">{t.open}</span>
                            <ArrowRight className="h-4 w-4 transition-transform group-hover:translate-x-0.5" aria-hidden="true" />
                          </span>
                        </button>
                      </li>
                    ))}
                  </ul>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {error && (
        <p className="mt-3 text-center font-semibold" role="alert">
          {error}
        </p>
      )}
    </section>
  );
}

// ---------- every file checked so far: scores.csv and findings.csv on screen ----------
function CheckedFiles() {
  const { t, results, scan, showFile } = useApp();
  if (results.length === 0) {
    return null;
  }
  const sorted = [...results].sort((a, b) => a.file.localeCompare(b.file));
  const hasErrors = results.some((r) => !r.ok);

  return (
    <section className="mt-10" aria-labelledby="checked-title">
      <SectionTitle className="text-center text-2xl" note={t.resultsIntro}>
        <span id="checked-title">{t.resultsTitle}</span>
      </SectionTitle>

      <div className="card mt-3 overflow-x-auto">
        <table className="w-full min-w-[560px] text-left text-base">
          <thead className="border-b-[3px] border-black bg-zinc-100">
            <tr>
              <th scope="col" className="p-3">{t.file}</th>
              <th scope="col" className="p-3">{t.score}</th>
              <th scope="col" className="p-3">{t.problems}</th>
              <th scope="col" className="p-3">{t.result}</th>
              <th scope="col" className="p-3">
                <span className="sr-only">{t.viewResults}</span>
              </th>
            </tr>
          </thead>
          <tbody className="divide-y-2 divide-black">
            {sorted.map((r) => (
              <tr key={r.file} className={r.ok ? "" : "bg-[#ffe1e1]"}>
                <td className="p-3 font-mono font-semibold">{r.file}</td>
                <td className="p-3 font-bold">{r.ok ? r.score : "ERROR"}</td>
                <td className="p-3">{r.ok ? r.findings.length : "-"}</td>
                <td className="p-3">
                  {r.ok ? (
                    <span className="flex items-center gap-1.5">
                      <CircleCheck className="h-5 w-5" aria-hidden="true" />
                      {t.fileOk}
                    </span>
                  ) : (
                    <span className="flex items-center gap-1.5 font-bold">
                      <CircleX className="h-5 w-5 shrink-0" aria-hidden="true" />
                      {r.reason === "too_big" ? t.fileTooBig : t.fileError}
                    </span>
                  )}
                </td>
                <td className="p-3 text-right">
                  {r.ok &&
                    (scan && scan.file === r.file ? (
                      <button type="button" className="btn btn-primary btn-sm" onClick={() => showFile(r.file)}>
                        {t.nowViewing}
                        <ArrowRight className="h-4 w-4" aria-hidden="true" />
                      </button>
                    ) : (
                      <button type="button" className="btn btn-secondary btn-sm" onClick={() => showFile(r.file)}>
                        {t.viewResults}
                        <span className="sr-only"> {r.file}</span>
                      </button>
                    ))}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {hasErrors && (
        <Callout tone="error" icon={CircleX} className="mt-3" role="alert">
          <p>{t.fileErrorHelp}</p>
        </Callout>
      )}

      <Disclosure className="mt-4" summaryClassName="justify-center" summary={t.showRows}>
        <div className="card mt-3 overflow-x-auto">
          <table className="w-full min-w-[560px] text-left font-mono text-base">
            <thead className="border-b-[3px] border-black bg-zinc-100">
              <tr>
                {["file", "ip", "port", "finding_code", "severity"].map((h) => (
                  <th key={h} scope="col" className="p-2.5">
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-black">
              {sorted
                .filter((r) => r.ok)
                .flatMap((r) => r.findings)
                .map((f) => (
                  <tr key={`${f.file}-${f.ip}-${f.port}-${f.code}`}>
                    <td className="p-2.5">{f.file}</td>
                    <td className="p-2.5">{f.ip}</td>
                    <td className="p-2.5">{f.port === null ? "" : f.port}</td>
                    <td className="p-2.5">{f.code}</td>
                    <td className="p-2.5">{f.severity}</td>
                  </tr>
                ))}
            </tbody>
          </table>
        </div>
      </Disclosure>
    </section>
  );
}
