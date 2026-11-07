// Step 1: start a check. Either scan the network this computer is on (FR-01, FR-02),
// or open nmap scan files / practice files (FR-05). Also lists every file checked so far,
// with the same rows as findings.csv and scores.csv (FR-15 in the UI).
import { useEffect, useState } from "react";
import {
  ArrowDown, ArrowRight, CircleCheck, CircleX, DoorOpen, FileUp, FlaskConical, ListChecks, Lock, MonitorSmartphone, Radar,
  Router, Upload, Wifi, WifiOff,
} from "lucide-react";
import { analyseExample, analyseFiles, getExamples } from "../api.js";
import { useApp } from "../context.js";
import { formatDateTime } from "../format.js";
import ScanPanel from "../components/ScanPanel.jsx";
import { Callout, Disclosure, SectionTitle, Spinner } from "../ui.jsx";

export default function CheckStep() {
  const { t, lang, history, scan, goStep, goToSection, showDevice } = useApp();

  // Each card leads to the part of the page that answers it. Before any check,
  // they lead down to where a check starts.
  const doorsDevice = scan && (scan.devices.find((d) => d.open_ports && d.open_ports.length) || scan.devices[0]);
  const looks = [
    {
      Icon: MonitorSmartphone, title: t.lookConnectedTitle, text: t.lookConnectedText, where: t.linkResults,
      go: () => goToSection("results", "devices-title"),
    },
    {
      Icon: DoorOpen, title: t.lookDoorsTitle, text: t.lookDoorsText, where: t.linkResults,
      go: () => (doorsDevice ? showDevice(doorsDevice.ip) : goToSection("results", "devices-title")),
    },
    { Icon: ListChecks, title: t.lookFixTitle, text: t.lookFixText, where: t.linkFix, go: () => goStep("fix") },
  ];

  function startBelow() {
    const start = document.getElementById("start-check");
    if (start) {
      start.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }

  // The most recent check saved on this computer, if any.
  const last = history && history.scans.length
    ? [...history.scans].sort((a, b) => a.imported_at.localeCompare(b.imported_at)).pop()
    : null;

  return (
    <>
      <h1 className="text-balance text-center text-3xl font-bold md:text-5xl">{t.checkTitle}</h1>
      <p className="mx-auto mt-3 max-w-2xl text-pretty text-center text-xl">{t.checkIntro}</p>

      <ul className="mt-8 grid gap-4 sm:grid-cols-3">
        {looks.map(({ Icon, title, text, where, go }) => (
          <li key={title}>
            <button
              type="button"
              onClick={scan ? go : startBelow}
              className="card group flex h-full w-full flex-col items-center p-5 text-center transition-[transform,box-shadow] hover:-translate-x-0.5 hover:-translate-y-0.5 hover:shadow-hard active:translate-x-0 active:translate-y-0 active:shadow-none"
            >
              <span className="icon-tile">
                <Icon className="h-5 w-5" aria-hidden="true" />
              </span>
              <span className="mt-3 block text-lg font-bold leading-tight">{title}</span>
              <span className="mt-1 block flex-1 text-base">{text}</span>
              <span className="mt-3 flex items-center gap-1 text-base font-bold underline decoration-2 underline-offset-4">
                {scan ? where : t.linkStartFirst}
                {scan ? (
                  <ArrowRight className="h-4 w-4 transition-transform group-hover:translate-x-0.5" aria-hidden="true" />
                ) : (
                  <ArrowDown className="h-4 w-4 transition-transform group-hover:translate-y-0.5" aria-hidden="true" />
                )}
              </span>
            </button>
          </li>
        ))}
      </ul>

      {last && (
        <p className="mt-5 text-center text-base text-zinc-700">
          {t.lastCheck(formatDateTime(last.imported_at, lang), last.score)}
        </p>
      )}

      <div id="start-check" className="mt-10 grid scroll-mt-28 items-start gap-6 lg:grid-cols-2">
        <LiveScanCard />
        <FilesCard />
      </div>

      <CheckedFiles />
    </>
  );
}

// ---------- scan the network this computer is on ----------
function LiveScanCard() {
  const { t, network, scanJob, showFile } = useApp();
  const target = scanJob.info && scanJob.info.network;

  return (
    <section className="card p-5 shadow-hard md:p-6" aria-labelledby="live-title">
      <div className="flex items-center gap-3">
        <span className="icon-tile">
          <Radar className="h-6 w-6" aria-hidden="true" />
        </span>
        <h2 id="live-title" className="text-2xl font-bold">
          {t.liveTitle}
        </h2>
      </div>

      <div className="mt-5 rounded-2xl border-[3px] border-black p-4">
        {network === null && (
          <p className="flex items-center gap-2">
            <Spinner /> {t.loading}
          </p>
        )}
        {network && network.error && (
          <div className="flex gap-3">
            <WifiOff className="mt-0.5 h-6 w-6 shrink-0" aria-hidden="true" />
            <div>
              <p className="font-bold">{t.notConnected}</p>
              <p className="mt-1 text-base">{t.notConnectedText}</p>
            </div>
          </div>
        )}
        {network && !network.error && (
          <>
            <p className="flex items-center gap-2 font-bold">
              <Wifi className="h-6 w-6" aria-hidden="true" />
              {t.networkFound}
            </p>
            <dl className="mt-3 grid grid-cols-1 gap-x-4 sm:grid-cols-[auto,minmax(0,1fr)] sm:gap-y-2 [&>dd]:mb-2 [&>dd]:break-words sm:[&>dd]:mb-0">
              <dt>{t.connection}</dt>
              <dd className="font-bold">{network.interface || "-"}</dd>
              <dt>{t.thisComputer}</dt>
              <dd className="font-mono font-bold">{network.ip}</dd>
              <dt>{t.addresses}</dt>
              <dd className="font-mono font-bold">
                {target ? target.target : network.subnet}
                {target && (
                  <span className="font-sans font-normal">
                    {" "}
                    ({target.addresses} {t.scanAddresses})
                  </span>
                )}
              </dd>
              <dt className="flex items-center gap-1.5">
                <Router className="h-4 w-4" aria-hidden="true" />
                {t.router}
              </dt>
              <dd className="font-mono font-bold">{network.gateway || "-"}</dd>
            </dl>
          </>
        )}
        <p className="mt-4 flex gap-2 border-t-2 border-dashed border-black pt-3 text-base">
          <Lock className="mt-0.5 h-5 w-5 shrink-0" aria-hidden="true" />
          {t.onlyThisNetwork}
        </p>
      </div>

      <div className="mt-5">
        <ScanPanel scanJob={scanJob} t={t} showNetwork={false} onShowResults={(file) => showFile(file)} />
      </div>
    </section>
  );
}

// ---------- open scan files or practice files ----------
function FilesCard() {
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
    <section className="card p-5 md:p-6" aria-labelledby="files-title">
      <div className="flex items-center gap-3">
        <span className="icon-tile bg-white">
          <FileUp className="h-6 w-6" aria-hidden="true" />
        </span>
        <h2 id="files-title" className="text-2xl font-bold">
          {t.filesTitle}
        </h2>
      </div>
      <p className="mt-3 text-base">{t.analyseIntro}</p>

      <label
        className={`mt-4 flex cursor-pointer flex-col items-center justify-center gap-2 rounded-2xl border-[3px] border-dashed border-black p-6 text-center transition-colors focus-within:outline focus-within:outline-4 focus-within:outline-offset-2 focus-within:outline-blue-600 ${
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
        {busy === "upload" ? <Spinner className="h-8 w-8" /> : <Upload className="h-8 w-8" aria-hidden="true" />}
        <span className="font-bold">{busy === "upload" ? t.checking : t.dropHere}</span>
        <span className="text-base">{t.or}</span>
        <span className="btn btn-secondary btn-sm pointer-events-none">{t.chooseFiles}</span>
      </label>

      {error && (
        <p className="mt-3 font-semibold" role="alert">
          {error}
        </p>
      )}

      {examples.length > 0 && (
        <div className="mt-6">
          <h3 className="text-lg font-bold">{t.examplesTitle}</h3>
          <p className="text-base">{t.examplesIntro}</p>
          {["validation", "lab"].map((group) => {
            const list = examples.filter((e) => e.group === group);
            if (list.length === 0) {
              return null;
            }
            return (
              <div key={group} className="mt-3">
                <h4 className="flex items-center gap-1.5 text-base font-bold">
                  <FlaskConical className="h-4 w-4" aria-hidden="true" />
                  {t.exampleGroups[group]}
                </h4>
                <ul className="mt-2 grid gap-2">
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
                          {t.open}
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
