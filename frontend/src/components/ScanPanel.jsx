import { useId, useState } from "react";
import { CircleCheck, CircleX, Lock, Radar, RefreshCw, Square, Wifi } from "lucide-react";
import { Callout, CopyBox, Spinner } from "../ui.jsx";

// "Scan now": what will be scanned -> "this is my own network" -> progress -> result.
// Used inline on the Check step and inside the "Scan now" window; both show the same
// scan, because it runs on the server (see useScanJob).
// The tick box is the page's version of --confirm: nothing starts without it.
export default function ScanPanel({ scanJob, t, onShowResults, onClose, showNetwork = true }) {
  const { info, job, error } = scanJob;
  const [consent, setConsent] = useState(false);
  const [again, setAgain] = useState(false); // "Scan again" goes back to the start screen
  const hintId = useId();
  const state = job ? job.state : "idle";

  if (!info) {
    return error ? (
      <Callout tone="error" icon={CircleX} role="alert">
        <p>{t.serverError}</p>
      </Callout>
    ) : (
      <p className="flex items-center gap-2">
        <Spinner /> {t.loading}
      </p>
    );
  }

  if (state === "running") {
    const stage = t.scanStages[job.stage] || t.scanStages.tcp;
    return (
      <div className="space-y-4">
        <p className="flex items-center gap-2 font-semibold" aria-live="polite">
          <Spinner className="h-6 w-6 shrink-0" />
          {stage}
        </p>
        <div className="flex items-center gap-3">
          <div
            className="h-8 flex-1 overflow-hidden rounded-full border-[3px] border-black bg-white"
            role="progressbar"
            aria-label={t.scanProgress}
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={job.percent}
          >
            <div
              className="progress-stripes h-full animate-stripes border-r-[3px] border-black bg-sun transition-[width] duration-700"
              style={{ width: `${Math.max(job.percent, 4)}%` }}
            />
          </div>
          <span className="w-16 text-right text-2xl font-bold tabular-nums">{job.percent}%</span>
        </div>
        <p className="text-base">{t.scanTakesTime}</p>
        {error && <p role="alert" className="font-semibold">{t.serverError}</p>}
        <div className="flex flex-wrap gap-3">
          <button type="button" className="btn btn-danger btn-sm" onClick={scanJob.stop}>
            <Square className="h-4 w-4 fill-black" aria-hidden="true" />
            {t.scanStop}
          </button>
          {onClose && (
            <button type="button" className="btn btn-secondary btn-sm" onClick={onClose}>
              {t.scanHide}
            </button>
          )}
        </div>
      </div>
    );
  }

  if (state === "done" && job.result && !again) {
    const r = job.result;
    const alerts = r.changes ? r.changes.alerts.length : null;
    const stats = [
      [t.score, `${r.score}/100`],
      [t.devicesTitle, r.devices.length],
      [t.allProblems, r.findings.length],
      ...(alerts === null ? [] : [[t.changesTitle, alerts === 0 ? t.none : alerts]]),
    ];
    return (
      <div className="space-y-4">
        <Callout tone="ok" icon={CircleCheck} role="status">
          <p className="font-semibold">{t.scanDone}</p>
        </Callout>
        <dl className="grid grid-cols-2 gap-2">
          {stats.map(([label, value]) => (
            <div key={label} className="rounded-xl border-2 border-black p-3">
              <dt className="text-base">{label}</dt>
              <dd className="text-2xl font-bold">{value}</dd>
            </div>
          ))}
        </dl>
        <div className="flex flex-wrap gap-3">
          <button type="button" className="btn btn-primary" onClick={() => onShowResults(r.file)}>
            {t.scanShowResults} →
          </button>
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => {
              setConsent(false);
              setAgain(true);
            }}
          >
            {t.scanAgain}
          </button>
        </div>
      </div>
    );
  }

  // Not started yet, or the last scan stopped or failed: explain, then offer to start.
  const canStart = info.ready && info.network && !info.refused;
  return (
    <div className="space-y-4">
      {state === "cancelled" && !again && (
        <Callout tone="muted" icon={Square}>
          <p>{t.scanCancelled}</p>
        </Callout>
      )}
      {state === "error" && !again && (
        <Callout tone="error" icon={CircleX} role="alert">
          <p>
            <b>{t.scanFailed}</b> {job.message}
          </p>
        </Callout>
      )}
      {info.refused && (
        <Callout tone="error" icon={CircleX} title={t.scanRefused} role="alert">
          {/* The guardrail's own reason, e.g. "outside the network we are connected to". */}
          <p className="mt-1">{info.refused}</p>
        </Callout>
      )}

      {showNetwork && info.network && (
        <dl className="grid grid-cols-1 gap-x-4 sm:grid-cols-[auto,minmax(0,1fr)] sm:gap-y-2 [&>dd]:mb-2 [&>dd]:break-words sm:[&>dd]:mb-0 rounded-2xl border-[3px] border-black p-4">
          <dt className="flex items-center gap-2">
            <Radar className="h-5 w-5" aria-hidden="true" />
            {t.scanWillScan}
          </dt>
          <dd className="font-mono font-bold">
            {info.network.target}{" "}
            <span className="font-sans font-normal">
              ({info.network.addresses} {t.scanAddresses})
            </span>
          </dd>
          <dt className="flex items-center gap-2">
            <Wifi className="h-5 w-5" aria-hidden="true" />
            {t.connection}
          </dt>
          <dd className="font-bold">
            {info.network.interface} <span className="font-mono font-normal">({info.network.ip})</span>
          </dd>
        </dl>
      )}

      {!info.ready && info.reason === "no_nmap" && (
        <Callout tone="warn" icon={CircleX}>
          <p>{t.scanNoNmap}</p>
        </Callout>
      )}
      {!info.ready && info.reason === "needs_setup" && (
        <Callout tone="warn" icon={Lock}>
          <p>{t.scanNeedsSetup}</p>
          <CopyBox command={info.setup_command} t={t} />
          <button type="button" className="btn btn-secondary btn-sm mt-3" onClick={scanJob.refresh}>
            <RefreshCw className="h-4 w-4" aria-hidden="true" />
            {t.scanCheckAgain}
          </button>
        </Callout>
      )}
      {error && (
        <p role="alert" className="font-semibold">
          {t.serverError}
        </p>
      )}

      {canStart && (
        <>
          {showNetwork && <p className="text-base">{t.scanOwnNetworkOnly}</p>}
          <label className="flex cursor-pointer items-start gap-3 rounded-2xl border-[3px] border-dashed border-black bg-lemon p-4">
            <input
              type="checkbox"
              className="mt-0.5 h-7 w-7 shrink-0 cursor-pointer"
              checked={consent}
              onChange={(e) => setConsent(e.target.checked)}
            />
            <span className="font-semibold">{t.consent}</span>
          </label>
          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              className="btn btn-primary"
              disabled={!consent}
              aria-describedby={consent ? undefined : hintId}
              onClick={() => {
                setAgain(false);
                scanJob.start();
              }}
            >
              <Radar className="h-5 w-5" aria-hidden="true" />
              {t.scanStart}
            </button>
            {!consent && (
              <span id={hintId} className="text-base">
                {t.consentHint}
              </span>
            )}
          </div>
        </>
      )}

      {onClose && !canStart && (
        <button type="button" className="btn btn-secondary btn-sm" onClick={onClose}>
          {t.scanClose}
        </button>
      )}
    </div>
  );
}
