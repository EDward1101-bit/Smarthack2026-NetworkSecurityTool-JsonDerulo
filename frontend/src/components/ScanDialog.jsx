import { useEffect, useRef, useState } from "react";
import { cancelScan, getScanInfo, getScanStatus, startScan } from "../api.js";

// "Scan now": confirm -> progress bar -> result. Uses the browser's <dialog>, which keeps
// keyboard focus inside and closes with Esc. Closing does NOT stop a running scan:
// open the window again to see its progress.
export default function ScanDialog({ open, onClose, t, onResult, onShowResult }) {
  const dialogRef = useRef(null);
  const [info, setInfo] = useState(null); // from /api/scan/info
  const [job, setJob] = useState(null); // from /api/scan/status
  const [error, setError] = useState("");

  // Open / close the native dialog when "open" changes.
  useEffect(() => {
    const dialog = dialogRef.current;
    if (open && !dialog.open) {
      dialog.showModal();
    } else if (!open && dialog.open) {
      dialog.close();
    }
  }, [open]);

  // Every time it opens: what network would be scanned, and can we scan here?
  useEffect(() => {
    if (!open) {
      return;
    }
    setError("");
    getScanInfo()
      .then((data) => {
        setInfo(data);
        setJob(data.job);
      })
      .catch(() => setError(t.serverError));
  }, [open, t.serverError]);

  // While a scan runs, ask for its progress every second.
  const running = job !== null && job.state === "running";
  useEffect(() => {
    if (!running) {
      return;
    }
    const timer = setInterval(() => {
      getScanStatus().then(setJob).catch(() => {});
    }, 1000);
    return () => clearInterval(timer);
  }, [running]);

  // A finished scan goes into the list of results (like an uploaded file).
  const finishedFile = job && job.state === "done" && job.result ? job.result.file : null;
  useEffect(() => {
    if (finishedFile) {
      onResult(job.result);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [finishedFile]);

  async function start() {
    setError("");
    try {
      setJob(await startScan());
    } catch {
      setError(t.serverError);
    }
  }

  async function stop() {
    try {
      setJob(await cancelScan());
    } catch {
      setError(t.serverError);
    }
  }

  function checkAgain() {
    setInfo(null);
    getScanInfo()
      .then((data) => {
        setInfo(data);
        setJob(data.job);
      })
      .catch(() => setError(t.serverError));
  }

  return (
    <dialog ref={dialogRef} className="scan-dialog" aria-labelledby="scan-title" onClose={onClose}>
      <h2 id="scan-title" className="panel-title">
        {t.scanTitle}
      </h2>
      <div className="panel-body">
        {error && (
          <p className="message message-error" role="alert">
            {error}
          </p>
        )}
        {!error && info === null && <p>{t.loading}</p>}
        {info !== null && (
          <ScanBody
            info={info}
            job={job}
            t={t}
            onStart={start}
            onStop={stop}
            onCheckAgain={checkAgain}
            onShow={() => onShowResult(job.result.file)}
            onClose={onClose}
          />
        )}
      </div>
    </dialog>
  );
}

function ScanBody({ info, job, t, onStart, onStop, onCheckAgain, onShow, onClose }) {
  const state = job ? job.state : "idle";

  if (state === "running") {
    return (
      <>
        <p aria-live="polite">{t.scanStages[job.stage] || t.scanStages.tcp}</p>
        <div className="scan-progress">
          <progress max="100" value={job.percent} aria-label={t.scanProgress} />
          <span className="scan-percent">{job.percent}%</span>
        </div>
        <p className="help-text">{t.scanTakesTime}</p>
        <div className="button-row">
          <button type="button" className="button danger" onClick={onStop}>
            {t.scanStop}
          </button>
          <button type="button" className="button" onClick={onClose}>
            {t.scanHide}
          </button>
        </div>
      </>
    );
  }

  if (state === "done") {
    const r = job.result;
    const alerts = r.changes ? r.changes.alerts.length : 0;
    return (
      <>
        <p className="message message-ok" role="status">
          {t.scanDone}
        </p>
        <table className="info-table">
          <tbody>
            <tr>
              <th scope="row">{t.score}</th>
              <td>{r.score}</td>
            </tr>
            <tr>
              <th scope="row">{t.devicesFound}</th>
              <td>{r.devices.length}</td>
            </tr>
            <tr>
              <th scope="row">{t.problemsFound}</th>
              <td>{r.findings.length}</td>
            </tr>
            {r.changes && (
              <tr>
                <th scope="row">{t.changesTitle}</th>
                <td>{alerts === 0 ? t.none : alerts}</td>
              </tr>
            )}
          </tbody>
        </table>
        <div className="button-row">
          <button type="button" className="button primary" onClick={onShow}>
            {t.scanShowResults}
          </button>
          <button type="button" className="button" onClick={onStart}>
            {t.scanAgain}
          </button>
        </div>
      </>
    );
  }

  // Not started yet (or the last one stopped / failed): explain, then offer to start.
  return (
    <>
      {state === "cancelled" && <p className="message">{t.scanCancelled}</p>}
      {state === "error" && (
        <p className="message message-error" role="alert">
          {t.scanFailed} {job.message}
        </p>
      )}

      {info.refused && (
        <p className="message message-error" role="alert">
          {t.scanRefused} {info.refused}
        </p>
      )}

      {info.network && (
        <table className="info-table">
          <tbody>
            <tr>
              <th scope="row">{t.scanWillScan}</th>
              <td>
                {info.network.target} ({info.network.addresses} {t.scanAddresses})
              </td>
            </tr>
            <tr>
              <th scope="row">{t.connectedTo}</th>
              <td>
                {info.network.interface} ({info.network.ip})
              </td>
            </tr>
          </tbody>
        </table>
      )}

      {!info.ready && info.reason === "no_nmap" && <p className="message">{t.scanNoNmap}</p>}
      {!info.ready && info.reason === "needs_setup" && (
        <>
          <p className="message">{t.scanNeedsSetup}</p>
          <div className="command-step">
            <code>{info.setup_command}</code>
          </div>
          <button type="button" className="button" onClick={onCheckAgain}>
            {t.scanCheckAgain}
          </button>
        </>
      )}

      {info.ready && info.network && !info.refused ? (
        <>
          <p>{t.scanOwnNetworkOnly}</p>
          <div className="button-row">
            <button type="button" className="button primary" onClick={onStart}>
              {t.scanStart}
            </button>
            <button type="button" className="button" onClick={onClose}>
              {t.scanClose}
            </button>
          </div>
        </>
      ) : (
        <div className="button-row">
          <button type="button" className="button" onClick={onClose}>
            {t.scanClose}
          </button>
        </div>
      )}
    </>
  );
}
