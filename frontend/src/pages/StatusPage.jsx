import Panel from "../components/Panel.jsx";
import NoScan from "../components/NoScan.jsx";
import ProblemCard from "../components/ProblemCard.jsx";
import SeverityLabel from "../components/SeverityLabel.jsx";
import { countBySeverity, deviceLabel, scoreRating } from "../format.js";
import { reportUrl } from "../api.js";

// The first page: answers "how safe is my network, and what do I fix first?"
export default function StatusPage({ t, lang, scan, explanations, goTo, showDevice, localIp }) {
  if (!scan) {
    return (
      <>
        <h1 className="page-title">{t.menuStatus}</h1>
        <NoScan t={t} goTo={goTo} />
      </>
    );
  }

  const rating = scoreRating(scan.score, t);
  const counts = countBySeverity(scan.findings);
  const fixFirst = scan.fix_first;

  return (
    <>
      <h1 className="page-title">{t.menuStatus}</h1>

      {scan.scan_id != null && (
        <div className="report-bar">
          <a className="button primary" href={reportUrl(scan.scan_id, lang)} download>
            {t.downloadReport}
          </a>
          <span>{t.downloadReportHint}</span>
        </div>
      )}

      <div className="two-columns">
        <Panel title={t.scoreTitle}>
          <p className="score">
            <span className="score-value">{scan.score}</span> <span className="score-max">{t.scoreOutOf}</span>
          </p>
          <p className={`rating rating-${rating.key}`}>{rating.label}</p>
          <div className="meter" aria-hidden="true">
            <div className={`meter-fill rating-${rating.key}`} style={{ width: `${scan.score}%` }} />
          </div>
          <p>{rating.text}</p>
        </Panel>

        <Panel title={t.summaryTitle}>
          <table className="info-table">
            <tbody>
              <tr>
                <th scope="row">{t.devicesFound}</th>
                <td>{scan.devices.length}</td>
              </tr>
              <tr>
                <th scope="row">{t.problemsFound}</th>
                <td>{scan.findings.length}</td>
              </tr>
              {["high", "medium", "low", "info"].map((level) => (
                <tr key={level}>
                  <th scope="row">
                    <SeverityLabel severity={level} t={t} />
                  </th>
                  <td>{counts[level]}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Panel>
      </div>

      <Panel title={t.fixFirstTitle}>
        {fixFirst ? (
          <>
            <p>
              {t.fixFirstIntro} <strong>{deviceLabel(fixFirst.device, t)}</strong>
            </p>
            <ProblemCard
              finding={fixFirst.finding}
              t={t}
              lang={lang}
              explanations={explanations}
              localIp={localIp}
            />
            <button type="button" className="button primary" onClick={() => showDevice(fixFirst.device.ip)}>
              {t.seeDevice}
            </button>
          </>
        ) : (
          <p>{t.nothingToFix}</p>
        )}
      </Panel>

      {scan.changes && <Changes changes={scan.changes} devices={scan.devices} t={t} />}
    </>
  );
}

// FR-13: new devices and newly opened ports compared with the previous scan of this network.
function Changes({ changes, devices, t }) {
  function label(ip) {
    const device = devices.find((d) => d.ip === ip);
    return device ? deviceLabel(device, t) : ip;
  }

  return (
    <Panel title={t.changesTitle}>
      <p>
        {t.previousScore} <strong>{changes.previous_score}</strong> ({changes.previous_file}).
      </p>
      {changes.alerts.length === 0 ? (
        <p>{t.noNewChanges}</p>
      ) : (
        <ul>
          {changes.alerts.map((a, i) => (
            <li key={i}>
              {a.type === "new_device" ? (
                <>
                  <strong>{t.alertNewDevice}:</strong> {label(a.ip)}
                </>
              ) : (
                <>
                  <strong>{t.alertNewPort}:</strong> {a.port}/{a.protocol} {a.service} — {label(a.ip)}
                </>
              )}
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}
