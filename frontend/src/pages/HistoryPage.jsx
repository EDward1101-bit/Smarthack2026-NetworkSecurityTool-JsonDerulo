import { useEffect, useState } from "react";
import Panel from "../components/Panel.jsx";
import { compareScans, getHistory } from "../api.js";
import { PROBLEM_TITLES } from "../text.js";
import { networkLabel, scanCount } from "../format.js";

// Saved scans of one network with their scores, and a before/after comparison.
// Data comes from netchecks/history.py through /api/history.
export default function HistoryPage({ t, lang }) {
  const [history, setHistory] = useState(null); // { networks, scans }
  const [network, setNetwork] = useState("");
  const [beforeId, setBeforeId] = useState(null);
  const [afterId, setAfterId] = useState(null);
  const [comparison, setComparison] = useState(null);
  const [error, setError] = useState("");

  useEffect(() => {
    getHistory()
      .then((data) => {
        setHistory(data);
        // Start with the network that was scanned most recently.
        const latest = [...data.scans].sort((a, b) => a.scanned_at.localeCompare(b.scanned_at)).pop();
        if (latest) {
          chooseNetwork(latest.network, data.scans);
        }
      })
      .catch(() => setError(t.serverError));
  }, [t.serverError]);

  // Select a network and pre-pick its two most recent scans.
  function chooseNetwork(name, allScans) {
    const scans = allScans.filter((s) => s.network === name);
    setNetwork(name);
    setComparison(null);
    setBeforeId(scans.length >= 2 ? scans[scans.length - 2].scan_id : null);
    setAfterId(scans.length >= 1 ? scans[scans.length - 1].scan_id : null);
  }

  async function compare() {
    setError("");
    try {
      setComparison(await compareScans(beforeId, afterId));
    } catch {
      setError(t.serverError);
    }
  }

  if (history === null && !error) {
    return <p>{t.loading}</p>;
  }

  const scans = history ? history.scans.filter((s) => s.network === network) : [];
  const canCompare = scans.length >= 2;
  const dateFormat = lang === "ro" ? "ro-RO" : "en-GB";

  return (
    <>
      <h1 className="page-title">{t.historyTitle}</h1>
      <p>{t.historyIntro}</p>

      {error && (
        <p className="message message-error" role="alert">
          {error}
        </p>
      )}

      {history && history.scans.length === 0 && <p className="message">{t.historyEmpty}</p>}

      {/* Only shown when there is more than one network to choose from. */}
      {history && history.networks.length > 1 && (
        <div className="network-choice">
          <label htmlFor="network-choice" className="field-label">
            {t.historyOf}:
          </label>
          <select
            id="network-choice"
            className="select"
            value={network}
            aria-describedby="network-help"
            onChange={(e) => chooseNetwork(e.target.value, history.scans)}
          >
            {history.networks.map((n) => (
              <option key={n.network} value={n.network}>
                {networkLabel(n.network, t)} ({scanCount(n.scans, t)})
              </option>
            ))}
          </select>
          <p id="network-help" className="help-text">
            {t.historyGroupsHelp}
          </p>
        </div>
      )}

      {scans.length > 0 && (
        <Panel title={`${t.scansOfNetwork}: ${networkLabel(network, t)}`}>
          <p>{canCompare ? t.pickTwo : t.onlyOneScan}</p>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">{t.date}</th>
                  <th scope="col">{t.file}</th>
                  <th scope="col">{t.score}</th>
                  <th scope="col">{t.problems}</th>
                  {canCompare && <th scope="col">{t.before}</th>}
                  {canCompare && <th scope="col">{t.after}</th>}
                </tr>
              </thead>
              <tbody>
                {scans.map((s) => (
                  <tr key={s.scan_id}>
                    <td>{new Date(s.scanned_at).toLocaleString(dateFormat)}</td>
                    <td>{s.source_file}</td>
                    <td>
                      <div className="score-cell">
                        <span>{s.score}</span>
                        <div className="meter small" aria-hidden="true">
                          <div className="meter-fill neutral" style={{ width: `${s.score}%` }} />
                        </div>
                      </div>
                    </td>
                    <td>{s.findings}</td>
                    {canCompare && (
                      <td>
                        <input
                          type="radio"
                          name="before"
                          aria-label={`${t.before}: ${s.source_file}`}
                          checked={beforeId === s.scan_id}
                          onChange={() => setBeforeId(s.scan_id)}
                        />
                      </td>
                    )}
                    {canCompare && (
                      <td>
                        <input
                          type="radio"
                          name="after"
                          aria-label={`${t.after}: ${s.source_file}`}
                          checked={afterId === s.scan_id}
                          onChange={() => setAfterId(s.scan_id)}
                        />
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {canCompare && (
            <button
              type="button"
              className="button primary"
              disabled={beforeId === null || afterId === null || beforeId === afterId}
              onClick={compare}
            >
              {t.compareButton}
            </button>
          )}
        </Panel>
      )}

      {comparison && <Comparison d={comparison} t={t} lang={lang} />}
    </>
  );
}

// Shows the result of history.diff(): score change, then problems, devices and ports.
function Comparison({ d, t, lang }) {
  const change = d.score.delta > 0 ? `+${d.score.delta}` : `${d.score.delta}`;

  const problem = (f) =>
    `${PROBLEM_TITLES[lang][f.code] || f.code} — ${f.ip}${f.port === null ? "" : `, ${t.port} ${f.port}`}`;
  const device = (x) => `${x.hostname || x.vendor || t.unknownDevice} (${x.ip})`;
  const port = (p) => `${p.port}/${p.protocol} ${p.service || ""} — ${p.ip}`;

  return (
    <Panel title={t.compareTitle}>
      <p className="score-change">
        {t.scoreChange}: <strong>{d.score.before}</strong> → <strong>{d.score.after}</strong> ({change})
      </p>

      <ChangeList title={t.fixedProblems} items={d.findings.resolved} render={problem} t={t} />
      <ChangeList title={t.newProblems} items={d.findings.new} render={problem} t={t} />
      <ChangeList title={t.stillOpen} items={d.findings.still_open} render={problem} t={t} />
      {d.findings.unverified.length > 0 && (
        <ChangeList title={t.unverified} items={d.findings.unverified} render={problem} t={t} />
      )}

      <ChangeList title={t.newDevices} items={d.devices.new} render={device} t={t} />
      <ChangeList title={t.removedDevices} items={d.devices.removed} render={device} t={t} />
      {d.devices.moved.length > 0 && (
        <ChangeList
          title={t.movedDevices}
          items={d.devices.moved}
          render={(m) => `${m.ip_before} → ${m.ip_after}`}
          t={t}
        />
      )}

      <ChangeList title={t.openedPorts} items={d.ports.opened} render={port} t={t} />
      <ChangeList title={t.closedPorts} items={d.ports.closed} render={port} t={t} />
    </Panel>
  );
}

function ChangeList({ title, items, render, t }) {
  return (
    <>
      <h3 className="small-heading">
        {title} ({items.length})
      </h3>
      {items.length === 0 ? (
        <p>{t.none}</p>
      ) : (
        <ul>
          {items.map((item, i) => (
            <li key={i}>{render(item)}</li>
          ))}
        </ul>
      )}
    </>
  );
}
