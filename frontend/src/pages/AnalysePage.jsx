import { useEffect, useState } from "react";
import Panel from "../components/Panel.jsx";
import { analyseExample, analyseFiles, getExamples } from "../api.js";

// Upload nmap XML files (or open an example) and see the result of each file.
export default function AnalysePage({ t, results, addResults, showFile }) {
  const [chosenFiles, setChosenFiles] = useState([]);
  const [examples, setExamples] = useState([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    getExamples().then(setExamples).catch(() => setExamples([]));
  }, []);

  async function checkChosenFiles(event) {
    event.preventDefault();
    if (chosenFiles.length === 0) {
      return;
    }
    setBusy(true);
    setError("");
    try {
      addResults(await analyseFiles(chosenFiles));
    } catch {
      setError(t.serverError);
    }
    setBusy(false);
  }

  async function openExample(name) {
    setBusy(true);
    setError("");
    try {
      const result = await analyseExample(name);
      addResults([result]);
      if (result.ok) {
        showFile(result.file);
      }
    } catch {
      setError(t.serverError);
    }
    setBusy(false);
  }

  const sortedResults = [...results].sort((a, b) => a.file.localeCompare(b.file));
  const hasErrors = results.some((r) => !r.ok);

  return (
    <>
      <h1 className="page-title">{t.analyseTitle}</h1>

      <Panel title={t.chooseFiles}>
        <p>{t.analyseIntro}</p>
        <form onSubmit={checkChosenFiles} className="upload-form">
          <label htmlFor="scan-files" className="field-label">
            {t.chooseFiles}
          </label>
          <input
            id="scan-files"
            type="file"
            accept=".xml"
            multiple
            onChange={(e) => setChosenFiles(Array.from(e.target.files))}
          />
          <button type="submit" className="button primary" disabled={busy || chosenFiles.length === 0}>
            {busy ? t.checking : t.analyseButton}
          </button>
        </form>
        {error && (
          <p className="message message-error" role="alert">
            {error}
          </p>
        )}
      </Panel>

      {results.length > 0 && (
        <Panel title={t.resultsTitle}>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">{t.file}</th>
                  <th scope="col">{t.score}</th>
                  <th scope="col">{t.problems}</th>
                  <th scope="col">{t.result}</th>
                  <th scope="col">
                    <span className="visually-hidden">{t.viewResults}</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {sortedResults.map((r) => (
                  <tr key={r.file} className={r.ok ? "" : "row-error"}>
                    <td>{r.file}</td>
                    <td>{r.ok ? r.score : "ERROR"}</td>
                    <td>{r.ok ? r.findings.length : "-"}</td>
                    <td>
                      {r.ok ? t.fileOk : <strong>{r.reason === "too_big" ? t.fileTooBig : t.fileError}</strong>}
                    </td>
                    <td>
                      {r.ok && (
                        <button type="button" className="button" onClick={() => showFile(r.file)}>
                          {t.viewResults}
                          <span className="visually-hidden"> {r.file}</span>
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {hasErrors && <p className="message message-error">{t.fileErrorHelp}</p>}

          <details className="all-rows">
            <summary>{t.showRows}</summary>
            <div className="table-wrap">
              <table className="data-table compact">
                <thead>
                  <tr>
                    <th scope="col">file</th>
                    <th scope="col">ip</th>
                    <th scope="col">port</th>
                    <th scope="col">finding_code</th>
                    <th scope="col">severity</th>
                  </tr>
                </thead>
                <tbody>
                  {sortedResults
                    .filter((r) => r.ok)
                    .flatMap((r) => r.findings)
                    .map((f) => (
                      <tr key={`${f.file}-${f.ip}-${f.port}-${f.code}`}>
                        <td>{f.file}</td>
                        <td>{f.ip}</td>
                        <td>{f.port === null ? "" : f.port}</td>
                        <td>{f.code}</td>
                        <td>{f.severity}</td>
                      </tr>
                    ))}
                </tbody>
              </table>
            </div>
          </details>
        </Panel>
      )}

      {examples.length > 0 && (
        <Panel title={t.examplesTitle}>
          <p>{t.examplesIntro}</p>
          {["validation", "lab"].map((group) => (
            <div key={group}>
              <h3 className="small-heading">{t.exampleGroups[group]}</h3>
              <ul className="example-list">
                {examples
                  .filter((e) => e.group === group)
                  .map((e) => (
                    <li key={e.name}>
                      <span>{e.name}</span>
                      <button type="button" className="button" disabled={busy} onClick={() => openExample(e.name)}>
                        {t.open}
                        <span className="visually-hidden"> {e.name}</span>
                      </button>
                    </li>
                  ))}
              </ul>
            </div>
          ))}
        </Panel>
      )}
    </>
  );
}
