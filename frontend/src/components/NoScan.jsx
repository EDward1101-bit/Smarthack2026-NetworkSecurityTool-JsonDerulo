import Panel from "./Panel.jsx";

// Shown on Status, Devices and Problems until a scan file has been opened.
export default function NoScan({ t, goTo }) {
  return (
    <Panel title={t.noScanTitle}>
      <p>{t.noScanText}</p>
      <button type="button" className="button primary" onClick={() => goTo("analyse")}>
        {t.goToAnalyse}
      </button>
    </Panel>
  );
}
