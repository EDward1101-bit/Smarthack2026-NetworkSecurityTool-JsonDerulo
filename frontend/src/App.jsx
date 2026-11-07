import { useEffect, useRef, useState } from "react";
import { getExplanations, getNetwork } from "./api.js";
import { TEXT } from "./text.js";
import StatusPage from "./pages/StatusPage.jsx";
import DevicesPage from "./pages/DevicesPage.jsx";
import ProblemsPage from "./pages/ProblemsPage.jsx";
import AskPage from "./pages/AskPage.jsx";
import AnalysePage from "./pages/AnalysePage.jsx";
import HistoryPage from "./pages/HistoryPage.jsx";
import SettingsPage from "./pages/SettingsPage.jsx";
import ScanDialog from "./components/ScanDialog.jsx";

// The menu on the left. "key" is used for the page, "label" is a key in TEXT.
const MENU = [
  { key: "status", label: "menuStatus" },
  { key: "devices", label: "menuDevices" },
  { key: "problems", label: "menuProblems" },
  { key: "ask", label: "menuAsk" },
  { key: "analyse", label: "menuAnalyse" },
  { key: "history", label: "menuHistory" },
  { key: "settings", label: "menuSettings" },
];

function loadLanguage() {
  try {
    return localStorage.getItem("language") === "ro" ? "ro" : "en";
  } catch {
    return "en";
  }
}

function saveLanguage(lang) {
  try {
    localStorage.setItem("language", lang);
  } catch {
    // Not important if the browser blocks storage.
  }
}

export default function App() {
  const [lang, setLang] = useState(loadLanguage);
  const [page, setPage] = useState("status");
  const [results, setResults] = useState([]); // every file checked so far
  const [currentFile, setCurrentFile] = useState(null); // the file shown on Status/Devices/Problems
  const [selectedDevice, setSelectedDevice] = useState(null); // IP shown in device details
  const [explanations, setExplanations] = useState({});
  const [network, setNetwork] = useState(null);
  const [scanOpen, setScanOpen] = useState(false); // the "Scan now" window

  const t = TEXT[lang];
  const scan = results.find((r) => r.file === currentFile && r.ok) || null;

  useEffect(() => {
    getExplanations().then(setExplanations).catch(() => setExplanations({}));
    getNetwork().then(setNetwork).catch(() => setNetwork(null));
  }, []);

  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);

  // After changing page, move keyboard focus to the content so screen readers read the new page.
  const firstRender = useRef(true);
  useEffect(() => {
    if (firstRender.current) {
      firstRender.current = false;
      return;
    }
    document.getElementById("main").focus();
  }, [page, selectedDevice]);

  function changeLanguage(newLang) {
    setLang(newLang);
    saveLanguage(newLang);
  }

  function goTo(newPage) {
    setPage(newPage);
    window.scrollTo(0, 0);
  }

  // Called by the Analyse page with new results. A file checked again replaces the old result.
  function addResults(newResults) {
    setResults((old) => {
      const names = newResults.map((r) => r.file);
      return [...old.filter((r) => !names.includes(r.file)), ...newResults];
    });
    const firstGood = newResults.find((r) => r.ok);
    if (firstGood) {
      setCurrentFile(firstGood.file);
      setSelectedDevice(null);
    }
  }

  // A finished live scan joins the checked files without switching what is shown.
  function addScanResult(result) {
    setResults((old) => [...old.filter((r) => r.file !== result.file), result]);
  }

  function showScanResult(fileName) {
    setScanOpen(false);
    showFile(fileName);
  }

  function showFile(fileName) {
    setCurrentFile(fileName);
    setSelectedDevice(null);
    goTo("status");
  }

  function showDevice(ip) {
    setSelectedDevice(ip);
    goTo("devices");
  }

  // Props every page gets.
  // localIp: this computer's address, so a problem card knows if a problem is on this computer.
  const localIp = network && !network.error ? network.ip : null;
  const common = { t, lang, scan, explanations, goTo, localIp };

  return (
    <>
      <a className="skip-link" href="#main">
        {t.skipToContent}
      </a>

      <header className="topbar">
        <div className="topbar-inner">
          <div className="brand">
            <span className="brand-name">{t.appName}</span>
            <span className="brand-tagline">{t.appTagline}</span>
          </div>

          <NetworkInfo t={t} network={network} />

          <button type="button" className="button primary scan-button" onClick={() => setScanOpen(true)}>
            {t.scanNow}
          </button>

          <div className="language" role="group" aria-label={t.language}>
            <button
              type="button"
              className={lang === "en" ? "lang-button active" : "lang-button"}
              aria-pressed={lang === "en"}
              onClick={() => changeLanguage("en")}
            >
              English
            </button>
            <button
              type="button"
              className={lang === "ro" ? "lang-button active" : "lang-button"}
              aria-pressed={lang === "ro"}
              onClick={() => changeLanguage("ro")}
              lang="ro"
            >
              Română
            </button>
          </div>
        </div>
      </header>

      <ScanDialog
        open={scanOpen}
        onClose={() => setScanOpen(false)}
        t={t}
        onResult={addScanResult}
        onShowResult={showScanResult}
      />

      <div className="layout">
        <nav className="sidebar" aria-label="Menu">
          <ul>
            {MENU.map((item) => (
              <li key={item.key}>
                <button
                  type="button"
                  className={page === item.key ? "menu-item active" : "menu-item"}
                  aria-current={page === item.key ? "page" : undefined}
                  onClick={() => goTo(item.key)}
                >
                  {t[item.label]}
                </button>
              </li>
            ))}
          </ul>
        </nav>

        <main id="main" className="content" tabIndex={-1}>
          {scan && ["status", "devices", "problems", "ask"].includes(page) && (
            <p className="viewing">
              {t.viewing}: <strong>{scan.file}</strong>
            </p>
          )}

          {page === "status" && <StatusPage {...common} showDevice={showDevice} />}
          {page === "devices" && (
            <DevicesPage {...common} selectedDevice={selectedDevice} setSelectedDevice={setSelectedDevice} />
          )}
          {page === "problems" && <ProblemsPage {...common} showDevice={showDevice} />}
          {page === "ask" && <AskPage {...common} />}
          {page === "analyse" && (
            <AnalysePage {...common} results={results} addResults={addResults} showFile={showFile} />
          )}
          {page === "history" && <HistoryPage {...common} />}
          {page === "settings" && <SettingsPage {...common} />}
        </main>
      </div>
    </>
  );
}

function NetworkInfo({ t, network }) {
  if (!network) {
    return null;
  }
  if (network.error) {
    return <p className="network-info">{t.notConnected}</p>;
  }
  return (
    <dl className="network-info">
      <div>
        <dt>{t.connectedTo}</dt>
        <dd>{network.interface || network.ip}</dd>
      </div>
      <div>
        <dt>{t.router}</dt>
        <dd>{network.gateway || "-"}</dd>
      </div>
      <div>
        <dt>{t.network}</dt>
        <dd>{network.subnet}</dd>
      </div>
    </dl>
  );
}
