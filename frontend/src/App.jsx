import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { askAboutScan, getAssistantInfo, getExplanations, getHistory, getNetwork } from "./api.js";
import { TEXT } from "./text.js";
import { findingKey, orderFindings } from "./format.js";
import { loadJson, loadStored, saveStored, useScanJob } from "./hooks.js";
import { AppContext } from "./context.js";
import { Footer, Header, StepNav } from "./components/Shell.jsx";
import AskDrawer from "./components/AskDrawer.jsx";
import PrivacyDialog from "./components/PrivacyDialog.jsx";
import ScanPanel from "./components/ScanPanel.jsx";
import { Dialog } from "./ui.jsx";
import CheckStep from "./steps/CheckStep.jsx";
import ResultsStep from "./steps/ResultsStep.jsx";
import FixStep from "./steps/FixStep.jsx";
import ProgressStep from "./steps/ProgressStep.jsx";
import { Radar, X } from "lucide-react";

// The four steps of a check, like the template: Check -> Results -> Fix -> Progress.
// Results and Fix need a scan on screen; Progress (the history) is always there.
export const STEPS = ["check", "results", "fix", "progress"];
const NEEDS_SCAN = ["results", "fix"];

export default function App() {
  const [lang, setLang] = useState(() => (loadStored("language", "en") === "ro" ? "ro" : "en"));
  const [step, setStep] = useState("check");
  const [results, setResults] = useState([]); // every file checked so far (uploads, examples, live scans)
  const [currentFile, setCurrentFile] = useState(null); // the one shown on Results / Fix / Progress
  const [explanations, setExplanations] = useState({});
  const [network, setNetwork] = useState(null); // /api/network (FR-01)
  const [history, setHistory] = useState(null); // /api/history: { networks, scans }
  const [historyError, setHistoryError] = useState(false);
  const [fixIndex, setFixIndex] = useState(0);
  const [fixProgress, setFixProgress] = useState(() => loadJson("fixProgress", {})); // { file: { status, ticks } }
  const [openDevice, setOpenDevice] = useState(null);
  const [askOpen, setAskOpen] = useState(false);
  const [scanOpen, setScanOpen] = useState(false);
  const [privacyOpen, setPrivacyOpen] = useState(false);
  const [assistantInfo, setAssistantInfo] = useState(null); // { ai_available, presets }
  const [conversation, setConversation] = useState([]);
  const [asking, setAsking] = useState(false);
  const [fixFirstShown] = useState(() => new Set()); // scans whose "Fix this first" already popped up
  const scanJob = useScanJob();

  const t = TEXT[lang];
  const scan = results.find((r) => r.file === currentFile && r.ok) || null;
  const ordered = useMemo(() => (scan ? orderFindings(scan) : []), [scan]);
  const localIp = network && !network.error ? network.ip : null;

  // ---------- loading ----------
  const refreshHistory = useCallback(() => {
    return getHistory()
      .then((data) => {
        setHistory(data);
        setHistoryError(false);
      })
      .catch(() => setHistoryError(true));
  }, []);

  useEffect(() => {
    getExplanations().then(setExplanations).catch(() => setExplanations({}));
    getNetwork().then(setNetwork).catch(() => setNetwork({ error: "unreachable" }));
    getAssistantInfo()
      .then(setAssistantInfo)
      .catch(() => setAssistantInfo({ ai_available: false, presets: [] }));
    refreshHistory();
  }, [refreshHistory]);

  // ---------- settings the viewer chose ----------
  useEffect(() => {
    document.documentElement.lang = lang;
    saveStored("language", lang);
  }, [lang]);

  useEffect(() => {
    saveStored("fixProgress", JSON.stringify(fixProgress));
  }, [fixProgress]);

  // Another scan on screen: start its own conversation and its own Fix list.
  useEffect(() => {
    setConversation([]);
    setFixIndex(0);
    setOpenDevice(null);
  }, [currentFile]);

  // After changing step, move keyboard focus to the content so screen readers read it.
  const firstRender = useRef(true);
  useEffect(() => {
    if (firstRender.current) {
      firstRender.current = false;
      return;
    }
    document.getElementById("main").focus({ preventScroll: true });
    window.scrollTo({ top: 0 });
  }, [step]);

  // A finished live scan joins the checked files, like an uploaded file (and is in the history).
  // On the Check step (or with nothing on screen yet) it becomes the scan shown, so the
  // speedometer moves to the new score. Elsewhere it does not pull the page away from you.
  const stepRef = useRef(step);
  stepRef.current = step;
  const finishedFile = scanJob.job && scanJob.job.state === "done" && scanJob.job.result ? scanJob.job.result.file : null;
  useEffect(() => {
    if (finishedFile) {
      const result = scanJob.job.result;
      setResults((old) => [...old.filter((r) => r.file !== result.file), result]);
      setCurrentFile((shown) => (stepRef.current === "check" || !shown ? result.file : shown));
      refreshHistory();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [finishedFile]);

  // ---------- actions ----------
  const goStep = useCallback(
    (next) => {
      if (NEEDS_SCAN.includes(next) && !scan) {
        return;
      }
      setStep(next);
    },
    [scan]
  );

  // Called with new results from uploads or practice files. A file checked again replaces the old result.
  function addResults(newResults, { show = false } = {}) {
    setResults((old) => {
      const names = newResults.map((r) => r.file);
      return [...old.filter((r) => !names.includes(r.file)), ...newResults];
    });
    const firstGood = newResults.find((r) => r.ok);
    if (firstGood) {
      setCurrentFile(firstGood.file);
      if (show) {
        setStep("results");
      }
    }
    refreshHistory();
  }

  // "Delete my history" (NFR-02): forget every check on screen too, not only the saved ones,
  // so the speedometer, the checked files list and the fix ticks start from zero.
  function forgetChecks() {
    setResults([]);
    setCurrentFile(null);
    setFixProgress({});
    setConversation([]);
    fixFirstShown.clear();
    setStep((now) => (NEEDS_SCAN.includes(now) ? "check" : now));
    refreshHistory();
    scanJob.refresh();
  }

  function showFile(fileName, toStep = "results") {
    setCurrentFile(fileName);
    setStep(toStep);
  }

  function openFix(key) {
    const index = ordered.findIndex((f) => findingKey(f) === key);
    setFixIndex(Math.max(0, index));
    setStep("fix");
  }

  function showDevice(ip) {
    setOpenDevice(ip);
    setStep("results");
    // Scroll to the device once the Results step is on screen.
    setTimeout(() => {
      const card = document.getElementById(`device-${ip}`);
      if (card) {
        card.scrollIntoView({ behavior: "smooth", block: "center" });
      }
    }, 80);
  }

  const progress = (scan && fixProgress[scan.file]) || { status: {}, ticks: {} };

  function updateProgress(change) {
    if (!scan) {
      return;
    }
    setFixProgress((old) => {
      const mine = old[scan.file] || { status: {}, ticks: {} };
      return { ...old, [scan.file]: change(mine) };
    });
  }

  function setStatus(key, status) {
    updateProgress((mine) => ({ ...mine, status: { ...mine.status, [key]: status } }));
  }

  function toggleTick(key, index) {
    updateProgress((mine) => {
      const ticks = [...(mine.ticks[key] || [])];
      ticks[index] = !ticks[index];
      return { ...mine, ticks: { ...mine.ticks, [key]: ticks } };
    });
  }

  // FR-12: ask about the scan on screen. Quick questions (preset) use built-in rules;
  // typed questions use the AI when it is on, checked against the scan.
  async function ask({ question = "", preset = "", label }) {
    if (!scan) {
      return null;
    }
    setAsking(true);
    let item;
    try {
      const reply = await askAboutScan(scan, lang, preset ? { preset } : { question });
      item = { question: label, ...reply };
    } catch {
      item = { question: label, failed: true };
    }
    setConversation((old) => [...old, item]);
    setAsking(false);
    return item;
  }

  function openScan() {
    scanJob.refresh();
    setScanOpen(true);
  }

  // The score you should get after the next check if every fix marked "done" worked.
  const plannedScore = scan
    ? Math.min(100, scan.score + ordered.reduce((n, f) => n + (progress.status[findingKey(f)] === "done" ? f.points : 0), 0))
    : null;

  const app = {
    t, lang, scan, ordered, results, explanations, network, localIp, history, historyError, refreshHistory,
    scanJob, step, goStep, addResults, showFile, openFix, fixIndex, setFixIndex, progress, setStatus, toggleTick,
    plannedScore, openDevice, setOpenDevice, showDevice, ask, asking, conversation, assistantInfo, fixFirstShown,
    openAsk: () => setAskOpen(true), openScan, forgetChecks, openPrivacy: () => setPrivacyOpen(true),
  };

  return (
    <AppContext.Provider value={app}>
      <a
        className="sr-only z-50 rounded-xl border-[3px] border-black bg-white px-4 py-2 font-bold focus:not-sr-only focus:fixed focus:left-3 focus:top-3"
        href="#main"
      >
        {t.skipToContent}
      </a>

      <div className="flex min-h-screen flex-col bg-white text-lg">
        {/* Phones: only the step tabs stay on screen. Bigger screens: the top bar stays too. */}
        <div className="contents md:sticky md:top-0 md:z-30 md:block">
          <Header lang={lang} setLang={setLang} />
          <StepNav />
        </div>

        <main id="main" tabIndex={-1} className="mx-auto w-full max-w-6xl flex-1 p-5 outline-none md:p-10">
          <div key={`${step}-${currentFile}`} className="animate-fade-up">
            {step === "check" && <CheckStep />}
            {step === "results" && scan && <ResultsStep />}
            {step === "fix" && scan && <FixStep />}
            {step === "progress" && <ProgressStep />}
          </div>
        </main>

        <Footer />
      </div>

      <AskDrawer open={askOpen} onClose={() => setAskOpen(false)} />

      <Dialog open={scanOpen} onClose={() => setScanOpen(false)} labelledBy="scan-title">
        <div className="p-6">
          <div className="flex items-start justify-between gap-3">
            <span className="icon-tile">
              <Radar className="h-6 w-6" aria-hidden="true" />
            </span>
            <button
              type="button"
              onClick={() => setScanOpen(false)}
              className="rounded-xl border-[3px] border-black bg-white p-1 hover:bg-lemon"
              aria-label={t.close}
            >
              <X className="h-6 w-6" aria-hidden="true" />
            </button>
          </div>
          <h2 id="scan-title" className="mt-4 text-2xl font-bold">
            {t.scanTitle}
          </h2>
          <div className="mt-4 text-lg">
            <ScanPanel
              scanJob={scanJob}
              t={t}
              onClose={() => setScanOpen(false)}
              onShowResults={(file) => {
                setScanOpen(false);
                showFile(file);
              }}
            />
          </div>
        </div>
      </Dialog>

      <PrivacyDialog open={privacyOpen} onClose={() => setPrivacyOpen(false)} />
    </AppContext.Provider>
  );
}
