// The frame around every step: yellow top bar, step tabs, "showing results for" bar, footer.
import { ALargeSmall, EyeOff, FileText, HardDrive, Lock, MessageCircle, Radar, ShieldCheck } from "lucide-react";
import { useApp } from "../context.js";
import { Spinner } from "../ui.jsx";

const STEP_KEYS = ["check", "results", "fix", "progress"];
const NEEDS_SCAN = ["results", "fix"];

export function Header({ lang, setLang, bigText, setBigText }) {
  const { t, openAsk, openScan, scanJob } = useApp();
  const percent = scanJob.job && scanJob.running ? scanJob.job.percent : 0;

  const langButton = (code, label) => (
    <button
      type="button"
      onClick={() => setLang(code)}
      aria-pressed={lang === code}
      lang={code}
      className={`rounded-lg px-2.5 py-1 text-base font-bold ${lang === code ? "bg-black text-white" : "hover:bg-lemon"}`}
    >
      {label}
      <span className="sr-only">{code === "en" ? " English" : " Română"}</span>
    </button>
  );

  return (
    <header className="border-b-[3px] border-black bg-sun">
      <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-x-3 gap-y-2 px-4 py-3 md:px-10">
        <p className="flex items-center gap-2 font-bold">
          <ShieldCheck className="h-7 w-7 shrink-0" aria-hidden="true" />
          <span className="text-xl">{t.appName}</span>
          <span className="hidden text-base font-semibold xl:inline">· {t.appTagline}</span>
        </p>

        <div className="flex items-center gap-1.5 sm:gap-2">
          <div className="flex items-center gap-0.5 rounded-xl border-[3px] border-black bg-white p-0.5" role="group" aria-label={t.language}>
            {langButton("en", "EN")}
            {langButton("ro", "RO")}
          </div>

          <button
            type="button"
            onClick={openAsk}
            className="flex items-center gap-1.5 rounded-xl border-[3px] border-black bg-white px-2.5 py-1.5 text-base font-bold hover:bg-lemon"
            title={t.askButton}
          >
            <MessageCircle className="h-5 w-5" aria-hidden="true" />
            <span className="hidden lg:inline">{t.askButton}</span>
            <span className="sr-only lg:hidden">{t.askButton}</span>
          </button>

          <button
            type="button"
            onClick={() => setBigText(!bigText)}
            aria-pressed={bigText}
            className="flex items-center gap-1 rounded-xl border-[3px] border-black bg-white px-2.5 py-1.5 text-base font-bold hover:bg-lemon"
            title={bigText ? t.textSmaller : t.textBigger}
          >
            <ALargeSmall className="h-5 w-5" aria-hidden="true" />
            <span aria-hidden="true">{bigText ? "A−" : "A+"}</span>
            <span className="sr-only">{t.textSize}</span>
          </button>

          <button
            type="button"
            onClick={openScan}
            className="flex items-center gap-2 rounded-xl border-[3px] border-black bg-black px-3 py-1.5 text-base font-bold text-sun hover:bg-zinc-800"
            title={t.scanNow}
          >
            {scanJob.running ? <Spinner className="h-5 w-5" /> : <Radar className="h-5 w-5" aria-hidden="true" />}
            <span className="hidden sm:inline">{scanJob.running ? t.scanning(percent) : t.scanNow}</span>
            <span className="sr-only sm:hidden">{scanJob.running ? t.scanning(percent) : t.scanNow}</span>
          </button>
        </div>
      </div>
    </header>
  );
}

export function StepNav() {
  const { t, step, goStep, scan } = useApp();
  const current = STEP_KEYS.indexOf(step);

  return (
    <nav aria-label={t.stepsLabel} className="sticky top-0 z-30 border-b-[3px] border-black bg-white md:static">
      <ol className="mx-auto grid max-w-6xl grid-cols-4 md:border-x-[3px] md:border-black">
        {STEP_KEYS.map((key, i) => {
          const locked = NEEDS_SCAN.includes(key) && !scan;
          const active = key === step;
          return (
            <li key={key} className={i < 3 ? "border-r-[3px] border-black" : ""}>
              <button
                type="button"
                onClick={() => goStep(key)}
                disabled={locked}
                title={locked ? t.stepLocked : undefined}
                aria-current={active ? "step" : undefined}
                className={`flex h-full w-full items-center justify-center gap-2 px-1 py-3 text-base font-bold transition-colors disabled:cursor-not-allowed disabled:opacity-40 ${
                  active ? "bg-black text-white" : i < current ? "bg-zinc-100 hover:bg-lemon" : "bg-white hover:bg-lemon"
                }`}
              >
                <span
                  className={`hidden h-7 w-7 shrink-0 place-items-center rounded-full border-2 sm:grid ${
                    active ? "border-sun bg-sun text-black" : "border-black"
                  }`}
                  aria-hidden="true"
                >
                  {i + 1}
                </span>
                {t.steps[key]}
              </button>
            </li>
          );
        })}
      </ol>
    </nav>
  );
}

// "Showing results for: V2_smart_home.xml", with a menu when more than one file was checked.
export function ViewingBar() {
  const { t, scan, results, showFile, step, goStep } = useApp();
  if (!scan) {
    return null;
  }
  const good = results.filter((r) => r.ok);

  return (
    <div className="mb-6 flex flex-wrap items-center gap-x-3 gap-y-2 text-base">
      <FileText className="hidden h-5 w-5 sm:block" aria-hidden="true" />
      {good.length > 1 ? (
        <label className="flex flex-wrap items-center gap-2">
          <span>{t.viewing}:</span>
          <select
            className="max-w-full rounded-xl border-[3px] border-black bg-white px-2 py-1 font-mono font-bold"
            value={scan.file}
            onChange={(e) => showFile(e.target.value, step)}
            aria-label={t.chooseScan}
          >
            {good.map((r) => (
              <option key={r.file} value={r.file}>
                {r.file} · {r.score}/100
              </option>
            ))}
          </select>
        </label>
      ) : (
        <span>
          {t.viewing}: <b className="font-mono">{scan.file}</b>
        </span>
      )}
      <button type="button" className="link text-base" onClick={() => goStep("check")}>
        {t.changeFile}
      </button>
    </div>
  );
}

export function Footer() {
  const { t, network, openPrivacy } = useApp();
  const subnet = network && !network.error ? network.subnet : t.footerYourNetwork;

  return (
    <footer className="border-t-[3px] border-black bg-white">
      <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-x-6 gap-y-2 px-5 py-4 text-base md:px-10">
        <span className="flex items-center gap-1.5">
          <Lock className="h-4 w-4 shrink-0" aria-hidden="true" />
          {t.footerOnlyChecks} <span className="font-mono font-semibold">{subnet}</span>
        </span>
        <span className="flex items-center gap-1.5">
          <EyeOff className="h-4 w-4 shrink-0" aria-hidden="true" />
          {t.footerMacHidden}
        </span>
        <span className="flex items-center gap-1.5">
          <HardDrive className="h-4 w-4 shrink-0" aria-hidden="true" />
          {t.footerLocal}
        </span>
        <button type="button" className="link ml-auto" onClick={openPrivacy}>
          {t.privacyButton}
        </button>
      </div>
    </footer>
  );
}
