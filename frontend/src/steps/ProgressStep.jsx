// Step 4: proof (FR-10). Every check is saved on this computer; this step shows the score
// over time, what changed since the previous check of the same network, and lets you
// compare any two checks: new / removed devices, opened / closed ports, fixed problems.
import { useEffect, useMemo, useState } from "react";
import { useElementWidth } from "../hooks.js";
import {
  ArrowRight, ArrowRightLeft, BellRing, Circle, CircleCheck, CircleDashed, CircleHelp, CircleMinus, CircleX, Clock,
  DoorClosed, DoorOpen, Download, GitCompareArrows, Radar, Siren, TrendingDown, TrendingUp,
} from "lucide-react";
import { compareScans, reportUrl } from "../api.js";
import { useApp } from "../context.js";
import { PROBLEM_TITLES } from "../text.js";
import { findingKey, formatDateTime, formatShortDate, networkLabel, scanCount } from "../format.js";
import { ViewingBar } from "../components/Shell.jsx";
import { Callout, Disclosure, SectionTitle, SeverityMark, Spinner } from "../ui.jsx";

export default function ProgressStep() {
  const { t, scan, history, historyError, goStep } = useApp();

  // Which network's history: the one of the scan on screen, else the most recent one.
  const defaultNetwork = useMemo(() => {
    if (!history || history.scans.length === 0) {
      return "";
    }
    const mine = scan && history.scans.find((s) => s.scan_id === scan.scan_id);
    if (mine) {
      return mine.network;
    }
    return [...history.scans].sort((a, b) => a.imported_at.localeCompare(b.imported_at)).pop().network;
  }, [history, scan]);

  const [network, setNetwork] = useState(defaultNetwork);
  useEffect(() => setNetwork(defaultNetwork), [defaultNetwork]);

  return (
    <>
      <ViewingBar />
      <h1 className="text-center text-3xl font-bold md:text-5xl">{t.progressTitle}</h1>
      <p className="mx-auto mt-3 max-w-2xl text-pretty text-center text-xl">{t.progressIntro}</p>

      {historyError && (
        <Callout tone="error" icon={CircleX} className="mx-auto mt-6 max-w-2xl" role="alert">
          <p>{t.serverError}</p>
        </Callout>
      )}
      {!history && !historyError && (
        <p className="mt-6 flex items-center justify-center gap-2">
          <Spinner /> {t.loading}
        </p>
      )}
      {history && history.scans.length === 0 && (
        <section className="card mx-auto mt-8 max-w-2xl p-6 text-center">
          <p className="font-semibold">{t.historyEmpty}</p>
          <button type="button" className="btn btn-primary mt-4" onClick={() => goStep("check")}>
            {t.goToCheck}
            <ArrowRight className="h-5 w-5" aria-hidden="true" />
          </button>
        </section>
      )}
      {history && history.scans.length > 0 && network && (
        <NetworkHistory key={network} network={network} setNetwork={setNetwork} />
      )}
    </>
  );
}

function NetworkHistory({ network, setNetwork }) {
  const { t, lang, scan, history, plannedScore, ordered, progress, openFix, openScan, goStep } = useApp();
  const [diff, setDiff] = useState(null);
  const [diffError, setDiffError] = useState(false);

  const scans = useMemo(
    () => history.scans.filter((s) => s.network === network).sort((a, b) => a.scanned_at.localeCompare(b.scanned_at)),
    [history, network]
  );
  // "This check" is the scan on screen when it belongs to this network, else the newest one.
  const onScreen = scan ? scans.findIndex((s) => s.scan_id === scan.scan_id) : -1;
  const currentIndex = onScreen >= 0 ? onScreen : scans.length - 1;
  const current = scans[currentIndex];
  const previous = currentIndex > 0 ? scans[currentIndex - 1] : null;
  const isScanOnScreen = Boolean(scan && current && scan.scan_id === current.scan_id);
  const hasList = isScanOnScreen && ordered.length > 0;
  const doneCount = isScanOnScreen ? ordered.filter((f) => progress.status[findingKey(f)] === "done").length : 0;

  useEffect(() => {
    if (!previous || !current) {
      return;
    }
    compareScans(previous.scan_id, current.scan_id)
      .then(setDiff)
      .catch(() => setDiffError(true));
  }, [previous, current]);

  if (!current) {
    return null;
  }

  return (
    <>
      {history.networks.length > 1 && (
        <div className="mx-auto mt-6 max-w-2xl text-center">
          <label htmlFor="network-choice" className="block font-bold">
            {t.historyOf}
          </label>
          <select
            id="network-choice"
            className="field mt-1 font-semibold"
            value={network}
            aria-describedby="network-help"
            onChange={(e) => setNetwork(e.target.value)}
          >
            {history.networks.map((n) => (
              <option key={n.network} value={n.network}>
                {networkLabel(n.network, t)} ({scanCount(n.scans, t)})
              </option>
            ))}
          </select>
          <p id="network-help" className="mt-1 text-base">
            {t.historyGroupsHelp}
          </p>
        </div>
      )}

      {/* Last check -> this check -> after a new check */}
      <div className="mt-8 flex flex-wrap items-center justify-center gap-3 sm:gap-4">
        {previous && (
          <>
            <ScoreBox label={t.lastTime} score={previous.score} sub={formatShortDate(previous.scanned_at, lang)} />
            <ArrowRight className="h-8 w-8" aria-hidden="true" />
          </>
        )}
        <ScoreBox label={t.thisCheck} score={current.score} sub={formatShortDate(current.scanned_at, lang)} highlight />
        {isScanOnScreen && doneCount > 0 && plannedScore !== null && (
          <>
            <ArrowRight className="h-8 w-8" aria-hidden="true" />
            <ScoreBox label={t.afterRecheck} score={plannedScore} sub={t.afterRecheckHint} planned />
          </>
        )}
      </div>

      <section className="card mt-6 p-4 md:p-5" aria-labelledby="chart-title">
        <h2 id="chart-title" className="text-center font-bold">
          {t.chartLabel} · <span className="font-normal">{networkLabel(network, t)}</span>
        </h2>
        <ScoreChart scans={scans} currentId={current.scan_id} />
      </section>

      <div className={`mt-8 grid items-start gap-8 ${hasList ? "lg:grid-cols-[1.2fr,1fr]" : ""}`}>
        {hasList && (
          <div>
            <section aria-labelledby="list-title">
              <SectionTitle note={t.fixedCount(doneCount, ordered.length)}>
                <span id="list-title">{t.thisChecksList}</span>
              </SectionTitle>
              <ul className="mt-3 overflow-hidden rounded-2xl border-[3px] border-black">
                {ordered.map((f, i) => {
                  const status = progress.status[findingKey(f)];
                  const StatusIcon = status === "done" ? CircleCheck : status === "skipped" ? CircleDashed : Circle;
                  return (
                    <li
                      key={findingKey(f)}
                      className={`flex items-center gap-3 p-3 ${i > 0 ? "border-t-2 border-black" : ""} ${
                        status === "done" ? "bg-mint-soft" : "bg-white"
                      }`}
                    >
                      <StatusIcon className="h-6 w-6 shrink-0" aria-hidden="true" />
                      <SeverityMark severity={f.severity} t={t} />
                      <span className="min-w-0 flex-1 text-base">
                        <span className="block font-semibold leading-snug">{PROBLEM_TITLES[lang][f.code] || f.code}</span>
                        <span className="block">
                          {status === "done" ? t.statusDone : status === "skipped" ? t.statusSkipped : t.statusTodo}
                        </span>
                      </span>
                      {status !== "done" && (
                        <button type="button" className="btn btn-secondary btn-sm shrink-0" onClick={() => openFix(findingKey(f))}>
                          {t.fixThis}
                        </button>
                      )}
                    </li>
                  );
                })}
              </ul>
            </section>
          </div>
        )}
        <div className={`text-center ${hasList ? "lg:pt-10" : "mx-auto max-w-2xl"}`}>
          <p className="text-pretty text-base">{t.proofNote}</p>
          <div className="mt-5 flex flex-wrap justify-center gap-3">
            <button type="button" className="btn btn-primary" onClick={openScan}>
              <Radar className="h-5 w-5" aria-hidden="true" />
              {t.checkAgain}
            </button>
            <a className="btn btn-secondary" href={reportUrl(current.scan_id, lang)} download>
              <Download className="h-5 w-5" aria-hidden="true" />
              {t.downloadReport}
            </a>
          </div>
          <p className="mt-3 text-base">
            {t.newFileHint}{" "}
            <button type="button" className="link" onClick={() => goStep("check")}>
              {t.goToCheck}
            </button>
          </p>
        </div>
      </div>

      <section className="mt-12" aria-labelledby="changed-title">
        <SectionTitle className="text-center text-2xl">
          <span id="changed-title">{t.whatChanged}</span>
        </SectionTitle>
        {!previous && (
          <Callout tone="muted" icon={Clock} className="mx-auto mt-3 max-w-3xl">
            <p>{t.onlyOneScan}</p>
          </Callout>
        )}
        {previous && diffError && (
          <p className="mt-3 text-center font-semibold" role="alert">
            {t.serverError}
          </p>
        )}
        {previous && !diff && !diffError && (
          <p className="mt-3 flex items-center justify-center gap-2">
            <Spinner /> {t.loading}
          </p>
        )}
        {previous && diff && <Diff d={diff} />}
      </section>

      {scans.length >= 2 && <CompareAny scans={scans} />}
    </>
  );
}

function ScoreBox({ label, score, sub, highlight, planned }) {
  return (
    <div
      className={`min-w-32 rounded-2xl border-[3px] border-black p-4 text-center ${
        planned ? "border-dashed bg-mint-soft" : highlight ? "bg-sun shadow-hard" : "bg-white"
      }`}
    >
      <p className="text-base font-bold">{label}</p>
      <p className="font-bold">
        <span className="text-5xl tabular-nums">{score}</span>
        <span className="text-xl">/100</span>
      </p>
      {sub && <p className="text-base">{sub}</p>}
    </div>
  );
}

// ---------- score over time (one network) ----------
function ScoreChart({ scans, currentId }) {
  const { t, lang } = useApp();
  const [boxRef, boxWidth] = useElementWidth();
  const shown = scans.slice(-10);
  // 1 unit = 1 pixel, so the labels are real 16px text at any screen width.
  const w = Math.max(280, boxWidth);
  const h = 260;
  const left = 48;
  const right = 28;
  const top = 34;
  const bottom = 40;
  const x = (i) => (shown.length === 1 ? (left + w - right) / 2 : left + (i * (w - left - right)) / (shown.length - 1));
  const y = (s) => top + ((100 - s) / 100) * (h - top - bottom);
  const points = shown.map((s, i) => [x(i), y(s.score)]);
  const maxDates = Math.max(2, Math.floor((w - left - right) / 70));
  const showDate = (i) =>
    shown.length <= maxDates || i === 0 || i === shown.length - 1 || shown[i].scan_id === currentId;

  // Faint traffic-light bands behind the line: at risk / needs attention / safe.
  const bands = [
    [0, 50, "#ff6b6b"],
    [50, 80, "#ffd60a"],
    [80, 100, "#4ade80"],
  ];

  return (
    <div ref={boxRef} className="mt-2 w-full">
    <svg
      viewBox={`0 0 ${w} ${h}`}
      width={w}
      height={h}
      className="block max-w-full"
      role="img"
      aria-label={`${t.chartLabel}: ${shown.map((s) => `${formatShortDate(s.scanned_at, lang)} ${s.score}`).join(", ")}`}
    >
      {bands.map(([from, to, color]) => (
        <rect key={from} x={left} y={y(to)} width={w - left - right} height={y(from) - y(to)} fill={color} opacity="0.18" />
      ))}
      {[0, 50, 80, 100].map((v) => (
        <text key={v} x={left - 8} y={y(v) + 5} textAnchor="end" fontSize="16" fontWeight="600">
          {v}
        </text>
      ))}
      <line x1={left} y1={y(100)} x2={w - right} y2={y(100)} stroke="#000" strokeDasharray="5 5" opacity=".5" />
      <text x={w - right} y={y(100) - 8} textAnchor="end" fontSize="16" fontWeight="700">
        {t.safeLine}
      </text>
      <line x1={left} y1={y(0)} x2={w - right} y2={y(0)} stroke="#000" strokeWidth="2" />
      {points.length > 1 && (
        <polyline
          fill="none"
          stroke="#000"
          strokeWidth="4"
          strokeLinecap="round"
          strokeLinejoin="round"
          points={points.map((p) => p.join(",")).join(" ")}
        />
      )}
      {points.map(([px, py], i) => (
        <g key={shown[i].scan_id}>
          <title>{`${formatDateTime(shown[i].scanned_at, lang)} · ${shown[i].source_file} · ${shown[i].score}/100`}</title>
          <circle cx={px} cy={py} r="9" fill={shown[i].scan_id === currentId ? "#ffd60a" : "#000"} stroke="#000" strokeWidth="3" />
          <text x={px} y={py - 16} textAnchor="middle" fontSize="18" fontWeight="800">
            {shown[i].score}
          </text>
          {showDate(i) && (
            <text x={px} y={h - 12} textAnchor="middle" fontSize="16" fontWeight="600">
              {formatShortDate(shown[i].scanned_at, lang)}
            </text>
          )}
        </g>
      ))}
    </svg>
    </div>
  );
}

// ---------- the difference between two checks (history.diff) ----------
function Diff({ d }) {
  const { t, lang } = useApp();
  const delta = d.score.delta;

  const name = (x) => x.name || x.hostname || x.vendor || t.unknownDevice;
  const problem = (f) => (
    <>
      <b>{PROBLEM_TITLES[lang][f.code] || f.code}</b>
      <span className="block">
        {name(f)} (<span className="font-mono">{f.ip}</span>){f.port === null ? "" : ` · ${t.port} ${f.port}`}
      </span>
    </>
  );
  const device = (x) => (
    <>
      <b>{name(x)}</b> (<span className="font-mono">{x.ip}</span>)
    </>
  );
  const port = (p) => (
    <>
      <b className="font-mono">
        {p.port}/{p.protocol}
      </b>{" "}
      {p.service || ""} · {name(p)} (<span className="font-mono">{p.ip}</span>)
    </>
  );

  const groups = [
    { title: t.fixedProblems, items: d.findings.resolved, render: problem, Icon: CircleCheck, bg: "bg-mint-soft" },
    { title: t.newProblems, items: d.findings.new, render: problem, Icon: Siren, bg: "bg-[#ffe1e1]" },
    { title: t.stillOpen, items: d.findings.still_open, render: problem, Icon: Clock, bg: "bg-lemon" },
    ...(d.findings.unverified.length
      ? [{ title: t.unverified, items: d.findings.unverified, render: problem, Icon: CircleHelp, bg: "bg-zinc-100" }]
      : []),
    { title: t.newDevices, items: d.devices.new, render: device, Icon: BellRing, bg: "bg-sky" },
    { title: t.removedDevices, items: d.devices.removed, render: device, Icon: CircleMinus, bg: "bg-zinc-100" },
    ...(d.devices.moved.length
      ? [
          {
            title: t.movedDevices,
            items: d.devices.moved,
            render: (m) => (
              <span className="font-mono">
                {m.ip_before} → {m.ip_after}
              </span>
            ),
            Icon: ArrowRightLeft,
            bg: "bg-sky",
          },
        ]
      : []),
    { title: t.openedPorts, items: d.ports.opened, render: port, Icon: DoorOpen, bg: "bg-[#ffe1e1]" },
    { title: t.closedPorts, items: d.ports.closed, render: port, Icon: DoorClosed, bg: "bg-mint-soft" },
  ];

  return (
    <div className="mt-4">
      <p className="flex flex-wrap items-center justify-center gap-3 text-xl">
        {t.scoreChange}: <b className="text-3xl">{d.score.before}</b>
        <ArrowRight className="h-6 w-6" aria-hidden="true" />
        <b className="text-3xl">{d.score.after}</b>
        <span
          className={`chip ${delta > 0 ? "bg-mint-soft" : delta < 0 ? "bg-[#ffe1e1]" : "bg-zinc-100"}`}
        >
          {delta > 0 ? <TrendingUp className="h-5 w-5" aria-hidden="true" /> : delta < 0 ? <TrendingDown className="h-5 w-5" aria-hidden="true" /> : null}
          {delta > 0 ? `+${delta}` : delta}
        </span>
        <span className="text-base">
          (<span className="font-mono">{d.before.source_file}</span> → <span className="font-mono">{d.after.source_file}</span>)
        </span>
      </p>

      <ul className="mt-4 grid gap-3 md:grid-cols-2">
        {groups
          .filter((g) => g.items.length > 0)
          .map((g) => (
            <li key={g.title} className={`card p-4 ${g.bg}`}>
              <h3 className="flex items-center gap-2 font-bold">
                <g.Icon className="h-6 w-6 shrink-0" aria-hidden="true" />
                {g.title} ({g.items.length})
              </h3>
              <ul className="mt-2 space-y-2 text-base">
                {g.items.map((item, i) => (
                  <li key={i} className="border-l-[3px] border-black pl-3">
                    {g.render(item)}
                  </li>
                ))}
              </ul>
            </li>
          ))}
      </ul>

      {/* The lists with nothing in them, in one quiet row: still shown, so "0" is an answer too. */}
      {groups.some((g) => g.items.length === 0) && (
        <ul className="mt-3 flex flex-wrap justify-center gap-2 text-base">
          {groups
            .filter((g) => g.items.length === 0)
            .map((g) => (
              <li key={g.title} className="flex items-center gap-1.5 rounded-xl border-2 border-black bg-white px-3 py-1.5">
                <g.Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                {g.title}: <b>{t.none.toLowerCase()}</b>
              </li>
            ))}
        </ul>
      )}
    </div>
  );
}

// ---------- compare any two checks of this network ----------
function CompareAny({ scans }) {
  const { t, lang } = useApp();
  const [beforeId, setBeforeId] = useState(scans[scans.length - 2].scan_id);
  const [afterId, setAfterId] = useState(scans[scans.length - 1].scan_id);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(false);

  async function compare() {
    setError(false);
    try {
      setResult(await compareScans(beforeId, afterId));
    } catch {
      setError(true);
    }
  }

  return (
    <section className="mt-12">
      <Disclosure
        summary={
          <span className="flex items-center gap-2">
            <GitCompareArrows className="h-6 w-6" aria-hidden="true" />
            {t.compareOther}
          </span>
        }
        summaryClassName="justify-center text-xl"
      >
        <p className="mt-3 text-center text-base">{t.pickTwo}</p>
        <div className="card mt-3 overflow-x-auto">
          <table className="w-full min-w-[560px] text-left text-base">
            <thead className="border-b-[3px] border-black bg-zinc-100">
              <tr>
                <th scope="col" className="p-3">{t.date}</th>
                <th scope="col" className="p-3">{t.file}</th>
                <th scope="col" className="p-3">{t.score}</th>
                <th scope="col" className="p-3">{t.problems}</th>
                <th scope="col" className="p-3 text-center">{t.before}</th>
                <th scope="col" className="p-3 text-center">{t.after}</th>
              </tr>
            </thead>
            <tbody className="divide-y-2 divide-black">
              {scans.map((s) => (
                <tr key={s.scan_id}>
                  <td className="p-3">{formatDateTime(s.scanned_at, lang)}</td>
                  <td className="p-3 font-mono">{s.source_file}</td>
                  <td className="p-3">
                    <span className="flex items-center gap-2">
                      <b className="w-8 tabular-nums">{s.score}</b>
                      <span className="h-3 w-20 overflow-hidden rounded-full border-2 border-black" aria-hidden="true">
                        <span className="block h-full bg-black" style={{ width: `${s.score}%` }} />
                      </span>
                    </span>
                  </td>
                  <td className="p-3">{s.findings}</td>
                  <td className="p-3 text-center">
                    <input
                      type="radio"
                      name="before"
                      className="h-5 w-5"
                      aria-label={`${t.before}: ${s.source_file}`}
                      checked={beforeId === s.scan_id}
                      onChange={() => setBeforeId(s.scan_id)}
                    />
                  </td>
                  <td className="p-3 text-center">
                    <input
                      type="radio"
                      name="after"
                      className="h-5 w-5"
                      aria-label={`${t.after}: ${s.source_file}`}
                      checked={afterId === s.scan_id}
                      onChange={() => setAfterId(s.scan_id)}
                    />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="mt-4 flex justify-center">
          <button type="button" className="btn btn-primary" disabled={beforeId === afterId} onClick={compare}>
            <GitCompareArrows className="h-5 w-5" aria-hidden="true" />
            {t.compareButton}
          </button>
        </div>
        {error && (
          <p className="mt-3 text-center font-semibold" role="alert">
            {t.serverError}
          </p>
        )}
        {result && (
          <div className="mt-6">
            <h3 className="text-center text-xl font-bold">{t.compareTitle}</h3>
            <Diff d={result} />
          </div>
        )}
      </Disclosure>
    </section>
  );
}
