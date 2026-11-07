// Step 3: one problem at a time, most important first. Each one has its plain
// explanation (FR-07), 1-5 steps to tick (FR-08), detailed steps per operating system,
// the one-command fix when the problem is on this computer, and the evidence (FR-06).
import { useEffect, useRef, useState } from "react";
import {
  ArrowLeft, ArrowRight, Backpack, Check, Circle, CircleCheck, CircleDashed, Laptop, MessageCircle, PartyPopper,
  Smile, Terminal, Undo2, UserRoundCog,
} from "lucide-react";
import { useApp } from "../context.js";
import { NEEDS_HELP, PROBLEM_TITLES } from "../text.js";
import { detectSystem, deviceName, deviceTypeKey, findingKey } from "../format.js";
import { ViewingBar } from "../components/Shell.jsx";
import { Callout, CopyBox, Disclosure, SeverityChip, SeverityMark, Spinner } from "../ui.jsx";

const SYSTEMS = ["windows", "macos", "linux"];

export default function FixStep() {
  const { t, ordered, fixIndex, setFixIndex, progress, setStatus, goStep } = useApp();
  const [system, setSystem] = useState(detectSystem);
  const headingRef = useRef(null);
  const firstRender = useRef(true);

  const index = Math.min(fixIndex, Math.max(0, ordered.length - 1));
  const finding = ordered[index];

  // A new problem on screen: back to the top, and screen readers start at its title.
  useEffect(() => {
    if (firstRender.current) {
      firstRender.current = false;
      return;
    }
    window.scrollTo({ top: 0, behavior: "smooth" });
    if (headingRef.current) {
      headingRef.current.focus({ preventScroll: true });
    }
  }, [index]);

  if (!finding) {
    return (
      <>
        <ViewingBar />
        <section className="card max-w-2xl bg-mint-soft p-6 shadow-hard">
          <PartyPopper className="h-10 w-10" aria-hidden="true" />
          <h1 className="mt-3 text-3xl font-bold">{t.noProblemsToFix}</h1>
          <button type="button" className="btn btn-primary mt-5" onClick={() => goStep("progress")}>
            {t.steps.progress}
            <ArrowRight className="h-5 w-5" aria-hidden="true" />
          </button>
        </section>
      </>
    );
  }

  const key = findingKey(finding);

  function next(status) {
    if (status) {
      setStatus(key, status);
    }
    if (index + 1 >= ordered.length) {
      goStep("progress");
    } else {
      setFixIndex(index + 1);
    }
  }

  return (
    <>
      <ViewingBar />
      <div className="grid items-start gap-8 lg:grid-cols-[minmax(0,1fr),320px]">
        <div>
          <ProblemPills index={index} />
          <article key={key} className="animate-fade-up">
            <Problem finding={finding} headingRef={headingRef} system={system} setSystem={setSystem} />
            <div className="mt-8 flex flex-wrap gap-3">
              {index > 0 && (
                <button type="button" className="btn btn-secondary" onClick={() => setFixIndex(index - 1)}>
                  <ArrowLeft className="h-5 w-5" aria-hidden="true" />
                  {t.back}
                </button>
              )}
              <button type="button" className="btn btn-secondary" onClick={() => next("skipped")}>
                {t.skip}
              </button>
              <button type="button" className="btn btn-primary" onClick={() => next("done")}>
                {finding.severity === "info" ? t.gotIt : t.fixedIt}
                <Check className="h-5 w-5" aria-hidden="true" />
              </button>
            </div>
            {progress.status[key] === "done" && (
              <p className="mt-4 flex flex-wrap items-center gap-2 text-base">
                <CircleCheck className="h-5 w-5" aria-hidden="true" />
                {t.statusDone}.
                <button type="button" className="link" onClick={() => setStatus(key, undefined)}>
                  <Undo2 className="mr-1 inline h-4 w-4" aria-hidden="true" />
                  {t.statusTodo}
                </button>
              </p>
            )}
          </article>
        </div>
        <ProblemList index={index} />
      </div>
    </>
  );
}

// ---------- "Problem 2 of 5" and one pill per problem ----------
function ProblemPills({ index }) {
  const { t, ordered, progress, setFixIndex } = useApp();
  return (
    <div className="flex flex-wrap items-center gap-3">
      <span className="font-bold">{t.problemOf(index + 1, ordered.length)}</span>
      <span className="flex flex-wrap gap-1.5">
        {ordered.map((f, i) => {
          const status = progress.status[findingKey(f)];
          const color =
            i === index ? "bg-black" : status === "done" ? "bg-mint" : status === "skipped" ? "bg-zinc-300" : "bg-white";
          return (
            <button
              key={findingKey(f)}
              type="button"
              onClick={() => setFixIndex(i)}
              className={`h-3.5 w-8 rounded-full border-2 border-black transition-colors hover:bg-lemon ${color}`}
              aria-label={`${t.goToProblem(i + 1)}: ${
                status === "done" ? t.statusDone : status === "skipped" ? t.statusSkipped : t.statusTodo
              }`}
              aria-current={i === index ? "true" : undefined}
            />
          );
        })}
      </span>
    </div>
  );
}

// ---------- one problem ----------
function Problem({ finding, headingRef, system, setSystem }) {
  const { t, lang, scan, explanations, localIp, progress, toggleTick, showDevice } = useApp();
  const key = findingKey(finding);
  const text = explanations[finding.code];
  const device = scan.devices.find((d) => d.ip === finding.ip);
  const ticks = progress.ticks[key] || [];
  const steps = text ? text.fixes[lang] : [];
  const allTicked = steps.length > 0 && steps.every((_, j) => ticks[j]);
  const onThisComputer = Boolean(localIp && finding.ip === localIp);

  return (
    <>
      <div className="mt-5 flex flex-wrap gap-2">
        <SeverityChip severity={finding.severity} t={t}>
          {device ? ` · ${deviceName(device, t)}` : ""}
        </SeverityChip>
        <span className="chip bg-white">{finding.points > 0 ? t.pointsBack(finding.points) : t.noPointsLost}</span>
        <span className="chip bg-white">
          {NEEDS_HELP.has(finding.code) ? (
            <UserRoundCog className="h-5 w-5" aria-hidden="true" />
          ) : (
            <Smile className="h-5 w-5" aria-hidden="true" />
          )}
          {NEEDS_HELP.has(finding.code) ? t.mayNeedHelp : t.easy}
        </span>
        {onThisComputer && (
          <span className="chip bg-sky">
            <Laptop className="h-5 w-5" aria-hidden="true" />
            {t.onThisComputer}
          </span>
        )}
      </div>

      <h1 ref={headingRef} tabIndex={-1} className="mt-4 max-w-3xl text-balance text-3xl font-bold outline-none md:text-4xl">
        {PROBLEM_TITLES[lang][finding.code] || finding.code}
      </h1>
      <p className="mt-2 text-base">
        {t.onDevice}{" "}
        {device ? (
          <button type="button" className="link" onClick={() => showDevice(device.ip)}>
            {deviceName(device, t)} ({device.ip})
          </button>
        ) : (
          <b className="font-mono">{finding.ip}</b>
        )}
        {" · "}
        {t.port} <b className="font-mono">{finding.port === null ? t.noPort : finding.port}</b>
      </p>

      {text && (
        <>
          <h2 className="sr-only">{t.whatItMeans}</h2>
          <p className="mt-4 max-w-3xl text-pretty text-xl">{text.description[lang]}</p>

          {device && (
            <p className="mt-5 flex max-w-3xl gap-3 rounded-2xl bg-zinc-100 p-4 text-base">
              <Backpack className="h-6 w-6 shrink-0" aria-hidden="true" />
              <span>
                <b>{t.youllNeed}</b> {t.needs[deviceTypeKey(device)] || t.needs.unknown}
              </span>
            </p>
          )}

          <h2 className="mt-7 text-xl font-bold">
            {t.whatToDo} <span className="text-base font-normal">· {t.tickHint}</span>
          </h2>
          <ol className="mt-3 max-w-3xl space-y-3">
            {steps.map((step, j) => (
              <li key={step}>
                <button
                  type="button"
                  onClick={() => toggleTick(key, j)}
                  aria-pressed={Boolean(ticks[j])}
                  className={`group -m-2 flex w-full items-start gap-4 rounded-2xl p-2 text-left transition-colors hover:bg-lemon ${
                    ticks[j] ? "opacity-60" : ""
                  }`}
                >
                  <span
                    className={`grid h-10 w-10 shrink-0 place-items-center rounded-full border-[3px] border-black text-lg font-bold transition-colors ${
                      ticks[j] ? "bg-mint" : "bg-black text-sun"
                    }`}
                  >
                    {ticks[j] ? <Check className="h-5 w-5" aria-hidden="true" /> : j + 1}
                  </span>
                  <span className={`pt-1.5 ${ticks[j] ? "line-through" : ""}`}>
                    {step}
                    {ticks[j] && <span className="sr-only"> ({t.stepDone})</span>}
                  </span>
                </button>
              </li>
            ))}
          </ol>
          {allTicked && (
            <Callout tone="ok" icon={PartyPopper} className="mt-5 max-w-3xl" role="status">
              <p className="font-semibold">{t.allTicked}</p>
            </Callout>
          )}

          <CommandFix finding={finding} text={text} system={system} setSystem={setSystem} />

          {text.osFixes && (
            <Disclosure className="mt-6 max-w-3xl" summary={t.stepsPerSystem}>
              <div className="mt-3 rounded-2xl border-[3px] border-black p-4">
                <SystemTabs system={system} setSystem={setSystem} />
                <ol className="mt-4 list-decimal space-y-2 pl-6">
                  {text.osFixes[system][lang].map((step) => (
                    <li key={step} className="pl-1">
                      {step}
                    </li>
                  ))}
                </ol>
              </div>
            </Disclosure>
          )}
        </>
      )}

      <QuickQuestions />

      <Disclosure className="mt-6 max-w-3xl" summary={t.techDetails}>
        <dl className="mt-3 grid grid-cols-1 gap-x-4 sm:grid-cols-[auto,minmax(0,1fr)] sm:gap-y-1.5 [&>dd]:mb-2 sm:[&>dd]:mb-0 rounded-2xl border-[3px] border-black bg-zinc-100 p-4 text-base">
          <dt className="font-semibold">{t.ipAddress}</dt>
          <dd className="font-mono">{finding.ip}</dd>
          <dt className="font-semibold">{t.port}</dt>
          <dd className="font-mono">{finding.port === null ? t.noPort : finding.port}</dd>
          <dt className="font-semibold">{t.findingCode}</dt>
          <dd className="font-mono">{finding.code}</dd>
          <dt className="font-semibold">{t.severityWord}</dt>
          <dd className="font-mono">{finding.severity}</dd>
          <dt className="font-semibold">{t.points}</dt>
          <dd className="font-mono">−{finding.points}</dd>
          <dt className="font-semibold">{t.evidence}</dt>
          {/* Text from the scan file is untrusted; React shows it as plain text, never as HTML. */}
          <dd className="break-all font-mono">{finding.evidence}</dd>
        </dl>
      </Disclosure>
    </>
  );
}

function SystemTabs({ system, setSystem }) {
  const { t } = useApp();
  return (
    <div className="flex flex-wrap items-center gap-2" role="group" aria-label={t.chooseSystem}>
      <span className="text-base font-semibold">{t.chooseSystem}:</span>
      <div className="flex gap-0.5 rounded-xl border-[3px] border-black bg-white p-0.5">
        {SYSTEMS.map((os) => (
          <button
            key={os}
            type="button"
            onClick={() => setSystem(os)}
            aria-pressed={system === os}
            className={`rounded-lg px-3 py-1 text-base font-bold ${system === os ? "bg-black text-white" : "hover:bg-lemon"}`}
          >
            {t[os]}
          </button>
        ))}
      </div>
    </div>
  );
}

// ---------- the one-command fix, only when the problem is on THIS computer ----------
function CommandFix({ finding, text, system, setSystem }) {
  const { t, lang, localIp } = useApp();

  // The command changes the firewall of the computer it runs on, so it is only offered
  // when the problem is on this computer. Never for UNKNOWN_DEVICE: it has no port, and
  // blocking every port would cut this computer off the network.
  const canFixHere = Boolean(
    text.commands && text.undoCommands && localIp &&
    finding.ip === localIp && finding.port !== null && finding.code !== "UNKNOWN_DEVICE"
  );
  if (!canFixHere) {
    return null;
  }

  function fill(template) {
    return template.replaceAll("<PORT>", String(finding.port)).replaceAll("<DEVICE_IP>", finding.ip);
  }

  // The command box goes under the "Copy the command below." step. Its position differs per
  // system (Windows has an extra "Run as administrator" step first), so it is found in the
  // English list; both languages have the same steps.
  const copyStep = text.commandFixes[system].en.findIndex((s) => s.startsWith("Copy the command"));

  return (
    <details className="group mt-6 max-w-3xl overflow-hidden rounded-2xl border-[3px] border-black bg-sky">
      <summary className="flex items-center gap-3 p-4 font-bold">
        <Terminal className="h-6 w-6 shrink-0" aria-hidden="true" />
        <span className="flex-1">{t.fixItForMe}</span>
        <ArrowRight className="h-5 w-5 shrink-0 transition-transform group-open:rotate-90" aria-hidden="true" />
      </summary>
      <div className="border-t-[3px] border-black bg-white p-4">
        <p className="text-base">{t.commandIntro}</p>
        <div className="mt-3">
          <SystemTabs system={system} setSystem={setSystem} />
        </div>
        <ol className="mt-4 list-decimal space-y-2 pl-6">
          {text.commandFixes[system][lang].map((step, i) => (
            <li key={step} className="pl-1">
              {step}
              {i === copyStep && <CopyBox command={fill(text.commands[system])} t={t} />}
            </li>
          ))}
        </ol>
        {copyStep === -1 && <CopyBox command={fill(text.commands[system])} t={t} />}
        <p className="mt-4 text-base font-semibold">{t.undoIntro}</p>
        <CopyBox command={fill(text.undoCommands[system])} t={t} />
      </div>
    </details>
  );
}

// ---------- "Have a question?": quick questions answered right here ----------
function QuickQuestions() {
  const { t, lang, assistantInfo, ask, asking, openAsk } = useApp();
  const [chosen, setChosen] = useState(null);
  const [reply, setReply] = useState(null);

  const presets = assistantInfo ? assistantInfo.presets.filter((p) => ["first", "dangerous", "score"].includes(p.id)) : [];

  async function choose(preset) {
    if (chosen === preset.id) {
      setChosen(null);
      setReply(null);
      return;
    }
    setChosen(preset.id);
    setReply(null);
    setReply(await ask({ preset: preset.id, label: preset.text[lang] }));
  }

  return (
    <div className="mt-8 max-w-3xl rounded-2xl border-[3px] border-black p-4">
      <p className="flex items-center gap-2 font-bold">
        <MessageCircle className="h-5 w-5" aria-hidden="true" />
        {t.haveQuestion}
      </p>
      <div className="mt-3 flex flex-wrap gap-2">
        {presets.map((p) => (
          <button
            key={p.id}
            type="button"
            onClick={() => choose(p)}
            aria-pressed={chosen === p.id}
            disabled={asking}
            className={`btn-ghost disabled:opacity-50 ${chosen === p.id ? "!bg-black text-white" : ""}`}
          >
            {p.text[lang]}
          </button>
        ))}
        <button type="button" onClick={openAsk} className="btn-ghost">
          <MessageCircle className="h-4 w-4" aria-hidden="true" />
          {t.somethingElse}
        </button>
      </div>
      <div aria-live="polite">
        {chosen && !reply && (
          <p className="mt-3 flex items-center gap-2 text-base">
            <Spinner /> {t.thinking}
          </p>
        )}
        {reply && (
          <div className="mt-3 rounded-xl bg-zinc-100 p-3 text-base">
            {reply.failed ? (
              <p>{t.serverError}</p>
            ) : (
              <>
                <p className="whitespace-pre-line">{reply.answer}</p>
                <p className="mt-2 font-semibold">{t.sourcePreset}</p>
              </>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

// ---------- every problem, with what you did about it ----------
function ProblemList({ index }) {
  const { t, lang, scan, ordered, progress, setFixIndex } = useApp();
  return (
    <aside className="lg:sticky lg:top-40" aria-labelledby="all-problems">
      <h2 id="all-problems" className="text-xl font-bold">
        {t.allProblems} <span className="font-normal">({ordered.length})</span>
      </h2>
      <ol className="mt-3 overflow-hidden rounded-2xl border-[3px] border-black">
        {ordered.map((f, i) => {
          const status = progress.status[findingKey(f)];
          const device = scan.devices.find((d) => d.ip === f.ip);
          const StatusIcon = status === "done" ? CircleCheck : status === "skipped" ? CircleDashed : Circle;
          return (
            <li key={findingKey(f)} className={i > 0 ? "border-t-2 border-black" : ""}>
              <button
                type="button"
                onClick={() => setFixIndex(i)}
                aria-current={i === index ? "true" : undefined}
                className={`flex w-full items-start gap-2.5 p-3 text-left text-base transition-colors ${
                  i === index ? "bg-lemon" : status === "done" ? "bg-mint-soft hover:bg-lemon" : "bg-white hover:bg-lemon"
                }`}
              >
                <SeverityMark severity={f.severity} t={t} />
                <span className="min-w-0 flex-1">
                  <span className={`block font-semibold leading-snug ${i === index ? "underline decoration-2 underline-offset-2" : ""}`}>
                    {i + 1}. {PROBLEM_TITLES[lang][f.code] || f.code}
                  </span>
                  <span className="block truncate">{device ? deviceName(device, t) : f.ip}</span>
                  <span className="flex items-center gap-1 font-semibold">
                    <StatusIcon className="h-4 w-4 shrink-0" aria-hidden="true" />
                    {status === "done" ? t.statusDone : status === "skipped" ? t.statusSkipped : t.statusTodo}
                  </span>
                </span>
              </button>
            </li>
          );
        })}
      </ol>
    </aside>
  );
}
