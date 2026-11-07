import { useState } from "react";
import SeverityLabel from "./SeverityLabel.jsx";
import { PROBLEM_TITLES } from "../text.js";

const SYSTEMS = ["windows", "macos", "linux"];

// One problem: its title, how serious it is, what it means and how to fix it.
// "finding" is one row from the parser: { ip, port, code, severity, points, evidence }.
// "localIp" is the IP of the computer running this page (from /api/network), or null.
export default function ProblemCard({
  finding, t, lang, explanations, localIp, deviceLabel, onShowDevice, headingLevel = 3,
}) {
  const Heading = `h${headingLevel}`;
  const SmallHeading = `h${headingLevel + 1}`;
  const text = explanations[finding.code];
  const title = PROBLEM_TITLES[lang][finding.code] || finding.code;

  // The one-command fix changes the firewall of the computer it runs on, so it is only
  // offered when the problem is on THIS computer. Never for UNKNOWN_DEVICE: it has no
  // port, and blocking every port would cut this computer off the network.
  const canFixHere = Boolean(
    text && text.commands && text.undoCommands && localIp &&
    finding.ip === localIp && finding.port !== null && finding.code !== "UNKNOWN_DEVICE"
  );

  function fill(template) {
    return template.replaceAll("<PORT>", String(finding.port)).replaceAll("<DEVICE_IP>", finding.ip);
  }

  return (
    <article className={`problem problem-${finding.severity}`}>
      <div className="problem-header">
        <Heading className="problem-title">{title}</Heading>
        <SeverityLabel severity={finding.severity} t={t} />
      </div>

      <dl className="facts">
        {deviceLabel && (
          <div>
            <dt>{t.onDevice}</dt>
            <dd>
              {onShowDevice ? (
                <button type="button" className="link-button" onClick={onShowDevice}>
                  {deviceLabel}
                </button>
              ) : (
                deviceLabel
              )}
            </dd>
          </div>
        )}
        <div>
          <dt>{t.port}</dt>
          <dd>{finding.port === null ? t.noPort : finding.port}</dd>
        </div>
        <div>
          <dt>{t.evidence}</dt>
          {/* Text from the scan file is untrusted; React shows it as plain text, never as HTML. */}
          <dd className="evidence">{finding.evidence}</dd>
        </div>
      </dl>

      {text && (
        <>
          <SmallHeading className="small-heading">{t.whatItMeans}</SmallHeading>
          <p>{text.description[lang]}</p>

          {/* FR-08: the 1-5 plain steps, always visible. */}
          <SmallHeading className="small-heading">{t.howToFix}</SmallHeading>
          <ol className="steps">
            {text.fixes[lang].map((step) => (
              <li key={step}>{step}</li>
            ))}
          </ol>

          {canFixHere && (
            <details className="os-fix-group">
              <summary>{t.fixItForMe}</summary>
              <p>{t.commandIntro}</p>
              {SYSTEMS.map((os) => {
                // The command box goes under the "Copy the command below." step. Its position
                // differs per system (Windows has an extra "Run as administrator" step first),
                // so it is found in the English list; both languages have the same steps.
                const copyStep = text.commandFixes[os].en.findIndex((s) => s.startsWith("Copy the command"));
                return (
                  <details key={os} className="os-fix">
                    <summary>{t[os]}</summary>
                    <ol className="steps">
                      {text.commandFixes[os][lang].map((step, i) => (
                        <li key={step}>
                          {step}
                          {i === copyStep && <CommandLine command={fill(text.commands[os])} t={t} />}
                        </li>
                      ))}
                    </ol>
                    {copyStep === -1 && <CommandLine command={fill(text.commands[os])} t={t} />}
                    <p className="undo-intro">{t.undoIntro}</p>
                    <CommandLine command={fill(text.undoCommands[os])} t={t} />
                  </details>
                );
              })}
            </details>
          )}

          {text.osFixes && (
            <details className="os-fix-group">
              <summary>{t.stepsPerSystem}</summary>
              {SYSTEMS.map((os) => (
                <details key={os} className="os-fix">
                  <summary>{t[os]}</summary>
                  <ol className="steps">
                    {text.osFixes[os][lang].map((step) => (
                      <li key={step}>{step}</li>
                    ))}
                  </ol>
                </details>
              ))}
            </details>
          )}
        </>
      )}
    </article>
  );
}

// A command in a box with a copy button.
function CommandLine({ command, t }) {
  const [state, setState] = useState(""); // "", "copied" or "failed"

  async function copy() {
    try {
      await navigator.clipboard.writeText(command);
      setState("copied");
    } catch {
      setState("failed");
    }
  }

  return (
    <div className="command-step">
      <code>{command}</code>
      <button
        type="button"
        className="copy-icon"
        aria-label={state === "copied" ? t.copied : t.copyCommand}
        title={state === "copied" ? t.copied : t.copyCommand}
        onClick={copy}
      >
        {state === "copied" ? "✓" : "⧉"}
      </button>
      {state === "failed" && <span className="copy-error">{t.copyFailed}</span>}
    </div>
  );
}
