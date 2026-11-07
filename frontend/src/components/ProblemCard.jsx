import { useState } from "react";
import SeverityLabel from "./SeverityLabel.jsx";
import { PROBLEM_TITLES } from "../text.js";

// One problem: its title, how serious it is, what it means and how to fix it.
// "finding" is one row from the parser: { ip, port, code, severity, points, evidence }.
export default function ProblemCard({ finding, t, lang, explanations, deviceLabel, onShowDevice, headingLevel = 3 }) {
  const Heading = `h${headingLevel}`;
  const SmallHeading = `h${headingLevel + 1}`;
  const text = explanations[finding.code];
  const title = PROBLEM_TITLES[lang][finding.code] || finding.code;
  const [showCommands, setShowCommands] = useState(false);
  const [copiedOs, setCopiedOs] = useState(null);
  const [copyFailed, setCopyFailed] = useState(false);
  const osOptions = [
    { key: "windows", label: t.windows },
    { key: "macos", label: t.macos },
    { key: "linux", label: t.linux },
  ];

  function commandFor(os) {
    const port = finding.port === null
      ? { windows: "1-65535", macos: "1:65535", linux: "1:65535" }[os]
      : String(finding.port);
    return text.commands[os]
      .replaceAll("<PORT>", port)
      .replaceAll("<DEVICE_IP>", finding.ip);
  }

  async function copyCommand(os) {
    try {
      await navigator.clipboard.writeText(commandFor(os));
      setCopiedOs(os);
      setCopyFailed(false);
    } catch {
      setCopiedOs(null);
      setCopyFailed(true);
    }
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

          <div className="fix-heading">
            <SmallHeading className="small-heading">{t.howToFix}</SmallHeading>
            <button
              type="button"
              className="button primary fix-toggle"
              onClick={() => setShowCommands((visible) => !visible)}
            >
              {showCommands ? t.fixItMyself : t.fixItForMe}
            </button>
          </div>
          {showCommands ? (
            <div className="os-fixes">
              {osOptions.map((os) => (
                <details key={os.key} className="os-fix">
                  <summary>{os.label}</summary>
                  <ol className="steps">
                    {text.commandFixes[os.key][lang].slice(0, 1).map((step) => (
                      <li key={step}>{step}</li>
                    ))}
                    <li>
                      {t.copyCommandStep}
                      <div className="command-step">
                        <code>{commandFor(os.key)}</code>
                        <button
                          type="button"
                          className="copy-icon"
                          aria-label={copiedOs === os.key ? t.copied : t.copyCommand}
                          title={copiedOs === os.key ? t.copied : t.copyCommand}
                          onClick={() => copyCommand(os.key)}
                        >
                          {copiedOs === os.key ? "✓" : "⧉"}
                        </button>
                        {copyFailed && <span className="copy-error">{t.copyFailed}</span>}
                      </div>
                    </li>
                    {text.commandFixes[os.key][lang].slice(2).map((step) => (
                      <li key={step}>{step}</li>
                    ))}
                  </ol>
                </details>
              ))}
            </div>
          ) : (
            <div className="os-fixes">
              {osOptions.map((os) => (
                <details key={os.key} className="os-fix">
                  <summary>{os.label}</summary>
                  <ol className="steps">
                    {text.osFixes[os.key][lang].map((step) => (
                      <li key={step}>{step}</li>
                    ))}
                  </ol>
                </details>
              ))}
            </div>
          )}
        </>
      )}
    </article>
  );
}
