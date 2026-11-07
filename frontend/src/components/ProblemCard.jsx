import SeverityLabel from "./SeverityLabel.jsx";
import { PROBLEM_TITLES } from "../text.js";

// One problem: its title, how serious it is, what it means and how to fix it.
// "finding" is one row from the parser: { ip, port, code, severity, points, evidence }.
export default function ProblemCard({ finding, t, lang, explanations, deviceLabel, onShowDevice, headingLevel = 3 }) {
  const Heading = `h${headingLevel}`;
  const SmallHeading = `h${headingLevel + 1}`;
  const text = explanations[finding.code];
  const title = PROBLEM_TITLES[lang][finding.code] || finding.code;
  const steps = text ? text.fixes[lang] : [];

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

          <SmallHeading className="small-heading">{t.howToFix}</SmallHeading>
          <ol className="steps">
            {steps.map((step) => (
              <li key={step}>{step}</li>
            ))}
          </ol>
        </>
      )}
    </article>
  );
}
