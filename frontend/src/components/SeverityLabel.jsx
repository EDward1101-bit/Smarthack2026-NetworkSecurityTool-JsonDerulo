// "High risk", "Medium risk"... always written out, so colour is never the only signal.
export default function SeverityLabel({ severity, t }) {
  return (
    <span className={`severity severity-${severity}`}>
      <span className="severity-mark" aria-hidden="true" />
      {t.severity[severity] || severity}
    </span>
  );
}
