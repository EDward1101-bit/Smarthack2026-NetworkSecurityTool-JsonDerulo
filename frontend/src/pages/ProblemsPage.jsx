import NoScan from "../components/NoScan.jsx";
import ProblemCard from "../components/ProblemCard.jsx";
import { deviceLabel } from "../format.js";

// Every problem in the scan, most serious first, each with its explanation and fix.
export default function ProblemsPage({ t, lang, scan, explanations, goTo, showDevice, localIp }) {
  if (!scan) {
    return (
      <>
        <h1 className="page-title">{t.menuProblems}</h1>
        <NoScan t={t} goTo={goTo} />
      </>
    );
  }

  // Most points first; findings with equal points keep the export order (IP, port, code).
  const problems = [...scan.findings].sort((a, b) => b.points - a.points);

  return (
    <>
      <h1 className="page-title">{t.problemsTitle}</h1>
      <p>{t.problemsIntro}</p>

      {problems.length === 0 && <p>{t.nothingToFix}</p>}

      {problems.map((f) => {
        const device = scan.devices.find((d) => d.ip === f.ip);
        return (
          <ProblemCard
            key={`${f.ip}-${f.port}-${f.code}`}
            finding={f}
            t={t}
            lang={lang}
            explanations={explanations}
            localIp={localIp}
            deviceLabel={device ? deviceLabel(device, t) : f.ip}
            onShowDevice={() => showDevice(f.ip)}
            headingLevel={2}
          />
        );
      })}
    </>
  );
}
