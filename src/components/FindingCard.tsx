import { RISK_LABELS, VIEWER_LABELS, formatFix, type Finding } from "../lib/report";

interface FindingCardProps {
  finding: Finding;
}

export function FindingCard({ finding }: FindingCardProps) {
  const riskClass = `risk-${finding.risk}`;
  return (
    <article className={`finding-card ${riskClass}`}>
      <div className="finding-top">
        <span className={`risk-badge ${riskClass}`}>{RISK_LABELS[finding.risk]}</span>
        <span className="viewer-label">{VIEWER_LABELS[finding.viewer]}</span>
      </div>
      <details className="finding-info">
        <summary
          className="info-toggle"
          aria-label={`What it means and fix: ${finding.title}`}
          title="What it means and fix"
        >
          i
        </summary>
        <div className="info-panel">
          <dl>
            <dt>What it means</dt>
            <dd>{finding.meaning}</dd>
            <dt>Fix</dt>
            <dd className={finding.fix === null ? "fix no-fix" : "fix"}>{formatFix(finding.fix)}</dd>
          </dl>
        </div>
      </details>
      <h4>{finding.title}</h4>
      <p className="observed">{finding.observed}</p>
    </article>
  );
}
