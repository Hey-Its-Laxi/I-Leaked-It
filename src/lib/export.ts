// HTML and JSON export builders. The report risk levels are passed through as given.

import { buildDossierCards, vpnVerdict, type DossierRow } from "./dossier";
import { buildLocationMapSvg } from "./map";
import {
  RISK_LABELS,
  VPN_STATUS_LABELS,
  VIEWER_LABELS,
  formatFix,
  formatUtcTimestamp,
  groupByViewer,
  type ExposureProfile,
  type Finding,
  type NotCheckedItem,
  type Report,
} from "./report";

export const SENSITIVE_DATA_WARNING =
  "This report contains sensitive data: your public IP, device name, and open ports. Share with care.";

export function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

const STYLES = `
:root { color-scheme: dark; }
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 2rem 1rem 3rem;
  font-family: "Segoe UI", system-ui, -apple-system, sans-serif;
  line-height: 1.5;
  color: #e6f1f6;
  background: #061019;
}
main { max-width: 880px; margin: 0 auto; }
h1 { margin: 0 0 0.25rem; font-size: 1.9rem; color: #f2f7fa; }
h2 { margin: 2rem 0 0.75rem; font-size: 1.3rem; color: #f2f7fa; }
h3 { margin: 0.35rem 2.2rem 0.3rem 0; font-size: 1.05rem; color: #f2f7fa; }
.tagline { margin: 0 0 1rem; color: #9fb8c6; }
.warning {
  margin: 0 0 1rem;
  padding: 0.75rem 1rem;
  border: 2px solid #7e262e;
  border-radius: 8px;
  background: #2a1215;
  color: #ffd9d9;
  font-weight: 600;
}
.meta { display: flex; flex-wrap: wrap; gap: 0.5rem 2rem; margin: 0; color: #9fb8c6; }
.meta div { display: flex; gap: 0.4rem; }
.meta dt { font-weight: 600; }
.meta dd { margin: 0; }
.summary { display: flex; flex-wrap: wrap; gap: 0.75rem; padding: 0; margin: 1.25rem 0 0; list-style: none; }
.summary li {
  min-width: 108px;
  padding: 0.5rem 0.75rem;
  border: 1px solid #24465a;
  border-radius: 8px;
  background: #101f2c;
}
.summary li.tile-high { border-color: #6e2a2f; background: #2a1215; }
.summary li.tile-medium { border-color: #6f4a16; background: #2a1d0e; }
.summary li.tile-low { border-color: #274c7c; background: #0f2136; }
.summary li.tile-not-checked { border-color: #2b6f7a; background: #0c1a25; }
.summary .count { display: block; font-size: 1.5rem; font-weight: 700; color: #f2f7fa; }
.summary .label { color: #9fb8c6; font-size: 0.9rem; }
.finding {
  position: relative;
  margin: 0 0 0.75rem;
  padding: 1rem 1.1rem;
  border: 1px solid #24465a;
  border-radius: 8px;
  background: #101f2c;
  break-inside: avoid;
}
.finding.risk-high { border-color: #6e2a2f; background: #2a1215; }
.finding.risk-medium { border-color: #6f4a16; background: #2a1d0e; }
.finding.risk-low { border-color: #274c7c; background: #0f2136; }
.finding-top { display: flex; flex-wrap: wrap; align-items: center; gap: 0.5rem; padding-right: 2.2rem; }
.badges { display: flex; flex-wrap: wrap; gap: 0.5rem; align-items: center; }
.badge {
  display: inline-block;
  padding: 0.1rem 0.5rem;
  border-radius: 999px;
  font-size: 0.8rem;
  font-weight: 700;
  color: #ffffff;
  background: #475467;
}
.badge.risk-high { background: #b42318; }
.badge.risk-medium { background: #b54708; }
.badge.risk-low { background: #175cd3; }
.badge.risk-info { background: #475467; }
.viewer { color: #9fb8c6; font-size: 0.85rem; }
.observed { margin: 0; white-space: pre-wrap; overflow-wrap: anywhere; font-family: Consolas, "Courier New", monospace; font-size: 0.9rem; color: #c7dde8; }
.finding-info { position: absolute; top: 0.7rem; right: 0.8rem; }
.info-toggle {
  display: inline-flex; align-items: center; justify-content: center;
  width: 1.5rem; height: 1.5rem;
  border: 1px solid #2b6f7a; border-radius: 999px;
  background: #0c2431; color: #5fd0c0;
  font-family: Georgia, "Times New Roman", serif; font-style: italic; font-weight: 700; font-size: 0.88rem; line-height: 1;
  cursor: pointer; list-style: none; user-select: none;
}
.info-toggle::-webkit-details-marker { display: none; }
.finding-info[open] .info-toggle { background: #5fd0c0; border-color: #5fd0c0; color: #04202a; }
.info-panel {
  position: absolute; top: 1.95rem; right: 0; z-index: 10;
  width: min(21rem, calc(100vw - 4rem));
  padding: 0.7rem 0.85rem;
  border: 1px solid #2b6f7a; border-radius: 8px;
  background: #07131c; color: #dbe9f0;
  box-shadow: 0 12px 30px rgba(0, 0, 0, 0.5);
}
.info-panel dl { margin: 0; }
.info-panel dt { margin-top: 0.55rem; color: #7f9bab; font-size: 0.72rem; font-weight: 700; letter-spacing: 0.05em; text-transform: uppercase; }
.info-panel dt:first-child { margin-top: 0; }
.info-panel dd { margin: 0.1rem 0 0; color: #e6f1f6; overflow-wrap: anywhere; }
.info-panel .fix { color: #b9e4dd; }
.info-panel .fix.no-fix { color: #9fb8c6; }
.viewer-group { margin: 0.65rem 0 0; border: 1px solid #173a4c; border-radius: 8px; background: #0a1b27; }
.group-summary { display: flex; align-items: center; gap: 0.5rem; padding: 0.65rem 0.85rem; cursor: pointer; list-style: none; color: #f2f7fa; font-weight: 700; font-size: 1.02rem; }
.group-summary::-webkit-details-marker { display: none; }
.group-summary::before { content: "▸"; flex: 0 0 auto; color: #5fd0c0; font-size: 0.75rem; }
details[open] > .group-summary::before { content: "▾"; }
.group-count { padding: 0.02rem 0.5rem; border: 1px solid #2b6f7a; border-radius: 999px; background: #0c2431; color: #5fd0c0; font-family: Consolas, "Courier New", monospace; font-size: 0.78rem; font-weight: 700; }
.group-body { padding: 0 0.75rem 0.75rem; }
.not-checked { padding: 0; margin: 0; list-style: none; }
.not-checked li {
  margin: 0 0 0.6rem;
  padding: 0.65rem 0.85rem;
  border: 1px dashed #2b6f7a;
  border-radius: 8px;
  background: #101f2c;
  break-inside: avoid;
}
.not-checked li:last-child { margin-bottom: 0; }
.not-checked .viewer { margin-left: 0.4rem; }
.not-checked .reason { margin: 0.2rem 0 0; color: #9fb8c6; }
.empty { color: #9fb8c6; margin: 0; }
.group-body .empty { padding: 0.1rem 0.1rem 0.15rem; }
footer { margin-top: 2.5rem; color: #7f9bab; font-size: 0.85rem; }
.dossier {
  margin: 1.5rem 0 0;
  padding: 1.1rem 1.15rem 1.2rem;
  border: 1px solid #173a4c;
  border-radius: 10px;
  background: #07131c;
  color: #dbe9f0;
}
.dossier h2, .vpn-finder h2 { margin: 0 0 0.3rem; font-size: 1.35rem; color: #f2f7fa; }
.dossier-kicker, .vpn-kicker {
  margin: 0 0 0.25rem;
  color: #5fd0c0;
  font-family: Consolas, "Courier New", monospace;
  font-size: 0.75rem;
  letter-spacing: 0.08em;
}
.dossier-sub { margin: 0 0 0.8rem; color: #9fb8c6; }
.location-map { margin: 0 0 1rem; }
.location-map-frame { border: 1px solid #173a4c; border-radius: 10px; overflow: hidden; line-height: 0; }
.location-map-svg { display: block; width: 100%; height: auto; }
.map-legend { display: flex; flex-wrap: wrap; gap: 0.4rem 1.1rem; margin-top: 0.5rem; color: #9fb8c6; font-size: 0.82rem; }
.legend-item { display: inline-flex; align-items: center; gap: 0.35rem; }
.legend-dot { display: inline-block; width: 0.65rem; height: 0.65rem; border-radius: 999px; }
.legend-public { background: #f5a524; }
.legend-leak { background: #ff5d5d; }
.legend-band { background: #6f5a2b; border: 1px solid #f5a524; border-radius: 2px; }
.dossier-cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 0.75rem; }
.dossier-card {
  padding: 0.75rem 0.85rem;
  border: 1px solid #173a4c;
  border-radius: 8px;
  background: #0a1b27;
  break-inside: avoid;
}
.dossier-card h3 {
  margin: 0 0 0.5rem;
  color: #5fd0c0;
  font-family: Consolas, "Courier New", monospace;
  font-size: 0.82rem;
  letter-spacing: 0.08em;
  text-transform: uppercase;
}
.dossier-fields { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 0.5rem 0.9rem; margin: 0; }
.dossier-field-wide { grid-column: 1 / -1; }
.dossier-field dt { color: #7f9bab; font-size: 0.72rem; font-weight: 700; letter-spacing: 0.05em; text-transform: uppercase; }
.dossier-field dd { margin: 0.1rem 0 0; color: #e6f1f6; overflow-wrap: anywhere; }
.dossier-mono { white-space: pre-wrap; font-family: Consolas, "Courier New", monospace; font-size: 0.84rem; color: #b9e4dd; }
.vpn-finder {
  margin: 1rem 0 0;
  padding: 1rem 1.15rem;
  border: 1px solid #24465a;
  border-radius: 10px;
  background: #0a1b27;
  color: #dbe9f0;
  break-inside: avoid;
}
.vpn-finder.verdict-leak { border-color: #7e262e; background: #2a1215; }
.vpn-finder.verdict-warning { border-color: #7a5117; background: #2a1d0e; }
.vpn-finder.verdict-ok { border-color: #2f7a5e; background: #0c231f; }
.vpn-finder.verdict-unknown { border-color: #24465a; background: #101f2c; }
.vpn-kicker { margin-bottom: 0.25rem; }
.vpn-sub { margin: 0 0 0.6rem; color: #9fb8c6; }
.vpn-sub .vpn-verdict { margin-right: 0.4rem; }
.vpn-verdict {
  display: inline-block;
  padding: 0.2rem 0.65rem;
  border-radius: 999px;
  font-family: Consolas, "Courier New", monospace;
  font-size: 0.8rem;
  font-weight: 700;
  letter-spacing: 0.06em;
  background: #475467;
  color: #ffffff;
}
.vpn-verdict.verdict-leak { background: #b42318; }
.vpn-verdict.verdict-warning { background: #b54708; }
.vpn-verdict.verdict-ok { background: #146c43; }
.vpn-verdict.verdict-unknown { background: #475467; }
.vpn-signals { padding: 0; margin: 0.6rem 0 0; list-style: none; }
.vpn-signal {
  display: flex;
  gap: 0.65rem;
  align-items: flex-start;
  margin: 0 0 0.45rem;
  padding: 0.5rem 0.6rem;
  border: 1px solid #173a4c;
  border-radius: 6px;
  background: #07131c;
  break-inside: avoid;
}
.vpn-badge {
  flex: 0 0 auto;
  min-width: 68px;
  text-align: center;
  padding: 0.12rem 0.45rem;
  border-radius: 4px;
  font-family: Consolas, "Courier New", monospace;
  font-size: 0.72rem;
  font-weight: 700;
  letter-spacing: 0.04em;
  background: #475467;
  color: #ffffff;
}
.vpn-status-leak .vpn-badge { background: #b42318; }
.vpn-status-warning .vpn-badge { background: #b54708; }
.vpn-status-ok .vpn-badge { background: #146c43; }
.vpn-status-info .vpn-badge { background: #175cd3; }
.vpn-signal-body { min-width: 0; }
.vpn-signal-body strong { display: block; color: #f2f7fa; }
.vpn-signal-body p { margin: 0.1rem 0 0; color: #9fb8c6; font-size: 0.88rem; overflow-wrap: anywhere; }
.vpn-finder .empty { color: #9fb8c6; }
@media print {
  .dossier, .vpn-finder, .finding, .summary li, .dossier-card, .vpn-signal, .viewer-group { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
}
`.trim();

function renderFinding(finding: Finding): string {
  const riskClass = `risk-${finding.risk}`;
  const riskLabel = escapeHtml(RISK_LABELS[finding.risk]);
  const viewerLabel = escapeHtml(VIEWER_LABELS[finding.viewer]);
  const fixClass = finding.fix === null ? "fix no-fix" : "fix";
  return [
    `<article class="finding ${riskClass}">`,
    `<div class="finding-top"><div class="badges"><span class="badge ${riskClass}">${riskLabel}</span>`,
    `<span class="viewer">${viewerLabel}</span></div>`,
    `<details class="finding-info"><summary class="info-toggle" aria-label="What it means and fix: ${escapeHtml(finding.title)}" title="What it means and fix">i</summary>`,
    `<div class="info-panel"><dl>`,
    `<dt>What it means</dt><dd>${escapeHtml(finding.meaning)}</dd>`,
    `<dt>Fix</dt><dd class="${fixClass}">${escapeHtml(formatFix(finding.fix))}</dd>`,
    `</dl></div></details></div>`,
    `<h3>${escapeHtml(finding.title)}</h3>`,
    `<p class="observed">${escapeHtml(finding.observed)}</p>`,
    `</article>`,
  ].join("\n");
}

function renderNotChecked(item: NotCheckedItem): string {
  const viewerLabel = escapeHtml(VIEWER_LABELS[item.viewer]);
  return [
    `<li>`,
    `<strong>${escapeHtml(item.title)}</strong> `,
    `<span class="viewer">${viewerLabel}</span>`,
    `<p class="reason">${escapeHtml(item.reason)}</p>`,
    `</li>`,
  ].join("\n");
}

function renderDossierCard(title: string, rows: DossierRow[]): string[] {
  return [
    `<section class="dossier-card">`,
    `<h3>${escapeHtml(title)}</h3>`,
    `<dl class="dossier-fields">`,
    ...rows.map((row) => {
      const className = `dossier-field${row.wide ? " dossier-field-wide" : ""}`;
      const value = row.mono
        ? `<dd class="dossier-mono">${escapeHtml(row.value)}</dd>`
        : `<dd>${escapeHtml(row.value)}</dd>`;
      return `<div class="${className}"><dt>${escapeHtml(row.label)}</dt>${value}</div>`;
    }),
    `</dl>`,
    `</section>`,
  ];
}

function hasMapCoordinates(point: { latitude: number | null; longitude: number | null } | null): boolean {
  return (
    point !== null &&
    typeof point.latitude === "number" &&
    typeof point.longitude === "number" &&
    Number.isFinite(point.latitude) &&
    Number.isFinite(point.longitude)
  );
}

function renderMapLegend(exposure: ExposureProfile): string {
  const hasPublic = hasMapCoordinates(exposure.ip?.location ?? null);
  const hasWebRtc = hasMapCoordinates(exposure.webrtc.publicLocation);
  const offset = exposure.browser.timeZoneOffsetMinutes;
  const hasOffset = typeof offset === "number" && Number.isFinite(offset);
  const items = [
    `<span class="legend-item"><span class="legend-dot legend-public"></span> Public IP location (approximate)</span>`,
  ];
  if (hasWebRtc) {
    items.push(
      `<span class="legend-item"><span class="legend-dot legend-leak"></span> WebRTC leaked IP location</span>`,
    );
  }
  if (!hasPublic && !hasWebRtc && hasOffset) {
    items.push(
      `<span class="legend-item"><span class="legend-dot legend-band"></span> Time zone band shows a longitude only, not a place</span>`,
    );
  }
  if (!hasPublic && !hasWebRtc && !hasOffset) {
    items.push(`<span class="legend-item">No location data in this scan.</span>`);
  }
  return `<figcaption class="map-legend">${items.join("\n")}</figcaption>`;
}

function renderDossierSection(exposure: ExposureProfile): string[] {
  const lines = [
    `<section class="dossier" aria-label="You, as seen from outside">`,
    `<p class="dossier-kicker">// EXPOSURE DOSSIER · WHAT OUTSIDERS CAN TAKE</p>`,
    `<h2>You, as seen from outside</h2>`,
    `<p class="dossier-sub">What websites, WebRTC, and devices on your network can learn about you. Safe and read-only: nothing was installed, changed, or attacked.</p>`,
    `<figure class="location-map"><div class="location-map-frame">`,
    buildLocationMapSvg(exposure),
    `</div>`,
    renderMapLegend(exposure),
    `</figure>`,
    `<div class="dossier-cards">`,
  ];
  for (const card of buildDossierCards(exposure)) {
    lines.push(...renderDossierCard(card.title, card.rows));
  }
  lines.push(`</div>`, `</section>`);
  return lines;
}

function renderVpnSection(exposure: ExposureProfile): string[] {
  const signals = exposure.vpn.signals;
  const verdict = vpnVerdict(signals);
  const lines = [
    `<section class="vpn-finder verdict-${verdict.tone}" aria-label="VPN leak finder">`,
    `<p class="vpn-kicker">// VPN LEAK FINDER</p>`,
    `<h2>VPN leak finder</h2>`,
    `<p class="vpn-sub"><span class="vpn-verdict verdict-${verdict.tone}">${escapeHtml(verdict.label)}</span> ${escapeHtml(verdict.detail)}</p>`,
  ];
  if (signals.length === 0) {
    lines.push(`<p class="empty">No VPN signals in this report.</p>`);
  } else {
    lines.push(`<ul class="vpn-signals">`);
    for (const signal of signals) {
      lines.push(
        `<li class="vpn-signal vpn-status-${signal.status}"><span class="vpn-badge">${escapeHtml(VPN_STATUS_LABELS[signal.status])}</span><div class="vpn-signal-body"><strong>${escapeHtml(signal.label)}</strong><p>${escapeHtml(signal.detail)}</p></div></li>`,
      );
    }
    lines.push(`</ul>`);
  }
  lines.push(`</section>`);
  return lines;
}

function renderFindingGroup(label: string, findings: Finding[]): string[] {
  const lines = [
    `<details class="viewer-group" open>`,
    `<summary class="group-summary"><span class="group-title">${escapeHtml(label)}</span><span class="group-count">${findings.length}</span></summary>`,
    `<div class="group-body">`,
  ];
  for (const finding of findings) {
    lines.push(renderFinding(finding));
  }
  lines.push(`</div>`, `</details>`);
  return lines;
}

// Builds one self-contained HTML file: inline CSS only, no scripts, no external requests.
export function buildHtmlExport(report: Report): string {
  const groups = groupByViewer(report.findings);
  const groupedIds = new Set(groups.flatMap((group) => group.findings.map((finding) => finding.id)));
  // Findings with an unexpected viewer value still appear; nothing is dropped silently.
  const ungrouped = report.findings.filter((finding) => !groupedIds.has(finding.id));

  const summaryItems: Array<[string, string, number]> = [
    ["high", "High", report.summary.high],
    ["medium", "Medium", report.summary.medium],
    ["low", "Low", report.summary.low],
    ["info", "Info", report.summary.info],
    ["not-checked", "Not checked", report.summary.notChecked],
  ];

  const lines: string[] = [
    `<!doctype html>`,
    `<html lang="en">`,
    `<head>`,
    `<meta charset="utf-8">`,
    `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">`,
    `<meta name="viewport" content="width=device-width, initial-scale=1">`,
    `<meta name="referrer" content="no-referrer">`,
    `<title>I Leaked It report</title>`,
    `<style>`,
    STYLES,
    `</style>`,
    `</head>`,
    `<body>`,
    `<main>`,
    `<header>`,
    `<h1>I Leaked It report</h1>`,
    `<p class="tagline">See what I tell websites.</p>`,
    `<p class="warning" role="note">${escapeHtml(SENSITIVE_DATA_WARNING)}</p>`,
    `<dl class="meta">`,
    `<div><dt>Generated</dt><dd><time datetime="${escapeHtml(report.generatedAt)}">${escapeHtml(formatUtcTimestamp(report.generatedAt))}</time></dd></div>`,
    `<div><dt>App version</dt><dd>${escapeHtml(report.appVersion)}</dd></div>`,
    `</dl>`,
    `</header>`,
    ...renderDossierSection(report.exposure),
    ...renderVpnSection(report.exposure),
    `<section aria-label="Summary">`,
    `<ul class="summary">`,
    ...summaryItems.map(
      ([key, label, count]) =>
        `<li class="summary-tile tile-${key}"><span class="count">${count}</span><span class="label">${escapeHtml(label)}</span></li>`,
    ),
    `</ul>`,
    `</section>`,
    `<section aria-label="Findings">`,
    `<h2>Findings</h2>`,
  ];

  if (groups.length === 0 && ungrouped.length === 0) {
    lines.push(`<p class="empty">No findings.</p>`);
  }
  for (const group of groups) {
    lines.push(...renderFindingGroup(group.label, group.findings));
  }
  if (ungrouped.length > 0) {
    lines.push(...renderFindingGroup("Other findings", ungrouped));
  }

  lines.push(`</section>`);
  lines.push(`<details class="viewer-group" open>`);
  lines.push(
    `<summary class="group-summary"><span class="group-title">Not checked</span><span class="group-count">${report.notChecked.length}</span></summary>`,
  );
  lines.push(`<div class="group-body">`);
  if (report.notChecked.length === 0) {
    lines.push(`<p class="empty">Every check ran.</p>`);
  } else {
    lines.push(`<ul class="not-checked">`);
    for (const item of report.notChecked) {
      lines.push(renderNotChecked(item));
    }
    lines.push(`</ul>`);
  }
  lines.push(`</div>`, `</details>`);
  lines.push(`<footer>Made by I Leaked It on this computer. No data leaves this file unless you share it.</footer>`);
  lines.push(`</main>`);
  lines.push(`</body>`);
  lines.push(`</html>`);
  return lines.join("\n") + "\n";
}

// Builds the machine-readable export with the same findings and risk levels as the dashboard.
export function buildJsonExport(report: Report): string {
  return `${JSON.stringify(report, null, 2)}\n`;
}
