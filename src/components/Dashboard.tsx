import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { save } from "@tauri-apps/plugin-dialog";
import { buildHtmlExport, buildJsonExport } from "../lib/export";
import { errorMessage } from "../lib/ipc";
import {
  ALL_FILTERS,
  RISK_LABELS,
  VIEWER_LABELS,
  VIEWER_ORDER,
  filterFindings,
  filterNotChecked,
  formatUtcTimestamp,
  groupByViewer,
  type Report,
  type ReportFilters,
  type RiskFilter,
  type ViewerFilter,
} from "../lib/report";
import { ExposureDossier } from "./ExposureDossier";
import { FindingCard } from "./FindingCard";
import { VpnLeakFinder } from "./VpnLeakFinder";

type ExportKind = "html" | "json";

const RISK_FILTERS: RiskFilter[] = ["all", "high", "medium", "low", "info"];

const SUMMARY_TILES: Array<{
  key: keyof Report["summary"];
  label: string;
  className: string;
}> = [
  { key: "high", label: "High", className: "tile-high" },
  { key: "medium", label: "Medium", className: "tile-medium" },
  { key: "low", label: "Low", className: "tile-low" },
  { key: "info", label: "Info", className: "tile-info" },
  { key: "notChecked", label: "Not checked", className: "tile-not-checked" },
];

interface DashboardProps {
  report: Report;
}

export function Dashboard({ report }: DashboardProps) {
  const [filters, setFilters] = useState<ReportFilters>(ALL_FILTERS);
  const [exportNotice, setExportNotice] = useState<string | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);
  const [exporting, setExporting] = useState<ExportKind | null>(null);

  const shownFindings = filterFindings(report.findings, filters);
  const groups = groupByViewer(shownFindings);
  const groupedIds = new Set(groups.flatMap((group) => group.findings.map((finding) => finding.id)));
  // Findings with an unexpected viewer value still appear; nothing is dropped silently.
  const ungrouped = shownFindings.filter((finding) => !groupedIds.has(finding.id));
  const notChecked = filterNotChecked(report.notChecked, filters.viewer);

  async function handleExport(kind: ExportKind) {
    setExportNotice(null);
    setExportError(null);
    setExporting(kind);
    try {
      const contents = kind === "html" ? buildHtmlExport(report) : buildJsonExport(report);
      const defaultPath = kind === "html" ? "i-leaked-it-report.html" : "i-leaked-it-report.json";
      const path = await save({
        defaultPath,
        filters: [
          kind === "html"
            ? { name: "HTML report", extensions: ["html"] }
            : { name: "JSON report", extensions: ["json"] },
        ],
      });
      if (!path) {
        // The user cancelled the Save dialog. Show nothing.
        return;
      }
      await invoke("save_export", { path, contents });
      setExportNotice(`Saved the ${kind === "html" ? "HTML" : "JSON"} report.`);
    } catch (error) {
      setExportError(errorMessage(error));
    } finally {
      setExporting(null);
    }
  }

  return (
    <section className="report" aria-labelledby="report-heading">
      <div className="report-head">
        <div>
          <h2 id="report-heading">Report</h2>
          <p className="report-meta">
            <span>Generated {formatUtcTimestamp(report.generatedAt)}</span>
            <span>App version {report.appVersion}</span>
          </p>
        </div>
        <div className="report-actions">
          <button type="button" onClick={() => handleExport("html")} disabled={exporting !== null}>
            {exporting === "html" ? "Saving..." : "Export HTML"}
          </button>
          <button type="button" onClick={() => handleExport("json")} disabled={exporting !== null}>
            {exporting === "json" ? "Saving..." : "Export JSON"}
          </button>
        </div>
      </div>

      {exportNotice && (
        <p role="status" className="notice export-notice">
          {exportNotice}
        </p>
      )}
      {exportError && (
        <p role="alert" className="banner error">
          {exportError}
        </p>
      )}

      <ExposureDossier exposure={report.exposure} />
      <VpnLeakFinder exposure={report.exposure} />

      <ul className="summary" aria-label="Summary">
        {SUMMARY_TILES.map((tile) => (
          <li key={tile.key} className={`summary-tile ${tile.className}`}>
            <span className="summary-count">{report.summary[tile.key]}</span>
            <span className="summary-label">{tile.label}</span>
          </li>
        ))}
      </ul>

      <div className="filters">
        <div className="risk-filters" role="group" aria-label="Filter by risk">
          {RISK_FILTERS.map((risk) => (
            <button
              key={risk}
              type="button"
              className={`chip${filters.risk === risk ? " chip-active" : ""}`}
              aria-pressed={filters.risk === risk}
              onClick={() => setFilters((previous) => ({ ...previous, risk }))}
            >
              {risk === "all" ? "All risks" : RISK_LABELS[risk]}
            </button>
          ))}
        </div>
        <label className="viewer-filter">
          <span>Viewer</span>
          <select
            value={filters.viewer}
            onChange={(event) =>
              setFilters((previous) => ({
                ...previous,
                viewer: event.target.value as ViewerFilter,
              }))
            }
          >
            <option value="all">All viewers</option>
            {VIEWER_ORDER.map((viewer) => (
              <option key={viewer} value={viewer}>
                {VIEWER_LABELS[viewer]}
              </option>
            ))}
          </select>
        </label>
      </div>

      <div className="findings">
        {groups.length === 0 && ungrouped.length === 0 ? (
          <p className="empty">No findings match these filters.</p>
        ) : (
          <>
            {groups.map((group) => (
              <details key={group.viewer} className="viewer-group">
                <summary className="group-summary">
                  <span className="group-title">{group.label}</span>
                  <span className="group-count">{group.findings.length}</span>
                </summary>
                <div className="group-body">
                  {group.findings.map((finding, index) => (
                    <FindingCard key={`${finding.id}-${index}`} finding={finding} />
                  ))}
                </div>
              </details>
            ))}
            {ungrouped.length > 0 && (
              <details className="viewer-group">
                <summary className="group-summary">
                  <span className="group-title">Other findings</span>
                  <span className="group-count">{ungrouped.length}</span>
                </summary>
                <div className="group-body">
                  {ungrouped.map((finding, index) => (
                    <FindingCard key={`${finding.id}-${index}`} finding={finding} />
                  ))}
                </div>
              </details>
            )}
          </>
        )}
      </div>

      <details className="viewer-group not-checked-section">
        <summary className="group-summary">
          <span className="group-title">Not checked</span>
          <span className="group-count">{notChecked.length}</span>
        </summary>
        <div className="group-body">
          {report.notChecked.length === 0 ? (
            <p className="empty">Every check ran.</p>
          ) : notChecked.length === 0 ? (
            <p className="empty">No not-checked items for this viewer.</p>
          ) : (
            <ul className="not-checked">
              {notChecked.map((item, index) => (
                <li key={`${item.id}-${index}`}>
                  <div className="not-checked-head">
                    <strong>{item.title}</strong>
                    <span className="viewer-label">{VIEWER_LABELS[item.viewer]}</span>
                  </div>
                  <p className="reason">{item.reason}</p>
                </li>
              ))}
            </ul>
          )}
        </div>
      </details>
    </section>
  );
}
