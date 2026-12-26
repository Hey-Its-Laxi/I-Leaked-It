import { describe, expect, it } from "vitest";
import {
  ALL_FILTERS,
  RISK_LABELS,
  RISK_ORDER,
  VIEWER_LABELS,
  VIEWER_ORDER,
  countSummary,
  filterFindings,
  filterNotChecked,
  formatFix,
  formatUtcTimestamp,
  groupByViewer,
  type Finding,
} from "./report";
import { sampleReport } from "./sampleReport";

describe("report helpers", () => {
  it("counts findings by risk and not-checked items", () => {
    const summary = countSummary(sampleReport.findings, sampleReport.notChecked);
    expect(summary).toEqual({
      high: 1,
      medium: 1,
      low: 2,
      info: 4,
      notChecked: 2,
    });
  });

  it("returns zero counts for an empty report", () => {
    expect(countSummary([], [])).toEqual({
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
      notChecked: 0,
    });
  });

  it("filters findings by risk", () => {
    const filtered = filterFindings(sampleReport.findings, {
      risk: "low",
      viewer: "all",
    });
    expect(filtered.map((finding) => finding.id)).toEqual([
      "web.screen",
      "net.dns",
    ]);
  });

  it("filters findings by viewer", () => {
    const filtered = filterFindings(sampleReport.findings, {
      risk: "all",
      viewer: "website",
    });
    expect(filtered.map((finding) => finding.id)).toEqual([
      "web.headers",
      "web.webrtc",
      "web.screen",
    ]);
  });

  it("filters findings by risk and viewer together", () => {
    const filtered = filterFindings(sampleReport.findings, {
      risk: "info",
      viewer: "device-only",
    });
    expect(filtered.map((finding) => finding.id)).toEqual(["net.firewall"]);
  });

  it("keeps all findings with the all filters", () => {
    expect(filterFindings(sampleReport.findings, ALL_FILTERS)).toHaveLength(
      sampleReport.findings.length,
    );
  });

  it("filters not-checked items by viewer", () => {
    const websiteItems = filterNotChecked(sampleReport.notChecked, "website");
    expect(websiteItems).toHaveLength(2);
    expect(filterNotChecked(sampleReport.notChecked, "device-only")).toEqual(
      [],
    );
    expect(filterNotChecked(sampleReport.notChecked, "all")).toHaveLength(2);
  });

  it("groups findings in viewer order and skips empty groups", () => {
    const groups = groupByViewer(sampleReport.findings);
    expect(groups.map((group) => group.viewer)).toEqual([
      "website",
      "internet-peer",
      "local-network",
      "device-only",
    ]);
    expect(groups[0].label).toBe("Websites");
    expect(groups[0].findings).toHaveLength(3);
    expect(groupByViewer([])).toEqual([]);
  });

  it("orders viewers and labels them", () => {
    expect(VIEWER_ORDER).toEqual([
      "website",
      "internet-peer",
      "local-network",
      "device-only",
    ]);
    expect(VIEWER_ORDER.map((viewer) => VIEWER_LABELS[viewer])).toEqual([
      "Websites",
      "Internet peers",
      "Local network",
      "This device only",
    ]);
  });

  it("orders and labels risk levels", () => {
    expect(RISK_ORDER).toEqual(["high", "medium", "low", "info"]);
    expect(RISK_ORDER.map((risk) => RISK_LABELS[risk])).toEqual([
      "High",
      "Medium",
      "Low",
      "Info",
    ]);
  });

  it("shows text for a missing fix", () => {
    expect(formatFix(null)).toBe("No action needed.");
    expect(formatFix("Turn on the firewall.")).toBe("Turn on the firewall.");
  });

  it("formats UTC timestamps", () => {
    expect(formatUtcTimestamp("2026-12-26T10:15:30Z")).toBe(
      "2026-12-26 10:15:30 UTC",
    );
    expect(formatUtcTimestamp("2026-01-02T03:04:05.678Z")).toBe(
      "2026-01-02 03:04:05 UTC",
    );
    expect(formatUtcTimestamp("not a date")).toBe("not a date");
  });

  it("does not treat not-checked items as findings", () => {
    const findings: Finding[] = [];
    const summary = countSummary(findings, sampleReport.notChecked);
    expect(summary.high).toBe(0);
    expect(summary.notChecked).toBe(2);
  });
});
