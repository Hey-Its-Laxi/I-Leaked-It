// Report view types, summary counts, filters, and grouping.
// Shared by the dashboard, the HTML export, and the JSON export.
// Risk levels come from the Rust backend; this file never recalculates them.

export type Viewer = "website" | "internet-peer" | "local-network" | "device-only";
export type Risk = "info" | "low" | "medium" | "high";

export interface Finding {
  id: string;
  viewer: Viewer;
  risk: Risk;
  title: string;
  observed: string;
  meaning: string;
  fix: string | null;
}

export interface NotCheckedItem {
  id: string;
  viewer: Viewer;
  title: string;
  reason: string;
}

export interface Summary {
  high: number;
  medium: number;
  low: number;
  info: number;
  notChecked: number;
}

export type VpnStatus = "leak" | "warning" | "ok" | "info" | "unknown";

// Approximate place from IP geolocation. Coarse and can be wrong.
export interface GeoPoint {
  city: string | null;
  region: string | null;
  country: string | null;
  countryCode: string | null;
  latitude: number | null;
  longitude: number | null;
  timeZone: string | null;
  utcOffsetMinutes: number | null;
}

// What websites can look up about the public IP address.
export interface IpExposure {
  address: string;
  family: string;
  isp: string | null;
  org: string | null;
  asn: string | null;
  connectionType: string | null;
  flags: string[];
  location: GeoPoint | null;
}

// Addresses the browser revealed through WebRTC.
export interface WebRtcExposure {
  publicAddresses: string[];
  privateAddresses: string[];
  localNames: string[];
  otherAddresses: string[];
  publicLocation: GeoPoint | null;
  publicIpMismatch: boolean;
}

// Browser and hardware values a website can read from page APIs.
export interface BrowserExposure {
  name: string | null;
  version: string | null;
  os: string | null;
  platform: string | null;
  architecture: string | null;
  bitness: string | null;
  platformVersion: string | null;
  deviceModel: string | null;
  mobile: boolean | null;
  userAgent: string | null;
  languages: string[];
  timeZone: string | null;
  timeZoneOffsetMinutes: number | null;
  screen: string | null;
  gpu: string | null;
  threads: number | null;
  deviceMemoryGb: number | null;
  touchPoints: number | null;
  canvasHash: string | null;
  audioHash: string | null;
  fonts: string[];
  fingerprintId: string | null;
  clientHints: string[];
  privacy: string[];
  networkHints: string[];
}

// Local network facts and counts visible to devices on the same network.
export interface LocalExposure {
  hostname: string | null;
  domain: string | null;
  partOfDomain: boolean;
  addresses: string[];
  vpnAdapters: string[];
  exposedServices: number;
  firewall: string | null;
}

export interface VpnSignal {
  id: string;
  label: string;
  status: VpnStatus;
  detail: string;
}

export interface VpnExposure {
  signals: VpnSignal[];
}

// "You, as seen from outside": display data for the top dossier, the map,
// and the VPN leak finder. Risk levels still come only from findings.
export interface ExposureProfile {
  ip: IpExposure | null;
  webrtc: WebRtcExposure;
  browser: BrowserExposure;
  local: LocalExposure;
  vpn: VpnExposure;
}

export interface Report {
  schemaVersion: 2;
  appVersion: string;
  generatedAt: string;
  exposure: ExposureProfile;
  summary: Summary;
  findings: Finding[];
  notChecked: NotCheckedItem[];
}

export const VPN_STATUS_LABELS: Record<VpnStatus, string> = {
  leak: "LEAK",
  warning: "WARNING",
  ok: "OK",
  info: "INFO",
  unknown: "UNKNOWN",
};

// Empty exposure profile for tests and for reports with no exposure data.
export function emptyExposure(): ExposureProfile {
  return {
    ip: null,
    webrtc: {
      publicAddresses: [],
      privateAddresses: [],
      localNames: [],
      otherAddresses: [],
      publicLocation: null,
      publicIpMismatch: false,
    },
    browser: {
      name: null,
      version: null,
      os: null,
      platform: null,
      architecture: null,
      bitness: null,
      platformVersion: null,
      deviceModel: null,
      mobile: null,
      userAgent: null,
      languages: [],
      timeZone: null,
      timeZoneOffsetMinutes: null,
      screen: null,
      gpu: null,
      threads: null,
      deviceMemoryGb: null,
      touchPoints: null,
      canvasHash: null,
      audioHash: null,
      fonts: [],
      fingerprintId: null,
      clientHints: [],
      privacy: [],
      networkHints: [],
    },
    local: {
      hostname: null,
      domain: null,
      partOfDomain: false,
      addresses: [],
      vpnAdapters: [],
      exposedServices: 0,
      firewall: null,
    },
    vpn: { signals: [] },
  };
}

export const RISK_ORDER: readonly Risk[] = ["high", "medium", "low", "info"];

export const VIEWER_ORDER: readonly Viewer[] = [
  "website",
  "internet-peer",
  "local-network",
  "device-only",
];

export const RISK_LABELS: Record<Risk, string> = {
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

export const VIEWER_LABELS: Record<Viewer, string> = {
  website: "Websites",
  "internet-peer": "Internet peers",
  "local-network": "Local network",
  "device-only": "This device only",
};

export type RiskFilter = Risk | "all";
export type ViewerFilter = Viewer | "all";

export interface ReportFilters {
  risk: RiskFilter;
  viewer: ViewerFilter;
}

export const ALL_FILTERS: ReportFilters = { risk: "all", viewer: "all" };

export function countSummary(
  findings: readonly Finding[],
  notChecked: readonly NotCheckedItem[],
): Summary {
  const summary: Summary = {
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
    notChecked: notChecked.length,
  };
  for (const finding of findings) {
    summary[finding.risk] += 1;
  }
  return summary;
}

export function filterFindings(
  findings: readonly Finding[],
  filters: ReportFilters,
): Finding[] {
  return findings.filter(
    (finding) =>
      (filters.risk === "all" || finding.risk === filters.risk) &&
      (filters.viewer === "all" || finding.viewer === filters.viewer),
  );
}

export function filterNotChecked(
  items: readonly NotCheckedItem[],
  viewer: ViewerFilter,
): NotCheckedItem[] {
  if (viewer === "all") {
    return [...items];
  }
  return items.filter((item) => item.viewer === viewer);
}

export interface FindingGroup {
  viewer: Viewer;
  label: string;
  findings: Finding[];
}

export function groupByViewer(findings: readonly Finding[]): FindingGroup[] {
  const groups: FindingGroup[] = [];
  for (const viewer of VIEWER_ORDER) {
    const inGroup = findings.filter((finding) => finding.viewer === viewer);
    if (inGroup.length > 0) {
      groups.push({ viewer, label: VIEWER_LABELS[viewer], findings: inGroup });
    }
  }
  return groups;
}

export function formatFix(fix: string | null): string {
  return fix ?? "No action needed.";
}

// Formats an ISO-8601 timestamp as "YYYY-MM-DD HH:MM:SS UTC".
// Invalid input is returned unchanged so exports never invent a time.
export function formatUtcTimestamp(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return iso;
  }
  const pad = (value: number) => String(value).padStart(2, "0");
  return (
    `${date.getUTCFullYear()}-${pad(date.getUTCMonth() + 1)}-${pad(date.getUTCDate())} ` +
    `${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())}:${pad(date.getUTCSeconds())} UTC`
  );
}
