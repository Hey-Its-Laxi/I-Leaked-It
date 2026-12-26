// Plain-text rows for the exposure dossier, shared by the dashboard panel and
// the HTML export so both show the same facts. Display only.

import { describePlace, formatCoordinates, formatUtcOffsetMinutes } from "./map";
import type {
  BrowserExposure,
  ExposureProfile,
  GeoPoint,
  IpExposure,
  LocalExposure,
  VpnSignal,
  WebRtcExposure,
} from "./report";

export interface DossierRow {
  label: string;
  value: string;
  mono?: boolean;
  wide?: boolean;
}

export interface DossierCard {
  title: string;
  rows: DossierRow[];
}

export interface VpnVerdict {
  label: string;
  tone: "leak" | "warning" | "ok" | "unknown";
  detail: string;
}

function present(value: string | null | undefined): string {
  return typeof value === "string" && value.trim() !== "" ? value.trim() : "Not reported";
}

function listOr(items: readonly string[], fallback: string): string {
  return items.length > 0 ? items.join(", ") : fallback;
}

function linesOr(values: readonly string[], fallback = "Not reported"): string {
  return values.length > 0 ? values.join("\n") : fallback;
}

// "Denver, Colorado, US · 39.7392° N, 104.9903° W" from the parts that exist.
export function locationLine(point: GeoPoint | null): string {
  if (!point) {
    return "Not available";
  }
  const place = describePlace(point);
  if (typeof point.latitude === "number" && typeof point.longitude === "number") {
    const coordinates = formatCoordinates(point.latitude, point.longitude);
    return place === coordinates ? coordinates : `${place} · ${coordinates}`;
  }
  return place;
}

export function timeZoneLine(point: GeoPoint | null): string {
  if (!point) {
    return "Not available";
  }
  const zone = point.timeZone;
  const offset =
    typeof point.utcOffsetMinutes === "number"
      ? formatUtcOffsetMinutes(point.utcOffsetMinutes)
      : null;
  if (zone && offset) {
    return `${zone} (${offset})`;
  }
  return zone ?? offset ?? "Not reported";
}

export function ipFlagsLine(ip: IpExposure | null): string {
  if (!ip) {
    return "Not available";
  }
  return ip.flags.length > 0 ? ip.flags.join(", ") : "None listed";
}

export function browserTitle(browser: BrowserExposure): string {
  const name = present(browser.name);
  return browser.version ? `${name} ${browser.version}` : name;
}

export function platformLine(browser: BrowserExposure): string {
  const parts: string[] = [];
  if (browser.os) {
    parts.push(browser.os);
  }
  if (browser.platform) {
    parts.push(`platform ${browser.platform}`);
  }
  if (browser.platformVersion) {
    parts.push(`version ${browser.platformVersion}`);
  }
  return parts.length > 0 ? parts.join(" · ") : "Not reported";
}

export function architectureLine(browser: BrowserExposure): string {
  const parts: string[] = [];
  if (browser.architecture) {
    parts.push(browser.architecture);
  }
  if (browser.bitness) {
    parts.push(`${browser.bitness}-bit`);
  }
  return parts.length > 0 ? parts.join(" / ") : "Not reported";
}

export function deviceLine(browser: BrowserExposure): string {
  const parts: string[] = [];
  if (browser.deviceModel) {
    parts.push(browser.deviceModel);
  }
  if (browser.mobile !== null) {
    parts.push(browser.mobile ? "mobile device" : "not mobile");
  }
  return parts.length > 0 ? parts.join(" · ") : "Not reported";
}

// The stored offset is Date.getTimezoneOffset() (UTC minus local), so the
// UTC offset is its negation.
export function browserTimeZoneLabel(browser: BrowserExposure): string {
  const zone = browser.timeZone;
  const offset = browser.timeZoneOffsetMinutes;
  if (typeof offset === "number" && Number.isFinite(offset)) {
    const offsetText = formatUtcOffsetMinutes(-offset);
    return zone ? `${zone} (${offsetText})` : offsetText;
  }
  return zone ?? "Not reported";
}

export function fontsLine(browser: BrowserExposure): string {
  return browser.fonts.length > 0
    ? `${browser.fonts.length} detected: ${browser.fonts.join(", ")}`
    : "None detected";
}

export function webRtcStateLine(webrtc: WebRtcExposure): string {
  if (webrtc.publicIpMismatch && webrtc.publicAddresses.length > 0) {
    return `MISMATCH: WebRTC exposed ${webrtc.publicAddresses.join(", ")}`;
  }
  if (webrtc.publicAddresses.length > 0) {
    return `Consistent: WebRTC shows ${webrtc.publicAddresses.join(", ")}`;
  }
  return "No public WebRTC address was revealed";
}

export function localDomainLine(local: LocalExposure): string {
  if (!local.domain) {
    return "Not reported";
  }
  return `${local.domain} (${local.partOfDomain ? "domain" : "workgroup"})`;
}

export function servicesLine(local: LocalExposure): string {
  const noun = local.exposedServices === 1 ? "service" : "services";
  return `${local.exposedServices} listening ${noun} on network addresses`;
}

// Builds the six dossier cards in display order.
export function buildDossierCards(exposure: ExposureProfile): DossierCard[] {
  const { ip, webrtc, browser, local } = exposure;
  const networkRows: DossierRow[] = [
    {
      label: "Public IP",
      value: ip ? `${ip.address} (${ip.family})` : "Not available",
      mono: true,
    },
    { label: "Possible location", value: locationLine(ip?.location ?? null), wide: true },
    { label: "IP time zone", value: timeZoneLine(ip?.location ?? null) },
    { label: "ISP", value: present(ip?.isp) },
    { label: "Organization", value: present(ip?.org) },
    { label: "ASN", value: present(ip?.asn), mono: true },
    { label: "Connection type", value: present(ip?.connectionType) },
    { label: "IP reputation flags", value: ipFlagsLine(ip) },
  ];
  const webrtcRows: DossierRow[] = [
    {
      label: "WebRTC public address",
      value: listOr(webrtc.publicAddresses, "None revealed"),
      mono: true,
    },
    {
      label: "Leaked IP location",
      value: webrtc.publicLocation ? locationLine(webrtc.publicLocation) : "No leaked IP location",
      wide: true,
    },
    { label: "Status", value: webRtcStateLine(webrtc), wide: true },
    {
      label: "WebRTC private address",
      value: listOr(webrtc.privateAddresses, "None revealed"),
      mono: true,
    },
    { label: "mDNS local names", value: listOr(webrtc.localNames, "None revealed"), mono: true },
    { label: "Other candidates", value: listOr(webrtc.otherAddresses, "None") },
  ];
  const localRows: DossierRow[] = [
    { label: "Device name", value: present(local.hostname) },
    { label: "Domain / workgroup", value: localDomainLine(local) },
    {
      label: "Local addresses",
      value: listOr(local.addresses, "No active addresses"),
      mono: true,
      wide: true,
    },
    { label: "VPN-like adapters", value: listOr(local.vpnAdapters, "None active") },
    { label: "Reachable services", value: servicesLine(local) },
    { label: "Firewall", value: present(local.firewall), mono: true, wide: true },
  ];
  const machineRows: DossierRow[] = [
    { label: "Browser", value: browserTitle(browser), wide: true },
    { label: "Operating system", value: platformLine(browser) },
    { label: "CPU architecture", value: architectureLine(browser) },
    { label: "Device", value: deviceLine(browser) },
    { label: "Languages", value: listOr(browser.languages, "Not reported") },
    { label: "Browser time zone", value: browserTimeZoneLabel(browser) },
    { label: "Screen", value: present(browser.screen) },
    {
      label: "CPU threads",
      value: browser.threads !== null ? String(browser.threads) : "Not reported",
    },
    {
      label: "Device memory",
      value: browser.deviceMemoryGb !== null ? `${browser.deviceMemoryGb} GB` : "Not reported",
    },
    {
      label: "Touch points",
      value: browser.touchPoints !== null ? String(browser.touchPoints) : "Not reported",
    },
    { label: "Graphics adapter", value: present(browser.gpu), mono: true, wide: true },
    { label: "User agent", value: present(browser.userAgent), mono: true, wide: true },
  ];
  const fingerprintRows: DossierRow[] = [
    { label: "Fingerprint ID", value: present(browser.fingerprintId), mono: true },
    { label: "Canvas hash", value: present(browser.canvasHash), mono: true },
    { label: "Audio hash", value: present(browser.audioHash), mono: true },
    { label: "Fonts", value: fontsLine(browser), wide: true },
    { label: "Client hints", value: linesOr(browser.clientHints), mono: true, wide: true },
  ];
  const privacyRows: DossierRow[] = [
    { label: "Privacy signals", value: linesOr(browser.privacy), mono: true, wide: true },
    { label: "Connection hints", value: linesOr(browser.networkHints), mono: true, wide: true },
  ];
  return [
    { title: "Network identity", rows: networkRows },
    { title: "WebRTC", rows: webrtcRows },
    { title: "Local footprint", rows: localRows },
    { title: "Machine and browser", rows: machineRows },
    { title: "Fingerprint", rows: fingerprintRows },
    { title: "Privacy and connection", rows: privacyRows },
  ];
}

export function vpnVerdict(signals: readonly VpnSignal[]): VpnVerdict {
  if (signals.length === 0) {
    return {
      label: "NO DATA",
      tone: "unknown",
      detail: "This report has no VPN signals.",
    };
  }
  const leaks = signals.filter((signal) => signal.status === "leak").length;
  const warnings = signals.filter((signal) => signal.status === "warning").length;
  const known = signals.filter(
    (signal) => signal.status === "ok" || signal.status === "info",
  ).length;
  const unknown = signals.filter((signal) => signal.status === "unknown").length;
  if (leaks > 0) {
    return {
      label: "LEAK DETECTED",
      tone: "leak",
      detail: `${leaks} leak ${leaks === 1 ? "signal" : "signals"} found. Read the lines below.`,
    };
  }
  if (warnings > 0) {
    return {
      label: "CHECK WARNINGS",
      tone: "warning",
      detail: `${warnings} warning ${warnings === 1 ? "needs" : "need"} a look. A warning is not always a VPN leak.`,
    };
  }
  if (known === 0) {
    return {
      label: "NOT ENOUGH DATA",
      tone: "unknown",
      detail: "The VPN checks could not compare enough data.",
    };
  }
  return {
    label: "NO LEAK SIGNALS",
    tone: "ok",
    detail:
      unknown > 0
        ? "Known signals look consistent. Some checks did not run."
        : "WebRTC, time zone, and IP reputation look consistent.",
  };
}
