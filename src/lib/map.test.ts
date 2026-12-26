import { describe, expect, it } from "vitest";
import { buildDossierCards, vpnVerdict } from "./dossier";
import {
  buildLocationMapSvg,
  describePlace,
  formatCoordinates,
  formatUtcOffsetMinutes,
  isLand,
  projectToMap,
} from "./map";
import { emptyExposure, VPN_STATUS_LABELS, type ExposureProfile } from "./report";
import { sampleReport } from "./sampleReport";

describe("location map", () => {
  it("draws land dots and marks the public IP location", () => {
    const svg = buildLocationMapSvg(sampleReport.exposure);
    const circles = svg.match(/<circle /g) ?? [];
    expect(circles.length).toBeGreaterThan(250);
    expect(svg).toContain("PUBLIC IP · Phoenix, Arizona, US");
    // Phoenix: x = (-112.074 + 180) * 2 = 135.9, y = (90 - 33.4484) * 2 = 113.1.
    expect(svg).toContain('cx="135.9" cy="113.1"');
    expect(svg).toContain('class="location-map-svg"');
    expect(svg).toContain('role="img"');
    expect(svg).not.toContain("http://");
    expect(svg).not.toContain("https://");
    expect(svg).not.toContain("href=");
    expect(svg).not.toContain("src=");
    expect(svg).not.toContain("url(");
  });

  it("knows land from ocean and projects coordinates onto the grid", () => {
    expect(isLand(-100, 40)).toBe(true);
    expect(isLand(20, 20)).toBe(true);
    expect(isLand(135, -25)).toBe(true);
    expect(isLand(-30, 0)).toBe(false);
    expect(isLand(-140, -30)).toBe(false);
    expect(projectToMap(-180, 90)).toEqual({ x: 0, y: 0 });
    expect(projectToMap(180, -55)).toEqual({ x: 720, y: 290 });
    expect(formatCoordinates(33.4484, -112.074)).toBe("33.4484° N, 112.0740° W");
    expect(formatCoordinates(-33.8688, 151.2093)).toBe("33.8688° S, 151.2093° E");
    expect(formatUtcOffsetMinutes(-420)).toBe("UTC-07:00");
    expect(formatUtcOffsetMinutes(330)).toBe("UTC+05:30");
    expect(formatUtcOffsetMinutes(0)).toBe("UTC+00:00");
  });

  it("marks a leaked WebRTC IP with a connecting dashed line and location", () => {
    const exposure: ExposureProfile = {
      ...sampleReport.exposure,
      webrtc: {
        ...sampleReport.exposure.webrtc,
        publicAddresses: ["198.51.100.7"],
        publicIpMismatch: true,
        publicLocation: {
          city: "Berlin",
          region: "Berlin",
          country: "Germany",
          countryCode: "DE",
          latitude: 52.52,
          longitude: 13.405,
          timeZone: "Europe/Berlin",
          utcOffsetMinutes: 60,
        },
      },
    };
    const svg = buildLocationMapSvg(exposure);
    expect(svg).toContain("WEBRTC LEAK · Berlin, DE");
    expect(svg).toContain("PUBLIC IP");
    expect(svg).toContain('stroke="#ff5d5d"');
    expect(svg).toContain('stroke-dasharray="5 4"');
    expect(svg).not.toContain("PUBLIC IP · Phoenix");
  });

  it("falls back to a time zone band when there is no geolocation", () => {
    const exposure = emptyExposure();
    exposure.browser.timeZone = "America/New_York";
    // Date.getTimezoneOffset() for UTC-05:00 is +300.
    exposure.browser.timeZoneOffsetMinutes = 300;
    const svg = buildLocationMapSvg(exposure);
    expect(svg).toContain("TIME ZONE ONLY · UTC-05:00 · NOT A LOCATION");
    expect(svg).not.toContain("PUBLIC IP");
    expect(svg).not.toContain("WEBRTC LEAK");
    const empty = buildLocationMapSvg(emptyExposure());
    expect(empty).toContain("NO LOCATION SIGNAL");
    expect(describePlace(null)).toBe("Unknown place");
  });

  it("escapes every label placed on the map", () => {
    const exposure = emptyExposure();
    exposure.ip = {
      address: "203.0.113.9",
      family: "IPv4",
      isp: null,
      org: null,
      asn: null,
      connectionType: null,
      flags: [],
      location: {
        city: `<script>alert("x")</script>`,
        region: `R & 'quoted'`,
        country: null,
        countryCode: null,
        latitude: 0,
        longitude: 0,
        timeZone: null,
        utcOffsetMinutes: null,
      },
    };
    const svg = buildLocationMapSvg(exposure);
    expect(svg).not.toContain("<script>");
    expect(svg).toContain("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;, R &amp; &#39;quoted&#39;");
  });
});

describe("dossier helpers", () => {
  it("builds six cards with the expected facts", () => {
    const cards = buildDossierCards(sampleReport.exposure);
    expect(cards.map((card) => card.title)).toEqual([
      "Network identity",
      "WebRTC",
      "Local footprint",
      "Machine and browser",
      "Fingerprint",
      "Privacy and connection",
    ]);
    const valueOf = (index: number, label: string) =>
      cards[index].rows.find((row) => row.label === label)?.value;

    expect(valueOf(0, "Public IP")).toBe("203.0.113.42 (IPv4)");
    expect(valueOf(0, "Possible location")).toBe(
      "Phoenix, Arizona, US · 33.4484° N, 112.0740° W",
    );
    expect(valueOf(0, "IP time zone")).toBe("America/Phoenix (UTC-07:00)");
    expect(valueOf(0, "ASN")).toBe("AS64500");
    expect(valueOf(0, "IP reputation flags")).toBe("None listed");
    expect(valueOf(1, "Status")).toBe("Consistent: WebRTC shows 203.0.113.42");
    expect(valueOf(1, "WebRTC private address")).toBe("192.168.1.23");
    expect(valueOf(2, "Reachable services")).toBe("6 listening services on network addresses");
    expect(valueOf(2, "Domain / workgroup")).toBe("WORKGROUP (workgroup)");
    expect(valueOf(3, "Browser")).toBe("Microsoft Edge 131.0.0.0");
    expect(valueOf(3, "Operating system")).toBe("Windows · platform Win32 · version 15.0.0");
    expect(valueOf(3, "Browser time zone")).toBe("America/Phoenix (UTC-07:00)");
    expect(valueOf(4, "Fonts")).toBe("4 detected: Arial, Calibri, Segoe UI, Times New Roman");
    expect(valueOf(4, "Fingerprint ID")).toBe("4f2a91c07be35d18");
    expect(valueOf(5, "Privacy signals")).toContain("Do Not Track: not set");
    expect(valueOf(5, "Connection hints")).toContain("Effective connection type: 4g");
  });

  it("shows missing values as not available or not reported", () => {
    const cards = buildDossierCards(emptyExposure());
    const valueOf = (index: number, label: string) =>
      cards[index].rows.find((row) => row.label === label)?.value;
    expect(valueOf(0, "Public IP")).toBe("Not available");
    expect(valueOf(0, "Possible location")).toBe("Not available");
    expect(valueOf(1, "WebRTC public address")).toBe("None revealed");
    expect(valueOf(1, "Status")).toBe("No public WebRTC address was revealed");
    expect(valueOf(3, "Browser")).toBe("Not reported");
    expect(valueOf(4, "Client hints")).toBe("Not reported");
    expect(valueOf(4, "Fingerprint ID")).toBe("Not reported");
    expect(valueOf(5, "Privacy signals")).toBe("Not reported");
    expect(valueOf(5, "Connection hints")).toBe("Not reported");
  });

  it("flags a WebRTC mismatch in the dossier status line", () => {
    const exposure: ExposureProfile = {
      ...sampleReport.exposure,
      webrtc: {
        ...sampleReport.exposure.webrtc,
        publicAddresses: ["198.51.100.7"],
        publicIpMismatch: true,
      },
    };
    const cards = buildDossierCards(exposure);
    expect(cards[1].rows.find((row) => row.label === "Status")?.value).toBe(
      "MISMATCH: WebRTC exposed 198.51.100.7",
    );
  });

  it("picks the VPN verdict from the signal statuses", () => {
    const signal = (status: "leak" | "warning" | "ok" | "info" | "unknown") => ({
      id: "vpn.test",
      label: "Test",
      status,
      detail: "",
    });
    expect(vpnVerdict([])).toMatchObject({ label: "NO DATA", tone: "unknown" });
    expect(vpnVerdict([signal("unknown")])).toMatchObject({
      label: "NOT ENOUGH DATA",
      tone: "unknown",
    });
    expect(vpnVerdict([signal("ok"), signal("info")])).toMatchObject({
      label: "NO LEAK SIGNALS",
      tone: "ok",
    });
    expect(vpnVerdict([signal("ok"), signal("unknown")]).detail).toContain("Some checks did not run");
    expect(vpnVerdict([signal("warning"), signal("ok")])).toMatchObject({
      label: "CHECK WARNINGS",
      tone: "warning",
    });
    expect(vpnVerdict([signal("leak"), signal("warning")])).toMatchObject({
      label: "LEAK DETECTED",
      tone: "leak",
    });
    expect(VPN_STATUS_LABELS).toEqual({
      leak: "LEAK",
      warning: "WARNING",
      ok: "OK",
      info: "INFO",
      unknown: "UNKNOWN",
    });
  });
});
