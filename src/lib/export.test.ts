import { describe, expect, it } from "vitest";
import {
  SENSITIVE_DATA_WARNING,
  buildHtmlExport,
  buildJsonExport,
  escapeHtml,
} from "./export";
import {
  countSummary,
  emptyExposure,
  type ExposureProfile,
  type Finding,
  type NotCheckedItem,
  type Report,
} from "./report";
import { sampleReport } from "./sampleReport";

function makeSpecialExposure(): ExposureProfile {
  const exposure = emptyExposure();
  const specialPoint = (city: string) => ({
    city,
    region: `Region <b>"R"</b>`,
    country: `Country & 'Co'`,
    countryCode: `CC`,
    latitude: 10,
    longitude: 20,
    timeZone: `Zone <i>'Z'</i>`,
    utcOffsetMinutes: 60,
  });
  exposure.ip = {
    address: `<script>alert("ip")</script>`,
    family: "IPv4",
    isp: `ISP <img onerror="y">`,
    org: `Org & "quoted"`,
    asn: `AS<b>64500</b>`,
    connectionType: `Type 'single'`,
    flags: [`VPN <b>flag</b>`],
    location: specialPoint(`City <script>place</script> & "x"`),
  };
  exposure.webrtc = {
    publicAddresses: [`<script>webrtc</script>`],
    privateAddresses: [`<img onerror="private">`],
    localNames: [`<b>.local</b>`],
    otherAddresses: [`<i>other</i>`],
    publicLocation: specialPoint(`Leak <img onerror="map">`),
    publicIpMismatch: true,
  };
  exposure.browser.name = `<script>browser</script>`;
  exposure.browser.version = `<b>1.0</b>`;
  exposure.browser.os = `OS & "x"`;
  exposure.browser.platform = `<i>plat</i>`;
  exposure.browser.platformVersion = `<script>ver</script>`;
  exposure.browser.architecture = `<b>arch</b>`;
  exposure.browser.bitness = `<i>64</i>`;
  exposure.browser.deviceModel = `<script>model</script>`;
  exposure.browser.mobile = true;
  exposure.browser.userAgent = `<script>ua</script>`;
  exposure.browser.languages = [`<script>lang</script>`];
  exposure.browser.timeZone = `<b>zone</b>`;
  exposure.browser.timeZoneOffsetMinutes = 60;
  exposure.browser.screen = `<i>screen</i>`;
  exposure.browser.gpu = `<b>gpu</b>`;
  exposure.browser.threads = 8;
  exposure.browser.deviceMemoryGb = 8;
  exposure.browser.touchPoints = 10;
  exposure.browser.canvasHash = `<script>canvas</script>`;
  exposure.browser.audioHash = `<b>audio</b>`;
  exposure.browser.fonts = [`<script>font</script>`];
  exposure.browser.fingerprintId = `<i>fp</i>`;
  exposure.browser.clientHints = [`<script>hint</script>`];
  exposure.browser.privacy = [`<img onerror="privacy">`];
  exposure.browser.networkHints = [`<b>net</b>`];
  exposure.local.hostname = `<script>host</script>`;
  exposure.local.domain = `<b>domain</b>`;
  exposure.local.partOfDomain = true;
  exposure.local.addresses = [`<img onerror="local">`];
  exposure.local.vpnAdapters = [`<i>vpn</i>`];
  exposure.local.exposedServices = 2;
  exposure.local.firewall = `<script>firewall</script>`;
  exposure.vpn.signals = [
    {
      id: "vpn.special",
      label: `Signal <script>label</script>`,
      status: "leak",
      detail: `Detail <img onerror="signal"> & "quoted"`,
    },
  ];
  return exposure;
}

function makeSpecialReport(): Report {
  const findings: Finding[] = [
    {
      id: "web.test-special",
      viewer: "website",
      risk: "high",
      title: `Title <script>alert("x")</script> & 'quotes'`,
      observed: `Observed <img onerror="y" data-x="z"> & "double" 'single'`,
      meaning: `Meaning with </article> and <b>tags</b> & more`,
      fix: `Fix with data-url="javascript:void(0)" & <i>markup</i>`,
    },
    {
      id: "device.test-null-fix",
      viewer: "device-only",
      risk: "info",
      title: "Null fix finding",
      observed: "Plain value",
      meaning: "No fix available.",
      fix: null,
    },
  ];
  const notChecked: NotCheckedItem[] = [
    {
      id: "web.special-not-checked",
      viewer: "website",
      title: `Not checked <script> & "title"`,
      reason: `Reason <b>bold</b> & 'reason'`,
    },
  ];
  return {
    schemaVersion: 2,
    appVersion: "0.1.0",
    generatedAt: "2026-12-26T10:15:30Z",
    exposure: makeSpecialExposure(),
    summary: countSummary(findings, notChecked),
    findings,
    notChecked,
  };
}

describe("escapeHtml", () => {
  it("escapes the five HTML-sensitive characters", () => {
    expect(escapeHtml(`<>&"'`)).toBe("&lt;&gt;&amp;&quot;&#39;");
  });

  it("escapes ampersands first and leaves plain text unchanged", () => {
    expect(escapeHtml("a &amp; b")).toBe("a &amp;amp; b");
    expect(escapeHtml("Plain text 123")).toBe("Plain text 123");
  });
});

describe("buildHtmlExport", () => {
  it("starts with a doctype and includes the strict CSP meta tag", () => {
    const html = buildHtmlExport(sampleReport);
    expect(html.startsWith("<!doctype html>")).toBe(true);
    expect(html).toContain(
      `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">`,
    );
  });

  it("contains the exact sensitive-data warning", () => {
    const html = buildHtmlExport(sampleReport);
    expect(html).toContain(SENSITIVE_DATA_WARNING);
    expect(SENSITIVE_DATA_WARNING).toBe(
      "This report contains sensitive data: your public IP, device name, and open ports. Share with care.",
    );
  });

  it("contains the timestamp, app version, and every summary count", () => {
    const html = buildHtmlExport(sampleReport);
    expect(html).toContain("2026-12-26 10:15:30 UTC");
    expect(html).toContain(`datetime="2026-12-26T10:15:30Z"`);
    expect(html).toContain("0.1.0");
    const counts = [
      ...html.matchAll(/<span class="count">(\d+)<\/span><span class="label">([^<]+)<\/span>/g),
    ].map((match) => [match[2], Number(match[1])]);
    expect(counts).toEqual([
      ["High", 1],
      ["Medium", 1],
      ["Low", 2],
      ["Info", 4],
      ["Not checked", 2],
    ]);
  });

  it("contains every finding with all of its fields and risk label", () => {
    const html = buildHtmlExport(sampleReport);
    for (const finding of sampleReport.findings) {
      expect(html).toContain(escapeHtml(finding.title));
      expect(html).toContain(escapeHtml(finding.observed));
      expect(html).toContain(escapeHtml(finding.meaning));
      expect(html).toContain(escapeHtml(finding.fix ?? "No action needed."));
    }
    expect(html).toContain(`<span class="badge risk-high">High</span>`);
    expect(html).toContain(`<span class="badge risk-medium">Medium</span>`);
    expect(html).toContain(`<span class="badge risk-low">Low</span>`);
    expect(html).toContain(`<span class="badge risk-info">Info</span>`);
  });

  it("shows 'No action needed.' when fix is null", () => {
    const html = buildHtmlExport(sampleReport);
    expect(html).toContain(`<dt>Fix</dt><dd class="fix no-fix">No action needed.</dd>`);
  });

  it("puts What it means and Fix behind an info symbol", () => {
    const html = buildHtmlExport(sampleReport);
    expect(html).toContain(`<details class="finding-info">`);
    expect(html).toContain(`<summary class="info-toggle"`);
    expect(html).toContain(`title="What it means and fix"`);
    expect(html).toContain(`<div class="info-panel"><dl>`);
    expect(html).toContain(`<dt>What it means</dt><dd>`);
  });

  it("contains every not-checked item with its reason", () => {
    const html = buildHtmlExport(sampleReport);
    for (const item of sampleReport.notChecked) {
      expect(html).toContain(escapeHtml(item.title));
      expect(html).toContain(escapeHtml(item.reason));
    }
  });

  it("groups findings in viewer order inside expandable groups", () => {
    const html = buildHtmlExport(sampleReport);
    const headings = [...html.matchAll(/<h2>([^<]+)<\/h2>/g)].map((match) => match[1]);
    expect(headings).toEqual(["You, as seen from outside", "VPN leak finder", "Findings"]);
    const groups = [...html.matchAll(/<span class="group-title">([^<]+)<\/span>/g)].map(
      (match) => match[1],
    );
    expect(groups).toEqual([
      "Websites",
      "Internet peers",
      "Local network",
      "This device only",
      "Not checked",
    ]);
    expect(html).toContain(`<details class="viewer-group" open>`);
  });

  it("includes the exposure dossier, location map, and VPN leak finder", () => {
    const html = buildHtmlExport(sampleReport);
    expect(html).toContain("You, as seen from outside");
    expect(html).toContain('class="location-map-svg"');
    expect(html).toContain("PUBLIC IP · Phoenix, Arizona, US");
    expect(html).toContain("VPN leak finder");
    expect(html).toContain("WebRTC public IP");
    expect(html).toContain("AS64500");
    expect(html).toContain("4f2a91c07be35d18");
    expect(html).toContain("CHECK WARNINGS");
    expect(html).toContain('<span class="vpn-badge">WARNING</span>');
    expect(html).toContain("<h3>Fingerprint</h3>");
    expect(html).toContain("<h3>Privacy and connection</h3>");
  });

  it("keeps the findings order inside each viewer group", () => {
    const html = buildHtmlExport(sampleReport);
    const websiteGroup = html.slice(
      html.indexOf(`<span class="group-title">Websites</span>`),
      html.indexOf(`<span class="group-title">Internet peers</span>`),
    );
    const titles = [...websiteGroup.matchAll(/<h3>([^<]+)<\/h3>/g)].map((match) => match[1]);
    expect(titles).toEqual([
      "Request headers",
      "WebRTC connection addresses",
      "Screen size",
    ]);
  });

  it("escapes every inserted value", () => {
    const report = makeSpecialReport();
    const html = buildHtmlExport(report);
    expect(html).not.toContain("<script>");
    expect(html).not.toContain("<img");
    expect(html).not.toContain("<b>");
    expect(html).not.toContain("<i>");
    expect(html).toContain("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; &amp; &#39;quotes&#39;");
    expect(html).toContain("&lt;img onerror=&quot;y&quot; data-x=&quot;z&quot;&gt;");
    expect(html).toContain("&#39;single&#39;");
    expect(html).toContain("&lt;/article&gt;");
    expect(html).toContain("&lt;i&gt;markup&lt;/i&gt;");
    expect(html).toContain("data-url=&quot;javascript:void(0)&quot;");
    expect(html).toContain("Not checked &lt;script&gt; &amp; &quot;title&quot;");
    expect(html).toContain("Reason &lt;b&gt;bold&lt;/b&gt; &amp; &#39;reason&#39;");
    // Exposure dossier, map labels, and VPN signals are escaped too.
    expect(html).toContain("&lt;script&gt;alert(&quot;ip&quot;)&lt;/script&gt;");
    expect(html).toContain("ISP &lt;img onerror=&quot;y&quot;&gt;");
    expect(html).toContain("City &lt;script&gt;place&lt;/script&gt; &amp; &quot;x&quot;");
    expect(html).toContain("AS&lt;b&gt;64500&lt;/b&gt;");
    expect(html).toContain("Signal &lt;script&gt;label&lt;/script&gt;");
    expect(html).toContain("Detail &lt;img onerror=&quot;signal&quot;&gt; &amp; &quot;quoted&quot;");
    expect(html).toContain("&lt;script&gt;host&lt;/script&gt;");
    expect(html).toContain("LEAK");
  });

  it("contains no scripts and no external references", () => {
    for (const report of [sampleReport, makeSpecialReport()]) {
      const html = buildHtmlExport(report);
      const lower = html.toLowerCase();
      expect(lower).not.toContain("<script");
      expect(lower).not.toContain("src=");
      expect(lower).not.toContain("href=");
      expect(lower).not.toContain("<link");
      expect(lower).not.toContain("<img");
      expect(lower).not.toContain("<iframe");
      expect(lower).not.toContain("url(");
      expect(lower).not.toContain("@import");
      expect(lower).not.toContain("http://");
      expect(lower).not.toContain("https://");
    }
  });

  it("handles a report with no findings and no not-checked items", () => {
    const empty: Report = {
      schemaVersion: 2,
      appVersion: "0.1.0",
      generatedAt: "2026-12-26T10:15:30Z",
      exposure: emptyExposure(),
      summary: { high: 0, medium: 0, low: 0, info: 0, notChecked: 0 },
      findings: [],
      notChecked: [],
    };
    const html = buildHtmlExport(empty);
    expect(html).toContain("No findings.");
    expect(html).toContain("Every check ran.");
    expect(html).not.toContain(`class="finding`);
    expect(html).toContain("You, as seen from outside");
    expect(html).toContain("NO LOCATION SIGNAL");
    expect(html).toContain("NO DATA");
    expect(html).toContain("No VPN signals in this report.");
    expect(html).toContain("Not available");
  });
});

describe("buildJsonExport", () => {
  it("is pretty-printed JSON with the schema version", () => {
    const json = buildJsonExport(sampleReport);
    expect(json).toContain("\n  }");
    const parsed = JSON.parse(json) as Report;
    expect(parsed.schemaVersion).toBe(2);
  });

  it("has exactly the spec's top-level fields", () => {
    const parsed = JSON.parse(buildJsonExport(sampleReport)) as Record<string, unknown>;
    expect(Object.keys(parsed)).toEqual([
      "schemaVersion",
      "appVersion",
      "generatedAt",
      "exposure",
      "summary",
      "findings",
      "notChecked",
    ]);
  });

  it("round-trips the exposure profile, including VPN signals and the map location", () => {
    const parsed = JSON.parse(buildJsonExport(sampleReport)) as Report;
    expect(parsed.exposure).toEqual(sampleReport.exposure);
    expect(parsed.exposure.ip?.location?.city).toBe("Phoenix");
    expect(parsed.exposure.vpn.signals).toHaveLength(6);
    expect(Object.keys(parsed.exposure).sort()).toEqual(["browser", "ip", "local", "vpn", "webrtc"]);
  });

  it("round-trips the same findings, risk levels, and summary as the input", () => {
    const parsed = JSON.parse(buildJsonExport(sampleReport)) as Report;
    expect(parsed.findings).toEqual(sampleReport.findings);
    expect(parsed.findings.map((finding) => finding.risk)).toEqual(
      sampleReport.findings.map((finding) => finding.risk),
    );
    expect(parsed.notChecked).toEqual(sampleReport.notChecked);
    expect(parsed.summary).toEqual(sampleReport.summary);
    expect(parsed.appVersion).toBe(sampleReport.appVersion);
    expect(parsed.generatedAt).toBe(sampleReport.generatedAt);
  });

  it("keeps every finding field, including a null fix", () => {
    const parsed = JSON.parse(buildJsonExport(makeSpecialReport())) as Report;
    for (const finding of parsed.findings) {
      expect(Object.keys(finding)).toEqual([
        "id",
        "viewer",
        "risk",
        "title",
        "observed",
        "meaning",
        "fix",
      ]);
    }
    expect(parsed.findings[1].fix).toBeNull();
  });
});
