import {
  countSummary,
  type ExposureProfile,
  type Finding,
  type NotCheckedItem,
  type Report,
} from "./report";

// Anonymized sample data for UI development and tests. No real user values.

const sampleFindings: Finding[] = [
  {
    id: "web.headers",
    viewer: "website",
    risk: "info",
    title: "Request headers",
    observed: "Accept-Language: en-US,en;q=0.9\nUser-Agent: Mozilla/5.0",
    meaning:
      "A website receives these headers with every request. They show your language and browser.",
    fix: "If you want to send less detail, use a browser with privacy protections or an extension that changes request headers.",
  },
  {
    id: "web.webrtc",
    viewer: "website",
    risk: "medium",
    title: "WebRTC connection addresses",
    observed: "192.168.1.23 (private IPv4)",
    meaning:
      "A website can use WebRTC to learn your address on the local network. This helps identify your network.",
    fix: "Turn off WebRTC in your browser settings or use an extension that blocks it.",
  },
  {
    id: "web.screen",
    viewer: "website",
    risk: "low",
    title: "Screen size",
    observed: "1920 x 1080, pixel ratio 1, color depth 24",
    meaning:
      "Websites see your screen size. It adds detail to your browser fingerprint.",
    fix: null,
  },
  {
    id: "net.p2p-clients.none",
    viewer: "internet-peer",
    risk: "info",
    title: "BitTorrent clients",
    observed: "No known BitTorrent client is running.",
    meaning:
      "A direct peer would see your public IP, listening port, and client name and version.",
    fix: null,
  },
  {
    id: "net.listeners.tcp.445.all-interfaces",
    viewer: "local-network",
    risk: "high",
    title: "SMB file sharing listens on all interfaces",
    observed:
      "Protocol: TCP\nPort: 445 (SMB file sharing)\nAddress scope: all interfaces\nAddresses: 0.0.0.0, ::\nProcess: System",
    meaning:
      "Other devices on your local network can try to connect to this port on every network adapter. A firewall profile is off, so Windows is not blocking connections.",
    fix: "Turn on the Windows firewall for every profile, or stop the service that owns this port.",
  },
  {
    id: "net.listeners.loopback",
    viewer: "local-network",
    risk: "info",
    title: "Loopback-only services",
    observed: "2 loopback-only TCP listeners",
    meaning:
      "These services accept connections from this computer only. Other devices cannot reach them.",
    fix: null,
  },
  {
    id: "net.dns",
    viewer: "device-only",
    risk: "low",
    title: "DNS servers",
    observed: "192.168.1.1 (private)",
    meaning:
      "Your DNS servers resolve every domain you visit. The list stays on this computer.",
    fix: null,
  },
  {
    id: "net.firewall",
    viewer: "device-only",
    risk: "info",
    title: "Firewall",
    observed:
      "Private: on, default inbound action: Block\nPublic: off, default inbound action: Block",
    meaning:
      "One or more active firewall profiles are off, so Windows is not blocking incoming connections on those networks.",
    fix: "Turn on the Windows firewall for every network profile in Windows Security.",
  },
];

const sampleNotChecked: NotCheckedItem[] = [
  {
    id: "web.webgpu",
    viewer: "website",
    title: "WebGPU graphics details",
    reason: "No WebGPU adapter is available in this browser.",
  },
  {
    id: "web.cookies",
    viewer: "website",
    title: "Cookies",
    reason: "The test page did not report the cookie setting.",
  },
];

const sampleExposure: ExposureProfile = {
  ip: {
    address: "203.0.113.42",
    family: "IPv4",
    isp: "Example Fiber",
    org: "Example Fiber Networks",
    asn: "AS64500",
    connectionType: "Broadband",
    flags: [],
    location: {
      city: "Denver",
      region: "Colorado",
      country: "United States",
      countryCode: "US",
      latitude: 39.7392,
      longitude: -104.9903,
      timeZone: "America/Denver",
      utcOffsetMinutes: -420,
    },
  },
  webrtc: {
    publicAddresses: ["203.0.113.42"],
    privateAddresses: ["192.168.1.23"],
    localNames: ["7d1f3c9a2b4e.local"],
    otherAddresses: [],
    publicLocation: null,
    publicIpMismatch: false,
  },
  browser: {
    name: "Microsoft Edge",
    version: "131.0.0.0",
    os: "Windows",
    platform: "Win32",
    architecture: "x86",
    bitness: "64",
    platformVersion: "15.0.0",
    deviceModel: null,
    mobile: false,
    userAgent:
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
    languages: ["en-US", "en"],
    timeZone: "America/Denver",
    timeZoneOffsetMinutes: 420,
    screen: "1920 x 1080, pixel ratio 1, color depth 24",
    gpu: "Google Inc. (Intel) / ANGLE (Intel, Intel(R) UHD Graphics 620 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    threads: 8,
    deviceMemoryGb: 8,
    touchPoints: 10,
    canvasHash: "9f2c4b7e1a6d0358",
    audioHash: "3c7d1e9a5b2f4068",
    fonts: ["Arial", "Calibri", "Segoe UI", "Times New Roman"],
    fingerprintId: "4f2a91c07be35d18",
    clientHints: [
      "Brands: Microsoft Edge 131, Chromium 131, Not_A Brand 24",
      "Platform: Windows 15.0.0",
      "Architecture: x86, bitness: 64",
      "Mobile: no",
    ],
    privacy: [
      "Global Privacy Control: off",
      "Do Not Track: not set",
      "localStorage: available",
      "IndexedDB: available",
      "Built-in PDF viewer: on",
    ],
    networkHints: [
      "Effective connection type: 4g",
      "Downlink estimate: 10 Mbps",
      "Round-trip time estimate: 50 ms",
      "Data saver: off",
    ],
  },
  local: {
    hostname: "DESKTOP-EXAMPLE",
    domain: "WORKGROUP",
    partOfDomain: false,
    addresses: ["192.168.1.23 (private)", "fe80::1234:5678:9abc:def0 (private)"],
    vpnAdapters: [],
    exposedServices: 6,
    firewall: "Private: on, default inbound action: Block\nPublic: off, default inbound action: Block",
  },
  vpn: {
    signals: [
      {
        id: "vpn.public-ip-consistency",
        label: "WebRTC public IP",
        status: "ok",
        detail: "WebRTC shows the same public IP as your normal connection (203.0.113.42).",
      },
      {
        id: "vpn.webrtc-private-address",
        label: "WebRTC private address",
        status: "warning",
        detail: "WebRTC revealed a private address on your local network: 192.168.1.23.",
      },
      {
        id: "vpn.time-zone",
        label: "Time zone vs public IP",
        status: "ok",
        detail: "Browser time zone matches the public IP location (UTC-07:00).",
      },
      {
        id: "vpn.ip-reputation",
        label: "IP reputation",
        status: "ok",
        detail: "The public IP has no VPN, proxy, Tor, or data center flags.",
      },
      {
        id: "vpn.adapter",
        label: "VPN adapters",
        status: "info",
        detail: "No active VPN-like adapters were found.",
      },
      {
        id: "vpn.local-hostname",
        label: "Local hostname",
        status: "info",
        detail: "Local network name: DESKTOP-EXAMPLE.",
      },
    ],
  },
};

export const sampleReport: Report = {
  schemaVersion: 2,
  appVersion: "0.1.0",
  generatedAt: "2026-12-26T10:15:30Z",
  exposure: sampleExposure,
  summary: countSummary(sampleFindings, sampleNotChecked),
  findings: sampleFindings,
  notChecked: sampleNotChecked,
};
