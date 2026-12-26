# Spec: I Leaked It — V1 + schema 2 exposure upgrade

Status: V1 approved by the human on 2026-12-25. Schema 2 upgrade (exposure dossier, location map, VPN leak finder) and the dashboard/export look upgrade (expandable viewer groups, info (i) symbols, dark theme, Settings button) added on 2026-12-26 on the human's request.

## Objective

Build "I Leaked It" (tagline: "See what I tell websites."): a local desktop app for Windows 11 that shows what the user's browser and computer reveal to websites, internet peers, and devices on the same local network. The checks run from the user's own machine, and the report stays on that machine unless the user exports it.

**Problem.** Leak-test websites show some of this data, but the user must trust a third-party site. A local app removes that third party. Its source is open, so anyone can read what it does.

**Users.** People who want to see their own exposure, for example before and after changing browser, VPN, firewall, or P2P settings. The primary V1 user runs the app on a Windows 11 PC without admin rights.

**One capability in V1.** A local exposure report. Website checks and network/P2P checks are two check families that feed the same report, risk rules, and exports. Connectors (connected accounts and OAuth apps) are not in V1; see Out of Scope.

**Product principles**

1. Local-first: the report stays in memory on the PC until the user exports it.
2. Read-only: the app changes no setting, opens no network listener for others, requests no permission, and makes no outbound request other than the three disclosed external lookups (IP echo, geolocation, STUN).
3. Honest labels: every finding says who can see the value. Missing data is "Not checked" with a reason, never a guess.
4. Plain language: each finding says what was seen, why it matters, and what to do.

## V1 Checks

### Website checks

The app serves a test page from `http://127.0.0.1:<random port>` (a loopback address: reachable only from this computer) and opens it in the system default browser. The page runs the checks on load, posts one JSON result back to the app, and shows "You can close this tab."

| Check id | What it reports | Viewer | Risk |
|---|---|---|---|
| `web.headers` | Request headers the test server received (User-Agent, Accept-Language, client hints, DNT/GPC, and so on). Cookie, Authorization, and the scan token are removed. | website | info |
| `web.user-agent` | Exact `navigator.userAgent` string. | website | info |
| `web.browser` | Browser name and version, and OS/platform as reported to pages. | website | info |
| `web.client-hints` | User-Agent Client Hints when the browser provides them: brands, full versions, platform and version, architecture, bitness, device model, mobile flag. | website | info |
| `web.languages` | Preferred languages. | website | info |
| `web.timezone` | Time zone and UTC offset. | website | info |
| `web.screen` | Screen size, pixel ratio, color depth. | website | low |
| `web.hardware` | CPU thread count, device memory when exposed, touch points. | website | low |
| `web.cookies` | Whether the browser accepts cookies. | website | info |
| `web.privacy-signals` | Global Privacy Control, Do Not Track, localStorage and IndexedDB availability, built-in PDF viewer flag. | website | info |
| `web.network-hints` | Network Information API: effective connection type, downlink and round-trip estimates, data saver flag. | website | low |
| `web.canvas` | Whether canvas readback works, plus a short SHA-256 hash of the rendered image (a "canvas fingerprint": a value that can help track a browser). | website | low |
| `web.webgl` | WebGL vendor and renderer strings (graphics card and driver hints). | website | low |
| `web.audio` | Whether OfflineAudioContext rendering works, plus a short SHA-256 hash of a fixed rendered tone (an "audio fingerprint"). | website | low |
| `web.webgpu` | Whether WebGPU has an adapter, plus vendor, architecture, device, and description strings. | website | low |
| `web.fonts` | Font names detected by text width measurement against base font families. | website | low |
| `web.fingerprint` | A 64-bit FNV-1a fingerprint ID built from at least five reported browser traits. | website | low |
| `web.webrtc` | Connection addresses gathered by a WebRTC test to the configured STUN server. | website | medium if a private IPv4/IPv6 address appears; info if only masked `.local` names or public addresses appear; not checked on timeout |
| `web.public-ip` | Public IPv4 (and IPv6 when available) from the configured IP echo endpoint, plus: any website can look up your approximate location from this address. | website | info |
| `web.location` | Approximate location from the configured geolocation endpoint: city, region, country, coordinates, time zone, UTC offset. An estimate, never exact. | website | info |
| `web.ip-details` | ISP, organization, ASN, connection type, and reputation flags (VPN, proxy, Tor, data center, mobile) for the public IP. | website | low if flagged as VPN, proxy, or Tor; info otherwise |
| `vpn.public-ip-mismatch` | The WebRTC public IP differs from the normal public IP. Shows both addresses and, when available, the WebRTC IP location. | website | high |
| `vpn.time-zone-mismatch` | The browser UTC offset differs from the public IP location UTC offset by more than 30 minutes. | website | medium |

The IP echo endpoint, the geolocation endpoint (which also looks up any differing WebRTC public IP), and the STUN server (a service that helps two peers find each other's public address) see the user's public IP. The geolocation URL may be left empty to turn the location lookup off.

### Network checks

These run in the Rust backend and only read OS state. They need no admin rights. When a value is not readable without admin rights, the finding says so instead of failing the scan.

| Check id | What it reports | Viewer | Risk |
|---|---|---|---|
| `net.hostname` | Device hostname and workgroup or domain. | local-network | low |
| `net.interfaces` | Active interfaces: name, IPv4/IPv6 addresses, private/public class, default gateway, VPN adapter present. | local-network | info |
| `net.dns` | DNS servers per active interface and whether each is private or public. | device-only | low |
| `net.firewall` | Active firewall profile(s), on/off, and default inbound action when readable. Shows "not readable without admin" otherwise. | device-only | info |
| `net.listeners` | Each TCP listener on a non-loopback address, plus UDP listeners on ports 137, 1900, 5353, 5355. Shows port, address scope (one interface or all interfaces), process name when readable, and known service label (SMB, RDP, mDNS, LLMNR, NetBIOS, SSDP, and so on). Loopback-only TCP listeners are collapsed into one summary item. | local-network | loopback summary: info; any listener with firewall on or unknown: medium; a listener on all interfaces while any active firewall profile is off: high |
| `net.p2p-clients` | Known BitTorrent clients that are running (default list: qBittorrent, uTorrent, BitTorrent, Transmission, Deluge, Vuze), with listening ports and scope. States what a direct peer can see: public IP, listening port, client name and version. | internet-peer | no client or no listener: info; listening with firewall on or unknown: medium; listening on all interfaces while any active firewall profile is off: high |

The app does not contact trackers, DHT, or peers. The P2P finding explains what a peer would see if one connects. Direct WebRTC peer exposure comes from `web.webrtc`.

### Risk rules (single source of truth)

| Level | Meaning |
|---|---|
| info | Visible by design, or no exposure. |
| low | Narrows identity or gives tracking or hardware hints; grants no network access. |
| medium | Exposes a network detail to a remote viewer, a listening service is reachable from the local network while the firewall is on or unknown, or the browser time zone differs from the public IP location by more than 30 minutes. |
| high | A listener on all interfaces while any active firewall profile is off, so other devices can connect without an allow rule; or WebRTC reveals a different public IP than the normal connection (a VPN or proxy leak). |

- Risk is computed in one rule module in Rust. TypeScript shows the level it receives and never recalculates it.
- VPN leak rules: `vpn_leak_risk` gives high for a WebRTC public IP mismatch and medium for a time zone mismatch; `ip_reputation_risk` gives low for VPN, proxy, or Tor flags and info otherwise.
- Unknown firewall state never lowers a finding. It counts as "not confirmed on".
- "Not checked" is not a finding and does not count toward risk totals.
- Every finding has `meaning` and `fix`. `fix` is one suggestion with a place to change it when one exists, or `null`; the UI shows "No action needed." for `null`.

## How a Scan Runs

1. "Run scan" starts the Rust local checks and the loopback test server in parallel. The server binds `127.0.0.1` on an OS-assigned port with a random per-run token.
2. The app opens the test page URL in the default browser. The page posts its result to `/result` with the token in a header. The server accepts one valid POST, answers 403 to a missing or wrong token, and ignores later POSTs.
3. The page runs without user clicks, then shows "You can close this tab."
4. The scan waits up to 30 seconds for the browser result. On timeout, all browser-based web checks appear under "Not checked" with a reason; local checks still show, and `web.public-ip` still runs.
5. The server stops when the result arrives, on timeout, and on app exit. A new scan replaces the report.
6. The app saves no scan history; closing it discards the report unless exported. Settings (endpoints, offline mode) are saved in the Tauri app config folder.
7. The test page uses a strict Content-Security-Policy: `default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'`. It loads no third-party asset and has no analytics.
8. External traffic is limited to three configurable endpoints, all shown in Settings and README:
   - an HTTPS IP echo endpoint (for `web.public-ip`);
   - an HTTPS geolocation endpoint (for `web.location` and `web.ip-details`; also asked about a differing WebRTC public IP for the map and VPN leak finder; an empty URL turns it off);
   - a STUN server (for `web.webrtc`).
   Offline mode turns all three off. `web.public-ip`, `web.location`, and `web.webrtc` then show "Not checked"; all other checks still run. Geolocation, the WebRTC summary, the VPN leak finder, and the exposure profile are assembled after the browser, echo, and collector steps.
9. The system default browser is used on purpose: the result should match the browser the user really uses. If that browser blocks the page or scripts, web checks show "Not checked".

## Exports and Dashboard

- **Dashboard:** Settings open from the Settings button next to Run scan. The dashboard uses the same dark theme as the exposure dossier. At the top, the exposure dossier ("You, as seen from outside") with the dot-matrix location map and six cards, then the VPN leak finder; below that, summary counts (high, medium, low, info, not checked), filters by risk and viewer, findings in expandable groups by viewer (closed by default), and Not checked as an expandable group. Each finding shows the risk badge, viewer, title, and observed value; an info (i) symbol opens "What it means" and "Fix". The whole finding block, summary tile, and VPN finder block carry their risk or verdict color, not only a side bar. Risk has a text label, not only a color.
- **HTML export:** one self-contained file; inline CSS only; no scripts, no external requests, and no links. Uses the same dark theme. Contains timestamp, app version, warnings, exposure dossier, inline SVG location map, VPN leak finder, summary tiles, findings in expandable viewer groups (open by default), and an expandable Not checked group. "What it means" and "Fix" sit behind an info (i) symbol. Starts with a warning: "This report contains sensitive data: your public IP, device name, and open ports. Share with care."
- **JSON export:** `schemaVersion: 2`, same data as the dashboard and HTML export:
  - top level: `schemaVersion`, `appVersion`, `generatedAt`, `exposure`, `summary`, `findings`, `notChecked`;
  - `exposure`: `ip`, `webrtc`, `browser`, `local`, `vpn`; display data only, with no risk levels; `vpn.signals` items carry `id`, `label`, `status` (`leak`, `warning`, `ok`, `info`, or `unknown`), and `detail`;
  - each finding: `id`, `viewer`, `risk`, `title`, `observed`, `meaning`, `fix`;
  - each not-checked item: `id`, `viewer`, `title`, `reason`.

### Exposure dossier and location map

- The dossier shows what outsiders can take: public IP and its approximate location, ISP/org/ASN and flags, WebRTC public/private addresses and local names, any leaked WebRTC IP location, browser and hardware profile, screen, GPU, fingerprint ID, canvas/audio hashes, fonts, client hints, privacy signals, connection hints, and the local footprint (hostname, domain or workgroup, local addresses, VPN-like adapters, reachable service count, firewall summary). VPN-like adapters include adapters whose name or description has a VPN keyword and connected Windows remote-access VPN connections (IKEv2, L2TP, SSTP, PPTP), which `Get-NetAdapter` does not list.
- The map is a hand-built dot-matrix world map (no tile server, no images, no external requests). It marks the public IP location in amber and a leaked WebRTC IP location in red with a dashed line. When no geolocation exists, it falls back to a time zone longitude band (UTC offset hours times 15 degrees) and labels it "not a location".
- The dossier and map are display data built in Rust (`checks/exposure.rs`) and rendered from `exposure`; risk levels stay only in findings.

Exports contain exactly the same findings and risk levels as the dashboard.

## Tech Stack

- **Tauri 2** (latest stable at install): Windows desktop shell and NSIS installer.
- **Rust 1.98.1** (installed): scan orchestration, OS read-only checks, loopback HTTP server, risk rules, report assembly. Crates: `tauri`, `tauri-plugin-opener`, `tauri-plugin-dialog`, `serde`, `serde_json`, `tiny_http`, `ureq`, `getrandom`. OS data comes from Windows 11 built-in facilities with no extra runtime install; the exact method per check is chosen in the Plan.
- **TypeScript + React + Vite** (latest stable at install, pinned in `package-lock.json`): dashboard UI, filters, export builders.
- **Vitest:** TypeScript unit tests.
- **License:** MIT.
- No telemetry, updater, analytics, or admin manifest.

## Commands

```
Install:   npm install
Dev:       npm run tauri dev
Build:     npm run tauri build          # NSIS installer under src-tauri/target/release/bundle/nsis/
Typecheck: npm run typecheck            # tsc --noEmit
UI tests:  npm test                     # vitest run
Rust fmt:  cargo fmt --manifest-path src-tauri/Cargo.toml --check
Rust lint: cargo clippy --manifest-path src-tauri/Cargo.toml -- -D warnings
Rust tests: cargo test --manifest-path src-tauri/Cargo.toml
```

## Project Structure

```
SPEC.md                       this document
README.md                     what the app checks, external endpoints, build/run steps, limits
LICENSE                       MIT
package.json, vite.config.ts, tsconfig.json, index.html
src/                          React + TypeScript dashboard
src/lib/report.ts             report and exposure view types, summary counts, filters
src/lib/map.ts                dot-matrix world map SVG builder and place formatting
src/lib/dossier.ts            dossier rows and VPN verdict helpers
src/lib/export.ts             HTML and JSON export builders
src/lib/*.test.ts             Vitest tests
src/components/               dashboard, finding card, settings, exposure dossier, location map, VPN leak finder
src-tauri/                    Rust backend and Tauri config
src-tauri/Cargo.toml
src-tauri/tauri.conf.json
src-tauri/capabilities/       minimal window and opener permissions (loopback URL only)
src-tauri/src/main.rs         app entry
src-tauri/src/lib.rs          Tauri commands: run scan, get report, get/set settings
src-tauri/src/report.rs       Report and Finding models (camelCase JSON)
src-tauri/src/rules.rs        deterministic risk rules
src-tauri/src/test_server.rs  loopback server, token check, CSP headers
src-tauri/src/checks/         web result processing, geolocation, VPN leak finder, exposure profile, interfaces, DNS, firewall, listeners, P2P clients
src-tauri/test-page/          page served at 127.0.0.1, bundled into the binary
src-tauri/tests/              Rust tests and anonymized fixtures
```

## Code Style

```ts
// src/lib/report.ts - types shared by the dashboard, HTML export, and JSON export.
export type Viewer = "website" | "internet-peer" | "local-network" | "device-only";
export type Risk = "info" | "low" | "medium" | "high";

export interface Finding {
  id: string;          // stable, e.g. "web.webrtc.private-ip"
  viewer: Viewer;
  risk: Risk;
  title: string;       // short, plain language
  observed: string;    // exact value or short summary
  meaning: string;     // who can see it and why it matters
  fix: string | null;  // one concrete step, or null
}
```

```rust
// src-tauri/src/rules.rs - the only place that assigns risk to network listeners.
pub fn listener_risk(scope: Scope, firewall_on: Option<bool>) -> Risk {
    match (scope, firewall_on) {
        (Scope::Loopback, _) => Risk::Info,
        (Scope::AllInterfaces, Some(false)) => Risk::High,
        _ => Risk::Medium,
    }
}
```

- TypeScript: `strict` mode, no `any`, pure helpers in `src/lib/`.
- Rust: `cargo fmt` clean, `clippy -D warnings` clean. Check modules return raw observations; `rules.rs` turns observations into findings.
- Finding ids use `<family>.<check>.<detail>` in lowercase kebab-case and stay stable; tests and exports depend on them.
- User-facing text is plain language and active voice. Explain a term in the same sentence when it is needed.
- Comments state why, not what.

## Testing Strategy

- **Frameworks:** Vitest for TypeScript; built-in Rust test harness.
- **Unit (TS):** summary counts, filters, HTML export (contains every finding, the sensitive-data warning, no script tags, no external URLs), JSON export (schema fields, same findings and risk as input).
- **Unit (Rust):** every branch of the risk rules including unknown firewall state; WebRTC address classification (private, public, `.local`); parsers for captured fixtures (browser result JSON, request headers, listener lists, process lists); P2P client matching.
- **Integration (Rust):** loopback server returns 403 for a missing or wrong token, accepts one valid POST, ignores a second, binds only 127.0.0.1, sends the CSP header, and stops on drop.
- **Manual check on Windows 11 without admin, before V1 is called done:** run a scan in the default browser; compare `net.listeners` with `netstat -ano` using a sample all-interface listener and a loopback-only listener; check `net.firewall`; export both files and open the HTML file offline; confirm the test server port closes after the scan.
- **Fixtures:** captured on Windows 11 and anonymized. No real user IP, hostname, or token.
- **Not in V1:** browser end-to-end automation, CI, coverage threshold.

## Boundaries

- **Always:** run `npm test`, `cargo test`, `npm run typecheck`, Rust fmt and clippy on changed logic; keep the app read-only; disclose every outbound request in Settings and README; keep external endpoints configurable and off in offline mode; use plain language for user text.
- **Ask first:** adding runtime dependencies outside the Tech Stack list; changing the default external endpoints; adding any active probe (port forwarding test, tracker or DHT contact, permission prompt); publishing a release or uploading anything; code signing; writing anywhere outside the app config folder and the export path the user picks.
- **Never:** send scan data off the machine; listen on a non-loopback address; request admin rights or elevation; change proxy, firewall, browser, or system settings; install certificates; add attack features (credential capture, exploit checks, peer enumeration); store scan history or secrets; log the scan token; commit real captured user data.

## Success Criteria

V1 is done when all of these are true on Windows 11 x64 without admin rights:

1. `npm run tauri dev` opens the app; "Run scan" opens the test page in the default browser and shows a report within 30 seconds after the page loads.
2. Every check in the V1 tables produces a finding with non-empty `id`, `viewer`, `risk`, `title`, `observed`, and `meaning` (with `fix` text or `null`), or appears under "Not checked" with a reason.
3. Every finding's risk level matches the rules above. A sample all-interface listener with any active firewall profile off is high; with all active profiles on or unknown it is medium; a loopback-only listener is info.
4. Browser findings match what the test page reports: headers, user agent, languages, time zone, screen, hardware, canvas, WebGL, and WebRTC address classes.
5. With the network disconnected, the scan still completes; checks that need the internet show "Not checked" with a reason, and all other checks run. With offline mode on, the app makes no external request, and `web.public-ip`, `web.location`, and `web.webrtc` show "Not checked".
6. The test server binds only to 127.0.0.1, rejects a missing or wrong token with 403, accepts one valid result, and stops after the result, after timeout, and on exit.
7. The HTML export opens offline with no external request, shows the sensitive-data warning, the exposure dossier, the location map, the VPN leak finder, every finding, every not-checked item, and the timestamp. The JSON export matches `schemaVersion: 2` and holds the same exposure, findings, and risk levels as the dashboard.
8. No admin prompt, no account, no telemetry. The app writes no file except settings in its config folder and exports at the path the user picks.
9. README and LICENSE exist. README lists every outbound request, the prerequisites, the build and run commands, and what V1 does not check.
10. `npm run tauri build` produces an NSIS installer.

## Out of Scope (Deferred)

- **Connectors:** connected accounts and OAuth app scopes (Google, Microsoft, Discord, and others). Needs its own data source and permission model. Planned for V2.
- **Active probes:** UPnP/NAT-PMP mapping readout, port-forwarding tests, internet-reachability tests. These send traffic to the router or internet and need separate approval.
- **Third-party DNS leak test:** needs an external service that logs resolver addresses. V1 only lists configured DNS servers.
- **Permission probes:** camera, microphone, location, notifications, clipboard. They prompt the user and persist a grant. V1 requests no permission.
- **Other P2P apps and protocols:** game launchers, Wi-Fi Direct, Nearby Share. V1 detects known BitTorrent clients by process name only.
- **macOS and Linux builds:** V1 targets Windows 11 x64; OS queries stay inside `src-tauri/src/checks/`.
- **Code-signed installer, auto-update, release CI.**
- **Scan history:** reports stay in memory.

## Open Questions

None. The human confirmed these choices on 2026-12-25:

1. **Name:** "I Leaked It", tagline "See what I tell websites."
2. **License:** MIT.
3. **Platform:** Windows 11 x64 only for V1.
4. **Default endpoints:** Cloudflare STUN (`stun:stun.cloudflare.com:3478`), `https://api.ipify.org?format=json` for IP echo, and `https://api.ipquery.io/` for geolocation; all configurable and all off in offline mode.
5. **Default browser:** the test page opens in the system default browser, not an embedded window, so results match the browser the user really uses.
