# I Leaked It

See what I tell websites.

I Leaked It is a local desktop app for Windows 11. It runs a read-only scan on your own computer and shows what websites, internet peers, and devices on your local network can see about you. The top of each report is an exposure dossier ("You, as seen from outside"): the profile outsiders can build, a possible-location map, and a VPN leak finder.

![Example report with sample data: exposure dossier, location map, VPN leak finder, summary, and grouped findings](docs/example-report.png)

*Example report with sample data (shortened). No real values are shown.*

A test page is served from a loopback address (`http://127.0.0.1:<random port>`) and opens in your system default browser. The page runs the browser checks on load, sends one result back to the app, and shows "You can close this tab." Rust code in the app reads local network state and builds one report. Risk levels are calculated only in the Rust backend.

The report stays in memory on your computer. Nothing is uploaded. Closing the app discards the report unless you export it. The only file the app writes on its own is `settings.json` in its app config folder; exports go only to the path you pick in the Save dialog.

## What leaves this computer

The app makes no outbound request other than these three endpoints. All are shown in Settings, all are configurable, and all are off in offline mode.

| Endpoint | Default | When it is called | What the endpoint sees |
|---|---|---|---|
| IP echo | `https://api.ipify.org?format=json` | Once per finish step of a scan, by the app, unless offline mode is on. Timeout: 5 seconds. | Your public IP address and the request. Accepts `{"ip":"..."}` or plain text. |
| Geolocation | `https://api.ipquery.io/` | Once per finish step of a scan, by the app, to estimate the location, ISP, and reputation of your public IP. If WebRTC reveals a different public IP, that address is looked up at the same service. Timeout: 5 seconds each. | Your public IP address (or the WebRTC public IP) and the request. |
| STUN server | `stun:stun.cloudflare.com:3478` | During a scan by the test page in your browser, to gather WebRTC connection addresses (gather limit: 5 seconds), unless offline mode is on. | Your public IP address while the test runs. |

- The IP echo URL must start with `https://`.
- The geolocation URL must start with `https://`, or be empty to turn the location lookup off. Answers in the ipquery.io shape (with fallbacks for flat answers and the ipwho.is shape) are accepted.
- The STUN URL must start with `stun:` or `stuns:`.
- The loopback test server listens only on `127.0.0.1`. Other devices cannot reach it.
- The browser checks read values the browser already exposes to pages (headers, user agent and client hints, languages, time zone, screen, hardware hints, canvas, WebGL, audio, WebGPU, fonts, and privacy and connection settings). They do not prompt for permissions.
- The P2P check does not contact trackers, DHT, or peers. It only looks for known BitTorrent client processes and their local listening ports.
- No telemetry, analytics, updater, or accounts.

### Offline mode

Turn on **Offline mode** in Settings to stop all external requests. Then `web.public-ip`, `web.location`, and `web.webrtc` show as **Not checked** with the reason "Offline mode is on." All other checks still run. If the network is disconnected, the scan still completes; checks that need the internet show **Not checked** with a reason.

## What the scan checks

- **Exposure dossier:** a top panel titled "You, as seen from outside" that shows what outsiders can take: public IP, approximate location on a dot-matrix world map, ISP/ASN and reputation flags, WebRTC addresses and any leaked IP location, browser and hardware profile, fingerprint ID, fonts, client hints, privacy and connection signals, and the local footprint (device name, local addresses, VPN-like adapters, reachable service count, firewall summary). It is display data built from the same observations as the findings; risk levels still come only from findings.
- **Location map:** marks the public IP location (amber) and any WebRTC leaked IP location (red, with a dashed line between them). When no geolocation is available, it shows a time zone longitude band instead and labels it "not a location".
- **VPN leak finder:** signal list with a verdict. It compares the WebRTC public IP with the normal public IP (`vpn.public-ip-mismatch`, high when they differ), the browser time zone with the IP location time zone (`vpn.time-zone-mismatch`, medium when they differ by more than 30 minutes), and shows IP reputation flags (VPN, proxy, Tor, data center), WebRTC private addresses, active VPN-like adapters, and the local hostname.
- **Website checks (18 browser checks, plus public IP and geolocation):** request headers (`web.headers`), user agent, browser name and version, browser client hints, languages, time zone, screen, hardware hints, cookies, privacy signals and storage, connection hints, canvas fingerprint hash, WebGL vendor and renderer, audio fingerprint hash, WebGPU adapter details, detected fonts, combined browser fingerprint ID, WebRTC connection addresses, public IP, approximate location (`web.location`), and public IP details (`web.ip-details`: ISP, organization, ASN, connection type, flags).
- **Network checks:** hostname and workgroup or domain, active interfaces and VPN-like adapters, DNS servers per active interface, firewall profiles, TCP listeners and selected UDP listeners (137, 1900, 5353, 5355), loopback-only TCP listeners as one summary, and running BitTorrent clients (qBittorrent, uTorrent, BitTorrent, Transmission, Deluge, Vuze). VPN-like adapters include connected Windows remote-access VPN connections (IKEv2, L2TP, SSTP, PPTP), which the Windows adapter list omits.

Findings are grouped into expandable sections by viewer (Websites, Internet peers, Local network, This device only), and **Not checked** is an expandable section too. Each finding states who can see the value, its risk level, and what was observed; an info (i) symbol opens why it matters and one fix or "No action needed." Missing data appears under **Not checked** with a reason, never as a guess. Unknown firewall state counts as "not confirmed on" and never lowers a risk level. Settings open from the Settings button next to Run scan.

You can export the report as one self-contained HTML file (no scripts, no external requests, inline CSS) or as JSON with `schemaVersion: 2`. Both include the exposure dossier, map, and VPN leak finder. The app and the HTML file use the same dark theme as the dossier; finding, summary, and VPN blocks carry their risk or verdict color across the whole block. The HTML file starts with a warning: "This report contains sensitive data: your public IP, device name, and open ports. Share with care."

## What it does not check

- Connected accounts and OAuth app scopes (planned for a later version).
- Active probes: UPnP/NAT-PMP mappings, port-forwarding tests, internet-reachability tests.
- Third-party DNS leak tests. The app only lists the DNS servers configured on this computer.
- Permission probes: camera, microphone, location, notifications, clipboard.
- P2P apps other than known BitTorrent clients, and detection by anything other than process name.
- Exact address geolocation. IP geolocation is coarse and can be wrong; it is an estimate from public records, not a GPS or device location.
- VPN detection by traffic analysis. The VPN leak finder only compares what the browser, WebRTC, public IP records, time zone, and active adapters show.
- macOS and Linux. The app targets Windows 11 x64.
- Scan history. Reports stay in memory until you export them.
- A code-signed installer, auto-update, or release CI.

Windows firewall details may not be readable without admin rights. When that happens, the firewall finding says so, and the scan continues. The app never asks for admin rights.

## Prerequisites

- Windows 11 x64.
- [Node.js](https://nodejs.org/) with npm (built and checked with Node v26.15.1 and npm 12.0.1).
- [Rust](https://www.rust-lang.org/tools/install) stable toolchain for MSVC (`stable-x86_64-pc-windows-msvc`, checked with Rust 1.98.1).
- Visual Studio Build Tools with the **Desktop development with C++** workload (MSVC linker and Windows SDK).
- WebView2 Runtime (included with Windows 11).
- PowerShell 5.1, included with Windows, for the read-only network data collector.
- For building the installer, the Tauri CLI (an npm dev dependency) downloads the NSIS bundler tools on the first bundle build.

## Commands

Run these from the project root:

```
Install:    npm install
Dev:        npm run tauri dev
Build:      npm run tauri build          # NSIS installer under src-tauri/target/release/bundle/nsis/
Typecheck:  npm run typecheck            # tsc --noEmit
UI tests:   npm test                     # vitest run
Rust fmt:   cargo fmt --manifest-path src-tauri/Cargo.toml --check
Rust lint:  cargo clippy --manifest-path src-tauri/Cargo.toml -- -D warnings
Rust tests: cargo test --manifest-path src-tauri/Cargo.toml
```

`npm run tauri build -- --no-bundle` builds only the executable (`src-tauri/target/release/i-leaked-it.exe`) without the installer.

## Installer note

The installer and executable are not code-signed. Windows SmartScreen may show a warning such as "Windows protected your PC". If you trust the source, choose **More info** and then **Run anyway**, or build the app from source with the commands above.

## License

MIT. See [LICENSE](LICENSE).
