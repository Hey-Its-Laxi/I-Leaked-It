# Implementation Plan: I Leaked It — V1

Basis: `SPEC.md` (approved 2026-12-25). Task list: `tasks/todo.md`.

> Status (2026-12-26): this file is the original V1 plan as written on 2026-12-25. The shipped app follows `SPEC.md`: `schemaVersion: 2`, three disclosed endpoints (IP echo, geolocation, STUN), grouped findings with info (i) symbols, dark theme, and "No action needed." for a null fix. Where this plan and `SPEC.md` differ, `SPEC.md` wins.

## 1. Approach

Build the app in thin vertical slices. First the Tauri shell, then the report contract and risk rules, then the loopback test server, the browser and network checks, scan orchestration, and the dashboard with exports. Each task ends with passing checks.

One scan, from click to report:

1. The UI calls `prepare_scan(settings)`.
2. The backend validates settings, starts the loopback test server on `127.0.0.1:<ephemeral port>`, starts the Windows collector thread, opens the test page in the default browser through the opener plugin, and returns `{ scanId, url }`.
3. The browser loads the page, fetches `/config` for the STUN URL, runs the browser checks, and POSTs one JSON result with `X-Scan-Token`. The token comes from the URL fragment.
4. The UI calls `finish_scan(scanId)`. The backend waits up to 30 s for the browser result, joins the local checks, looks up the public IP (unless offline), builds the `Report` in Rust (risk rules, sort, summary), stops the server, and returns the report.
5. The UI shows the report. Exports go through the Save dialog and `save_export(path, contents)`.

## 2. Approvals Requested With This Plan

1. **Dependencies outside the spec's Tech Stack list:**
   - `getrandom` (Rust): 128-bit random token for the test server. Rust std has no secure random source. `rand` would also work; `getrandom` is smaller.
   - `tauri-plugin-dialog` (Rust) + `@tauri-apps/plugin-dialog` (npm): native Save dialog for HTML and JSON exports. Tauri 2 has no built-in save path picker. Files are written by our own `save_export` command, not by the fs plugin.
2. **One-line spec clarification:** in "How a Scan Runs" step 4, change "all web checks appear under Not checked" to "all browser-based web checks appear under Not checked". `web.public-ip` does not use the browser, so it still runs and reports when the test page times out. On approval, update `SPEC.md` in Task 10 before coding that path.

Both items are small. If either is declined, stop and ask before the task that needs it.

## 3. Components and Build Order

| Module | Responsibility | Depends on |
|---|---|---|
| report-model | Rust and TS report types, ids, risk rules, summary, time format, filters | — |
| test-server | Loopback HTTP server, token, CSP, header capture, browser result channel | report-model (limits and ids only) |
| browser-probe | Test page: HTML, CSS, JS checks | test-server |
| web-checks | Request headers + browser result + public IP lookup -> findings | report-model, browser-probe contract, test-server |
| network-checks | PowerShell collector, parsers, interface/DNS/firewall/listener/P2P findings | report-model |
| scan-core | Scan lifecycle, Tauri commands, settings file, `save_export`, exit cleanup | test-server, web-checks, network-checks, report-model |
| dashboard | React UI, export builders, settings panel, Save dialog | report-model, scan-core contract |
| docs-release | README, LICENSE, installer, manual check | all |

Build order: scaffold -> report-model -> test-server -> browser-probe -> web-checks -> network-checks -> scan-core -> dashboard -> docs-release.

Parallel work after Task 3 (report-model): browser-probe + web-checks, network-checks, and TS export builders do not touch each other's files and can run beside each other. Task 10 joins the backend; Task 12 joins the UI.

## 4. Technical Decisions

### 4.1 Loopback server and test page

- `tiny_http` server bound to `127.0.0.1` port `0` (OS-assigned). No other listener.
- Token: 16 bytes from `getrandom`, lowercase hex (32 chars). Never logged.
- URL: `http://127.0.0.1:<port>/#<token>`. `page.js` reads the fragment, clears it with `history.replaceState`, and sends `X-Scan-Token` on `POST /result`.
- Opened from Rust with `tauri_plugin_opener`; the webview gets no opener permission.
- Endpoints:
  - `GET /` -> `index.html`; stores the request headers for `web.headers`.
  - `GET /page.js`, `GET /style.css` -> static files bundled with `include_str!`.
  - `GET /config` -> `{"stunUrl":"..."}` or `{"stunUrl":null}` when offline mode is on.
  - `POST /result` -> valid token + JSON body up to 64 KiB: 204, send result. Wrong or missing token: 403. Bad JSON: 400, keep waiting. After one accepted result: 409, no change.
  - Anything else: 404.
- Response headers on page, script, style: `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.
- Request header capture drops `cookie`, `authorization`, and `proxy-authorization` (case-insensitive).
- No request logging. Loop uses a short `recv_timeout` and a stop flag. Server stops on result, timeout, replacement scan, and app exit.
- WebRTC under the CSP is checked in Task 5/13. If the default browser blocks STUN because of the CSP, stop and ask before changing the CSP.

### 4.2 Browser result contract

`page.js` posts this JSON (missing or unsupported values are `null` or omitted):

```json
{
  "userAgent": "Mozilla/5.0 ...",
  "platform": "Win32",
  "languages": ["en-US", "en"],
  "timeZone": "Europe/Berlin",
  "timeZoneOffsetMinutes": -60,
  "screen": { "width": 1920, "height": 1080, "pixelRatio": 1, "colorDepth": 24 },
  "threads": 8,
  "deviceMemoryGb": 8,
  "touchPoints": 0,
  "cookieEnabled": true,
  "canvas": { "supported": true, "hash": "0123456789abcdef" },
  "webgl": { "vendor": "Google Inc.", "renderer": "ANGLE (...)" },
  "webrtc": {
    "gathered": true,
    "skipped": false,
    "candidates": [
      { "type": "host", "address": "192.168.1.23", "protocol": "udp" }
    ]
  }
}
```

- Canvas hash: first 16 hex characters of SHA-256 over the rendered canvas bytes, via `crypto.subtle`. Readback failure sets `supported: false`.
- WebGL: `WEBGL_debug_renderer_info` when present, else `gl.VENDOR` / `gl.RENDERER`; no WebGL -> `null`.
- WebRTC: one `RTCPeerConnection` with the STUN URL from `/config` (a third-party STUN address is used only by the browser page, not by Rust). Gather for up to 5 s. `skipped: true` when `stunUrl` is `null`.
- The page runs with no clicks, then shows "You can close this tab." A partial failure posts what it has; a total failure still shows this text.

### 4.3 Scan orchestration and commands

Tauri commands:

| Command | Behavior |
|---|---|
| `prepare_scan(settings)` | Validate settings; drop any active scan; start server and collector; open the URL; return `{ scanId, url }`. |
| `finish_scan(scanId)` | Take the matching scan, wait up to 30 s for the browser result, run the public IP lookup, join the collector (10 s limit), build the report, stop the server, return `Report`. Unknown or replaced `scanId` returns an error. |
| `get_settings()` | Load `settings.json` from the Tauri app config folder; missing or corrupt file returns defaults. |
| `save_settings(settings)` | Validate and write `settings.json`; return the saved settings. |
| `save_export(path, contents)` | Write UTF-8 text to the path the user picked in the Save dialog. Reject paths over 10 MiB of content or invalid paths. |

- Active scan state: `Mutex<Option<ActiveScan>>`. Blocking waits run in `tauri::async_runtime::spawn_blocking`.
- Exit cleanup: `RunEvent::Exit` stops and drops any active scan. The report stays in memory only.
- Tauri commands are thin wrappers. Lifecycle logic lives in `scan.rs` with a stub opener and injectable timeouts so tests do not need a window or browser.

### 4.4 Settings and external lookups

- `ScanSettings { offlineMode, ipEchoUrl, stunUrl }`.
- Defaults: `offlineMode: false`, `ipEchoUrl: "https://api.ipify.org?format=json"`, `stunUrl: "stun:stun.cloudflare.com:3478"`.
- Validation: IP echo URL must be `https://`; STUN URL must start with `stun:` or `stuns:`.
- Offline mode: `web.public-ip` and `web.webrtc` become "Not checked" with reason "Offline mode is on." No external request is made.
- Public IP lookup: `ureq` GET, 5 s timeout, no retries. Accepts `{"ip":"..."}` or a plain-text IP body. Result validated with `IpAddr`. Failure -> "Not checked" with a plain reason.
- Settings are read on app start by the UI. "Run scan" saves current settings first, then calls `prepare_scan` with them.

### 4.5 Check implementation notes

- Simple checks use the check id as the finding id (for example `web.user-agent`, `net.hostname`). Multi-finding checks:
  - `net.listeners.loopback` (one info summary),
  - `net.listeners.<tcp|udp>.<port>.<all-interfaces|one-interface>`,
  - `net.p2p-clients.none`, `net.p2p-clients.<client-slug>`.
- `web.browser`: derive browser name and version from the user agent (Edge, Chrome, Firefox, Safari, other) plus platform.
- WebRTC classes: private IPv4/IPv6 -> medium; only `.local` names, public addresses, or no candidates with `gathered: true` -> info; not gathered/skipped while not offline -> "Not checked".
- Shared IP helpers: IPv4 private ranges, 169.254/16, loopback, IPv6 fc00::/7, fe80::/10, ::1, IPv4-mapped IPv6.
- Listener scope: loopback (`127.0.0.0/8`, `::1`), all interfaces (`0.0.0.0`, `::`), one interface (any other address). Merge raw listeners by (protocol, port, scope); all-interfaces wins for the same protocol and port.
- UDP: only ports 137, 1900, 5353, 5355. TCP: every non-loopback listener; loopback-only TCP collapses into `net.listeners.loopback`.
- Known-service labels by port: 21 FTP, 22 SSH, 23 Telnet, 135 RPC, 137 NetBIOS name service, 139 NetBIOS session service, 445 SMB file sharing, 1900 SSDP/UPnP discovery, 3389 Remote Desktop (RDP), 5353 mDNS (device discovery), 5355 LLMNR (local name lookup), 5357 Web Services for Devices, 5985 WinRM, 7680 Delivery Optimization. Other ports: no label.
- P2P client match (process name, lowercase, `.exe` stripped): `qbittorrent` -> qBittorrent, `utorrent` -> uTorrent, `bittorrent` -> BitTorrent, `transmission` and `transmission-qt` -> Transmission, `deluge` -> Deluge, `vuze` and `azureus` -> Vuze. Ports come from listeners owned by the client PIDs.
- VPN-like adapter: keyword match on alias or description (`vpn`, `wireguard`, `wintun`, `tap-windows`, `openvpn`, `tailscale`, `zerotier`, `nordlynx`, `mullvad`, `proton`). Shown as "VPN-like adapter" in `net.interfaces`, not treated as proof of a VPN.
- Not checked:
  - Browser timeout -> the 11 browser-dependent web checks, reason "The test page did not send a result within 30 seconds."
  - Missing field in a browser result -> that check only.
  - Offline mode -> `web.public-ip`, `web.webrtc`.
  - Collector timeout or bad output -> all network checks.
  - Firewall read missing inside a good snapshot -> `net.firewall` finding says "not readable without admin"; firewall state is unknown, so listeners stay at medium (never lowered).
- Report assembly in Rust: risk order high, medium, low, info, then id; summary counts; `generatedAt` in UTC ISO-8601; `appVersion` from the Tauri package. TypeScript never recalculates risk.

### 4.6 Windows collector (`collect.ps1`)

- One embedded script runs as `powershell.exe -NoProfile -NonInteractive -Command <script>` with `CREATE_NO_WINDOW`, 10 s kill timeout, UTF-8 output forced by the script.
- Read-only `Get-*` cmdlets only. No writes, no network, no admin request, no user input in the command line.
- Sections, each guarded so one failure does not kill the rest: computer (name, domain, part of domain), adapters, IP addresses, default routes, DNS servers, connection profiles (`NetworkCategory`), firewall profiles (name, enabled, default inbound action), TCP listeners (address, port, PID), UDP endpoints on 137/1900/5353/5355, processes (PID, name).
- Parser tolerance: firewall `enabled` as bool or 0/1; `defaultInboundAction` as string ("Block"/"Allow") or number (0 = Block, 1 = Allow as returned by PowerShell 5.1); nulls and missing sections become empty lists.
- Firewall state used by rules: `Some(false)` if any active profile (from connection profiles; `DomainAuthenticated` maps to `Domain`) is disabled; `Some(true)` if all active profiles are known and enabled; otherwise `None`.
- Measured on this PC during planning: PowerShell 5.1.26100 reads `Get-NetFirewallProfile` without admin (`Enabled: 1`, `DefaultInboundAction: 0`); active profiles were Private and Public.

### 4.7 Dashboard and exports

- UI states: idle -> scanning -> report or error. "Run scan" saves settings, calls `prepare_scan`, shows "Waiting for the test page in your browser...", calls `finish_scan`. "Run scan" is disabled while a scan runs.
- Summary counts from the report. Filters: risk and viewer. Findings grouped in order: website, internet peer, local network, device only. Finding card shows risk label (text plus color), viewer, title, observed value (`white-space: pre-wrap`), meaning, and fix or "No simple fix".
- Settings panel: offline toggle, IP echo URL, STUN URL, save button, backend validation messages, and a short note that both endpoints see the public IP and that offline mode turns both off.
- HTML export: one file, inline CSS, `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">`, no `<script>`, no `src=`/`href=`, every value escaped, exact warning text from the spec, timestamp, app version, summary, findings by viewer, not-checked list.
- JSON export: pretty-printed `Report`, `schemaVersion: 1`.
- Save flow: `save({ defaultPath })` from the dialog plugin with default names `i-leaked-it-report.html` and `i-leaked-it-report.json`; cancel is silent; write errors show the message.
- No dark mode, analytics, updater, or extra screens.

## 5. Verification Checkpoints

| Checkpoint | After | Passes when |
|---|---|---|
| A | Task 2 | Tauri shell compiles; fmt and clippy clean; `npm run tauri build -- --no-bundle` passes. |
| B | Task 4 | Server integration tests pass (bind address, token 403, single accept, 409, CSP, header capture, stop). |
| C | Tasks 6, 7, 9 | Backend turns fixtures into complete reports; risk branches and parsers covered by `cargo test`. |
| D | Task 12 | `npm test`, `npm run typecheck`, and `npm run tauri build -- --no-bundle` pass. |
| E | Task 13 | NSIS installer built; manual checklist on this PC without admin done or gaps recorded. |

No coverage percentage, no browser automation, no CI in V1.

## 6. Risks and Mitigations

| Risk | Mitigation | When it shows |
|---|---|---|
| MSVC linker missing (`cl` is not on PATH; Build Tools may still exist) | First real link happens in Task 2/3. If missing, stop and ask the human to install Visual Studio Build Tools (needs admin). | Task 2 |
| npm, Cargo, or NSIS bundler download blocked by firewall | Follow the project network-stop steps: report path, host:port, command; retry once; no config workarounds. | Task 1, 2, 13 |
| WebRTC blocked by the test page CSP in the default browser (Edge here) | Test in Task 5 and Task 13. If blocked, stop and ask before changing the CSP. | Task 5 |
| PowerShell output encoding or locale differences | Force UTF-8 in the script; parse JSON by property name; accept numeric enums; anonymized fixture from this PC. | Task 8 |
| A network cmdlet needs admin | Never elevate. Missing firewall data is reported as "not readable without admin"; full collector failure becomes "Not checked". | Task 8, 13 |
| Browser API differences (device memory, WebGL debug info, ICE candidate formats) | Nullable contract fields; fallbacks; missing field -> "Not checked" or "Not available"; Edge is the tested default browser. | Task 5, 6 |
| Token exposed through browser history or logs | Token only in the URL fragment, cleared on load; no request logging; short-lived server; tests assert no token in output. | Task 4 |
| Lingering server thread on exit or timeout | Stop flag, short `recv_timeout`, drop on replace and exit; test asserts the port refuses connections after stop. | Task 4, 10 |
| Export HTML injection or external fetch | Escape helper, no script/href/src, CSP meta with `default-src 'none'`; tests assert these. | Task 11 |
| Save dialog and token RNG need packages outside the spec list | Asked for approval in section 2 before Task 4 and Task 12. | Plan review |

## 7. Task Plan

The ordered task list with acceptance criteria, verification commands, and files is in `tasks/todo.md`.
