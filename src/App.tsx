import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Dashboard } from "./components/Dashboard";
import { SettingsPanel } from "./components/SettingsPanel";
import { DEFAULT_SETTINGS, errorMessage, type PreparedScan, type ScanSettings } from "./lib/ipc";
import type { Report } from "./lib/report";

type ScanStatus = "idle" | "scanning";

export default function App() {
  const [settings, setSettings] = useState<ScanSettings>(DEFAULT_SETTINGS);
  const [settingsMessage, setSettingsMessage] = useState<string | null>(null);
  const [settingsError, setSettingsError] = useState<string | null>(null);
  const [savingSettings, setSavingSettings] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);

  const [status, setStatus] = useState<ScanStatus>("idle");
  const [phase, setPhase] = useState("");
  const [scanError, setScanError] = useState<string | null>(null);
  const [report, setReport] = useState<Report | null>(null);
  const [reportKey, setReportKey] = useState(0);

  useEffect(() => {
    let cancelled = false;
    invoke<ScanSettings>("get_settings")
      .then((loaded) => {
        if (!cancelled) {
          setSettings(loaded);
        }
      })
      .catch((error) => {
        if (!cancelled) {
          setSettingsError(errorMessage(error));
        }
      });
    return () => {
      cancelled = true;
    };
  }, []);

  async function handleSaveSettings() {
    setSettingsMessage(null);
    setSettingsError(null);
    setSavingSettings(true);
    try {
      const saved = await invoke<ScanSettings>("save_settings", { settings });
      setSettings(saved);
      setSettingsMessage("Settings saved.");
    } catch (error) {
      setSettingsError(errorMessage(error));
    } finally {
      setSavingSettings(false);
    }
  }

  async function handleRunScan() {
    if (status === "scanning") {
      return;
    }
    setScanError(null);
    setStatus("scanning");
    setPhase("Starting the scan...");
    try {
      const saved = await invoke<ScanSettings>("save_settings", { settings });
      setSettings(saved);
      const prepared = await invoke<PreparedScan>("prepare_scan", { settings: saved });
      setPhase("Waiting for the test page in your browser...");
      const finished = await invoke<Report>("finish_scan", { scanId: prepared.scanId });
      setReport(finished);
      setReportKey((key) => key + 1);
    } catch (error) {
      setScanError(errorMessage(error));
    } finally {
      setStatus("idle");
      setPhase("");
    }
  }

  const scanning = status === "scanning";

  return (
    <div className="app">
      <header className="topbar">
        <div>
          <h1>I Leaked It</h1>
          <p className="tagline">See what I tell websites.</p>
        </div>
        <div className="topbar-actions">
          <button
            type="button"
            className="secondary"
            aria-expanded={settingsOpen}
            aria-controls="settings-panel"
            onClick={() => setSettingsOpen((open) => !open)}
          >
            Settings
          </button>
          <button type="button" className="primary" onClick={handleRunScan} disabled={scanning}>
            {scanning ? "Scanning..." : "Run scan"}
          </button>
        </div>
      </header>

      <main className="content">
        {scanError && (
          <p className="banner error" role="alert">
            {scanError}
          </p>
        )}

        {scanning && (
          <div className="banner scanning" role="status">
            <p className="scanning-phase">{phase}</p>
            <p className="hint">
              Complete the checks in the browser tab that opened. This window waits up to 30
              seconds.
            </p>
          </div>
        )}

        {settingsOpen && (
          <SettingsPanel
            settings={settings}
            onChange={(next) => setSettings(next)}
            onSave={handleSaveSettings}
            saving={savingSettings}
            message={settingsMessage}
            error={settingsError}
          />
        )}

        {report && <Dashboard key={reportKey} report={report} />}

        {!report && !scanning && (
          <p className="intro">
            Run a scan to see what websites, internet peers, and your local network can learn about
            this computer. The scan is read-only and runs on this computer.
          </p>
        )}
      </main>
    </div>
  );
}
