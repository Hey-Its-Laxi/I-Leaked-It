import type { ScanSettings } from "../lib/ipc";

interface SettingsPanelProps {
  settings: ScanSettings;
  onChange: (settings: ScanSettings) => void;
  onSave: () => void;
  saving: boolean;
  message: string | null;
  error: string | null;
}

export function SettingsPanel({
  settings,
  onChange,
  onSave,
  saving,
  message,
  error,
}: SettingsPanelProps) {
  return (
    <section id="settings-panel" className="settings-panel" aria-labelledby="settings-heading">
      <h2 id="settings-heading">Settings</h2>

      <label className="toggle">
        <input
          type="checkbox"
          checked={settings.offlineMode}
          onChange={(event) => onChange({ ...settings, offlineMode: event.target.checked })}
        />
        <span>Offline mode</span>
      </label>
      <p className="hint">
        Turns off all external lookups. The public IP, location, and WebRTC checks show as Not
        checked, and the scan still runs.
      </p>

      <div className="field">
        <label htmlFor="ip-echo-url">IP echo URL</label>
        <input
          id="ip-echo-url"
          type="text"
          spellCheck={false}
          autoComplete="off"
          value={settings.ipEchoUrl}
          onChange={(event) => onChange({ ...settings, ipEchoUrl: event.target.value })}
          placeholder="https://api.ipify.org?format=json"
        />
        <p className="hint">Must start with https://. Called once per scan to look up your public IP.</p>
      </div>

      <div className="field">
        <label htmlFor="geo-url">Geolocation URL</label>
        <input
          id="geo-url"
          type="text"
          spellCheck={false}
          autoComplete="off"
          value={settings.geoUrl}
          onChange={(event) => onChange({ ...settings, geoUrl: event.target.value })}
          placeholder="https://api.ipquery.io/"
        />
        <p className="hint">
          Must start with https://, or leave empty to turn the location lookup off. Called once
          per scan to estimate the location, ISP, and reputation of your public IP. If WebRTC
          shows a different public IP, that address is looked up at the same service.
        </p>
      </div>

      <div className="field">
        <label htmlFor="stun-url">STUN URL</label>
        <input
          id="stun-url"
          type="text"
          spellCheck={false}
          autoComplete="off"
          value={settings.stunUrl}
          onChange={(event) => onChange({ ...settings, stunUrl: event.target.value })}
          placeholder="stun:stun.cloudflare.com:3478"
        />
        <p className="hint">
          Must start with stun: or stuns:. The test page in your browser contacts this server for
          the WebRTC check.
        </p>
      </div>

      <div className="settings-actions">
        <button type="button" onClick={onSave} disabled={saving}>
          {saving ? "Saving..." : "Save settings"}
        </button>
        {message && (
          <span role="status" className="notice">
            {message}
          </span>
        )}
        {error && (
          <span role="alert" className="settings-error">
            {error}
          </span>
        )}
      </div>

      <p className="disclosure">
        Three endpoints see your public IP: the IP echo service receives your request, the
        geolocation service receives your request (and a lookup for the WebRTC public IP when it
        differs), and your browser contacts the STUN server. Offline mode turns all three off and
        makes no external request.
      </p>
    </section>
  );
}
