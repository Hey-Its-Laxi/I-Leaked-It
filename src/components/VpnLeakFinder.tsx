import { vpnVerdict } from "../lib/dossier";
import { VPN_STATUS_LABELS, type ExposureProfile } from "../lib/report";

interface VpnLeakFinderProps {
  exposure: ExposureProfile;
}

// Signal list with one verdict: leak, warning, clean, or not enough data.
export function VpnLeakFinder({ exposure }: VpnLeakFinderProps) {
  const signals = exposure.vpn.signals;
  const verdict = vpnVerdict(signals);

  return (
    <section className={`vpn-finder verdict-${verdict.tone}`} aria-labelledby="vpn-heading">
      <div className="vpn-head">
        <div>
          <p className="vpn-kicker">{"// VPN LEAK FINDER"}</p>
          <h2 id="vpn-heading">VPN leak finder</h2>
          <p className="vpn-sub">{verdict.detail}</p>
        </div>
        <span className={`vpn-verdict verdict-${verdict.tone}`}>{verdict.label}</span>
      </div>

      {signals.length === 0 ? (
        <p className="empty">No VPN signals in this report.</p>
      ) : (
        <ul className="vpn-signals">
          {signals.map((signal) => (
            <li key={signal.id} className={`vpn-signal vpn-status-${signal.status}`}>
              <span className="vpn-badge">{VPN_STATUS_LABELS[signal.status]}</span>
              <div className="vpn-signal-body">
                <strong>{signal.label}</strong>
                <p>{signal.detail}</p>
              </div>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
