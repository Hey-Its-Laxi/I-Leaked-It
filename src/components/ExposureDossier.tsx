import { buildDossierCards } from "../lib/dossier";
import type { ExposureProfile } from "../lib/report";
import { LocationMap } from "./LocationMap";

interface ExposureDossierProps {
  exposure: ExposureProfile;
}

// The top-of-report panel: what outsiders can take about this machine and
// user. Dark, "attacker view" styling, but every value is a safe read-only fact.
export function ExposureDossier({ exposure }: ExposureDossierProps) {
  const cards = buildDossierCards(exposure);

  return (
    <section className="dossier" aria-labelledby="dossier-heading">
      <div className="dossier-head">
        <div>
          <p className="dossier-kicker">{"// EXPOSURE DOSSIER · WHAT OUTSIDERS CAN TAKE"}</p>
          <h2 id="dossier-heading">You, as seen from outside</h2>
          <p className="dossier-sub">
            What websites, WebRTC, and devices on your network can learn about you. Safe and
            read-only: nothing was installed, changed, or attacked.
          </p>
        </div>
        <span className="dossier-tag">ROGUE VIEW · READ-ONLY</span>
      </div>

      <LocationMap exposure={exposure} />

      <div className="dossier-cards">
        {cards.map((card) => (
          <section key={card.title} className="dossier-card" aria-label={card.title}>
            <h3>{card.title}</h3>
            <dl className="dossier-fields">
              {card.rows.map((row) => (
                <div
                  key={row.label}
                  className={`dossier-field${row.wide ? " dossier-field-wide" : ""}`}
                >
                  <dt>{row.label}</dt>
                  <dd className={row.mono ? "dossier-mono" : undefined}>{row.value}</dd>
                </div>
              ))}
            </dl>
          </section>
        ))}
      </div>
    </section>
  );
}
