import { useMemo } from "react";
import { buildLocationMapSvg } from "../lib/map";
import type { ExposureProfile } from "../lib/report";

interface LocationMapProps {
  exposure: ExposureProfile;
}

function hasCoordinates(latitude: number | null, longitude: number | null): boolean {
  return (
    typeof latitude === "number" &&
    typeof longitude === "number" &&
    Number.isFinite(latitude) &&
    Number.isFinite(longitude)
  );
}

export function LocationMap({ exposure }: LocationMapProps) {
  const svg = useMemo(() => buildLocationMapSvg(exposure), [exposure]);
  const publicPoint = exposure.ip?.location ?? null;
  const webRtcPoint = exposure.webrtc.publicLocation;
  const hasPublic = !!publicPoint && hasCoordinates(publicPoint.latitude, publicPoint.longitude);
  const hasWebRtc = !!webRtcPoint && hasCoordinates(webRtcPoint.latitude, webRtcPoint.longitude);
  const hasOffset =
    typeof exposure.browser.timeZoneOffsetMinutes === "number" &&
    Number.isFinite(exposure.browser.timeZoneOffsetMinutes);

  return (
    <figure className="location-map">
      <div className="location-map-frame" dangerouslySetInnerHTML={{ __html: svg }} />
      <figcaption className="map-legend">
        <span className="legend-item">
          <span className="legend-dot legend-public" aria-hidden="true" /> Public IP location (approximate)
        </span>
        {hasWebRtc && (
          <span className="legend-item">
            <span className="legend-dot legend-leak" aria-hidden="true" /> WebRTC leaked IP location
          </span>
        )}
        {!hasPublic && !hasWebRtc && hasOffset && (
          <span className="legend-item">
            <span className="legend-dot legend-band" aria-hidden="true" /> Time zone band shows a longitude
            only, not a place
          </span>
        )}
        {!hasPublic && !hasWebRtc && !hasOffset && (
          <span className="legend-item">No location data in this scan.</span>
        )}
      </figcaption>
    </figure>
  );
}
