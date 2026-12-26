// Dot-matrix world map for the exposure dossier. Pure string SVG so the
// dashboard and the self-contained HTML export show the same picture.
// No external images, fonts, scripts, links, or url() references.

import type { ExposureProfile, GeoPoint } from "./report";

export const MAP_VIEW_WIDTH = 720;
export const MAP_VIEW_HEIGHT = 290;
const GRID_STEP = 5;
const GRID_COLUMNS = 72;
const GRID_ROWS = 29;
const DOT_RADIUS = 2.4;

// Rough continent outlines in [longitude, latitude] pairs, in degrees.
// They are only for a recognizable dot map, not for navigation.
type Ring = ReadonlyArray<readonly [number, number]>;

const LAND_RINGS: readonly Ring[] = [
  // North America and Central America
  [
    [-168, 66], [-160, 71], [-140, 70], [-125, 70], [-110, 69], [-95, 70],
    [-85, 73], [-75, 78], [-62, 70], [-55, 52], [-60, 46], [-70, 42],
    [-75, 35], [-81, 25], [-83, 30], [-89, 29], [-97, 26], [-97, 22],
    [-92, 15], [-83, 9], [-77, 8], [-83, 15], [-88, 21], [-105, 20],
    [-115, 30], [-124, 40], [-125, 49], [-135, 58], [-150, 60], [-165, 55],
  ],
  // South America
  [
    [-81, 8], [-75, 11], [-60, 11], [-50, 2], [-35, -5], [-38, -15],
    [-48, -25], [-58, -38], [-65, -55], [-72, -52], [-74, -40], [-71, -18],
    [-81, -5],
  ],
  // Europe
  [
    [-10, 36], [-9, 43], [-2, 48], [2, 51], [5, 58], [10, 58], [15, 68],
    [25, 70], [40, 67], [60, 68], [60, 55], [45, 45], [30, 45], [26, 40],
    [22, 37], [15, 38], [8, 44], [3, 42], [-5, 36],
  ],
  // Africa
  [
    [-17, 15], [-5, 35], [10, 37], [25, 32], [35, 31], [43, 12], [51, 11],
    [41, -2], [40, -15], [33, -26], [25, -34], [18, -35], [12, -18],
    [8, 4], [-8, 5],
  ],
  // Asia
  [
    [40, 66], [60, 70], [75, 73], [100, 77], [130, 73], [160, 70], [175, 65],
    [170, 60], [160, 55], [140, 52], [135, 42], [125, 35], [122, 25],
    [108, 20], [105, 10], [100, 3], [103, 1], [98, 8], [90, 22], [80, 15],
    [77, 8], [72, 20], [68, 24], [60, 25], [50, 30], [45, 40], [40, 45],
    [30, 45], [30, 55],
  ],
  // Australia
  [
    [114, -22], [122, -18], [130, -12], [142, -11], [146, -19], [153, -27],
    [150, -37], [141, -38], [130, -32], [115, -34],
  ],
  // Greenland
  [[-45, 60], [-25, 70], [-20, 81], [-45, 83], [-60, 82], [-70, 76], [-58, 66]],
  // United Kingdom and Ireland
  [[-7, 50], [-1, 51], [1, 52], [-1, 58], [-6, 58]],
  // Japan
  [[130, 32], [136, 34], [141, 40], [145, 44], [141, 45], [138, 37], [132, 34]],
  // Indonesia, Papua New Guinea, and the Philippines
  [
    [95, 5], [105, -5], [115, -8], [130, -7], [141, -8], [150, -6],
    [147, -9], [141, -2], [134, 0], [130, 0], [118, 1], [105, 2],
  ],
  [[120, 6], [126, 8], [125, 18], [120, 18]],
  // Madagascar
  [[43, -13], [50, -16], [47, -25], [44, -22]],
  // New Zealand
  [[166, -35], [178, -38], [174, -41], [172, -44], [167, -46]],
  // Iceland
  [[-24, 64], [-14, 66], [-15, 63], [-22, 63]],
  // Cuba
  [[-84, 22], [-74, 20], [-77, 23], [-82, 23]],
  // Sri Lanka
  [[80, 6], [82, 7], [81, 9], [80, 9]],
];

function pointInRing(longitude: number, latitude: number, ring: Ring): boolean {
  let inside = false;
  for (let i = 0, j = ring.length - 1; i < ring.length; j = i, i += 1) {
    const [xi, yi] = ring[i];
    const [xj, yj] = ring[j];
    if (yi > latitude !== yj > latitude) {
      const xCross = ((xj - xi) * (latitude - yi)) / (yj - yi) + xi;
      if (longitude < xCross) {
        inside = !inside;
      }
    }
  }
  return inside;
}

export function isLand(longitude: number, latitude: number): boolean {
  for (const ring of LAND_RINGS) {
    if (pointInRing(longitude, latitude, ring)) {
      return true;
    }
  }
  return false;
}

// Equirectangular projection matched to the 5-degree dot grid:
// each degree is 2 units, so longitude -180..180 maps to 0..720 and
// latitude 90..-55 maps to 0..290.
export function projectToMap(longitude: number, latitude: number): { x: number; y: number } {
  return {
    x: (longitude + 180) * 2,
    y: (90 - latitude) * 2,
  };
}

export function escapeXml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function validCoordinates(point: GeoPoint | null): point is GeoPoint & {
  latitude: number;
  longitude: number;
} {
  return (
    point !== null &&
    typeof point.latitude === "number" &&
    typeof point.longitude === "number" &&
    Number.isFinite(point.latitude) &&
    Number.isFinite(point.longitude) &&
    point.latitude >= -90 &&
    point.latitude <= 90 &&
    point.longitude >= -180 &&
    point.longitude <= 180
  );
}

// "Phoenix, Arizona, US" style label built from the parts that exist.
export function describePlace(point: GeoPoint | null): string {
  if (!point) {
    return "Unknown place";
  }
  const parts = [point.city, point.region, point.countryCode ?? point.country]
    .map((part) => (typeof part === "string" ? part.trim() : ""))
    .filter((part) => part !== "");
  const unique = parts.filter((part, index) => parts.indexOf(part) === index);
  if (unique.length > 0) {
    return unique.join(", ");
  }
  if (typeof point.latitude === "number" && typeof point.longitude === "number") {
    return formatCoordinates(point.latitude, point.longitude);
  }
  return point.timeZone ?? "Unknown place";
}

export function formatCoordinates(latitude: number, longitude: number): string {
  const latHemisphere = latitude >= 0 ? "N" : "S";
  const lonHemisphere = longitude >= 0 ? "E" : "W";
  return `${Math.abs(latitude).toFixed(4)}° ${latHemisphere}, ${Math.abs(longitude).toFixed(4)}° ${lonHemisphere}`;
}

export function formatUtcOffsetMinutes(utcOffsetMinutes: number): string {
  const sign = utcOffsetMinutes < 0 ? "-" : "+";
  const absolute = Math.abs(Math.round(utcOffsetMinutes));
  const hours = String(Math.floor(absolute / 60)).padStart(2, "0");
  const minutes = String(absolute % 60).padStart(2, "0");
  return `UTC${sign}${hours}:${minutes}`;
}

function clamp(value: number, low: number, high: number): number {
  return Math.min(high, Math.max(low, value));
}

function markerLabel(
  x: number,
  y: number,
  text: string,
  color: string,
  dy: number,
): string {
  const anchor = x > MAP_VIEW_WIDTH * 0.62 ? "end" : "start";
  const offsetX = anchor === "end" ? -12 : 12;
  const labelX = clamp(x + offsetX, 8, MAP_VIEW_WIDTH - 8);
  const labelY = clamp(y + dy, 16, MAP_VIEW_HEIGHT - 8);
  return (
    `<text x="${labelX.toFixed(1)}" y="${labelY.toFixed(1)}" text-anchor="${anchor}" ` +
    `fill="${color}" font-family="Consolas, 'Courier New', monospace" font-size="11" ` +
    `font-weight="700">${escapeXml(text)}</text>`
  );
}

function crosshairMarker(x: number, y: number, color: string, label: string): string {
  return [
    `<g class="map-marker">`,
    `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="11" fill="none" stroke="${color}" stroke-width="1.4" opacity="0.65"/>`,
    `<line x1="${(x - 16).toFixed(1)}" y1="${y.toFixed(1)}" x2="${(x + 16).toFixed(1)}" y2="${y.toFixed(1)}" stroke="${color}" stroke-width="1" opacity="0.7"/>`,
    `<line x1="${x.toFixed(1)}" y1="${(y - 16).toFixed(1)}" x2="${x.toFixed(1)}" y2="${(y + 16).toFixed(1)}" stroke="${color}" stroke-width="1" opacity="0.7"/>`,
    `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="4.2" fill="${color}"/>`,
    label,
    `</g>`,
  ].join("");
}

// Builds the whole map as inline SVG text. All labels are escaped.
export function buildLocationMapSvg(exposure: ExposureProfile): string {
  const parts: string[] = [];
  parts.push(
    `<svg viewBox="0 0 ${MAP_VIEW_WIDTH} ${MAP_VIEW_HEIGHT}" class="location-map-svg" role="img" aria-label="Map of your possible location from your public IP" preserveAspectRatio="xMidYMid meet">`,
  );
  parts.push(`<title>Possible location map</title>`);
  parts.push(
    `<rect x="0" y="0" width="${MAP_VIEW_WIDTH}" height="${MAP_VIEW_HEIGHT}" rx="10" fill="#07131c"/>`,
  );
  // Subtle grid lines every 30 degrees of longitude.
  for (let longitude = -150; longitude <= 150; longitude += 30) {
    const x = projectToMap(longitude, 0).x;
    parts.push(
      `<line x1="${x.toFixed(1)}" y1="0" x2="${x.toFixed(1)}" y2="${MAP_VIEW_HEIGHT}" stroke="#12303f" stroke-width="0.6" opacity="0.55"/>`,
    );
  }
  // Land dots on the 5-degree grid.
  parts.push(`<g fill="#2c6b78">`);
  for (let row = 0; row < GRID_ROWS; row += 1) {
    const latitude = 90 - GRID_STEP * row - GRID_STEP / 2;
    for (let column = 0; column < GRID_COLUMNS; column += 1) {
      const longitude = -180 + GRID_STEP * column + GRID_STEP / 2;
      if (!isLand(longitude, latitude)) {
        continue;
      }
      const x = column * (MAP_VIEW_WIDTH / GRID_COLUMNS) + MAP_VIEW_WIDTH / GRID_COLUMNS / 2;
      const y = row * 10 + 5;
      parts.push(`<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="${DOT_RADIUS}"/>`);
    }
  }
  parts.push(`</g>`);

  const publicPoint = exposure.ip?.location ?? null;
  const webRtcPoint = exposure.webrtc.publicLocation;
  const hasPublic = validCoordinates(publicPoint);
  const hasWebRtc = validCoordinates(webRtcPoint);
  const offset = exposure.browser.timeZoneOffsetMinutes;

  if (hasPublic) {
    const publicXY = projectToMap(publicPoint.longitude, publicPoint.latitude);
    if (hasWebRtc) {
      const webRtcXY = projectToMap(webRtcPoint.longitude, webRtcPoint.latitude);
      parts.push(
        `<line x1="${publicXY.x.toFixed(1)}" y1="${publicXY.y.toFixed(1)}" x2="${webRtcXY.x.toFixed(1)}" y2="${webRtcXY.y.toFixed(1)}" stroke="#ff5d5d" stroke-width="1.4" stroke-dasharray="5 4" opacity="0.85"/>`,
      );
    }
    parts.push(crosshairMarker(publicXY.x, publicXY.y, "#f5a524", ""));
    parts.push(
      markerLabel(
        publicXY.x,
        publicXY.y,
        exposure.webrtc.publicIpMismatch ? "PUBLIC IP" : `PUBLIC IP · ${describePlace(publicPoint)}`,
        "#f5a524",
        -18,
      ),
    );
    if (hasWebRtc) {
      const webRtcXY = projectToMap(webRtcPoint.longitude, webRtcPoint.latitude);
      parts.push(crosshairMarker(webRtcXY.x, webRtcXY.y, "#ff5d5d", ""));
      parts.push(
        markerLabel(
          webRtcXY.x,
          webRtcXY.y,
          `WEBRTC LEAK · ${describePlace(webRtcPoint)}`,
          "#ff5d5d",
          26,
        ),
      );
    }
  } else if (hasWebRtc) {
    const webRtcXY = projectToMap(webRtcPoint.longitude, webRtcPoint.latitude);
    parts.push(crosshairMarker(webRtcXY.x, webRtcXY.y, "#ff5d5d", ""));
    parts.push(
      markerLabel(
        webRtcXY.x,
        webRtcXY.y,
        `WEBRTC LEAK · ${describePlace(webRtcPoint)}`,
        "#ff5d5d",
        -18,
      ),
    );
  } else if (typeof offset === "number" && Number.isFinite(offset)) {
    // No geolocation: show the longitudes that match the browser time zone.
    const utcOffsetMinutes = clamp(-offset, -14 * 60, 14 * 60);
    const bandLongitude = clamp((utcOffsetMinutes / 60) * 15, -180, 180);
    const bandX = projectToMap(bandLongitude, 0).x;
    const left = clamp(bandX - 9, 0, MAP_VIEW_WIDTH - 18);
    parts.push(
      `<rect x="${left.toFixed(1)}" y="8" width="18" height="${MAP_VIEW_HEIGHT - 16}" fill="#f5a524" opacity="0.16"/>`,
    );
    parts.push(
      `<line x1="${bandX.toFixed(1)}" y1="8" x2="${bandX.toFixed(1)}" y2="${MAP_VIEW_HEIGHT - 8}" stroke="#f5a524" stroke-width="1.2" stroke-dasharray="4 4"/>`,
    );
    const anchor = bandX > MAP_VIEW_WIDTH * 0.62 ? "end" : "start";
    const labelX = clamp(bandX + (anchor === "end" ? -14 : 14), 8, MAP_VIEW_WIDTH - 8);
    parts.push(
      `<text x="${labelX.toFixed(1)}" y="24" text-anchor="${anchor}" fill="#f5a524" font-family="Consolas, 'Courier New', monospace" font-size="11" font-weight="700">${escapeXml(
        `TIME ZONE ONLY · ${formatUtcOffsetMinutes(utcOffsetMinutes)} · NOT A LOCATION`,
      )}</text>`,
    );
  } else {
    parts.push(
      `<text x="${MAP_VIEW_WIDTH / 2}" y="${MAP_VIEW_HEIGHT / 2}" text-anchor="middle" fill="#7fa3b3" font-family="Consolas, 'Courier New', monospace" font-size="13">NO LOCATION SIGNAL</text>`,
    );
  }

  parts.push(`</svg>`);
  return parts.join("");
}
