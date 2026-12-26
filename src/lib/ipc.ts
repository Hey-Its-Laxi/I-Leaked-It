// Shared types and helpers for the Tauri commands.

export interface ScanSettings {
  offlineMode: boolean;
  ipEchoUrl: string;
  geoUrl: string;
  stunUrl: string;
}

export const DEFAULT_SETTINGS: ScanSettings = {
  offlineMode: false,
  ipEchoUrl: "https://api.ipify.org?format=json",
  geoUrl: "https://api.ipquery.io/",
  stunUrl: "stun:stun.cloudflare.com:3478",
};

export interface PreparedScan {
  scanId: string;
  url: string;
}

// Tauri commands reject with plain strings. Error objects are also handled.
export function errorMessage(error: unknown): string {
  if (typeof error === "string" && error.trim() !== "") {
    return error;
  }
  if (error instanceof Error && error.message.trim() !== "") {
    return error.message;
  }
  return "Something went wrong. Try again.";
}
