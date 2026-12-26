//! Scan settings: validation and persistence in `settings.json`.
//! Missing, corrupt, or invalid files fall back to the defaults.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

pub const DEFAULT_IP_ECHO_URL: &str = "https://api.ipify.org?format=json";
pub const DEFAULT_GEO_URL: &str = "https://api.ipquery.io/";
pub const DEFAULT_STUN_URL: &str = "stun:stun.cloudflare.com:3478";
pub const SETTINGS_FILE_NAME: &str = "settings.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ScanSettings {
    pub offline_mode: bool,
    pub ip_echo_url: String,
    pub geo_url: String,
    pub stun_url: String,
}

impl Default for ScanSettings {
    fn default() -> Self {
        ScanSettings {
            offline_mode: false,
            ip_echo_url: DEFAULT_IP_ECHO_URL.to_string(),
            geo_url: DEFAULT_GEO_URL.to_string(),
            stun_url: DEFAULT_STUN_URL.to_string(),
        }
    }
}

impl ScanSettings {
    /// Checks the URLs. Does not trim; use [`ScanSettings::validated`] first for that.
    pub fn validate(&self) -> Result<(), String> {
        validate_ip_echo_url(&self.ip_echo_url)?;
        validate_geo_url(&self.geo_url)?;
        validate_stun_url(&self.stun_url)?;
        Ok(())
    }

    /// Trims the URLs, validates, and returns the cleaned settings.
    pub fn validated(&self) -> Result<ScanSettings, String> {
        let cleaned = ScanSettings {
            offline_mode: self.offline_mode,
            ip_echo_url: self.ip_echo_url.trim().to_string(),
            geo_url: self.geo_url.trim().to_string(),
            stun_url: self.stun_url.trim().to_string(),
        };
        cleaned.validate()?;
        Ok(cleaned)
    }
}

fn validate_geo_url(url: &str) -> Result<(), String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        // An empty geolocation URL turns the location lookup off.
        return Ok(());
    }
    if trimmed
        .chars()
        .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err(
            "The geolocation URL must not contain spaces or control characters.".to_string(),
        );
    }
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err("The geolocation URL must start with https://.".to_string());
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host.is_empty() {
        return Err("The geolocation URL needs a host name after https://.".to_string());
    }
    Ok(())
}

fn validate_ip_echo_url(url: &str) -> Result<(), String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err("Enter an IP echo URL.".to_string());
    }
    if trimmed
        .chars()
        .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err("The IP echo URL must not contain spaces or control characters.".to_string());
    }
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err("The IP echo URL must start with https://.".to_string());
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host.is_empty() {
        return Err("The IP echo URL needs a host name after https://.".to_string());
    }
    Ok(())
}

fn validate_stun_url(url: &str) -> Result<(), String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err("Enter a STUN server address.".to_string());
    }
    if trimmed
        .chars()
        .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err(
            "The STUN server address must not contain spaces or control characters.".to_string(),
        );
    }
    let rest = trimmed
        .strip_prefix("stuns:")
        .or_else(|| trimmed.strip_prefix("stun:"));
    match rest {
        Some(rest) if !rest.trim_start_matches('/').is_empty() => Ok(()),
        Some(_) => Err("The STUN server address needs a host after stun: or stuns:.".to_string()),
        None => Err("The STUN server address must start with stun: or stuns:.".to_string()),
    }
}

pub fn settings_path(config_dir: &Path) -> PathBuf {
    config_dir.join(SETTINGS_FILE_NAME)
}

/// Loads settings from `<config_dir>/settings.json`.
/// A missing, unreadable, corrupt, or invalid file returns the defaults.
pub fn load_settings(config_dir: &Path) -> ScanSettings {
    let Ok(contents) = fs::read_to_string(settings_path(config_dir)) else {
        return ScanSettings::default();
    };
    match serde_json::from_str::<ScanSettings>(&contents) {
        Ok(settings) => settings.validated().unwrap_or_default(),
        Err(_) => ScanSettings::default(),
    }
}

/// Validates and writes `<config_dir>/settings.json`. Returns the saved settings.
pub fn save_settings(config_dir: &Path, settings: &ScanSettings) -> Result<ScanSettings, String> {
    let cleaned = settings.validated()?;
    fs::create_dir_all(config_dir)
        .map_err(|error| format!("Could not create the settings folder: {error}"))?;
    let mut text = serde_json::to_string_pretty(&cleaned)
        .map_err(|error| format!("Could not encode the settings: {error}"))?;
    text.push('\n');
    fs::write(settings_path(config_dir), text)
        .map_err(|error| format!("Could not save the settings: {error}"))?;
    Ok(cleaned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "i-leaked-it-settings-{name}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn settings_defaults_match_the_spec() {
        let defaults = ScanSettings::default();
        assert!(!defaults.offline_mode);
        assert_eq!(defaults.ip_echo_url, "https://api.ipify.org?format=json");
        assert_eq!(defaults.geo_url, "https://api.ipquery.io/");
        assert_eq!(defaults.stun_url, "stun:stun.cloudflare.com:3478");
        assert_eq!(defaults.validate(), Ok(()));
    }

    #[test]
    fn settings_serialize_with_camel_case_fields() {
        let value = serde_json::to_value(ScanSettings::default()).expect("serializes");
        assert_eq!(
            value,
            serde_json::json!({
                "offlineMode": false,
                "ipEchoUrl": "https://api.ipify.org?format=json",
                "geoUrl": "https://api.ipquery.io/",
                "stunUrl": "stun:stun.cloudflare.com:3478"
            })
        );
    }

    #[test]
    fn settings_validate_accepts_https_and_stun_urls() {
        let settings = ScanSettings {
            offline_mode: true,
            ip_echo_url: "https://example.com/my-ip?format=json".to_string(),
            geo_url: "https://geo.example.com/lookup".to_string(),
            stun_url: "stuns://stun.example.com:5349".to_string(),
        };
        assert_eq!(settings.validate(), Ok(()));

        let no_geo = ScanSettings {
            geo_url: String::new(),
            ..ScanSettings::default()
        };
        assert_eq!(no_geo.validate(), Ok(()));
        assert_eq!(no_geo.validated().expect("valid").geo_url, "");

        let empty_geo = ScanSettings {
            geo_url: "   ".to_string(),
            ..ScanSettings::default()
        };
        assert_eq!(empty_geo.validated().expect("valid").geo_url, "");

        let geo_cases = [
            ("http://geo.example.com/", "must start with https://"),
            ("ftp://geo.example.com/", "must start with https://"),
            ("HTTPS://geo.example.com/", "must start with https://"),
            ("https://", "needs a host name"),
            ("https:///path", "needs a host name"),
            ("https://geo.example.com/a b", "must not contain spaces"),
            ("https://geo.\nexample.com", "must not contain spaces"),
        ];
        for (url, expected) in geo_cases {
            let settings = ScanSettings {
                geo_url: url.to_string(),
                ..ScanSettings::default()
            };
            let error = settings
                .validated()
                .expect_err("geolocation URL must be rejected")
                .to_string();
            assert!(
                error.contains(expected),
                "for {url:?} expected {expected:?}, got {error:?}"
            );
        }

        let plain_stun = ScanSettings {
            stun_url: "stun:stun.l.google.com:19302".to_string(),
            ..ScanSettings::default()
        };
        assert_eq!(plain_stun.validate(), Ok(()));
    }

    #[test]
    fn settings_validate_rejects_bad_ip_echo_urls() {
        let cases = [
            ("", "Enter an IP echo URL."),
            ("   ", "Enter an IP echo URL."),
            ("http://api.ipify.org", "must start with https://"),
            ("ftp://example.com/ip", "must start with https://"),
            ("HTTPS://example.com/ip", "must start with https://"),
            ("https://", "needs a host name"),
            ("https:///path", "needs a host name"),
            ("https://example.com/a b", "must not contain spaces"),
            ("https://exa\nmple.com", "must not contain spaces"),
            ("https://exa mple.com", "must not contain spaces"),
        ];
        for (url, expected) in cases {
            let settings = ScanSettings {
                ip_echo_url: url.to_string(),
                ..ScanSettings::default()
            };
            let error = settings
                .validated()
                .expect_err("URL must be rejected")
                .to_string();
            assert!(
                error.contains(expected),
                "for {url:?} expected {expected:?}, got {error:?}"
            );
        }
    }

    #[test]
    fn settings_validate_rejects_bad_stun_urls() {
        let cases = [
            ("", "Enter a STUN server address."),
            (
                "http://stun.example.com:3478",
                "must start with stun: or stuns:",
            ),
            ("stun:", "needs a host"),
            ("stuns:", "needs a host"),
            ("stun://", "needs a host"),
            ("stun:stun example.com", "must not contain spaces"),
            (
                "STUN:stun.example.com:3478",
                "must start with stun: or stuns:",
            ),
        ];
        for (url, expected) in cases {
            let settings = ScanSettings {
                stun_url: url.to_string(),
                ..ScanSettings::default()
            };
            let error = settings
                .validated()
                .expect_err("STUN URL must be rejected")
                .to_string();
            assert!(error.contains(expected), "for {url:?} got {error:?}");
        }
    }

    #[test]
    fn settings_validated_trims_whitespace() {
        let settings = ScanSettings {
            offline_mode: true,
            ip_echo_url: "  https://example.com/ip  ".to_string(),
            geo_url: "  https://geo.example.com/  ".to_string(),
            stun_url: "\tstun:stun.example.com:3478\n".to_string(),
        };
        let cleaned = settings.validated().expect("valid after trim");
        assert_eq!(cleaned.ip_echo_url, "https://example.com/ip");
        assert_eq!(cleaned.geo_url, "https://geo.example.com/");
        assert_eq!(cleaned.stun_url, "stun:stun.example.com:3478");
        assert!(cleaned.offline_mode);
    }

    #[test]
    fn settings_save_and_load_round_trip() {
        let dir = temp_dir("round-trip");
        let settings = ScanSettings {
            offline_mode: true,
            ip_echo_url: "https://example.com/ip".to_string(),
            geo_url: "https://geo.example.com/".to_string(),
            stun_url: "stuns:stun.example.com:5349".to_string(),
        };
        let saved = save_settings(&dir, &settings).expect("saves");
        assert_eq!(saved, settings);

        let path = settings_path(&dir);
        assert!(path.exists());
        let text = fs::read_to_string(&path).expect("file readable");
        assert!(text.contains("\"offlineMode\": true"));
        assert!(text.contains("\"ipEchoUrl\": \"https://example.com/ip\""));
        assert!(text.contains("\"geoUrl\": \"https://geo.example.com/\""));
        assert!(text.contains("\"stunUrl\": \"stuns:stun.example.com:5349\""));
        assert!(!text.contains("offline_mode"));

        assert_eq!(load_settings(&dir), settings);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_save_creates_the_config_folder() {
        let dir = temp_dir("create-folder");
        let nested = dir.join("nested").join("config");
        let saved = save_settings(&nested, &ScanSettings::default()).expect("saves");
        assert_eq!(saved, ScanSettings::default());
        assert!(settings_path(&nested).exists());
        assert_eq!(load_settings(&nested), ScanSettings::default());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_save_trims_and_returns_cleaned_values() {
        let dir = temp_dir("trim-save");
        let settings = ScanSettings {
            ip_echo_url: " https://example.com/ip ".to_string(),
            stun_url: " stun:stun.example.com:3478 ".to_string(),
            ..ScanSettings::default()
        };
        let saved = save_settings(&dir, &settings).expect("saves");
        assert_eq!(saved.ip_echo_url, "https://example.com/ip");
        assert_eq!(saved.stun_url, "stun:stun.example.com:3478");
        assert_eq!(load_settings(&dir), saved);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_load_missing_file_returns_defaults() {
        let dir = temp_dir("missing");
        assert_eq!(load_settings(&dir), ScanSettings::default());
        assert_eq!(
            load_settings(&dir.join("does-not-exist")),
            ScanSettings::default()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_load_corrupt_file_returns_defaults() {
        let dir = temp_dir("corrupt");
        fs::write(settings_path(&dir), "{ this is not json").expect("write");
        assert_eq!(load_settings(&dir), ScanSettings::default());

        fs::write(settings_path(&dir), "[]").expect("write");
        assert_eq!(load_settings(&dir), ScanSettings::default());

        fs::write(settings_path(&dir), "\u{0}\u{1}\u{2}").expect("write");
        assert_eq!(load_settings(&dir), ScanSettings::default());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_load_invalid_values_returns_defaults() {
        let dir = temp_dir("invalid");
        fs::write(
            settings_path(&dir),
            r#"{"offlineMode":true,"ipEchoUrl":"http://insecure.example/ip","stunUrl":"stun:stun.example.com:3478"}"#,
        )
        .expect("write");
        assert_eq!(load_settings(&dir), ScanSettings::default());

        fs::write(
            settings_path(&dir),
            r#"{"offlineMode":true,"ipEchoUrl":"https://example.com/ip","stunUrl":"http://stun.example.com"}"#,
        )
        .expect("write");
        assert_eq!(load_settings(&dir), ScanSettings::default());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_load_partial_file_uses_defaults_for_missing_fields() {
        let dir = temp_dir("partial");
        fs::write(settings_path(&dir), r#"{"offlineMode":true}"#).expect("write");
        let loaded = load_settings(&dir);
        assert!(loaded.offline_mode);
        assert_eq!(loaded.ip_echo_url, DEFAULT_IP_ECHO_URL);
        assert_eq!(loaded.geo_url, DEFAULT_GEO_URL);
        assert_eq!(loaded.stun_url, DEFAULT_STUN_URL);

        fs::write(settings_path(&dir), "{}").expect("write");
        assert_eq!(load_settings(&dir), ScanSettings::default());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_save_rejects_invalid_settings_without_writing() {
        let dir = temp_dir("reject");
        let invalid = ScanSettings {
            ip_echo_url: "http://insecure.example/ip".to_string(),
            ..ScanSettings::default()
        };
        let error = save_settings(&dir, &invalid).expect_err("must reject");
        assert!(error.contains("https://"), "{error}");
        assert!(!settings_path(&dir).exists());

        save_settings(&dir, &ScanSettings::default()).expect("valid save");
        let before = fs::read_to_string(settings_path(&dir)).expect("read");
        let invalid_stun = ScanSettings {
            stun_url: "http://not-stun.example".to_string(),
            ..ScanSettings::default()
        };
        assert!(save_settings(&dir, &invalid_stun).is_err());
        let after = fs::read_to_string(settings_path(&dir)).expect("read");
        assert_eq!(before, after);
        let _ = fs::remove_dir_all(&dir);
    }
}
