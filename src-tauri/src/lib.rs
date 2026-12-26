pub mod checks;
pub mod report;
pub mod rules;
pub mod scan;
pub mod settings;
pub mod test_server;

use crate::report::Report;
use crate::scan::{save_export_file, PreparedScan, ScanEngine, UrlOpener};
use crate::settings::{
    load_settings as load_settings_file, save_settings as save_settings_file, ScanSettings,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tauri::{Manager, State};
use tauri_plugin_opener::OpenerExt;

struct AppState {
    engine: Arc<ScanEngine>,
}

/// Opens the loopback test page in the system default browser from Rust.
struct TauriUrlOpener {
    app: tauri::AppHandle,
}

impl UrlOpener for TauriUrlOpener {
    fn open(&self, url: &str) -> Result<(), String> {
        self.app
            .opener()
            .open_url(url, None::<&str>)
            .map_err(|error| error.to_string())
    }
}

fn settings_folder(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    app.path()
        .app_config_dir()
        .map_err(|error| format!("Could not find the app settings folder: {error}"))
}

/// Validates settings, replaces any active scan, starts the test server and
/// collector, opens the test page, and returns `{ scanId, url }`.
#[tauri::command]
async fn prepare_scan(
    settings: ScanSettings,
    state: State<'_, AppState>,
) -> Result<PreparedScan, String> {
    let engine = Arc::clone(&state.engine);
    tauri::async_runtime::spawn_blocking(move || engine.prepare(settings))
        .await
        .map_err(|error| format!("The scan could not start: {error}"))?
}

/// Waits for the browser result and returns the finished report.
#[tauri::command]
async fn finish_scan(scan_id: String, state: State<'_, AppState>) -> Result<Report, String> {
    let engine = Arc::clone(&state.engine);
    tauri::async_runtime::spawn_blocking(move || engine.finish(&scan_id))
        .await
        .map_err(|error| format!("The scan could not finish: {error}"))?
}

/// Loads settings from the app config folder; missing or corrupt files give defaults.
#[tauri::command]
fn get_settings(app: tauri::AppHandle) -> Result<ScanSettings, String> {
    let folder = settings_folder(&app)?;
    Ok(load_settings_file(&folder))
}

/// Validates and writes settings to `settings.json` in the app config folder.
#[tauri::command]
fn save_settings(settings: ScanSettings, app: tauri::AppHandle) -> Result<ScanSettings, String> {
    let folder = settings_folder(&app)?;
    save_settings_file(&folder, &settings)
}

/// Writes a UTF-8 export to the path the user picked in the Save dialog.
#[tauri::command]
fn save_export(path: String, contents: String) -> Result<(), String> {
    save_export_file(Path::new(&path), &contents)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let opener = Box::new(TauriUrlOpener {
                app: app.handle().clone(),
            });
            app.manage(AppState {
                engine: Arc::new(ScanEngine::production(opener)),
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            prepare_scan,
            finish_scan,
            get_settings,
            save_settings,
            save_export
        ])
        .build(tauri::generate_context!())
        .expect("error while building I Leaked It");

    app.run(|handle, event| {
        if let tauri::RunEvent::Exit = event {
            if let Some(state) = handle.try_state::<AppState>() {
                state.engine.cancel_active();
            }
        }
    });
}
