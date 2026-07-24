// Magrathea PKI Trust Engine — Client GUI (Tauri v2)
//
// This Tauri application embeds the shared web UI in a WebView and
// forwards API calls through a Rust bridge to the remote server-api endpoint.
//
// The remote URL is configured via the Tauri settings store or the
// MAGRATHEA_REMOTE_API environment variable.  Defaults to
// https://api.magrathea.local.

mod api_bridge;

use std::sync::Mutex;

/// Application state holding the remote API base URL.
#[derive(Default)]
pub struct AppState {
    pub remote_api_base: Mutex<String>,
}

/// Determine the remote API base URL at startup.
fn resolve_remote_api() -> String {
    std::env::var("MAGRATHEA_REMOTE_API")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "https://api.magrathea.local".to_string())
}

#[tauri::command]
fn get_remote_api(state: tauri::State<AppState>) -> Result<String, String> {
    let base = state.remote_api_base.lock().map_err(|e| e.to_string())?;
    Ok(base.clone())
}

pub fn run() {
    let remote_url = resolve_remote_api();

    tauri::Builder::default()
        .manage(AppState {
            remote_api_base: Mutex::new(remote_url),
        })
        .invoke_handler(tauri::generate_handler![
            api_bridge::proxy_request,
            get_remote_api,
        ])
        .run(tauri::generate_context!())
        .expect("error running Tauri application");
}
