// Magrathea PKI Trust Engine — Desktop GUI (Tauri v2)
//
// This Tauri application embeds the shared web UI in a WebView and
// manages the real Java Spring Boot backend (bootstrap-application) as a
// sidecar child process. API calls from the WebView are proxied through
// the Rust bridge to the local Java backend.
//
// The sidecar manager locates the JAR, spawns it, waits for health, and
// kills the process on application shutdown.

mod api_bridge;
mod local_api;

use std::sync::Mutex;
use tauri::Manager;

/// Application state holding the local API base URL.
#[derive(Default)]
pub struct AppState {
    pub local_api_base: Mutex<String>,
}

#[tauri::command]
fn get_local_api(state: tauri::State<AppState>) -> Result<String, String> {
    let base = state.local_api_base.lock().map_err(|e| e.to_string())?;
    Ok(base.clone())
}

pub fn run() {
    // Create the sidecar manager (stored here so Drop runs after the app exits)
    let sidecar = std::sync::Arc::new(local_api::SidecarManager::new());
    let sidecar_startup = std::sync::Arc::clone(&sidecar);

    // Build the Tauri app with setup hook
    let app = tauri::Builder::default()
        .setup(move |app| {
            // Start the Java backend sidecar
            let local_base = match sidecar_startup.start() {
                Ok(url) => url,
                Err(e) => {
                    eprintln!("[desktop-gui] failed to start Java backend: {e}");
                    "http://127.0.0.1:8080".to_string()
                }
            };

            // Store the base URL in app state
            app.manage(AppState {
                local_api_base: Mutex::new(local_base),
            });

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            api_bridge::proxy_request,
            get_local_api,
        ])
        .build(tauri::generate_context!())
        .expect("error building Tauri application");

    // Run the app with an event callback to kill the sidecar on exit
    app.run(move |_app_handle, event| {
        if let tauri::RunEvent::ExitRequested { .. } = event {
            // The app is exiting — the sidecar will be dropped when this closure
            // and the Arc are released after run() returns.
        }
    });

    // After run() returns, the app has fully exited.
    // The sidecar Arc in the closure is dropped, but the original Arc in run()
    // still lives — explicitly stop it here.
    sidecar.stop();
}
