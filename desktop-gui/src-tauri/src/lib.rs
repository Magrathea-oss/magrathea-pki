// Magrathea PKI Trust Engine — Desktop GUI (Tauri v2)
//
// This Tauri application embeds the shared web UI in a WebView and
// starts an embedded local HTTP API server (axum) alongside the GUI.
// API calls from the WebView are proxied through the Rust bridge to the
// local API rather than a remote endpoint.
//
// The local API is a placeholder that simulates responses until the Java
// bounded context backend is embedded via JNI or subprocess.

mod api_bridge;
mod local_api;

use std::sync::Mutex;

/// Application state holding the local API base URL and server address.
#[derive(Default)]
pub struct AppState {
    pub local_api_base: Mutex<String>,
    pub local_api_port: Mutex<u16>,
}

/// Port for the embedded local API server.
const LOCAL_API_PORT: u16 = 4190;

#[tauri::command]
fn get_local_api(state: tauri::State<AppState>) -> Result<String, String> {
    let base = state.local_api_base.lock().map_err(|e| e.to_string())?;
    Ok(base.clone())
}

pub fn run() {
    let local_port = LOCAL_API_PORT;
    let local_base = format!("http://127.0.0.1:{local_port}");

    // Spawn the local API server on a background thread
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().expect("failed to create tokio runtime");
        rt.block_on(async {
            local_api::serve_local_api(local_port).await;
        });
    });

    tauri::Builder::default()
        .manage(AppState {
            local_api_base: Mutex::new(local_base),
            local_api_port: Mutex::new(local_port),
        })
        .invoke_handler(tauri::generate_handler![
            api_bridge::proxy_request,
            get_local_api,
        ])
        .run(tauri::generate_context!())
        .expect("error running Tauri application");
}
