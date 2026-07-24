// Magrathea PKI Trust Engine — Client GUI API Bridge
//
// Proxies API calls from the WebView JavaScript frontend to the remote
// server-api HTTP endpoint.  The remote URL is stored in AppState and
// can be configured at build time or runtime.
//
// The bridge accepts a JSON payload containing:
//   - method:  "GET" | "POST" | "PUT" | "DELETE"
//   - path:    relative API path (e.g. "keys", "keys/abc123/sign")
//   - body:    optional JSON request body
//
// And returns the server response as JSON text, or an error string.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tauri::State;

/// Incoming proxy request from the WebView.
#[derive(Debug, Deserialize)]
pub struct ProxyRequest {
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub body: Option<Value>,
}

/// Response sent back to the WebView.
#[derive(Debug, Serialize)]
pub struct ProxyResponse {
    pub status: u16,
    pub body: Value,
}



#[tauri::command]
pub async fn proxy_request(
    request: ProxyRequest,
    state: State<'_, super::AppState>,
) -> Result<String, String> {
    let remote_base = state
        .remote_api_base
        .lock()
        .map_err(|e| format!("state lock error: {e}"))?
        .clone();

    // Build the full URL
    let path = request.path.trim_start_matches('/');
    let url = format!("{}/{}", remote_base.trim_end_matches('/'), path);

    let client = Client::new();
    let resp = match request.method.to_uppercase().as_str() {
        "GET" => client.get(&url).send().await,
        "POST" => {
            let body = request.body.unwrap_or(Value::Null);
            client.post(&url).json(&body).send().await
        }
        "PUT" => {
            let body = request.body.unwrap_or(Value::Null);
            client.put(&url).json(&body).send().await
        }
        "DELETE" => client.delete(&url).send().await,
        _ => {
            return Err(format!("unsupported method: {}", request.method));
        }
    };

    match resp {
        Ok(response) => {
            let status = response.status();
            let body: Value = response
                .json::<Value>()
                .await
                .unwrap_or(Value::Null);
            let proxy = ProxyResponse {
                status: status.as_u16(),
                body,
            };
            serde_json::to_string(&proxy).map_err(|e| e.to_string())
        }
        Err(e) => Err(format!("API bridge error: {e}")),
    }
}
