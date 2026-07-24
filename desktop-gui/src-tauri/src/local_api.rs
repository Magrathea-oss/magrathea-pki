// Magrathea PKI Trust Engine — Desktop GUI Local API Server
//
// Embedded axum HTTP server that serves the same REST API endpoints as the
// remote server-api but runs locally within the desktop-gui process.
//
// **Placeholder implementation.**  All endpoints return simulated responses
// until the Java bounded context backend is embedded via JNI or subprocess
// invocation.  The response shapes match the HAL+JSON format expected by
// the shared web UI's API clients (kms.ts, x509.ts).

use axum::{
    extract::Path,
    http::StatusCode,
    routing::{delete, get, post},
    Json, Router,
};
use serde_json::{json, Value};



/// Build the local API router with all KMS and X.509 endpoints.
fn build_router() -> Router {
    Router::new()
        // ─── KMS endpoints ───
        .route("/keys", get(list_keys))
        .route("/keys", post(generate_key))
        .route("/keys/{keyId}", get(get_key))
        .route("/keys/{keyId}", delete(destroy_key))
        .route("/keys/{keyId}/sign", post(sign_content))
        .route("/keys/{keyId}/verify", post(verify_content))
        // ─── X.509 endpoints ───
        .route("/x509/profiles", get(list_profiles))
        .route("/x509/profiles", post(admit_profile))
        .route("/x509/profiles/{profileId}", get(get_profile))
        .route("/x509/deployment-policies", post(evaluate_policy))
        // ─── Root ───
        .route("/", get(root_index))
}

/// GET / — root HAL index
async fn root_index() -> Json<Value> {
    Json(json!({
        "_links": {
            "self": { "href": "/" },
            "keys": { "href": "/keys" },
            "x509:profiles": { "href": "/x509/profiles" },
            "x509:deployment-policies": { "href": "/x509/deployment-policies" }
        }
    }))
}

// ─── KMS handlers (placeholder) ───

/// GET /keys — list all keys
async fn list_keys() -> Json<Value> {
    Json(json!({
        "_links": { "self": { "href": "/keys" } },
        "items": [
            {
                "id": "placeholder-key-001",
                "type": "asymmetric",
                "algorithm": "RSA-4096",
                "state": "active",
                "created": "2026-07-24T12:00:00Z",
                "_links": {
                    "self": { "href": "/keys/placeholder-key-001" }
                }
            }
        ],
        "total": 1
    }))
}

/// POST /keys — generate a new key (placeholder)
async fn generate_key(body: Json<Value>) -> (StatusCode, Json<Value>) {
    let key_id = format!("key-{}", rand_short());
    let resp = json!({
        "id": key_id,
        "type": body.get("type").and_then(|v| v.as_str()).unwrap_or("unknown"),
        "algorithm": body.get("algorithm").and_then(|v| v.as_str()).unwrap_or("unknown"),
        "state": "active",
        "created": "2026-07-24T12:00:00Z",
        "_links": {
            "self": { "href": format!("/keys/{key_id}") },
            "sign": { "href": format!("/keys/{key_id}/sign") },
            "verify": { "href": format!("/keys/{key_id}/verify") }
        }
    });
    (StatusCode::CREATED, Json(resp))
}

/// GET /keys/{keyId} — get a single key (placeholder)
async fn get_key(Path(key_id): Path<String>) -> Json<Value> {
    Json(json!({
        "id": key_id,
        "type": "asymmetric",
        "algorithm": "RSA-4096",
        "state": "active",
        "created": "2026-07-24T12:00:00Z",
        "_links": {
            "self": { "href": format!("/keys/{key_id}") },
            "sign": { "href": format!("/keys/{key_id}/sign") },
            "verify": { "href": format!("/keys/{key_id}/verify") }
        }
    }))
}

/// DELETE /keys/{keyId} — destroy a key (placeholder)
async fn destroy_key(Path(_key_id): Path<String>) -> StatusCode {
    StatusCode::NO_CONTENT
}

/// POST /keys/{keyId}/sign — sign content (placeholder)
async fn sign_content(Path(key_id): Path<String>, _body: Json<Value>) -> Json<Value> {
    Json(json!({
        "signature": "placeholder-base64-signature-AAAA",
        "algorithm": "RSASSA-PKCS1-v1_5-SHA-256",
        "keyId": key_id
    }))
}

/// POST /keys/{keyId}/verify — verify a signature (placeholder)
async fn verify_content(
    Path(key_id): Path<String>,
    _body: Json<Value>,
) -> Json<Value> {
    Json(json!({
        "valid": true,
        "keyId": key_id,
        "algorithm": "RSASSA-PKCS1-v1_5-SHA-256"
    }))
}

// ─── X.509 handlers (placeholder) ───

/// GET /x509/profiles — list certificate profiles
async fn list_profiles() -> Json<Value> {
    Json(json!({
        "_links": { "self": { "href": "/x509/profiles" } },
        "items": [
            {
                "id": "profile-default-001",
                "subjectTemplate": "CN=*",
                "algorithms": ["SHA256withRSA"],
                "validityDays": 365,
                "status": "active",
                "createdAt": "2026-07-24T12:00:00Z",
                "_links": {
                    "self": { "href": "/x509/profiles/profile-default-001" }
                }
            }
        ],
        "total": 1
    }))
}

/// POST /x509/profiles — admit a new profile from YAML (placeholder)
async fn admit_profile(_body: Json<Value>) -> (StatusCode, Json<Value>) {
    let profile_id = format!("profile-{}", rand_short());
    let resp = json!({
        "id": profile_id,
        "subjectTemplate": "CN=*",
        "algorithms": ["SHA256withRSA"],
        "validityDays": 365,
        "status": "admitted",
        "createdAt": "2026-07-24T12:00:00Z",
        "_links": {
            "self": { "href": format!("/x509/profiles/{profile_id}") }
        }
    });
    (StatusCode::CREATED, Json(resp))
}

/// GET /x509/profiles/{profileId} — get a single profile (placeholder)
async fn get_profile(Path(profile_id): Path<String>) -> Json<Value> {
    Json(json!({
        "id": profile_id,
        "subjectTemplate": "CN=*",
        "algorithms": ["SHA256withRSA"],
        "validityDays": 365,
        "status": "active",
        "createdAt": "2026-07-24T12:00:00Z",
        "_links": {
            "self": { "href": format!("/x509/profiles/{profile_id}") }
        }
    }))
}

/// POST /x509/deployment-policies — evaluate a policy (placeholder)
async fn evaluate_policy(body: Json<Value>) -> Json<Value> {
    let profile_id = body
        .get("profileId")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    Json(json!({
        "admitted": true,
        "profileId": profile_id,
        "evaluation": "pass",
        "warnings": []
    }))
}

// ─── Utilities ───

/// Generate a short random-ish suffix for placeholder IDs.
fn rand_short() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    format!("{:x}", ms & 0xFFFFF)
}

/// Start the axum server on the given port.
pub async fn serve_local_api(port: u16) {
    let addr = format!("127.0.0.1:{port}");
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .expect("failed to bind local API server");

    let router = build_router();
    axum::serve(listener, router)
        .await
        .expect("local API server error");
}
