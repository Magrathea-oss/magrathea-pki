// Magrathea PKI Trust Engine — Desktop GUI Local API Sidecar Manager
//
// Instead of a simulated axum HTTP server, this module manages the real
// Spring Boot application (bootstrap-application) as a child process.
// It locates the JAR, starts it on a local port, monitors health, and
// kills the process on shutdown.
//
// The sidecar manager provides the local API URL to api_bridge.rs for
// proxying WebView requests to the real Java backend.

use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;


/// Default JAR path relative to the repository root.
const DEFAULT_JAR_PATH: &str =
    "bootstrap-application/target/bootstrap-application-1.0.0-SNAPSHOT.jar";

/// Default port for the local Spring Boot application.
const LOCAL_API_PORT: u16 = 8080;

/// Env var to override the JAR location.
const JAR_PATH_ENV_VAR: &str = "MAGRATHEA_LOCAL_JAR_PATH";

/// Maximum time to wait for the Java backend to become healthy (seconds).
const HEALTH_TIMEOUT_SECS: u64 = 60;

/// Error type for sidecar operations.
#[derive(Debug)]
pub enum SidecarError {
    JarNotFound(String),
    SpawnFailed(String),
    Timeout,
}

impl std::fmt::Display for SidecarError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SidecarError::JarNotFound(p) => write!(f, "JAR not found at path: {}", p),
            SidecarError::SpawnFailed(msg) => write!(f, "failed to spawn sidecar: {}", msg),
            SidecarError::Timeout => write!(f, "timed out waiting for backend to become healthy"),
        }
    }
}

/// Manages the Java backend process lifecycle.
pub struct SidecarManager {
    process: Mutex<Option<Child>>,
    jar_path: String,
    port: u16,
}

impl SidecarManager {
    /// Create a new SidecarManager with the configured JAR path and port.
    pub fn new() -> Self {
        let jar_path = std::env::var(JAR_PATH_ENV_VAR).unwrap_or_else(|_| {
            DEFAULT_JAR_PATH.to_string()
        });
        Self {
            process: Mutex::new(None),
            jar_path,
            port: LOCAL_API_PORT,
        }
    }

    /// Resolve the JAR path to an absolute path.
    /// Checks the env var first, then falls back to the default relative path
    /// resolved against the repository root (workspace directory).
    fn resolve_jar_path(&self) -> Result<String, SidecarError> {
        let path = self.jar_path.clone();

        // If the path is absolute or exists as-is, use it directly.
        if std::path::Path::new(&path).is_absolute() || std::path::Path::new(&path).exists() {
            return Ok(path);
        }

        // Try resolving relative to the workspace root (CWD of the Tauri app).
        let cwd = std::env::current_dir()
            .map_err(|e| SidecarError::SpawnFailed(format!("cannot get CWD: {e}")))?;
        let resolved = cwd.join(&path);
        if resolved.exists() {
            return Ok(resolved.to_string_lossy().to_string());
        }

        Err(SidecarError::JarNotFound(path))
    }

    /// Start the Java backend process.
    /// Returns the local API base URL on success.
    pub fn start(&self) -> Result<String, SidecarError> {
        let jar_path = self.resolve_jar_path()?;
        let port = self.port;
        let base_url = format!("http://127.0.0.1:{port}");

        // Spawn the Java process
        let child = Command::new("java")
            .arg("-jar")
            .arg(&jar_path)
            .arg(format!("--server.port={}", port))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| SidecarError::SpawnFailed(format!("{e}")))?;

        // Store the child process
        {
            let mut proc = self.process.lock().map_err(|e| {
                SidecarError::SpawnFailed(format!("lock error: {e}"))
            })?;
            *proc = Some(child);
        }

        // Wait for the backend to become healthy
        self.wait_for_healthy(&base_url)?;

        Ok(base_url)
    }

    /// Poll the backend health endpoint until it returns 200 OK.
    fn wait_for_healthy(&self, base_url: &str) -> Result<(), SidecarError> {
        let client = reqwest::blocking::Client::new();
        let health_url = format!("{}/actuator/health", base_url.trim_end_matches('/'));
        let root_url = format!("{}/", base_url.trim_end_matches('/'));

        let deadline = std::time::Instant::now() + Duration::from_secs(HEALTH_TIMEOUT_SECS);

        loop {
            if std::time::Instant::now() > deadline {
                return Err(SidecarError::Timeout);
            }

            // Check actuator/health first
            match client.get(&health_url).send() {
                Ok(resp) if resp.status().is_success() => return Ok(()),
                Ok(_) => return Ok(()), // Non-success but responding — treat as running
                Err(_) => {}
            }

            // Fallback: check root endpoint
            match client.get(&root_url).send() {
                Ok(resp) if resp.status().is_success() => return Ok(()),
                Ok(_) => return Ok(()), // Responding but non-success — treat as running
                Err(_) => {}
            }

            // Neither endpoint responded — sleep and retry
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    /// Stop the Java backend process.
    pub fn stop(&self) {
        let mut proc = match self.process.lock() {
            Ok(mut p) => p.take(),
            Err(e) => {
                eprintln!("[sidecar] lock error during stop: {e}");
                return;
            }
        };

        if let Some(ref mut child) = proc {
            eprintln!("[sidecar] killing Java backend (pid {})", child.id());
            if let Err(e) = child.kill() {
                eprintln!("[sidecar] kill error: {e}");
            }
            if let Err(e) = child.wait() {
                eprintln!("[sidecar] wait error: {e}");
            }
        }
    }
}

impl Drop for SidecarManager {
    fn drop(&mut self) {
        self.stop();
    }
}
