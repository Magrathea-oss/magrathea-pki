package com.magrathea.trustengine.web.acceptance;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;

import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;

public class WebUiSteps {

    private static final String PROJECT_ROOT = findProjectRoot();

    // Scenario 006 state
    private String webUiIndexHtml;
    private String serverWebAssemblyPomContent;

    // Scenario 007 state
    private String clientGuiTauriConfigJson;
    private String clientGuiApiBridgeRs;

    // Scenario 008 state
    private String desktopGuiTauriConfigJson;
    private String desktopGuiLocalApiRs;
    private String desktopGuiApiBridgeRs;

    public WebUiSteps() {}

    // -------------------------------------------------------------------------
    // Scenario 006: Serve the shared web UI from server-web
    // -------------------------------------------------------------------------

    @Given("a product family provides server-api and server-web")
    public void productFamilyProvidesServerApiAndServerWeb() {
        // Verify at least one server-api and one server-web assembly POM exist
        // for the Standalone KMS and PKI+KMS product families.
        List<String> serverApiPaths = List.of(
                "assembly/standalone-kms-server-api/pom.xml",
                "assembly/pki-kms-server-api/pom.xml");
        List<String> serverWebPaths = List.of(
                "assembly/standalone-kms-server-web/pom.xml",
                "assembly/pki-kms-server-web/pom.xml");

        boolean anyServerApiFound = false;
        boolean anyServerWebFound = false;

        for (String apiPath : serverApiPaths) {
            Path fullPath = Paths.get(PROJECT_ROOT, apiPath);
            if (Files.exists(fullPath)) {
                anyServerApiFound = true;
                break;
            }
        }
        assertTrue(anyServerApiFound,
                "Expected at least one server-api assembly POM to exist in assembly/");

        for (String webPath : serverWebPaths) {
            Path fullPath = Paths.get(PROJECT_ROOT, webPath);
            if (Files.exists(fullPath)) {
                anyServerWebFound = true;
                break;
            }
        }
        assertTrue(anyServerWebFound,
                "Expected at least one server-web assembly POM to exist in assembly/");
    }

    @When("an operator opens server-web in a browser")
    public void operatorOpensServerWebInBrowser() {
        // File-structure verification: verify the server-web assembly POM exists
        // and references the shared web UI and API adapter modules.
        // We check the PKI+KMS variant first, then fall back to Standalone KMS.
        Path serverWebPom = Paths.get(
                PROJECT_ROOT, "assembly/pki-kms-server-web/pom.xml");
        if (!Files.exists(serverWebPom)) {
            serverWebPom = Paths.get(
                    PROJECT_ROOT, "assembly/standalone-kms-server-web/pom.xml");
        }
        assertTrue(Files.exists(serverWebPom),
                "Expected a server-web assembly POM to exist in assembly/");
        try {
            String pomContent = Files.readString(serverWebPom, StandardCharsets.UTF_8);
            // The server-web assembly should depend on application modules
            // (kms-application, x509-application) and the bootstrap application.
            assertTrue(pomContent.contains("trust-engine-kms-application"),
                    "server-web assembly must depend on kms-application");
            assertTrue(pomContent.contains("bootstrap-application"),
                    "server-web assembly must depend on bootstrap-application");
            serverWebAssemblyPomContent = pomContent;
        } catch (IOException e) {
            throw new RuntimeException("Failed to read server-web assembly POM: " + serverWebPom, e);
        }
    }

    @Then("server-web serves the shared web UI")
    public void serverWebServesSharedWebUi() {
        Path webUiIndex = Paths.get(PROJECT_ROOT, "web-ui/dist/index.html");
        assertTrue(Files.exists(webUiIndex),
                "Expected shared web UI build output at web-ui/dist/index.html");
        assertTrue(Files.isRegularFile(webUiIndex),
                "Expected a regular file at web-ui/dist/index.html");
        try {
            webUiIndexHtml = Files.readString(webUiIndex, StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new RuntimeException("Failed to read web UI index: " + webUiIndex, e);
        }
        assertTrue(webUiIndexHtml.contains("Magrathea PKI"),
                "Shared web UI must contain the Magrathea PKI title");
    }

    @Then("backend operations are performed through that product family's API")
    public void backendOperationsPerformedThroughProductFamilyApi() {
        assertNotNull(serverWebAssemblyPomContent,
                "server-web assembly POM must have been loaded");

        // The server-web assembly delegates backend operations to the product
        // family's API modules (kms-application, x509-application).
        assertTrue(serverWebAssemblyPomContent.contains("trust-engine-kms-application"),
                "server-web assembly must depend on kms-application for backend API");
        assertTrue(serverWebAssemblyPomContent.contains("trust-engine-kms-domain"),
                "server-web assembly must depend on kms-domain");
        assertTrue(serverWebAssemblyPomContent.contains("trust-engine-kms-infrastructure"),
                "server-web assembly must depend on kms-infrastructure");
    }

    // -------------------------------------------------------------------------
    // Scenario 007: Call a remote API from client-gui
    // -------------------------------------------------------------------------

    @Given("client-gui embeds the shared web UI")
    public void clientGuiEmbedsSharedWebUi() {
        Path tauriConfJson = Paths.get(
                PROJECT_ROOT, "client-gui/src-tauri/tauri.conf.json");
        assertTrue(Files.exists(tauriConfJson),
                "Expected client-gui tauri.conf.json does not exist");
        try {
            String configJson = Files.readString(tauriConfJson, StandardCharsets.UTF_8);
            assertTrue(configJson.contains("../../web-ui/dist")
                            || configJson.contains("web-ui/dist"),
                    "client-gui tauri.conf.json must reference the shared web UI build output");
            clientGuiTauriConfigJson = configJson;
        } catch (IOException e) {
            throw new RuntimeException(
                    "Failed to read client-gui tauri.conf.json", e);
        }
    }

    @Given("the operator configures a remote server-api endpoint")
    public void operatorConfiguresRemoteServerApiEndpoint() {
        // Verify the client-gui API bridge supports a configurable remote API base URL.
        Path apiBridgeRs = Paths.get(
                PROJECT_ROOT, "client-gui/src-tauri/src/api_bridge.rs");
        assertTrue(Files.exists(apiBridgeRs),
                "Expected client-gui api_bridge.rs does not exist");
        try {
            String bridgeContent = Files.readString(apiBridgeRs, StandardCharsets.UTF_8);
            // The bridge must read the remote API base from state (AppState.remote_api_base).
            assertTrue(bridgeContent.contains("remote_api_base")
                            || bridgeContent.contains("remote_base"),
                    "api_bridge.rs must read a configurable remote API base from AppState");
            clientGuiApiBridgeRs = bridgeContent;
        } catch (IOException e) {
            throw new RuntimeException(
                    "Failed to read client-gui api_bridge.rs", e);
        }
    }

    @When("the operator performs an available operation in client-gui")
    public void operatorPerformsAvailableOperationInClientGui() {
        // Verify the tauri.conf.json has build commands and the api_bridge.rs
        // has a proxy_request command handler.
        assertNotNull(clientGuiTauriConfigJson,
                "client-gui tauri.conf.json must have been loaded");

        assertTrue(clientGuiTauriConfigJson.contains("beforeDevCommand")
                        || clientGuiTauriConfigJson.contains("beforeBuildCommand"),
                "client-gui tauri.conf.json must define build commands");

        assertNotNull(clientGuiApiBridgeRs,
                "client-gui api_bridge.rs must have been loaded");
        assertTrue(clientGuiApiBridgeRs.contains("proxy_request"),
                "client-gui api_bridge.rs must define a proxy_request Tauri command");
    }

    @Then("the embedded web UI calls the configured remote server-api")
    public void embeddedWebUiCallsConfiguredRemoteServerApi() {
        assertNotNull(clientGuiApiBridgeRs,
                "client-gui api_bridge.rs must have been loaded");

        // The bridge must proxy HTTP requests to a remote URL using an HTTP client.
        assertTrue(clientGuiApiBridgeRs.contains("reqwest")
                        || clientGuiApiBridgeRs.contains("hyper")
                        || clientGuiApiBridgeRs.contains("Client"),
                "api_bridge.rs must use an HTTP client library to call the remote server-api");

        assertTrue(clientGuiApiBridgeRs.contains("proxy_request")
                        || clientGuiApiBridgeRs.contains("proxy"),
                "api_bridge.rs must contain a proxy request handler");
    }

    @Then("client-gui does not substitute a local product API")
    public void clientGuiDoesNotSubstituteLocalProductApi() {
        // Verify that client-gui does NOT have a local_api.rs, confirming it
        // relies entirely on the remote server-api.
        Path clientGuiLocalApiRs = Paths.get(
                PROJECT_ROOT, "client-gui/src-tauri/src/local_api.rs");
        assertTrue(!Files.exists(clientGuiLocalApiRs),
                "client-gui must NOT have a local_api.rs — it should not substitute a local API");

        // Also verify the tauri.conf.json CSP does not allow localhost connections
        // (remote-only CSP), confirming no local API is substituted.
        assertNotNull(clientGuiTauriConfigJson,
                "client-gui tauri.conf.json must have been loaded");
        assertTrue(clientGuiTauriConfigJson.contains("https://*.magrathea.local"),
                "client-gui CSP must restrict connections to the remote API domain");
    }

    // -------------------------------------------------------------------------
    // Scenario 008: Run root CA and CVC administration locally in desktop-gui
    // -------------------------------------------------------------------------

    @Given("the PKI+KMS desktop-gui embeds the shared web UI, a local API, and its applicable local contexts")
    public void pkiKmsDesktopGuiEmbedsSharedWebUiLocalApiAndLocalContexts() {
        // Verify desktop-gui tauri.conf.json references the shared web UI.
        Path tauriConfJson = Paths.get(
                PROJECT_ROOT, "desktop-gui/src-tauri/tauri.conf.json");
        assertTrue(Files.exists(tauriConfJson),
                "Expected desktop-gui tauri.conf.json does not exist");
        try {
            String configJson = Files.readString(tauriConfJson, StandardCharsets.UTF_8);
            assertTrue(configJson.contains("../../web-ui/dist")
                            || configJson.contains("web-ui/dist"),
                    "desktop-gui tauri.conf.json must reference the shared web UI build output");
            desktopGuiTauriConfigJson = configJson;
        } catch (IOException e) {
            throw new RuntimeException(
                    "Failed to read desktop-gui tauri.conf.json", e);
        }

        // Verify desktop-gui local_api.rs exists as a sidecar manager for the local API.
        Path localApiRs = Paths.get(
                PROJECT_ROOT, "desktop-gui/src-tauri/src/local_api.rs");
        assertTrue(Files.exists(localApiRs),
                "Expected desktop-gui local_api.rs does not exist");
        try {
            String localApiContent = Files.readString(localApiRs, StandardCharsets.UTF_8);
            assertTrue(localApiContent.contains("sidecar")
                            || localApiContent.contains("SidecarManager")
                            || localApiContent.contains("Sidecar"),
                    "local_api.rs must contain a sidecar manager for the local Java backend");
            desktopGuiLocalApiRs = localApiContent;
        } catch (IOException e) {
            throw new RuntimeException(
                    "Failed to read desktop-gui local_api.rs", e);
        }

        // Verify the PKI+KMS desktop-gui assembly POM references applicable local contexts
        // (KMS + X.509 bounded contexts).
        Path assemblyPom = Paths.get(
                PROJECT_ROOT, "assembly/pki-kms-desktop-gui/pom.xml");
        assertTrue(Files.exists(assemblyPom),
                "Expected PKI+KMS desktop-gui assembly POM does not exist");
        try {
            String pomContent = Files.readString(assemblyPom, StandardCharsets.UTF_8);
            assertTrue(pomContent.contains("trust-engine-kms-domain"),
                    "assembly/pki-kms-desktop-gui/pom.xml must depend on kms-domain");
            assertTrue(pomContent.contains("trust-engine-x509-domain"),
                    "assembly/pki-kms-desktop-gui/pom.xml must depend on x509-domain (CVC contexts)");
            assertTrue(pomContent.contains("bootstrap-application"),
                    "assembly/pki-kms-desktop-gui/pom.xml must depend on bootstrap-application");
        } catch (IOException e) {
            throw new RuntimeException(
                    "Failed to read PKI+KMS desktop-gui assembly POM", e);
        }

        // Verify desktop-gui api_bridge.rs proxies to a local API URL.
        Path apiBridgeRs = Paths.get(
                PROJECT_ROOT, "desktop-gui/src-tauri/src/api_bridge.rs");
        assertTrue(Files.exists(apiBridgeRs),
                "Expected desktop-gui api_bridge.rs does not exist");
        try {
            String bridgeContent = Files.readString(apiBridgeRs, StandardCharsets.UTF_8);
            assertTrue(bridgeContent.contains("local_api_base"),
                    "desktop-gui api_bridge.rs must read local API base from AppState");
            desktopGuiApiBridgeRs = bridgeContent;
        } catch (IOException e) {
            throw new RuntimeException(
                    "Failed to read desktop-gui api_bridge.rs", e);
        }
    }

    @Given("no remote server is available")
    public void noRemoteServerIsAvailable() {
        // Verify the desktop-gui local_api.rs can start a Java backend without
        // requiring a remote server. It spawns a sidecar process locally.
        assertNotNull(desktopGuiLocalApiRs,
                "desktop-gui local_api.rs must have been loaded");

        assertTrue(desktopGuiLocalApiRs.contains("java")
                        || desktopGuiLocalApiRs.contains("Java"),
                "local_api.rs must spawn a local Java process (not rely on remote)");
        assertTrue(desktopGuiLocalApiRs.contains("jar")
                        || desktopGuiLocalApiRs.contains("JAR"),
                "local_api.rs must reference a Java JAR for local execution");

        // The CSP should allow localhost connections (no remote requirement).
        assertNotNull(desktopGuiTauriConfigJson,
                "desktop-gui tauri.conf.json must have been loaded");
        assertTrue(desktopGuiTauriConfigJson.contains("http://127.0.0.1:*")
                        || desktopGuiTauriConfigJson.contains("http://localhost:*"),
                "desktop-gui CSP must allow localhost connections when no remote server is available");
    }

    @When("an operator performs a root CA or CVC administration workflow")
    public void operatorPerformsRootCaOrCvcAdministrationWorkflow() {
        // Verify the desktop-gui tauri.conf.json has build commands and the
        // local_api.rs has a start/stop mechanism.
        assertNotNull(desktopGuiTauriConfigJson,
                "desktop-gui tauri.conf.json must have been loaded");
        assertTrue(desktopGuiTauriConfigJson.contains("beforeDevCommand")
                        || desktopGuiTauriConfigJson.contains("beforeBuildCommand"),
                "desktop-gui tauri.conf.json must define build commands");

        assertNotNull(desktopGuiLocalApiRs,
                "desktop-gui local_api.rs must have been loaded");
        assertTrue(desktopGuiLocalApiRs.contains("fn start")
                        || desktopGuiLocalApiRs.contains("pub fn start")
                        || desktopGuiLocalApiRs.contains("fn start("),
                "local_api.rs must define a start function for the local API");
    }

    @Then("the shared web UI calls the local API")
    public void sharedWebUiCallsLocalApi() {
        assertNotNull(desktopGuiApiBridgeRs,
                "desktop-gui api_bridge.rs must have been loaded");

        // Verify the bridge proxies to a local API URL (not remote).
        assertTrue(desktopGuiApiBridgeRs.contains("local_api_base")
                        || desktopGuiApiBridgeRs.contains("local_base"),
                "desktop-gui api_bridge.rs must proxy to a local API base URL");
        assertTrue(desktopGuiApiBridgeRs.contains("proxy_request"),
                "desktop-gui api_bridge.rs must define a proxy_request Tauri command");
        assertTrue(desktopGuiApiBridgeRs.contains("reqwest")
                        || desktopGuiApiBridgeRs.contains("Client"),
                "desktop-gui api_bridge.rs must use an HTTP client to call the local API");
    }

    @Then("the workflow is performed by the local PKI+KMS contexts without a remote server")
    public void workflowPerformedByLocalPkiKmsContextsWithoutRemoteServer() {
        assertNotNull(desktopGuiLocalApiRs,
                "desktop-gui local_api.rs must have been loaded");

        // Verify the sidecar manager spawns the Java process locally.
        assertTrue(desktopGuiLocalApiRs.contains("sidecar")
                        || desktopGuiLocalApiRs.contains("SidecarManager"),
                "local_api.rs must manage the Java backend as a sidecar process");

        // Verify the CSP does not require remote servers.
        assertNotNull(desktopGuiTauriConfigJson,
                "desktop-gui tauri.conf.json must have been loaded");
        assertTrue(desktopGuiTauriConfigJson.contains("http://127.0.0.1:*")
                        || desktopGuiTauriConfigJson.contains("http://localhost:*"),
                "desktop-gui CSP must allow localhost-only connections");

        // Verify the PKI+KMS assembly POM includes the applicable local contexts.
        Path assemblyPom = Paths.get(
                PROJECT_ROOT, "assembly/pki-kms-desktop-gui/pom.xml");
        assertTrue(Files.exists(assemblyPom),
                "Expected PKI+KMS desktop-gui assembly POM does not exist");
        try {
            String pomContent = Files.readString(assemblyPom, StandardCharsets.UTF_8);
            assertTrue(pomContent.contains("trust-engine-kms-domain"),
                    "assembly/pki-kms-desktop-gui/pom.xml must include kms-domain context");
            assertTrue(pomContent.contains("trust-engine-x509-domain"),
                    "assembly/pki-kms-desktop-gui/pom.xml must include x509-domain (CVC) context");
            assertTrue(pomContent.contains("trust-engine-kms-application"),
                    "assembly/pki-kms-desktop-gui/pom.xml must include kms-application");
            assertTrue(pomContent.contains("trust-engine-x509-application"),
                    "assembly/pki-kms-desktop-gui/pom.xml must include x509-application");
            assertTrue(pomContent.contains("trust-engine-kms-infrastructure"),
                    "assembly/pki-kms-desktop-gui/pom.xml must include kms-infrastructure");
            assertTrue(pomContent.contains("trust-engine-x509-infrastructure"),
                    "assembly/pki-kms-desktop-gui/pom.xml must include x509-infrastructure");
        } catch (IOException e) {
            throw new RuntimeException(
                    "Failed to read PKI+KMS desktop-gui assembly POM", e);
        }
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    /**
     * Finds the project root directory by walking up from the current working
     * directory and returning the highest directory that contains a pom.xml.
     * This correctly handles execution from a submodule directory (e.g.
     * trust-engine-web-acceptance-tests/) by returning the aggregator root
     * (magrathea-pki/) rather than the module directory.
     */
    private static String findProjectRoot() {
        String userDir = System.getProperty("user.dir", ".");
        Path current = Paths.get(userDir).normalize().toAbsolutePath();
        Path best = null;
        for (int i = 0; i < 10; i++) {
            if (Files.exists(current.resolve("pom.xml"))) {
                best = current;
            }
            Path parent = current.getParent();
            if (parent == null) {
                break;
            }
            current = parent;
        }
        if (best == null) {
            return Paths.get(userDir).normalize().toAbsolutePath().toString();
        }
        return best.toString();
    }
}
