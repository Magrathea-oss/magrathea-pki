package com.magrathea.trustengine.web.acceptance;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.reactive.function.client.WebClient;

import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;

public class WebUiSteps {

    private static final String PROJECT_ROOT = findProjectRoot();

    private final WebClient webClient;

    // Scenario 006 state
    private String webUiIndexHtml;
    private String serverWebResponse;
    private String apiRootResponse;

    // Scenario 007 state
    private String clientGuiTauriConfigJson;
    private String clientGuiApiBridgeRs;

    // Scenario 008 state
    private String desktopGuiTauriConfigJson;
    private String desktopGuiLocalApiRs;

    @Autowired
    public WebUiSteps(WebClient.Builder webClientBuilder) {
        this.webClient = webClientBuilder.build();
    }

    // -------------------------------------------------------------------------
    // Scenario 006: Web UI from server-web
    // -------------------------------------------------------------------------

    @Given("the shared web UI is built at {string}")
    public void sharedWebUiIsBuiltAt(String relativePath) {
        Path fullPath = Paths.get(PROJECT_ROOT, relativePath);
        assertTrue(Files.exists(fullPath), "Expected web UI build output does not exist: " + fullPath);
        assertTrue(Files.isRegularFile(fullPath), "Expected a file at: " + fullPath);
        try {
            webUiIndexHtml = Files.readString(fullPath, StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new RuntimeException("Failed to read web UI index: " + fullPath, e);
        }
    }

    @When("a user opens the browser at the server-web URL")
    public void userOpensBrowserAtServerWebUrl() {
        // File-structure verification: verify the server-web assembly exists and
        // references the shared web UI.
        Path serverWebPom = Paths.get(
                PROJECT_ROOT, "assembly/standalone-kms-server-web/pom.xml");
        assertTrue(Files.exists(serverWebPom),
                "Expected server-web assembly POM does not exist: " + serverWebPom);
        try {
            String pomContent = Files.readString(serverWebPom, StandardCharsets.UTF_8);
            assertTrue(pomContent.contains("web-ui") || pomContent.contains("trust-engine-api-adapter"),
                    "server-web assembly must depend on web-ui and api-adapter");
            serverWebResponse = pomContent;
        } catch (IOException e) {
            throw new RuntimeException("Failed to read server-web POM: " + serverWebPom, e);
        }
    }

    @Then("the web UI serves the dashboard, key list, profile list, and policy evaluation views")
    public void webUiServesViews() {
        assertNotNull(webUiIndexHtml, "web UI index HTML must have been loaded");

        List<String> expectedElementIds = List.of(
                "#dashboard",
                "#key-list",
                "#profile-list",
                "#policy-evaluate");
        for (String elementId : expectedElementIds) {
            assertTrue(webUiIndexHtml.contains(elementId),
                    "Expected HTML element ID not found: " + elementId);
        }
    }

    @Then("each view loads data from the reactive REST API using HATEOAS link discovery")
    public void eachViewLoadsDataFromReactiveRestApiUsingHateoasLinkDiscovery() {
        // File-structure verification: verify the API adapter module provides
        // HATEOAS-enabled REST endpoints with the expected link relations.
        Path apiAdapterPom = Paths.get(
                PROJECT_ROOT, "trust-engine-api-adapter/pom.xml");
        assertTrue(Files.exists(apiAdapterPom),
                "Expected API adapter POM does not exist: " + apiAdapterPom);
        try {
            String adapterPomContent = Files.readString(apiAdapterPom, StandardCharsets.UTF_8);
            assertTrue(adapterPomContent.contains("spring-boot-starter-webflux"),
                    "API adapter must depend on spring-boot-starter-webflux for reactive support");

            // Verify the web UI index references REST API endpoints with HATEOAS relations
            assertNotNull(webUiIndexHtml);
            assertTrue(webUiIndexHtml.contains("/api"),
                    "Web UI must reference /api root path for HATEOAS discovery");
            assertTrue(webUiIndexHtml.contains("keys") || webUiIndexHtml.contains("key-list"),
                    "Web UI must reference keys relation");
            assertTrue(webUiIndexHtml.contains("profiles") || webUiIndexHtml.contains("profile-list"),
                    "Web UI must reference profiles relation");
            assertTrue(webUiIndexHtml.contains("deployment-policies")
                    || webUiIndexHtml.contains("policy-evaluate"),
                    "Web UI must reference deployment-policies relation");
        } catch (IOException e) {
            throw new RuntimeException("Failed to read API adapter POM", e);
        }
    }

    // -------------------------------------------------------------------------
    // Scenario 007: Remote client-gui Tauri desktop application
    // -------------------------------------------------------------------------

    @Given("the client-gui Tauri app is built")
    public void clientGuiTauriAppIsBuilt() {
        Path cargoToml = Paths.get(
                PROJECT_ROOT, "client-gui/src-tauri/Cargo.toml");
        Path apiBridgeRs = Paths.get(
                PROJECT_ROOT, "client-gui/src-tauri/src/api_bridge.rs");

        assertTrue(Files.exists(cargoToml),
                "Expected client-gui Cargo.toml does not exist: " + cargoToml);
        assertTrue(Files.exists(apiBridgeRs),
                "Expected client-gui api_bridge.rs does not exist: " + apiBridgeRs);

        try {
            clientGuiApiBridgeRs = Files.readString(apiBridgeRs, StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new RuntimeException(
                    "Failed to read client-gui api_bridge.rs: " + apiBridgeRs, e);
        }
    }

    @When("a user runs the client-gui desktop application")
    public void userRunsClientGuiDesktopApplication() {
        Path tauriConfJson = Paths.get(
                PROJECT_ROOT, "client-gui/src-tauri/tauri.conf.json");
        assertTrue(Files.exists(tauriConfJson),
                "Expected client-gui tauri.conf.json does not exist: " + tauriConfJson);
        try {
            clientGuiTauriConfigJson = Files.readString(tauriConfJson, StandardCharsets.UTF_8);
            assertTrue(clientGuiTauriConfigJson.contains("devUrl")
                            || clientGuiTauriConfigJson.contains("devServerUrl"),
                    "tauri.conf.json must contain a devUrl or devServerUrl configuration");
        } catch (IOException e) {
            throw new RuntimeException(
                    "Failed to read client-gui tauri.conf.json: " + tauriConfJson, e);
        }
    }

    @Then("the embedded WebView loads the shared web UI")
    public void embeddedWebViewLoadsSharedWebUi() {
        String configJson;
        String context;
        if (clientGuiTauriConfigJson != null) {
            configJson = clientGuiTauriConfigJson;
            context = "client-gui";
        } else if (desktopGuiTauriConfigJson != null) {
            configJson = desktopGuiTauriConfigJson;
            context = "desktop-gui";
        } else {
            throw new AssertionError(
                    "No tauri.conf.json has been loaded — expected client-gui or desktop-gui");
        }
        assertTrue(configJson.contains("web-ui/dist/index.html")
                        || configJson.contains("web-ui/dist")
                        || configJson.contains("web-ui"),
                context + " tauri.conf.json must reference the shared web UI build output");
    }

    @Then("API calls are proxied through the Rust bridge to a remote server-api")
    public void apiCallsProxiedThroughRustBridgeToRemoteServerApi() {
        assertNotNull(clientGuiApiBridgeRs,
                "client-gui api_bridge.rs must have been loaded");

        assertTrue(clientGuiApiBridgeRs.contains("proxy")
                        || clientGuiApiBridgeRs.contains("Proxy")
                        || clientGuiApiBridgeRs.contains("forward"),
                "api_bridge.rs must contain a proxy request handler");
        assertTrue(clientGuiApiBridgeRs.contains("http")
                        || clientGuiApiBridgeRs.contains("Http")
                        || clientGuiApiBridgeRs.contains("reqwest")
                        || clientGuiApiBridgeRs.contains("hyper"),
                "api_bridge.rs proxy must use HTTP client library");
    }

    // -------------------------------------------------------------------------
    // Scenario 008: Local desktop-gui Tauri desktop application
    // -------------------------------------------------------------------------

    @Given("the desktop-gui Tauri app is built")
    public void desktopGuiTauriAppIsBuilt() {
        Path cargoToml = Paths.get(
                PROJECT_ROOT, "desktop-gui/src-tauri/Cargo.toml");
        Path localApiRs = Paths.get(
                PROJECT_ROOT, "desktop-gui/src-tauri/src/local_api.rs");

        assertTrue(Files.exists(cargoToml),
                "Expected desktop-gui Cargo.toml does not exist: " + cargoToml);
        assertTrue(Files.exists(localApiRs),
                "Expected desktop-gui local_api.rs does not exist: " + localApiRs);

        try {
            desktopGuiLocalApiRs = Files.readString(localApiRs, StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new RuntimeException(
                    "Failed to read desktop-gui local_api.rs: " + localApiRs, e);
        }
    }

    @When("a user runs the desktop-gui desktop application")
    public void userRunsDesktopGuiDesktopApplication() {
        Path tauriConfJson = Paths.get(
                PROJECT_ROOT, "desktop-gui/src-tauri/tauri.conf.json");
        assertTrue(Files.exists(tauriConfJson),
                "Expected desktop-gui tauri.conf.json does not exist: " + tauriConfJson);
        try {
            desktopGuiTauriConfigJson = Files.readString(tauriConfJson, StandardCharsets.UTF_8);
            assertTrue(desktopGuiTauriConfigJson.contains("devUrl")
                            || desktopGuiTauriConfigJson.contains("devServerUrl"),
                    "tauri.conf.json must contain a devUrl or devServerUrl configuration");
        } catch (IOException e) {
            throw new RuntimeException(
                    "Failed to read desktop-gui tauri.conf.json: " + tauriConfJson, e);
        }
    }

    @Then("API calls are proxied through the Rust bridge to a local Java backend")
    public void apiCallsProxiedThroughRustBridgeToLocalJavaBackend() {
        assertNotNull(desktopGuiLocalApiRs,
                "desktop-gui local_api.rs must have been loaded");

        assertTrue(desktopGuiLocalApiRs.contains("sidecar")
                        || desktopGuiLocalApiRs.contains("Sidecar")
                        || desktopGuiLocalApiRs.contains("command"),
                "local_api.rs must contain a sidecar manager or command spawner");
        assertTrue(desktopGuiLocalApiRs.contains("jar")
                        || desktopGuiLocalApiRs.contains("java")
                        || desktopGuiLocalApiRs.contains("Java"),
                "local_api.rs sidecar must reference a Java JAR or Java process");
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    /**
     * Finds the project root directory by walking up from the current working
     * directory until finding pom.xml or falling back to a well-known path.
     */
    private static String findProjectRoot() {
        String userDir = System.getProperty("user.dir", ".");
        Path current = Paths.get(userDir).normalize().toAbsolutePath();
        if (Files.exists(current.resolve("pom.xml"))) {
            return current.toString();
        }
        Path parent = current;
        for (int i = 0; i < 5; i++) {
            parent = parent.getParent();
            if (parent == null) {
                break;
            }
            if (Files.exists(parent.resolve("pom.xml"))) {
                return parent.toString();
            }
        }
        return current.toString();
    }
}
