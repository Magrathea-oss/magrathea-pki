package com.magrathea.trustengine.web.kmsgeneration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.api.adapter.KmsKeyHandler;
import com.magrathea.trustengine.api.adapter.KmsRouter;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyCommand;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyFromBaseProfileUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.ReadKeyBaseProfileMetadataUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.KeyClientAccessUseCase;
import com.magrathea.trustengine.application.kms.signing.SignContentUseCase;
import com.magrathea.trustengine.application.kms.signing.VerifyContentUseCase;
import com.magrathea.trustengine.application.kms.signing.profile.ProfiledContentUseCase;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.StrictUtf8KeyHandleAdmissionAdapter;
import com.magrathea.trustengine.infrastructure.kms.profile.SnakeYamlKeyBaseProfileCatalog;
import com.magrathea.trustengine.infrastructure.kms.profile.SqliteKeyBaseProfileEvidenceStore;
import com.magrathea.trustengine.infrastructure.kms.signing.JcaContentSigningAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.JcaContentVerificationAdapter;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.io.FileSystemResource;
import org.springframework.hateoas.MediaTypes;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ReactorHttpHandlerAdapter;
import org.springframework.web.reactive.config.EnableWebFlux;
import org.springframework.web.reactive.function.server.RouterFunction;
import org.springframework.web.reactive.function.server.RouterFunctions;
import org.springframework.web.reactive.function.server.ServerResponse;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.adapter.WebHttpHandlerBuilder;
import org.springframework.test.web.reactive.server.WebTestClient;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;
import reactor.netty.DisposableServer;
import reactor.netty.http.server.HttpServer;

public final class KmsGenerationProfileHttpSteps {
    private static final String OPERATOR = "generated-key-operator";
    private static final String PROFILES = "/api/kms/key-base-profiles";
    private final List<byte[]> documents = new ArrayList<>();
    private Path scratch;
    private AnnotationConfigApplicationContext context;
    private String selectedRevision;
    private String deniedRevision;
    private String generationHref;
    private String keyHref;
    private boolean authenticated = true;
    private DisposableServer browserServer;
    private WebTestClient.ResponseSpec anonymousDiscovery;
    private String browserResult;
    private String legacyHandle;
    private WebTestClient.ResponseSpec absentKey;
    private PlainFileKeyStoreAdapter custody;
    private RestrictedLocalKeyAuditOutboxAdapter audit;
    private WebTestClient client;
    private WebTestClient.ResponseSpec response;

    @Given("Key Management has an approved signing template and an authenticated operator")
    public void start() throws Exception {
        scratch = Files.createTempDirectory("profile-generation-http-");
        var allowed = template("EC_P256", "SIGN");
        documents.add(allowed);
        selectedRevision = revision(allowed);
        reopen();
    }

    private void reopen() {
        if (context != null) context.close();
        custody = PlainFileKeyStoreAdapter.selected(new PlainFileKeyStoreConfiguration(scratch.resolve("custody"),
                true, PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                ProcessHandle.current().info().user().orElseThrow()));
        audit = new RestrictedLocalKeyAuditOutboxAdapter(scratch.resolve("audit"));
        var generation = new GenerateKeyUseCase(custody, audit, Clock.systemUTC());
        var content = new ProfiledContentUseCase(handle -> Optional.empty(),
                (caller, handle, operation, profile) -> false,
                new SignContentUseCase(custody, new JcaContentSigningAdapter(custody)),
                new VerifyContentUseCase(custody, new JcaContentVerificationAdapter(custody)));
        var keys = new KeyClientAccessUseCase(custody);
        var evidence = new SqliteKeyBaseProfileEvidenceStore(scratch);
        var profiledGeneration = new GenerateKeyFromBaseProfileUseCase(new SnakeYamlKeyBaseProfileCatalog(documents),
                (caller, profile) -> caller.equals(OPERATOR) && !profile.revision().value().equals(deniedRevision),
                evidence, generation);
        var handler = new KmsKeyHandler(profiledGeneration, new ReadKeyBaseProfileMetadataUseCase(keys, evidence),
                null, content, Schedulers.boundedElastic(), keys, new StrictUtf8KeyHandleAdmissionAdapter());
        context = new AnnotationConfigApplicationContext();
        context.register(WebConfiguration.class, KmsRouter.class);
        context.registerBean(KmsKeyHandler.class, () -> handler);
        context.registerBean(WebFilter.class, () -> (exchange, chain) -> chain.filter(authenticated
                ? exchange.mutate().principal(Mono.just(() -> OPERATOR)).build() : exchange));
        context.refresh();
        client = WebTestClient.bindToApplicationContext(context).configureClient().build();
    }

    @Configuration(proxyBeanMethods = false)
    @EnableWebFlux
    static class WebConfiguration {
    }

    @Given("it also has disallowed, unsupported and incompatible templates")
    public void addUnavailableTemplates() throws Exception {
        byte[] denied = template("EC_P256", "VERIFY_SIGNATURE");
        deniedRevision = revision(denied);
        documents.add(denied);
        documents.add(template("AES_256", "ENCRYPT"));
        documents.add(template("EC_P256", "ENCRYPT"));
        reopen();
    }

    @When("the operator discovers the available base profiles")
    public void discover() {
        response = client.get().uri(PROFILES).accept(MediaTypes.HAL_JSON).exchange();
    }

    @Then("the HAL collection exposes only the eligible profile with its exact revision and allowed uses")
    public void availableProfiles() {
        response.expectStatus().isOk().expectHeader().contentTypeCompatibleWith(MediaTypes.HAL_JSON)
                .expectHeader().valueEquals("Cache-Control", "no-store").expectBody()
                .jsonPath("$._embedded['key-base-profiles'].length()").isEqualTo(1)
                .jsonPath("$._embedded['key-base-profiles'][0].profileRevision").isEqualTo(selectedRevision)
                .jsonPath("$._embedded['key-base-profiles'][0].algorithm").isEqualTo("EC_P256")
                .jsonPath("$._embedded['key-base-profiles'][0].usages[0]").isEqualTo("SIGN")
                .jsonPath("$._links.generate.href").value((String href) -> generationHref = href);
    }

    @When("the operator follows the generation link and submits the selected revision")
    public void generate() {
        response = client.post().uri(generationHref).accept(MediaTypes.HAL_JSON)
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(Map.of("profileRevision", selectedRevision, "label", "profiled signing key")).exchange();
    }

    @Then("the created key has the selected template's algorithm and uses and carries its exact revision")
    public void created() {
        response.expectStatus().isCreated().expectHeader().contentTypeCompatibleWith(MediaTypes.HAL_JSON)
                .expectBody().jsonPath("$.algorithm").isEqualTo("EC_P256")
                .jsonPath("$.usages[0]").isEqualTo("SIGN")
                .jsonPath("$.profileRevision").isEqualTo(selectedRevision)
                .jsonPath("$.keyId").isNotEmpty()
                .jsonPath("$._links.self.href").value((String href) -> keyHref = href);
        assertEquals(1, custody.recoverAllCommitted().size());
        assertEquals(1, audit.readCommitted().size());
    }

    @Then("its HAL self link returns the same durable revision after reopening Key Management")
    public void reopenedKey() {
        reopen();
        client.get().uri(keyHref).accept(MediaTypes.HAL_JSON).exchange()
                .expectStatus().isOk().expectHeader().contentTypeCompatibleWith(MediaTypes.HAL_JSON)
                .expectBody().jsonPath("$.profileRevision").isEqualTo(selectedRevision)
                .jsonPath("$._links.self.href").isEqualTo(keyHref);
    }

    @When("a request without a principal tries to list templates or generate a key under the operator's name")
    public void unauthenticated() {
        authenticated = false;
        anonymousDiscovery = client.get().uri(PROFILES).accept(MediaTypes.HAL_JSON).exchange();
        response = client.post().uri("/api/kms/keys").accept(MediaTypes.HAL_JSON)
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(Map.of("profileRevision", selectedRevision, "authenticatedCallerIdentity", OPERATOR))
                .exchange();
    }

    @Then("both requests are refused and custody and audit are unchanged")
    public void noUnauthenticatedOperation() {
        anonymousDiscovery.expectStatus().isUnauthorized();
        response.expectStatus().isUnauthorized();
        assertTrue(custody.recoverAllCommitted().isEmpty());
        assertTrue(audit.readCommitted().isEmpty());
    }

    @Given("a legacy key was generated without base profile provenance")
    public void generateLegacyKey() {
        var generation = new GenerateKeyUseCase(custody, audit, Clock.systemUTC());
        legacyHandle = generation.generate(new GenerateKeyCommand(OPERATOR, KmsKeyAlgorithm.EC_P256,
                Set.of(KmsKeyUsage.SIGN), "legacy")).keyHandle().token();
    }

    @When("the operator reads the legacy key and requests an absent key by handle")
    public void readLegacyAndAbsent() {
        response = client.get().uri("/api/kms/keys/{keyId}", legacyHandle).accept(MediaTypes.HAL_JSON).exchange();
        absentKey = client.get().uri("/api/kms/keys/key-without-custody-record").accept(MediaTypes.HAL_JSON).exchange();
    }

    @Then("the legacy key has no profile revision and the absent key returns not found")
    public void legacyAndAbsent() {
        response.expectStatus().isOk().expectBody()
                .jsonPath("$.keyId").isEqualTo(legacyHandle).jsonPath("$.profileRevision").doesNotExist();
        absentKey.expectStatus().isNotFound();
    }

    @Given("the signed-in user can generate a managed key from an approved base profile")
    public void startBrowserEndpoint() throws Exception {
        start();
        Path dist = Path.of("../web-ui/dist").toAbsolutePath().normalize();
        assertTrue(Files.isRegularFile(dist.resolve("index.html")), "Build the web UI before this scenario");
        RouterFunction<ServerResponse> assets = RouterFunctions.route()
                .GET("/", request -> ServerResponse.ok().contentType(MediaType.TEXT_HTML)
                        .bodyValue(new FileSystemResource(dist.resolve("index.html"))))
                .resources("/assets/**", new FileSystemResource(dist.resolve("assets") + "/"))
                .build();
        var handler = WebHttpHandlerBuilder.applicationContext(context).build();
        var api = new ReactorHttpHandlerAdapter(handler);
        var web = new ReactorHttpHandlerAdapter(RouterFunctions.toHttpHandler(assets));
        browserServer = HttpServer.create().host("127.0.0.1").port(0)
                .handle((request, outgoing) -> request.uri().startsWith("/api/")
                        ? api.apply(request, outgoing) : web.apply(request, outgoing))
                .bindNow();
    }

    @When("the user selects an available profile, checks its algorithm and allowed uses, and generates a key")
    public void driveBrowser() throws Exception {
        var output = scratch.resolve("browser.log");
        var browser = new ProcessBuilder("node", "e2e/key-base-profile.mjs",
                "http://127.0.0.1:" + browserServer.port(), selectedRevision)
                .directory(Path.of("../web-ui").toFile())
                .redirectErrorStream(true).redirectOutput(output.toFile()).start();
        if (!browser.waitFor(40, TimeUnit.SECONDS)) {
            browser.destroyForcibly();
            throw new AssertionError("The browser timed out");
        }
        browserResult = Files.readString(output).strip();
        assertEquals(0, browser.exitValue(), browserResult);
    }

    @Then("the browser shows the generated key identity and exact profile revision")
    public void browserReceipt() {
        var keys = custody.recoverAllCommitted();
        assertEquals(1, keys.size());
        assertEquals(keys.getFirst().keyHandle().token() + " " + selectedRevision, browserResult);
        assertEquals(1, audit.readCommitted().size());
    }

    private static byte[] template(String algorithm, String usage) {
        return """
                schemaVersion: kms-key-base-v1
                keyAlgorithm: %s
                usages: [%s]
                """.formatted(algorithm, usage).getBytes(StandardCharsets.UTF_8);
    }

    private static String revision(byte[] bytes) throws Exception {
        return "sha256:" + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }

    @When("the operator sends a key generation request with an algorithm and uses alone")
    public void rawGeneration() {
        response = client.post().uri("/api/kms/keys").accept(MediaType.APPLICATION_JSON)
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(Map.of("authenticatedCallerIdentity", OPERATOR, "algorithm", "EC_P256",
                        "usages", List.of("SIGN"))).exchange();
    }

    @Then("the API requires a base profile revision and creates no key")
    public void noRawGeneration() {
        response.expectStatus().value(actual -> assertEquals(422, actual));
        assertTrue(custody.recoverAllCommitted().isEmpty());
        assertTrue(audit.readCommitted().isEmpty());
    }

    @After
    public void cleanup() throws Exception {
        if (browserServer != null) browserServer.disposeNow();
        if (context != null) context.close();
        if (scratch != null) {
            try (var files = Files.walk(scratch)) {
                for (var file : files.sorted(Comparator.reverseOrder()).toList()) Files.delete(file);
            }
        }
    }
}
