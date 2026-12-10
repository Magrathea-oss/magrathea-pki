package com.magrathea.trustengine.web.kmsprofile;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.api.adapter.KmsKeyHandler;
import com.magrathea.trustengine.api.adapter.KmsRouter;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyCommand;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyFromBaseProfileUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.ReadKeyBaseProfileMetadataUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.GeneratedAsymmetricKey;
import com.magrathea.trustengine.application.kms.lifecycle.KeyClientAccessUseCase;
import com.magrathea.trustengine.application.kms.signing.SignContentUseCase;
import com.magrathea.trustengine.application.kms.signing.VerifyContentUseCase;
import com.magrathea.trustengine.application.kms.signing.profile.ContentProfileException;
import com.magrathea.trustengine.application.kms.signing.profile.ProfiledContentUseCase;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.StrictUtf8KeyHandleAdmissionAdapter;
import com.magrathea.trustengine.infrastructure.kms.profile.SnakeYamlContentSigningProfiles;
import com.magrathea.trustengine.infrastructure.kms.profile.SnakeYamlKeyBaseProfileCatalog;
import com.magrathea.trustengine.infrastructure.kms.profile.SqliteKeyBaseProfileEvidenceStore;
import com.magrathea.trustengine.infrastructure.kms.signing.JcaContentSigningAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.JcaContentVerificationAdapter;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.util.Base64;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import org.springframework.http.MediaType;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.web.reactive.function.server.HandlerStrategies;
import org.springframework.web.reactive.handler.WebFluxResponseStatusExceptionHandler;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Scheduler;
import reactor.core.scheduler.Schedulers;

public final class KmsContentProfileSteps {
    private static final String OPERATOR = "kms-content-profile-operator";
    private static final byte[] CONTENT = "original content selected by a KMS profile".getBytes(StandardCharsets.UTF_8);
    private static final byte[] MODIFIED = "modified content selected by a KMS profile".getBytes(StandardCharsets.UTF_8);
    private static final String PROFILE = """
            schemaVersion: kms-content-signing-v1
            signatureAlgorithm: SHA_256_WITH_ECDSA
            operations: [SIGN_CONTENT, VERIFY_CONTENT]
            """;

    private final AtomicInteger signingCalls = new AtomicInteger();
    private final AtomicInteger verificationCalls = new AtomicInteger();
    private Path scratch;
    private Scheduler custodyWorker;
    private GeneratedAsymmetricKey key;
    private WebTestClient client;
    private WebTestClient.ResponseSpec response;
    private WebTestClient.ResponseSpec modifiedResponse;
    private String expectedRevision;
    private String requestedRevision;
    private String signatureBase64;
    private byte[] yaml;
    private ContentProfileException admissionFailure;
    private boolean authenticated = true;
    private boolean permitted = true;

    @Given("the service admits the following YAML content profile for a compatible managed key:")
    public void admit(String document) throws Exception {
        prepareKey(document);
    }

    @Given("a usable managed signing key has no selected YAML content profile")
    public void noProfile() throws Exception {
        prepareKey(null);
    }

    @Given("the content operation has {}")
    public void configureCase(String condition) throws Exception {
        String profile = switch (condition) {
            case "a verification-only profile" -> PROFILE.replace("SIGN_CONTENT, ", "");
            case "a signing-only profile" -> PROFILE.replace(", VERIFY_CONTENT", "");
            default -> PROFILE;
        };
        permitted = !condition.equals("a deployment policy denial");
        authenticated = !condition.equals("no principal");
        prepareKey(profile);
        if (condition.equals("an unbound revision")) requestedRevision = "sha256:" + "a".repeat(64);
    }

    @Given("the candidate content profile has {}")
    public void invalidProfile(String defect) throws Exception {
        String profile = switch (defect) {
            case "an unknown suite" -> PROFILE.replace("SHA_256_WITH_ECDSA", "BUILT_IN_FALLBACK");
            case "a missing suite" -> PROFILE.replace("signatureAlgorithm: SHA_256_WITH_ECDSA\n", "");
            case "a duplicate operation" -> PROFILE.replace("SIGN_CONTENT, VERIFY_CONTENT", "SIGN_CONTENT, SIGN_CONTENT");
            case "a prehashed signing operation" -> PROFILE.replace("SIGN_CONTENT", "SIGN_PREHASHED");
            default -> throw new AssertionError(defect);
        };
        prepareKey(null);
        yaml = profile.getBytes(StandardCharsets.UTF_8);
    }

    @When("the deployment attempts to admit that profile")
    public void tryAdmission() {
        try {
            new SnakeYamlContentSigningProfiles(Map.of(key.keyHandle(), yaml));
        } catch (ContentProfileException failure) {
            admissionFailure = failure;
        }
    }

    @When("the authenticated operator requests content signing through the KMS API")
    @When("the authenticated operator signs content using that profile through the KMS API")
    public void sign() {
        response = request("sign", CONTENT, null);
    }

    @When("a client requests {} through the KMS API")
    public void invoke(String operation) {
        response = switch (operation) {
            case "signing" -> request("sign", CONTENT, null);
            case "verification" -> request("verify", CONTENT, "AA==");
            default -> throw new AssertionError(operation);
        };
    }

    @When("the authenticated operator verifies the original and modified content through the KMS API")
    public void verifyBoth() {
        response = request("verify", CONTENT, signatureBase64);
        modifiedResponse = request("verify", MODIFIED, signatureBase64);
    }

    @Then("the KMS API refuses the operation because the profile is unavailable")
    public void noProfileDenied() {
        refusal(422, "PROFILE_UNAVAILABLE");
    }

    @Then("the KMS API responds with refusal {int} and code {}")
    public void refusal(int status, String code) {
        response.expectStatus().value(actual -> assertEquals(status, actual));
        if (!code.equals("none")) response.expectBody().jsonPath("$.code").isEqualTo(code);
    }

    @Then("the content profile document is rejected")
    public void documentRejected() {
        assertNotNull(admissionFailure);
        assertEquals(ContentProfileException.Reason.INVALID_DOCUMENT, admissionFailure.reason());
    }

    @Then("no signing provider was called")
    @Then("neither content provider was called")
    public void noBackendCalls() {
        assertEquals(0, signingCalls.get());
        assertEquals(0, verificationCalls.get());
    }

    @Then("an independent verifier accepts the signature for the original content and managed key")
    public void independentlyVerify() throws Exception {
        response.expectStatus().isOk().expectBody().jsonPath("$.signatureBase64")
                .value(value -> signatureBase64 = (String) value);
        var verifier = Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(key.subjectPublicKeyInfo())));
        verifier.update(CONTENT);
        assertTrue(verifier.verify(Base64.getDecoder().decode(signatureBase64)));
        assertEquals(1, signingCalls.get());
    }

    @Then("the signing receipt identifies the exact YAML profile revision")
    public void signingReceipt() {
        response.expectBody().jsonPath("$.profileRevision")
                .value(value -> requestedRevision = (String) value);
        assertEquals(expectedRevision, requestedRevision);
    }

    @Then("the service verifies the original content and rejects the modification using that profile revision")
    public void verificationReceipts() {
        response.expectStatus().isOk().expectBody().jsonPath("$.valid").isEqualTo(true)
                .jsonPath("$.profileRevision").isEqualTo(expectedRevision);
        modifiedResponse.expectStatus().isOk().expectBody().jsonPath("$.valid").isEqualTo(false)
                .jsonPath("$.profileRevision").isEqualTo(expectedRevision);
        assertEquals(2, verificationCalls.get());
    }

    private WebTestClient.ResponseSpec request(String action, byte[] content, String signature) {
        var body = new HashMap<String, String>();
        body.put("contentBase64", Base64.getEncoder().encodeToString(content));
        if (signature != null) body.put("signatureBase64", signature);
        if (requestedRevision != null) body.put("profileRevision", requestedRevision);
        return client.post().uri("/api/kms/keys/{key}/{action}", key.keyHandle().token(), action)
                .accept(MediaType.APPLICATION_JSON).contentType(MediaType.APPLICATION_JSON).bodyValue(body).exchange();
    }

    private void prepareKey(String document) throws Exception {
        scratch = Files.createTempDirectory("kms-content-profile-");
        custodyWorker = Schedulers.newBoundedElastic(1, 8, "kms-content-custody");
        var custody = PlainFileKeyStoreAdapter.selected(new PlainFileKeyStoreConfiguration(scratch.resolve("custody"),
                true, PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                ProcessHandle.current().info().user().orElseThrow()));
        var generator = new GenerateKeyUseCase(custody,
                new RestrictedLocalKeyAuditOutboxAdapter(scratch.resolve("audit")), Clock.systemUTC());
        key = (GeneratedAsymmetricKey) generator.generate(new GenerateKeyCommand(OPERATOR, KmsKeyAlgorithm.EC_P256,
                Set.of(KmsKeyUsage.SIGN, KmsKeyUsage.VERIFY_SIGNATURE), "content-signing-fixture"));
        var provider = new JcaContentSigningAdapter(custody);
        var signing = new SignContentUseCase(custody, (handle, algorithm, content) -> {
            signingCalls.incrementAndGet();
            return provider.signContent(handle, algorithm, content);
        });
        var verifyingProvider = new JcaContentVerificationAdapter(custody);
        var verify = new VerifyContentUseCase(custody, (handle, algorithm, content, signature) -> {
            verificationCalls.incrementAndGet();
            return verifyingProvider.verifyContent(handle, algorithm, content, signature);
        });
        yaml = document == null ? null : document.getBytes(StandardCharsets.UTF_8);
        Map<KeyHandle, byte[]> selections = yaml == null
                ? Map.of() : Map.of(key.keyHandle(), yaml);
        if (yaml != null) expectedRevision = "sha256:" + HexFormat.of().formatHex(
                MessageDigest.getInstance("SHA-256").digest(yaml));
        var profiledContent = new ProfiledContentUseCase(new SnakeYamlContentSigningProfiles(selections),
                (caller, handle, operation, profile) -> permitted && caller.equals(OPERATOR)
                        && handle.equals(key.keyHandle()) && profile.revision().equals(expectedRevision), signing, verify);
        var keys = new KeyClientAccessUseCase(custody);
        var evidence = new SqliteKeyBaseProfileEvidenceStore(scratch);
        var generation = new GenerateKeyFromBaseProfileUseCase(new SnakeYamlKeyBaseProfileCatalog(java.util.List.of()),
                (caller, profile) -> false, evidence, generator);
        var handler = new KmsKeyHandler(generation, new ReadKeyBaseProfileMetadataUseCase(keys, evidence),
                null, profiledContent, custodyWorker, keys, new StrictUtf8KeyHandleAdmissionAdapter());
        client = WebTestClient.bindToRouterFunction(new KmsRouter().kmsRoute(handler))
                .handlerStrategies(HandlerStrategies.builder().exceptionHandler(new WebFluxResponseStatusExceptionHandler()).build())
                .webFilter((exchange, chain) -> chain.filter(authenticated
                        ? exchange.mutate().principal(Mono.just(() -> OPERATOR)).build() : exchange))
                .configureClient().build();
    }

    @After
    public void cleanup() throws Exception {
        if (custodyWorker != null) custodyWorker.dispose();
        if (scratch != null) {
            try (var files = Files.walk(scratch)) {
                for (var file : files.sorted(Comparator.reverseOrder()).toList()) Files.delete(file);
            }
        }
    }
}
