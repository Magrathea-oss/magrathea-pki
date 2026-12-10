package com.magrathea.trustengine.pqc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyFromBaseProfileUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.GeneratedAsymmetricKey;
import com.magrathea.trustengine.application.kms.signing.ContentVerificationResult;
import com.magrathea.trustengine.application.kms.signing.SignContentUseCase;
import com.magrathea.trustengine.application.kms.signing.VerifyContentUseCase;
import com.magrathea.trustengine.application.kms.signing.profile.ProfiledContentUseCase;
import com.magrathea.trustengine.application.kms.signing.profile.SignedContent;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.profile.SnakeYamlContentSigningProfiles;
import com.magrathea.trustengine.infrastructure.kms.profile.SnakeYamlKeyBaseProfileCatalog;
import com.magrathea.trustengine.infrastructure.kms.profile.SqliteKeyBaseProfileEvidenceStore;
import com.magrathea.trustengine.infrastructure.kms.signing.JcaContentSigningAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.JcaContentVerificationAdapter;
import com.magrathea.trustengine.kms.key.KeyHandle;
import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.Comparator;
import java.util.List;
import java.util.Map;

public final class PostQuantumSigningSteps {
    private static final Path PROFILES = Path.of("../config/profiles/kms");
    private static final String OPERATOR = "operator";
    private static final byte[] MESSAGE = "Original message".getBytes(StandardCharsets.UTF_8);
    private Path state;
    private KeyHandle key;
    private ProfiledContentUseCase useCase;
    private String revision;
    private SignedContent signed;

    @Given("a managed signing key and content profile select {}")
    public void select(String profile) throws Exception {
        state = Files.createTempDirectory("pqc-content-");
        var custody = PlainFileKeyStoreAdapter.selected(new PlainFileKeyStoreConfiguration(state.resolve("custody"), true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED, ProcessHandle.current().info().user().orElseThrow()));
        var baseYaml = Files.readAllBytes(PROFILES.resolve("key-base/" + profile + "-signing.yaml"));
        var catalog = new SnakeYamlKeyBaseProfileCatalog(List.of(baseYaml));
        var generator = new GenerateKeyFromBaseProfileUseCase(catalog, (caller, document) -> OPERATOR.equals(caller),
                new SqliteKeyBaseProfileEvidenceStore(state), new GenerateKeyUseCase(custody,
                        new RestrictedLocalKeyAuditOutboxAdapter(state.resolve("audit")), Clock.systemUTC()));
        var selected = generator.availableTo(OPERATOR).getFirst();
        key = assertInstanceOf(GeneratedAsymmetricKey.class, generator.generate(OPERATOR, selected.revision(), "Signer").key())
                .keyHandle();
        var contentYaml = Files.readAllBytes(PROFILES.resolve("content-signing/" + profile + ".yaml"));
        var profiles = new SnakeYamlContentSigningProfiles(Map.of(key, contentYaml));
        revision = profiles.selectedFor(key).orElseThrow().revision();
        useCase = new ProfiledContentUseCase(profiles, (caller, handle, operation, document) -> OPERATOR.equals(caller),
                new SignContentUseCase(custody, new JcaContentSigningAdapter(custody)),
                new VerifyContentUseCase(custody, new JcaContentVerificationAdapter(custody)));
    }

    @When("an authorized client signs an original message using the exact profile revision")
    public void sign() {
        signed = useCase.sign(OPERATOR, key, revision, MESSAGE);
        assertEquals(revision, signed.profileRevision());
    }

    @Then("managed verification accepts the signature for that message and rejects it for changed content")
    public void verify() {
        var valid = useCase.verify(OPERATOR, key, revision, MESSAGE, signed.signature());
        assertEquals(revision, valid.profileRevision());
        assertEquals(ContentVerificationResult.VALID, valid.result());
        var changed = MESSAGE.clone();
        changed[0] ^= 1;
        var invalid = useCase.verify(OPERATOR, key, revision, changed, signed.signature());
        assertEquals(ContentVerificationResult.INVALID, invalid.result());
    }

    @After
    public void cleanup() throws Exception {
        if (state == null) return;
        try (var files = Files.walk(state)) {
            for (var file : files.sorted(Comparator.reverseOrder()).toList()) Files.delete(file);
        }
    }
}
