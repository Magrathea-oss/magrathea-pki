package com.magrathea.trustengine.apiadapter.kms.baseprofile;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.apiadapter.kms.KeyGenerationNonceFixture;
import com.magrathea.trustengine.application.kms.custody.CustodiedKey;
import com.magrathea.trustengine.application.kms.custody.KeyCustodyPort;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.encryption.NonceAuthorityPort;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyFromBaseProfileUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyResult;
import com.magrathea.trustengine.application.kms.lifecycle.GeneratedAsymmetricKey;
import com.magrathea.trustengine.application.kms.lifecycle.GeneratedSecretKey;
import com.magrathea.trustengine.application.kms.lifecycle.KeyClientAccessUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.KeyNotUsableException;
import com.magrathea.trustengine.application.kms.lifecycle.ReadKeyBaseProfileMetadataUseCase;
import com.magrathea.trustengine.application.kms.profile.KeyBaseProfileException;
import com.magrathea.trustengine.application.kms.profile.KeyBaseProfileRevision;
import com.magrathea.trustengine.application.kms.signing.ContentSigningAlgorithm;
import com.magrathea.trustengine.application.kms.signing.SignContentUseCase;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.nonce.KmsOsAccountIdentity;
import com.magrathea.trustengine.infrastructure.kms.nonce.LinuxRenameat2NonceTransitionDurability;
import com.magrathea.trustengine.infrastructure.kms.nonce.NonceStorageQualification;
import com.magrathea.trustengine.infrastructure.kms.nonce.RestrictedLocalNonceAuthorityAdapter;
import com.magrathea.trustengine.infrastructure.kms.profile.SnakeYamlKeyBaseProfileCatalog;
import com.magrathea.trustengine.infrastructure.kms.profile.SqliteKeyBaseProfileEvidenceStore;
import com.magrathea.trustengine.infrastructure.kms.signing.JcaContentSigningAdapter;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.sql.DriverManager;
import java.time.Clock;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

public final class KeyBaseProfileSteps {
    private static final String OPERATOR = "base-profile-operator";
    private static final String STANDARD_PROFILE = """
            schemaVersion: kms-key-base-v1
            keyAlgorithm: EC_P256
            usages: [SIGN]
            """;

    private Path scratch;
    private PlainFileKeyStoreConfiguration configuration;
    private byte[] yaml;
    private KeyBaseProfileRevision expectedRevision;
    private KeyBaseProfileRevision requestedRevision;
    private final KeyBaseProfileRevision otherRevision = new KeyBaseProfileRevision("sha256:" + "a".repeat(64));
    private GenerateKeyResult generated;
    private Path nonceRoot;
    private int generationCalls;
    private GenerateKeyFromBaseProfileUseCase.GeneratedProfiledKey receipt;
    private boolean permitted = true;
    private KeyBaseProfileException refusal;

    @Given("the shipped base profile {string} is approved")
    public void admitShippedProfile(String fileName) throws Exception {
        approveBytes(Files.readAllBytes(Path.of("../config/profiles/kms/key-base", fileName)));
    }

    @Given("the following approved key base profile:")
    public void approve(String document) throws Exception {
        approveBytes(document.getBytes(StandardCharsets.UTF_8));
    }

    private void approveBytes(byte[] document) throws Exception {
        yaml = document;
        expectedRevision = new KeyBaseProfileRevision("sha256:" + HexFormat.of().formatHex(
                MessageDigest.getInstance("SHA-256").digest(yaml)));
        requestedRevision = expectedRevision;
        scratch = Files.createTempDirectory("key-base-profile-");
        configuration = new PlainFileKeyStoreConfiguration(scratch.resolve("custody"), true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                ProcessHandle.current().info().user().orElseThrow());
    }

    @Given("the operator requests {}")
    public void ineligible(String selection) throws Exception {
        String document = switch (selection) {
            case "an unsupported key algorithm" -> STANDARD_PROFILE.replace("EC_P256", "RSA_4096");
            case "an AES profile without secret custody" ->
                    STANDARD_PROFILE.replace("EC_P256", "AES_256").replace("[SIGN]", "[ENCRYPT]");
            case "an incompatible key usage" -> STANDARD_PROFILE.replace("[SIGN]", "[ENCRYPT]");
            case "a profile containing key material" -> STANDARD_PROFILE + "privateKey: secret-fixture\n";
            case "a profile with duplicate selections" -> STANDARD_PROFILE + "keyAlgorithm: EC_P256\n";
            default -> STANDARD_PROFILE;
        };
        approve(document);
        switch (selection) {
            case "a missing revision" -> requestedRevision = null;
            case "an unconfigured revision" -> requestedRevision = otherRevision;
            case "a revision denied by policy" -> permitted = false;
            default -> { }
        }
    }

    @Given("restricted-local custody is configured for secret keys and nonce allocation")
    public void enableAesCustody() throws Exception {
        configuration = new PlainFileKeyStoreConfiguration(scratch.resolve("custody"), true, true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                ProcessHandle.current().info().user().orElseThrow());
        nonceRoot = Files.createDirectory(scratch.resolve("nonce"),
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
    }

    @Given("the selected profile is approved but its evidence store refuses writes")
    public void rejectEvidenceInsertion() throws Exception {
        approve(STANDARD_PROFILE);
        evidence();
        var database = scratch.resolve("key-base-profile-evidence.sqlite");
        try (var connection = DriverManager.getConnection("jdbc:sqlite:" + database);
                var statement = connection.createStatement()) {
            statement.executeUpdate("""
                    CREATE TRIGGER reject_generation_evidence BEFORE INSERT ON key_base_profile_evidence
                    BEGIN SELECT RAISE(ABORT, 'fixture refuses evidence commit'); END
                    """);
        }
    }

    @When("an authorized operator generates a key from the base profile")
    public void generate() throws Exception {
        try {
            var catalog = new SnakeYamlKeyBaseProfileCatalog(List.of(yaml));
            var custody = custody();
            var observed = observeGeneration(custody);
            var generator = nonceRoot == null
                    ? new GenerateKeyUseCase(observed, audit(), Clock.systemUTC())
                    : new GenerateKeyUseCase(observed, audit(), custody, nonceAuthority(), Clock.systemUTC());
            receipt = new GenerateKeyFromBaseProfileUseCase(catalog,
                    (caller, profile) -> permitted && caller.equals(OPERATOR) && profile.revision().equals(expectedRevision),
                    evidence(), generator).generate(OPERATOR, requestedRevision, "base profile fixture");
            generated = receipt.key();
        } catch (KeyBaseProfileException exception) {
            refusal = exception;
        }
    }

    @Then("the resulting key conforms to the profile's family, parameter set and permitted usages")
    public void keyConforms() throws Exception {
        assertNull(refusal, () -> String.valueOf(refusal));
        var standard = AlgorithmParameters.getInstance("EC");
        standard.init(new ECGenParameterSpec("secp256r1"));
        var expected = standard.getParameterSpec(ECParameterSpec.class);
        var actual = publicKey().getParams();
        assertEquals(expected.getCurve(), actual.getCurve());
        assertEquals(expected.getGenerator(), actual.getGenerator());
        assertEquals(expected.getOrder(), actual.getOrder());
        assertEquals(expected.getCofactor(), actual.getCofactor());
        assertEquals(KmsKeyAlgorithm.EC_P256, generated.metadata().algorithm());
        assertEquals(Set.of(KmsKeyUsage.SIGN), generated.metadata().usages());
    }

    @Then("the resulting AES key has the profile's allowed uses and an initialized nonce authority")
    public void aesKeyConforms() throws Exception {
        assertNull(refusal, () -> String.valueOf(refusal));
        assertInstanceOf(GeneratedSecretKey.class, generated);
        var committed = custody().recoverCommitted(generated.keyHandle());
        assertEquals(KmsKeyAlgorithm.AES_256, committed.metadata().algorithm());
        assertEquals(Set.of(KmsKeyUsage.ENCRYPT, KmsKeyUsage.DECRYPT), committed.metadata().usages());
        assertEquals(NonceAuthorityPort.AuthorityStatus.OPEN, nonceAuthority().recover(
                generated.keyHandle(), committed.secretCustodyContext().orElseThrow()));
        assertEquals(1, generationCalls);
    }

    @Then("Key Management returns an opaque reference to the managed key")
    public void opaqueReference() {
        assertFalse(generated.keyHandle().token().isBlank());
        assertEquals(expectedRevision, receipt.profileRevision());
    }

    @Then("after reopening Key Management the key metadata identifies the exact base profile revision")
    public void provenanceSurvivesReopening() {
        var recovered = new ReadKeyBaseProfileMetadataUseCase(new KeyClientAccessUseCase(custody()), evidence())
                .read(generated.keyHandle());
        assertEquals(generated.keyHandle(), recovered.keyHandle());
        assertEquals(generated.metadata(), recovered.metadata());
        assertEquals(expectedRevision, recovered.profileRevision());
        assertEquals(1, audit().readCommitted().size());
    }

    @Then("the recovered key produces a signature verifiable with its public key")
    public void recoveredKeySigns() throws Exception {
        var reopened = custody();
        var signer = new SignContentUseCase(reopened, new JcaContentSigningAdapter(reopened));
        byte[] content = "profile-created key".getBytes(StandardCharsets.UTF_8);
        var signature = signer.signContent(generated.keyHandle(), ContentSigningAlgorithm.SHA_256_WITH_ECDSA, content);
        var verifier = Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(publicKey());
        verifier.update(content);
        assertTrue(verifier.verify(signature));
    }

    @Then("the base profile request is refused with {}")
    public void refusedWith(String reason) {
        assertNull(receipt);
        assertEquals(KeyBaseProfileException.Reason.valueOf(reason), refusal.reason());
    }

    @Then("no key is generated and no creation event is recorded")
    public void noCustodyEffect() {
        assertEquals(0, generationCalls);
        assertTrue(custody().recoverAllCommitted().isEmpty());
        assertTrue(audit().readCommitted().isEmpty());
    }

    @Then("the key remains pending after reopening with no creation event")
    public void evidenceFailureWithholdsActivation() {
        assertEquals(1, generationCalls);
        var reopened = custody();
        var pending = reopened.recoverAllCommitted();
        assertEquals(1, pending.size());
        var key = pending.getFirst();
        assertEquals(KeyLifecycleState.PENDING_AUDIT, key.metadata().state());
        assertThrows(KeyNotUsableException.class, () -> new KeyClientAccessUseCase(reopened).readMetadata(key.keyHandle()));
        assertEquals(Optional.empty(), evidence().revisionOf(key.keyHandle()));
        assertTrue(audit().readCommitted().isEmpty());
    }

    @When("another revision tries to claim the same managed key")
    public void tryRebinding() {
        var reopened = evidence();
        reopened.bind(generated.keyHandle(), expectedRevision);
        refusal = assertThrows(KeyBaseProfileException.class, () -> reopened.bind(generated.keyHandle(), otherRevision));
    }

    @Then("the conflicting binding is rejected and the original revision remains readable after reopening")
    public void originalBindingPreserved() {
        assertEquals(KeyBaseProfileException.Reason.EVIDENCE_CONFLICT, refusal.reason());
        provenanceSurvivesReopening();
    }

    private ECPublicKey publicKey() throws Exception {
        var asymmetric = assertInstanceOf(GeneratedAsymmetricKey.class, generated);
        return assertInstanceOf(ECPublicKey.class, KeyFactory.getInstance("EC")
                .generatePublic(new X509EncodedKeySpec(asymmetric.subjectPublicKeyInfo())));
    }

    private NonceAuthorityPort nonceAuthority() throws Exception {
        var boundary = new LinuxRenameat2NonceTransitionDurability();
        var qualification = NonceStorageQualification.fromExternalGovernedAttestation(
                KeyGenerationNonceFixture.attestation(nonceRoot, boundary), boundary);
        return new RestrictedLocalNonceAuthorityAdapter(nonceRoot,
                new KmsOsAccountIdentity(
                        Files.getOwner(nonceRoot).getName()), boundary, qualification, UUID::randomUUID, 4096);
    }

    private KeyCustodyPort observeGeneration(KeyCustodyPort custody) {
        return new KeyCustodyPort() {
            @Override
            public boolean supportsGeneration(KmsKeyAlgorithm algorithm) {
                return custody.supportsGeneration(algorithm);
            }

            @Override
            public CustodiedKey generateAndStore(KeyMetadata metadata) {
                generationCalls++;
                return custody.generateAndStore(metadata);
            }

            @Override
            public void commitMetadataTransition(KeyHandle handle, KeyMetadata metadata) {
                custody.commitMetadataTransition(handle, metadata);
            }
        };
    }

    private PlainFileKeyStoreAdapter custody() {
        return PlainFileKeyStoreAdapter.selected(configuration);
    }

    private RestrictedLocalKeyAuditOutboxAdapter audit() {
        return new RestrictedLocalKeyAuditOutboxAdapter(scratch.resolve("audit"));
    }

    private SqliteKeyBaseProfileEvidenceStore evidence() {
        return new SqliteKeyBaseProfileEvidenceStore(scratch);
    }

    @After
    public void cleanup() throws Exception {
        if (scratch != null) {
            try (var files = Files.walk(scratch)) {
                for (var file : files.sorted(Comparator.reverseOrder()).toList()) Files.delete(file);
            }
        }
    }
}
