package com.magrathea.trustengine.apiadapter.kms.signing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.custody.RecoverableKeyCustodyPort;
import com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyCommand;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.GeneratedAsymmetricKey;
import com.magrathea.trustengine.application.kms.signing.InvalidDigestLengthException;
import com.magrathea.trustengine.application.kms.signing.SignPrehashedUseCase;
import com.magrathea.trustengine.application.kms.signing.profile.ContentProfileException;
import com.magrathea.trustengine.application.kms.signing.profile.ProfiledPrehashedSigningUseCase;
import com.magrathea.trustengine.application.kms.signing.profile.SignedContent;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.profile.SnakeYamlPrehashedSigningProfiles;
import com.magrathea.trustengine.infrastructure.kms.signing.JcaPrehashedSigningAdapter;
import com.magrathea.trustengine.kms.key.KeyHandle;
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
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;

public final class KmsPrehashedProfileSteps {
    private static final String OPERATOR = "kms-prehash-operator";
    private Path scratch;
    private GeneratedAsymmetricKey key;
    private PlainFileKeyStoreAdapter custody;
    private SignPrehashedUseCase signing;
    private byte[] digest;
    private byte[] document;
    private String caller = OPERATOR;
    private String expectedRevision;
    private SignedContent receipt;
    private RuntimeException refusal;
    private int providerCalls;

    @Given("a managed KMS key can sign a SHA-256 digest")
    public void start() throws Exception {
        scratch = Files.createTempDirectory("kms-prehashed-profile-");
        custody = PlainFileKeyStoreAdapter.selected(new PlainFileKeyStoreConfiguration(scratch.resolve("custody"),
                true, PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                ProcessHandle.current().info().user().orElseThrow()));
        var audit = new RestrictedLocalKeyAuditOutboxAdapter(scratch.resolve("audit"));
        var generation = new GenerateKeyUseCase(custody, audit, Clock.systemUTC());
        key = (GeneratedAsymmetricKey) generation.generate(new GenerateKeyCommand(OPERATOR, KmsKeyAlgorithm.EC_P256,
                Set.of(KmsKeyUsage.SIGN), "prehashed signing test"));
        var jca = new JcaPrehashedSigningAdapter(custody);
        signing = new SignPrehashedUseCase(custody, (handle, algorithm, validated) -> {
            providerCalls++;
            return jca.signPrehashed(handle, algorithm, validated);
        });
        digest = MessageDigest.getInstance("SHA-256").digest("External digest".getBytes(StandardCharsets.UTF_8));
    }

    @Given("the key has the following selected prehashed signing profile:")
    public void selectedProfile(String yaml) {
        document = yaml.getBytes(StandardCharsets.UTF_8);
    }

    @Given("^the prehashed selection has (.*)$")
    public void selection(String condition) throws Exception {
        String yaml = """
                schemaVersion: kms-prehashed-signing-v1
                signatureAlgorithm: SHA_256_WITH_ECDSA
                digestAlgorithm: SHA_256
                """;
        String selected = switch (condition) {
            case "an unapproved caller" -> {
                caller = "another-operator";
                yield yaml;
            }
            case "a stale revision pin" -> {
                expectedRevision = "sha256:" + "0".repeat(64);
                yield yaml;
            }
            case "an unrecognized signature suite" -> yaml.replace("SHA_256_WITH_ECDSA", "SHA_512_WITH_ECDSA");
            case "an unrecognized digest algorithm" -> yaml.replace("digestAlgorithm: SHA_256", "digestAlgorithm: SHA_512");
            case "an absent digest algorithm" -> yaml.replace("digestAlgorithm: SHA_256\n", "");
            case "a digest of the wrong length" -> {
                digest = Arrays.copyOf(digest, 31);
                yield yaml;
            }
            case "an incompatible key" -> {
                useIncompatibleCustody();
                yield yaml;
            }
            default -> throw new IllegalArgumentException(condition);
        };
        selectedProfile(selected);
    }

    private void useIncompatibleCustody() throws Exception {
        var existing = custody.recoverCommitted(key.keyHandle());
        var previous = existing.metadata();
        var rsa = new KeyMetadata(KmsKeyAlgorithm.RSA_2048, previous.usages(), previous.label(), previous.state(),
                previous.origin(), previous.createdAt());
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        var spki = generator.generateKeyPair().getPublic().getEncoded();
        var incompatible = new RecoveredCustodiedKey(existing.keyHandle(), spki, rsa);
        var metadata = new RecoverableKeyCustodyPort() {
            @Override
            public RecoveredCustodiedKey recoverCommitted(KeyHandle handle) {
                assertEquals(incompatible.keyHandle(), handle);
                return incompatible;
            }

            @Override
            public List<RecoveredCustodiedKey> recoverAllCommitted() {
                return List.of(incompatible);
            }
        };
        signing = new SignPrehashedUseCase(metadata, (handle, algorithm, validated) -> {
            providerCalls++;
            throw new AssertionError("Incompatible custody reached the signing provider");
        });
    }

    @When("the authenticated client requests prehashed signing without a selected profile")
    @When("the authenticated client requests prehashed signing with that selection")
    public void requestWithInvalidSelection() {
        refusal = assertThrows(RuntimeException.class, this::sign);
    }

    @When("the authenticated client requests prehashed signing using the selected revision")
    public void requestWithSelectedProfile() throws Exception {
        expectedRevision = revision();
        receipt = sign();
    }

    private SignedContent sign() {
        Map<KeyHandle, byte[]> trustedSelection = document == null ? Map.of() : Map.of(key.keyHandle(), document);
        var useCase = new ProfiledPrehashedSigningUseCase(new SnakeYamlPrehashedSigningProfiles(trustedSelection),
                (identity, handle, profile) -> OPERATOR.equals(identity) && key.keyHandle().equals(handle), signing);
        return useCase.sign(caller, key.keyHandle(), expectedRevision, digest);
    }

    @Then("prehashed signing refuses the missing profile before reaching the provider")
    public void refusesWithoutProfile() {
        assertRefusal("PROFILE_UNAVAILABLE");
    }

    @Then("^prehashed signing is refused with (.*) and the provider is untouched$")
    public void assertRefusal(String reason) {
        if ("INVALID_DIGEST_LENGTH".equals(reason)) {
            assertInstanceOf(InvalidDigestLengthException.class, refusal);
        } else {
            var profileFailure = assertInstanceOf(ContentProfileException.class, refusal);
            assertEquals(ContentProfileException.Reason.valueOf(reason), profileFailure.reason());
        }
        assertEquals(0, providerCalls, "Prehashed signing invoked the provider for a refused request");
    }

    @Then("the returned signature verifies the exact digest without hashing it again")
    public void independentlyVerify() throws Exception {
        var publicKey = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(key.subjectPublicKeyInfo()));
        var verifier = Signature.getInstance("NONEwithECDSA");
        verifier.initVerify(publicKey);
        verifier.update(digest);
        assertTrue(verifier.verify(receipt.signature()));
        assertEquals(1, providerCalls);
    }

    @Then("the prehashed signing receipt identifies the exact YAML revision")
    public void assertRevision() throws Exception {
        assertEquals(revision(), receipt.profileRevision());
    }

    private String revision() throws Exception {
        return "sha256:" + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(document));
    }

    @After("@kms-prehashed-profile")
    public void cleanup() throws Exception {
        if (scratch != null) {
            try (var files = Files.walk(scratch)) {
                for (var file : files.sorted(Comparator.reverseOrder()).toList()) Files.delete(file);
            }
        }
    }
}
