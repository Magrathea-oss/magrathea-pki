package com.magrathea.trustengine.pqc;

import static org.junit.jupiter.api.Assertions.*;

import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.kem.*;
import com.magrathea.trustengine.application.kms.lifecycle.*;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.kem.JcaKemAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.profile.SnakeYamlKemProfiles;
import com.magrathea.trustengine.infrastructure.kms.profile.SnakeYamlKeyBaseProfileCatalog;
import com.magrathea.trustengine.infrastructure.kms.profile.SqliteKeyBaseProfileEvidenceStore;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Clock;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

public final class MlKemSteps {
    private static final Path PROFILES = Path.of("../config/profiles/kms");
    private static final String OPERATOR = "key-operator";
    private final AtomicInteger providerCalls = new AtomicInteger();

    private Path state;
    private PlainFileKeyStoreConfiguration configuration;
    private GeneratedAsymmetricKey key;
    private GeneratedAsymmetricKey classicalKey;
    private byte[] operationYaml;
    private String profileRevision;
    private ProfiledKemUseCase useCase;
    private ProfiledKemUseCase.Result<KemProviderPort.Encapsulation> initial;

    @Given("a shipped key base profile selects {}")
    public void admitKey(String algorithm) throws Exception {
        state = Files.createTempDirectory("pki-kem-");
        configuration = new PlainFileKeyStoreConfiguration(state.resolve("custody"), true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED, ProcessHandle.current().info().user().orElseThrow());
        var custody = PlainFileKeyStoreAdapter.selected(configuration);
        String parameterSet = algorithm.substring(algorithm.lastIndexOf('_') + 1);
        byte[] baseYaml = Files.readAllBytes(PROFILES.resolve("key-base/mlkem-" + parameterSet + ".yaml"));
        byte[] classicalYaml = Files.readAllBytes(PROFILES.resolve("key-base/ec-p256-signing.yaml"));
        var catalog = new SnakeYamlKeyBaseProfileCatalog(List.of(baseYaml, classicalYaml));
        var evidence = new SqliteKeyBaseProfileEvidenceStore(state);
        var generator = new GenerateKeyFromBaseProfileUseCase(catalog, (caller, profile) -> OPERATOR.equals(caller),
                evidence, new GenerateKeyUseCase(custody,
                        new RestrictedLocalKeyAuditOutboxAdapter(state.resolve("audit")), Clock.systemUTC()));
        var template = generator.availableTo(OPERATOR).stream().filter(profile -> algorithm.equals(profile.algorithm().wireToken()))
                .findFirst().orElseThrow();
        key = assertInstanceOf(GeneratedAsymmetricKey.class, generator.generate(OPERATOR, template.revision(), "Recipient").key());
        assertEquals(digest(baseYaml), evidence.revisionOf(key.keyHandle()).orElseThrow().value());
        var classical = generator.availableTo(OPERATOR).stream().filter(profile -> profile.algorithm() == KmsKeyAlgorithm.EC_P256)
                .findFirst().orElseThrow();
        classicalKey = assertInstanceOf(GeneratedAsymmetricKey.class, generator.generate(OPERATOR, classical.revision(), "Signer").key());
        operationYaml = Files.readAllBytes(PROFILES.resolve("key-encapsulation/mlkem-" + parameterSet + ".yaml"));
    }

    @Given("the ML-KEM operation profile selects the same parameter set")
    public void admitOperation() throws Exception {
        profileRevision = digest(operationYaml);
        var profiles = operationProfiles();
        var custody = PlainFileKeyStoreAdapter.selected(configuration);
        var profile = profiles.selectedFor(key.keyHandle()).orElseThrow();
        assertEquals(profileRevision, profile.revision());
        assertEquals(custody.recoverCommitted(key.keyHandle()).metadata().algorithm(), profile.algorithm());
        useCase = composition(custody);
    }

    @When("an authorized client encapsulates to the managed key and Key Management reopens custody")
    public void encapsulateAndReopen() {
        initial = useCase.encapsulate(OPERATOR, key.keyHandle(), profileRevision);
        var reopened = PlainFileKeyStoreAdapter.selected(configuration);
        assertArrayEquals(key.subjectPublicKeyInfo(), reopened.recoverCommitted(key.keyHandle()).subjectPublicKeyInfo());
        useCase = composition(reopened);
    }

    @Then("authorized decapsulation returns the same shared secret and exact profile revision")
    public void decapsulate() throws Exception {
        assertEquals(profileRevision, initial.profileRevision());
        try (var result = useCase.decapsulate(OPERATOR, key.keyHandle(), profileRevision, initial.output().ciphertext())) {
            assertEquals(profileRevision, result.profileRevision());
            requireSecret(initial.output().secret().copy(), result.output().copy());
        }
    }

    @Then("OpenSSL can encapsulate independently to the managed public key")
    public void openssl() throws Exception {
        Files.write(state.resolve("recipient.der"), key.subjectPublicKeyInfo());
        var log = state.resolve("openssl.log");
        var process = new ProcessBuilder("openssl", "pkeyutl", "-encap", "-pubin", "-inkey", "recipient.der",
                "-keyform", "DER", "-out", "encapsulation.bin", "-secret", "secret.bin").directory(state.toFile())
                .redirectErrorStream(true).redirectOutput(log.toFile()).start();
        if (!process.waitFor(15, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            fail("OpenSSL encapsulation did not complete");
        }
        assertEquals(0, process.exitValue(), Files.readString(log));
        var ciphertext = Files.readAllBytes(state.resolve("encapsulation.bin"));
        try (var result = useCase.decapsulate(OPERATOR, key.keyHandle(), profileRevision, ciphertext)) {
            requireSecret(Files.readAllBytes(state.resolve("secret.bin")), result.output().copy());
        }
    }

    @Then("a modified same-size encapsulation produces a different shared secret")
    public void implicitRejection() throws Exception {
        var changed = initial.output().ciphertext();
        changed[changed.length - 1] ^= 1;
        try (var result = useCase.decapsulate(OPERATOR, key.keyHandle(), profileRevision, changed)) {
            byte[] expected = initial.output().secret().copy();
            byte[] actual = result.output().copy();
            try {
                assertNotNull(actual);
                assertEquals(32, actual.length);
                assertFalse(MessageDigest.isEqual(expected, actual));
            } finally {
                Arrays.fill(expected, (byte) 0);
                Arrays.fill(actual, (byte) 0);
            }
        }
    }

    @Then("an unauthorized operation, incompatible key or malformed length is rejected before provider use")
    public void refuseBeforeProviderUse() {
        int initialCalls = providerCalls.get();
        var denied = assertThrows(KemException.class, () -> useCase
                .decapsulate("reader", key.keyHandle(), profileRevision, initial.output().ciphertext()));
        assertEquals(KemException.Reason.PROFILE_DENIED, denied.reason());
        var mismatch = assertThrows(KemException.class, () -> useCase
                .encapsulate(OPERATOR, classicalKey.keyHandle(), profileRevision));
        assertEquals(KemException.Reason.INCOMPATIBLE_KEY, mismatch.reason());
        var malformed = assertThrows(KemException.class, () -> useCase
                .decapsulate(OPERATOR, key.keyHandle(), profileRevision, new byte[1]));
        assertEquals(KemException.Reason.INVALID_ENCAPSULATION, malformed.reason());
        var stale = assertThrows(KemException.class, () -> useCase
                .encapsulate(OPERATOR, key.keyHandle(), "sha256:" + "0".repeat(64)));
        assertEquals(KemException.Reason.PROFILE_UNAVAILABLE, stale.reason());
        assertEquals(initialCalls, providerCalls.get());
    }

    private SnakeYamlKemProfiles operationProfiles() {
        return new SnakeYamlKemProfiles(Map.of(key.keyHandle(), operationYaml, classicalKey.keyHandle(), operationYaml));
    }

    private ProfiledKemUseCase composition(PlainFileKeyStoreAdapter custody) {
        var provider = new JcaKemAdapter(custody);
        return new ProfiledKemUseCase(operationProfiles(), (caller, handle, operation, profile) -> OPERATOR.equals(caller),
                new KeyClientAccessUseCase(custody), custody, new KemProviderPort() {
                    @Override
                    public Encapsulation encapsulate(KmsKeyAlgorithm algorithm, byte[] publicKeyInfo) {
                        providerCalls.incrementAndGet();
                        return provider.encapsulate(algorithm, publicKeyInfo);
                    }

                    @Override
                    public KemSecret decapsulate(KeyHandle handle, KmsKeyAlgorithm algorithm, byte[] encapsulation) {
                        providerCalls.incrementAndGet();
                        return provider.decapsulate(handle, algorithm, encapsulation);
                    }
                });
    }

    private static void requireSecret(byte[] expected, byte[] actual) {
        try {
            assertTrue(MessageDigest.isEqual(expected, actual), "The two endpoints must derive the same secret");
        } finally {
            Arrays.fill(expected, (byte) 0);
            Arrays.fill(actual, (byte) 0);
        }
    }

    private static String digest(byte[] bytes) throws Exception {
        return "sha256:" + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }

    @After
    public void cleanup() throws Exception {
        if (initial != null) initial.close();
        if (state == null) return;
        try (var files = Files.walk(state)) {
            for (var file : files.sorted(Comparator.reverseOrder()).toList()) Files.delete(file);
        }
    }
}
