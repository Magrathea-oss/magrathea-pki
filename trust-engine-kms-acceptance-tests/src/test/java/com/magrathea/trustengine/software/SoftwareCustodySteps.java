package com.magrathea.trustengine.software;

import static org.junit.jupiter.api.Assertions.*;

import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyFromBaseProfileUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.GeneratedAsymmetricKey;
import com.magrathea.trustengine.application.kms.signing.ContentSigningAlgorithm;
import com.magrathea.trustengine.application.kms.signing.SignContentUseCase;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.custody.KeyCustodyFailure;
import com.magrathea.trustengine.infrastructure.kms.custody.encrypted.EncryptedSoftwareKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.profile.SnakeYamlKeyBaseProfileCatalog;
import com.magrathea.trustengine.infrastructure.kms.profile.SqliteKeyBaseProfileEvidenceStore;
import com.magrathea.trustengine.infrastructure.kms.signing.JcaContentSigningAdapter;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyFactory;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.sql.DriverManager;
import java.time.Clock;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;

public final class SoftwareCustodySteps {
    private static final Path PROFILES = Path.of("../config/profiles/kms");
    private static final byte[] MESSAGE = "Private CA signing test".getBytes(StandardCharsets.US_ASCII);
    private static final String OPERATOR = "authorized-operator";

    private Path scratch;
    private Path state;
    private Path wrappingKey;
    private Path replacementKey;
    private Path historicalState;
    private byte[] profile;
    private EncryptedSoftwareKeyStoreAdapter custody;
    private GeneratedAsymmetricKey generated;
    private String keyProfileRevision;

    @Given("a new software custody store with an authorized wrapping key")
    public void prepareStore() throws Exception {
        scratch = Files.createTempDirectory("software-custody-");
        state = Files.createDirectory(scratch.resolve("state"),
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        wrappingKey = randomWrappingKey("wrapping.key");
        profile = Files.readAllBytes(PROFILES.resolve("software-custody/aes-256-gcm-hkdf-sha256.yaml"));
        custody = EncryptedSoftwareKeyStoreAdapter.open(state, wrappingKey, profile);
    }

    private Path randomWrappingKey(String filename) throws Exception {
        var path = scratch.resolve(filename);
        var key = new byte[32];
        new SecureRandom().nextBytes(key);
        Files.write(path, key);
        Arrays.fill(key, (byte) 0);
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("r--------"));
        return path;
    }

    @When("an authorized operator generates a managed signing key from its YAML profile")
    public void generate() throws Exception {
        var yaml = Files.readAllBytes(PROFILES.resolve("key-base/ec-p256-signing.yaml"));
        var generation = new GenerateKeyFromBaseProfileUseCase(new SnakeYamlKeyBaseProfileCatalog(List.of(yaml)),
                (actor, selected) -> actor.equals(OPERATOR), new SqliteKeyBaseProfileEvidenceStore(state),
                new GenerateKeyUseCase(custody, new RestrictedLocalKeyAuditOutboxAdapter(state.resolve("audit")),
                        Clock.systemUTC()));
        var revision = generation.availableTo(OPERATOR).getFirst().revision();
        keyProfileRevision = revision.value();
        generated = assertInstanceOf(GeneratedAsymmetricKey.class, generation.generate(OPERATOR, revision, "Private CA").key());
    }

    @Then("the private key is absent from the persisted state in clear form")
    public void encryptedAtRest() throws Exception {
        byte[] pkcs8 = custody.loadSigningKey(generated.keyHandle(), KmsKeyAlgorithm.EC_P256).getEncoded();
        try (var files = Files.walk(state)) {
            for (var file : files.filter(Files::isRegularFile).toList()) {
                var bytes = Files.readAllBytes(file);
                assertFalse(file.getFileName().toString().endsWith(".pk8"));
                assertFalse(contains(bytes, pkcs8), "Raw PKCS#8 material found in " + file.getFileName());
                assertFalse(contains(bytes, java.util.Base64.getEncoder().encode(pkcs8)),
                        "Base64 PKCS#8 material found in " + file.getFileName());
            }
        } finally {
            Arrays.fill(pkcs8, (byte) 0);
        }
        try (var database = database();
                var query = database.createStatement();
                var row = query.executeQuery("SELECT count(*) FROM encrypted_custody WHERE identity LIKE 'key:%'")) {
            assertTrue(row.next());
            assertEquals(1, row.getInt(1));
        }
    }

    @Then("the same signing identity is recovered and usable after reopening the store")
    public void reopenAndSign() throws Exception {
        custody.close();
        custody = EncryptedSoftwareKeyStoreAdapter.open(state, wrappingKey, profile);
        var recovered = custody.recoverCommitted(generated.keyHandle());
        assertEquals(KeyLifecycleState.ENABLED, recovered.metadata().state());
        assertArrayEquals(generated.subjectPublicKeyInfo(), recovered.subjectPublicKeyInfo());
        assertEquals(keyProfileRevision,
                new SqliteKeyBaseProfileEvidenceStore(state).revisionOf(generated.keyHandle()).orElseThrow().value());
        var audit = new RestrictedLocalKeyAuditOutboxAdapter(state.resolve("audit")).readCommitted();
        assertEquals(1, audit.size());
        assertEquals(OPERATOR, audit.getFirst().callerIdentity());
        assertEquals(generated.keyHandle(), audit.getFirst().keyHandle());
        var publicKey = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(recovered.subjectPublicKeyInfo()));
        var verifier = Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(publicKey);
        verifier.update(MESSAGE);
        assertTrue(verifier.verify(sign(generated.keyHandle())));
    }

    @Then("the wrapping key is required to reopen the store")
    public void requireWrappingKey() throws Exception {
        custody.close();
        assertThrows(KeyCustodyFailure.class,
                () -> EncryptedSoftwareKeyStoreAdapter.open(state, scratch.resolve("missing"), profile));
        var wrongKey = randomWrappingKey("wrong.key");
        assertThrows(KeyCustodyFailure.class, () -> EncryptedSoftwareKeyStoreAdapter.open(state, wrongKey, profile));
        Files.setPosixFilePermissions(wrappingKey, PosixFilePermissions.fromString("rw-------"));
        assertThrows(KeyCustodyFailure.class, () -> EncryptedSoftwareKeyStoreAdapter.open(state, wrappingKey, profile));
        Files.setPosixFilePermissions(wrappingKey, PosixFilePermissions.fromString("r--------"));
        reopenAndSign();
    }

    @Then("an altered encrypted key record cannot produce a signature")
    public void rejectAltered() throws Exception {
        String identity = "key:" + generated.keyHandle().token();
        try (var db = database();
                var query = db.prepareStatement("SELECT document FROM encrypted_custody WHERE identity = ?");
                var update = db.prepareStatement("UPDATE encrypted_custody SET document = ? WHERE identity = ?")) {
            query.setString(1, identity);
            try (var row = query.executeQuery()) {
                assertTrue(row.next());
                byte[] original = row.getBytes(1);
                byte[] changed = original.clone();
                changed[changed.length - 1] ^= 1;
                update.setBytes(1, changed);
                update.setString(2, identity);
                assertEquals(1, update.executeUpdate());
                assertThrows(KeyCustodyFailure.class, () -> sign(generated.keyHandle()));
                update.setBytes(1, original);
                assertEquals(1, update.executeUpdate());
            }
        }
    }

    @Then("a record copied to another handle cannot produce a signature")
    public void rejectTransposition() throws Exception {
        var other = new KeyHandle("different-key-handle");
        try (var db = database(); var clone = db.prepareStatement("""
                INSERT INTO encrypted_custody (identity, salt, nonce, document)
                SELECT ?, salt, nonce, document FROM encrypted_custody WHERE identity = ?
                """)) {
            clone.setString(1, "key:" + other.token());
            clone.setString(2, "key:" + generated.keyHandle().token());
            assertEquals(1, clone.executeUpdate());
        }
        assertThrows(KeyCustodyFailure.class, () -> sign(other));
        reopenAndSign();
    }

    private java.sql.Connection database() throws Exception {
        return DriverManager.getConnection("jdbc:sqlite:" + state.resolve("kms-encrypted-custody.sqlite").toUri());
    }

    private byte[] sign(KeyHandle handle) {
        return new SignContentUseCase(custody, new JcaContentSigningAdapter(custody::loadSigningKey))
                .signContent(handle, ContentSigningAlgorithm.SHA_256_WITH_ECDSA, MESSAGE);
    }

    private static boolean contains(byte[] source, byte[] needle) {
        for (int i = 0; i + needle.length <= source.length; i++) {
            if (Arrays.equals(source, i, i + needle.length, needle, 0, needle.length)) return true;
        }
        return false;
    }

    @Given("an enrolled CA and an authorized replacement wrapping key")
    public void prepareRotation() throws Exception {
        prepareStore();
        generate();
        replacementKey = randomWrappingKey("replacement.key");
        custody.close();
        historicalState = Files.createDirectory(scratch.resolve("historical"),
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        Files.copy(state.resolve("kms-encrypted-custody.sqlite"),
                historicalState.resolve("kms-encrypted-custody.sqlite"), java.nio.file.StandardCopyOption.COPY_ATTRIBUTES);
    }

    @When("the operator rotates the wrapping key")
    public void rotate() {
        EncryptedSoftwareKeyStoreAdapter.rotateWrappingKey(state, wrappingKey, replacementKey, profile);
    }

    @Then("the store opens with the replacement wrapping key and recovers the same CA signing identity")
    public void verifyRotation() throws Exception {
        try (var rotated = EncryptedSoftwareKeyStoreAdapter.open(state, replacementKey, profile)) {
            var recovered = rotated.recoverCommitted(generated.keyHandle());
            assertEquals(generated.metadata(), recovered.metadata());
            assertArrayEquals(generated.subjectPublicKeyInfo(), recovered.subjectPublicKeyInfo());
            var signing = new SignContentUseCase(rotated, new JcaContentSigningAdapter(rotated::loadSigningKey));
            var verifier = Signature.getInstance("SHA256withECDSA");
            verifier.initVerify(KeyFactory.getInstance("EC")
                    .generatePublic(new X509EncodedKeySpec(recovered.subjectPublicKeyInfo())));
            verifier.update(MESSAGE);
            assertTrue(verifier.verify(signing.signContent(generated.keyHandle(), ContentSigningAlgorithm.SHA_256_WITH_ECDSA, MESSAGE)));
        }
    }

    @Then("the retired wrapping key cannot open the rotated store")
    public void oldKeyCannotOpen() {
        assertThrows(KeyCustodyFailure.class, () -> EncryptedSoftwareKeyStoreAdapter.open(state, wrappingKey, profile));
    }

    @Then("a pre-rotation backup remains recoverable through authorized historical key release")
    public void recoverHistorical() {
        try (var old = EncryptedSoftwareKeyStoreAdapter.open(historicalState, wrappingKey, profile)) {
            assertArrayEquals(generated.subjectPublicKeyInfo(), old.recoverCommitted(generated.keyHandle()).subjectPublicKeyInfo());
        }
    }

    @When("wrapping-key rotation finds a damaged record after a valid record")
    public void failRotation() throws Exception {
        custody.close();
        replacementKey = randomWrappingKey("replacement.key");
        try (var db = database();
                var insert = db.prepareStatement("""
                        INSERT INTO encrypted_custody (identity, salt, nonce, document)
                        SELECT 'key:zzzz', salt, nonce, document FROM encrypted_custody WHERE identity = ?
                        """)) {
            insert.setString(1, "key:" + generated.keyHandle().token());
            assertEquals(1, insert.executeUpdate());
        }
        assertThrows(KeyCustodyFailure.class,
                () -> EncryptedSoftwareKeyStoreAdapter.rotateWrappingKey(state, wrappingKey, replacementKey, profile));
    }

    @Then("the original wrapping key still recovers and signs with the valid key")
    public void verifyRotationRollback() throws Exception {
        assertThrows(KeyCustodyFailure.class,
                () -> EncryptedSoftwareKeyStoreAdapter.open(state, replacementKey, profile));
        reopenAndSign();
    }

    @After
    public void cleanup() throws Exception {
        if (custody != null) custody.close();
        if (scratch == null) return;
        try (var files = Files.walk(scratch)) {
            for (var file : files.sorted(Comparator.reverseOrder()).toList()) Files.delete(file);
        }
    }
}
