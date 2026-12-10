package com.magrathea.trustengine.infrastructure.kms.custody.encrypted;

import com.magrathea.trustengine.application.kms.custody.CustodiedKey;
import com.magrathea.trustengine.application.kms.custody.KeyCustodyPort;
import com.magrathea.trustengine.application.kms.custody.RecoverableKeyCustodyPort;
import com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey;
import com.magrathea.trustengine.application.kms.lifecycle.KeyNotUsableException;
import com.magrathea.trustengine.infrastructure.kms.custody.KeyCustodyFailure;
import com.magrathea.trustengine.infrastructure.kms.custody.encrypted.CustodyRecordCipher.Envelope;
import com.magrathea.trustengine.infrastructure.kms.profile.EncryptedSoftwareCustodyProfile;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;

/** Software custody of EC P-256 issuer keys. See REQ-PLATFORM-SOFTWARE-CA-001. */
public final class EncryptedSoftwareKeyStoreAdapter implements KeyCustodyPort, RecoverableKeyCustodyPort, AutoCloseable {
    private static final String HEADER = "store";
    private static final byte[] VERIFICATION = "magrathea/software-custody/v1".getBytes(StandardCharsets.US_ASCII);

    private final CustodyRecordCipher cipher;
    private final SqliteEncryptedCustody store;
    private final SoftwareCustodyLock lock;

    private EncryptedSoftwareKeyStoreAdapter(SqliteEncryptedCustody store, CustodyRecordCipher cipher, SoftwareCustodyLock lock) {
        this.store = store;
        this.cipher = cipher;
        this.lock = lock;
    }

    public static EncryptedSoftwareKeyStoreAdapter open(Path directory, Path wrappingKey, byte[] profile) {
        try {
            var state = directory.toAbsolutePath().normalize();
            var revision = EncryptedSoftwareCustodyProfile.admit(profile);
            var lock = SoftwareCustodyLock.acquire(state);
            try {
                var cipher = new CustodyRecordCipher(SoftwareCustodyFiles.readWrappingKey(state, wrappingKey), revision);
                try {
                    var store = new SqliteEncryptedCustody(state);
                    store.validateStore(HEADER, cipher, VERIFICATION);
                    return new EncryptedSoftwareKeyStoreAdapter(store, cipher, lock);
                } catch (IOException | GeneralSecurityException | SQLException | RuntimeException failure) {
                    cipher.close();
                    throw failure;
                }
            } catch (IOException | GeneralSecurityException | SQLException | RuntimeException failure) {
                lock.close();
                throw failure;
            }
        } catch (IOException | GeneralSecurityException | SQLException | RuntimeException failure) {
            throw unavailable(failure);
        }
    }

    /** Offline wrapping-key rotation. The repository lock excludes signing and backup. */
    public static void rotateWrappingKey(Path directory, Path previousKey, Path replacementKey, byte[] profile) {
        var state = directory.toAbsolutePath().normalize();
        if (!java.nio.file.Files.isRegularFile(state.resolve(SqliteEncryptedCustody.FILE_NAME),
                java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
            throw unavailable(new IOException("Encrypted software custody must exist before rotation"));
        }
        try (var custody = open(state, previousKey, profile)) {
            var revision = EncryptedSoftwareCustodyProfile.admit(profile);
            byte[] replacement = SoftwareCustodyFiles.readWrappingKey(state, replacementKey);
            try (var next = new CustodyRecordCipher(replacement, revision)) {
                if (custody.cipher.matches(replacement)) {
                    throw new IllegalArgumentException("The replacement wrapping key must differ");
                }
                custody.store.rewrap(custody.cipher, next);
            }
        } catch (IOException | GeneralSecurityException | SQLException failure) {
            throw unavailable(failure);
        }
    }

    @Override public boolean supportsGeneration(KmsKeyAlgorithm algorithm) {
        return algorithm == KmsKeyAlgorithm.EC_P256;
    }

    @Override
    public CustodiedKey generateAndStore(KeyMetadata metadata) {
        if (!supportsGeneration(metadata.algorithm()) || metadata.state() != KeyLifecycleState.PENDING_AUDIT) {
            throw new IllegalArgumentException("Software custody admits pending EC P-256 keys");
        }
        var handle = new KeyHandle(UUID.randomUUID().toString());
        var identity = identity(handle);
        try {
            var generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec("secp256r1"));
            var pair = generator.generateKeyPair();
            var spki = pair.getPublic().getEncoded();
            try (var record = EncryptedSigningKeyRecord.from(metadata, spki, pair.getPrivate().getEncoded())) {
                store.insert(identity, seal(identity, record));
            }
            return new CustodiedKey(handle, spki);
        } catch (GeneralSecurityException | SQLException failure) {
            throw unavailable(failure);
        }
    }

    @Override
    public void commitMetadataTransition(KeyHandle handle, KeyMetadata requested) {
        var identity = identity(handle);
        try {
            var before = envelope(identity);
            try (var record = open(identity, before)) {
                var expected = switch (requested.state()) {
                    case ENABLED -> record.metadata().completeAuditBackedActivation();
                    case DISABLED -> record.metadata().completeOperatorDisable();
                    default -> throw new IllegalArgumentException("Unsupported software custody metadata transition");
                };
                if (!expected.equals(requested)) throw new IllegalArgumentException("Transition changes key identity");
                var after = EncryptedSigningKeyRecord.from(requested, record.publicKey(), record.privateKey());
                store.replace(identity, before, seal(identity, after));
            }
        } catch (GeneralSecurityException | SQLException failure) {
            throw unavailable(failure);
        }
    }

    @Override
    public RecoveredCustodiedKey recoverCommitted(KeyHandle handle) {
        try (var record = open(identity(handle), envelope(identity(handle)))) {
            return new RecoveredCustodiedKey(handle, record.publicKey(), record.metadata());
        } catch (GeneralSecurityException | SQLException failure) {
            throw unavailable(failure);
        }
    }

    @Override
    public List<RecoveredCustodiedKey> recoverAllCommitted() {
        try {
            return store.keyHandles().stream().map(KeyHandle::new).map(this::recoverCommitted).toList();
        } catch (SQLException failure) {
            throw unavailable(failure);
        }
    }

    public PrivateKey loadSigningKey(KeyHandle handle, KmsKeyAlgorithm algorithm) {
        try (var record = open(identity(handle), envelope(identity(handle)))) {
            var metadata = record.metadata();
            if (!metadata.state().permitsCryptographicUse()) throw new KeyNotUsableException(handle, metadata.state());
            if (metadata.algorithm() != algorithm || !metadata.permitsContentSigning()) {
                throw new GeneralSecurityException("Key does not permit the requested signature operation");
            }
            return KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(record.privateKey()));
        } catch (GeneralSecurityException | SQLException failure) {
            throw unavailable(failure);
        }
    }

    private Envelope envelope(String identity) throws SQLException {
        return store.find(identity).orElseThrow(() -> new SQLException("Encrypted custody record absent"));
    }

    private Envelope seal(String identity, EncryptedSigningKeyRecord record) throws GeneralSecurityException {
        var plaintext = record.encode();
        try {
            return cipher.seal(identity, plaintext);
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    private EncryptedSigningKeyRecord open(String identity, Envelope envelope) throws GeneralSecurityException {
        var plaintext = cipher.open(identity, envelope);
        try {
            return EncryptedSigningKeyRecord.decode(plaintext);
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    private static String identity(KeyHandle handle) { return "key:" + handle.token(); }

    private static KeyCustodyFailure unavailable(Exception failure) {
        return new KeyCustodyFailure("Encrypted software custody is unavailable", failure);
    }

    @Override public void close() {
        cipher.close();
        try {
            lock.close();
        } catch (IOException failure) {
            throw unavailable(failure);
        }
    }
}
