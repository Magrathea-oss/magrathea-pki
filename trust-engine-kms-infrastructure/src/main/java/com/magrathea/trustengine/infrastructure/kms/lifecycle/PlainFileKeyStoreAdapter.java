package com.magrathea.trustengine.infrastructure.kms.lifecycle;

import com.magrathea.trustengine.application.kms.custody.CustodiedKey;
import com.magrathea.trustengine.application.kms.destruction.DestructionAssuranceReport;
import com.magrathea.trustengine.application.kms.custody.KeyCustodyPort;
import com.magrathea.trustengine.application.kms.destruction.KeyDestructionLifecyclePort;
import com.magrathea.trustengine.application.kms.destruction.KeyDestructionRecoveryState;
import com.magrathea.trustengine.application.kms.destruction.KeyDestructionTombstone;
import com.magrathea.trustengine.application.kms.destruction.KeyMaterialDestructionPort;
import com.magrathea.trustengine.application.kms.destruction.KeyMaterialDestructionReceipt;
import com.magrathea.trustengine.application.kms.custody.RecoverableKeyCustodyPort;
import com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey;
import com.magrathea.trustengine.infrastructure.kms.custody.CustodyFilesystemCapabilityProbe;
import com.magrathea.trustengine.infrastructure.kms.custody.CustodyPublicationDurability;
import com.magrathea.trustengine.infrastructure.kms.custody.FileChannelCustodyPublicationDurability;
import com.magrathea.trustengine.infrastructure.kms.custody.FileChannelRecoveryIndexDurability;
import com.magrathea.trustengine.infrastructure.kms.custody.FileStoreCustodyFilesystemCapabilityProbe;
import com.magrathea.trustengine.infrastructure.kms.custody.KeyCustodyFailure;
import com.magrathea.trustengine.infrastructure.kms.custody.PlaintextCustodyConfigurationFailure;
import com.magrathea.trustengine.infrastructure.kms.custody.RecoveryIndexDurability;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.OpaqueHandleTokenGenerator;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.PendingFileTokenGenerator;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.custody.RestrictedPlaintextCustodyDeclaration;
import com.magrathea.trustengine.kms.key.DestructionOperationId;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import com.magrathea.trustengine.infrastructure.kms.signing.JcaPostQuantumKeyProvider;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Restricted, non-compliant plaintext private-and-secret key custody for explicitly selected
 * bootstrap and development environments only.
 *
 * <p>This adapter stores unencrypted PKCS#8 private-key bytes and, only under the separate explicit
 * acknowledgement, raw AES-256 secret bytes. It makes no regulated-production custody or
 * compliance claim and must not be selected where encrypted software custody or hardware-backed
 * custody is required.</p>
 *
 * <p>Traceability: REQ-KMS-KEY-LIFECYCLE-001, REQ-KMS-KEY-LIFECYCLE-002,
 * REQ-KMS-PLAINTEXT-CUSTODY-001, and REQ-KMS-PLAINTEXT-CUSTODY-017;
 * {@code features/kms/key-lifecycle.feature} and
 * {@code features/kms/restricted-plaintext-custody.feature}; ARC42 requirements appendix,
 * KMS Key Lifecycle Management and Restricted Plaintext Custody.</p>
 */
public final class PlainFileKeyStoreAdapter implements
        KeyCustodyPort,
        RecoverableKeyCustodyPort,
        KeyDestructionLifecyclePort,
        KeyMaterialDestructionPort {
    private static final Set<PosixFilePermission> DIRECTORY_PERMISSIONS =
            PosixFilePermissions.fromString("rwx------");
    private static final Set<PosixFilePermission> FILE_PERMISSIONS =
            PosixFilePermissions.fromString("rw-------");

    private final Path custodyDirectory;
    private final SecureRandom secureRandom;
    private final boolean unencryptedPrivateAndSecretKeysAcknowledged;
    private final OpaqueHandleTokenGenerator handleTokenGenerator;
    private final PendingFileTokenGenerator pendingFileTokenGenerator;
    private final CustodyPublicationDurability publicationDurability;
    private final UserPrincipal expectedFilesystemOwner;
    private final CustodyRecoveryIndex recoveryIndex;

    private PlainFileKeyStoreAdapter(
            Path custodyDirectory,
            SecureRandom secureRandom,
            boolean unencryptedPrivateAndSecretKeysAcknowledged,
            OpaqueHandleTokenGenerator handleTokenGenerator,
            PendingFileTokenGenerator pendingFileTokenGenerator,
            CustodyPublicationDurability publicationDurability,
            RecoveryIndexDurability recoveryIndexDurability,
            UserPrincipal expectedFilesystemOwner,
            CustodyFilesystemCapabilityProbe filesystemCapabilityProbe) {
        this.custodyDirectory = custodyDirectory.toAbsolutePath().normalize();
        this.secureRandom = Objects.requireNonNull(secureRandom, "secureRandom");
        this.unencryptedPrivateAndSecretKeysAcknowledged =
                unencryptedPrivateAndSecretKeysAcknowledged;
        this.handleTokenGenerator = Objects.requireNonNull(handleTokenGenerator, "handleTokenGenerator");
        this.pendingFileTokenGenerator =
                Objects.requireNonNull(pendingFileTokenGenerator, "pendingFileTokenGenerator");
        this.publicationDurability = Objects.requireNonNull(publicationDurability, "publicationDurability");
        this.expectedFilesystemOwner = Objects.requireNonNull(expectedFilesystemOwner, "expectedFilesystemOwner");
        validateExistingCustodyBoundary();
        requireSupportedFilesystem(Objects.requireNonNull(filesystemCapabilityProbe, "filesystemCapabilityProbe"));
        prepareRestrictedDirectory();
        try {
            this.recoveryIndex = new CustodyRecoveryIndex(
                    this.custodyDirectory,
                    this.expectedFilesystemOwner,
                    this.unencryptedPrivateAndSecretKeysAcknowledged,
                    new FileChannelCustodyPublicationDurability(),
                    Objects.requireNonNull(recoveryIndexDurability, "recoveryIndexDurability"));
        } catch (IOException failure) {
            throw new KeyCustodyFailure("Cannot initialize restricted custody recovery index", failure);
        }
    }

    /**
     * Validates an explicit restricted plaintext custody selection before initializing storage.
     *
     * @param configuration selected adapter configuration
     * @return initialized restricted plaintext custody adapter
     * @throws PlaintextCustodyConfigurationFailure when plaintext storage is not acknowledged or
     *         an active custody constraint prohibits plaintext private-key custody
     */
    public static PlainFileKeyStoreAdapter selected(PlainFileKeyStoreConfiguration configuration) {
        configuration.validateForStartup();
        SecureRandom secureRandom = new SecureRandom();
        return new PlainFileKeyStoreAdapter(
                configuration.custodyDirectory(),
                secureRandom,
                configuration.unencryptedPrivateAndSecretKeysAcknowledged(),
                () -> nextCSPRNGToken(secureRandom),
                () -> nextCSPRNGToken(secureRandom),
                new FileChannelCustodyPublicationDurability(),
                new FileChannelRecoveryIndexDurability(),
                resolveExpectedProcessOwner(configuration),
                new FileStoreCustodyFilesystemCapabilityProbe());
    }

    /**
     * Initializes the adapter with deterministic handle control for acceptance validation only.
     *
     * <p>Key-pair generation remains CSPRNG-backed. Production selection must use
     * {@link #selected(PlainFileKeyStoreConfiguration)}.</p>
     *
     * @param configuration selected adapter configuration
     * @param handleTokenGenerator acceptance-controlled token source
     * @return initialized restricted plaintext custody adapter
     */
    public static PlainFileKeyStoreAdapter selectedForAcceptance(
            PlainFileKeyStoreConfiguration configuration,
            OpaqueHandleTokenGenerator handleTokenGenerator) {
        configuration.validateForStartup();
        return selectedForAcceptance(
                configuration, handleTokenGenerator, new FileChannelCustodyPublicationDurability());
    }

    /**
     * Initializes the adapter with acceptance-controlled infrastructure dependencies.
     *
     * @param configuration selected adapter configuration
     * @param handleTokenGenerator acceptance-controlled token source
     * @param publicationDurability filesystem durability implementation or observing decorator
     * @return initialized restricted plaintext custody adapter
     */
    public static PlainFileKeyStoreAdapter selectedForAcceptance(
            PlainFileKeyStoreConfiguration configuration,
            OpaqueHandleTokenGenerator handleTokenGenerator,
            CustodyPublicationDurability publicationDurability) {
        return selectedForAcceptance(
                configuration,
                handleTokenGenerator,
                publicationDurability,
                new FileChannelRecoveryIndexDurability());
    }

    /**
     * Initializes the adapter with acceptance-controlled publication and recovery-index durability.
     *
     * @param configuration selected adapter configuration
     * @param handleTokenGenerator acceptance-controlled token source
     * @param publicationDurability filesystem publication durability
     * @param recoveryIndexDurability recovery-index frame durability
     * @return initialized restricted plaintext custody adapter
     */
    public static PlainFileKeyStoreAdapter selectedForAcceptance(
            PlainFileKeyStoreConfiguration configuration,
            OpaqueHandleTokenGenerator handleTokenGenerator,
            CustodyPublicationDurability publicationDurability,
            RecoveryIndexDurability recoveryIndexDurability) {
        return selectedForAcceptance(
                configuration,
                handleTokenGenerator,
                publicationDurability,
                recoveryIndexDurability,
                new SecureRandom());
    }

    /**
     * Initializes the adapter with an injected CSPRNG for generation-path acceptance evidence.
     *
     * @param configuration selected adapter configuration
     * @param handleTokenGenerator acceptance-controlled token source
     * @param publicationDurability filesystem publication durability
     * @param recoveryIndexDurability recovery-index frame durability
     * @param secureRandom injected CSPRNG used by Java 21 key and nonce generation
     * @return initialized restricted plaintext custody adapter
     */
    public static PlainFileKeyStoreAdapter selectedForAcceptance(
            PlainFileKeyStoreConfiguration configuration,
            OpaqueHandleTokenGenerator handleTokenGenerator,
            CustodyPublicationDurability publicationDurability,
            RecoveryIndexDurability recoveryIndexDurability,
            SecureRandom secureRandom) {
        configuration.validateForStartup();
        return new PlainFileKeyStoreAdapter(
                configuration.custodyDirectory(),
                secureRandom,
                configuration.unencryptedPrivateAndSecretKeysAcknowledged(),
                handleTokenGenerator,
                () -> nextCSPRNGToken(secureRandom),
                publicationDurability,
                recoveryIndexDurability,
                resolveExpectedProcessOwner(configuration),
                new FileStoreCustodyFilesystemCapabilityProbe());
    }

    /**
     * Initializes the adapter with deterministic handle and pending-name control for acceptance
     * validation of pre-existing unsafe filesystem objects.
     *
     * <p>Production selection keeps CSPRNG-backed handle and pending-file tokens.</p>
     *
     * @param configuration selected adapter configuration
     * @param handleTokenGenerator acceptance-controlled handle source
     * @param pendingFileTokenGenerator acceptance-controlled pending-file token source
     * @param publicationDurability filesystem durability implementation or observing decorator
     * @return initialized restricted plaintext custody adapter
     */
    public static PlainFileKeyStoreAdapter selectedForAcceptance(
            PlainFileKeyStoreConfiguration configuration,
            OpaqueHandleTokenGenerator handleTokenGenerator,
            PendingFileTokenGenerator pendingFileTokenGenerator,
            CustodyPublicationDurability publicationDurability) {
        configuration.validateForStartup();
        return selectedForAcceptance(
                configuration,
                handleTokenGenerator,
                pendingFileTokenGenerator,
                publicationDurability,
                new FileStoreCustodyFilesystemCapabilityProbe());
    }

    /**
     * Initializes the adapter with an acceptance-controlled filesystem capability report.
     *
     * @param configuration selected adapter configuration
     * @param handleTokenGenerator acceptance-controlled handle source
     * @param pendingFileTokenGenerator acceptance-controlled pending-file token source
     * @param publicationDurability filesystem durability implementation or observing decorator
     * @param filesystemCapabilityProbe acceptance-controlled filesystem capability boundary
     * @return initialized restricted plaintext custody adapter
     */
    public static PlainFileKeyStoreAdapter selectedForAcceptance(
            PlainFileKeyStoreConfiguration configuration,
            OpaqueHandleTokenGenerator handleTokenGenerator,
            PendingFileTokenGenerator pendingFileTokenGenerator,
            CustodyPublicationDurability publicationDurability,
            CustodyFilesystemCapabilityProbe filesystemCapabilityProbe) {
        configuration.validateForStartup();
        return new PlainFileKeyStoreAdapter(
                configuration.custodyDirectory(),
                new SecureRandom(),
                configuration.unencryptedPrivateAndSecretKeysAcknowledged(),
                handleTokenGenerator,
                pendingFileTokenGenerator,
                publicationDurability,
                new FileChannelRecoveryIndexDurability(),
                resolveExpectedProcessOwner(configuration),
                filesystemCapabilityProbe);
    }

    /**
     * Returns the bounded protocol and assurance declaration of this restricted adapter.
     *
     * <p>The declaration contains no key material and does not upgrade the adapter's restricted
     * development/bootstrap assurance.</p>
     */
    public static RestrictedPlaintextCustodyDeclaration custodyDeclaration() {
        return new RestrictedPlaintextCustodyDeclaration(
                RecoveryIndexSerializer.TYPED_MATERIAL_SCHEMA_VERSION,
                Map.of(
                        (int) RecoveryIndexSerializer.LIVE_OR_METADATA_RECORD, "LIVE_OR_METADATA",
                        (int) RecoveryIndexSerializer.DESTROYING_RECORD, "DESTROYING",
                        (int) RecoveryIndexSerializer.TOMBSTONE_RECORD, "TOMBSTONE"),
                Map.of(
                        RecoveryIndexSerializer.ASYMMETRIC_PKCS8_TOKEN, ".pk8",
                        RecoveryIndexSerializer.RAW_AES_256_TOKEN, ".aes256"),
                Map.of(1, "ASYMMETRIC_PKCS8", 2, "ASYMMETRIC_PKCS8"),
                Set.of(RestrictedPlaintextCustodyDeclaration.NonClaim.values()));
    }

    @Override
    public boolean supportsGeneration(KmsKeyAlgorithm algorithm) {
        return algorithm == KmsKeyAlgorithm.EC_P256 || JcaPostQuantumKeyProvider.supports(algorithm)
                || (algorithm == KmsKeyAlgorithm.AES_256 && unencryptedPrivateAndSecretKeysAcknowledged);
    }

    @Override
    public CustodiedKey generateAndStore(KeyMetadata metadata) {
        try {
            if (metadata.algorithm() == KmsKeyAlgorithm.AES_256) {
                requireRawSecretMaterialAcknowledgement();
                return generateAndStoreAes256(metadata);
            }
            KeyPair keyPair = generateKeyPair(metadata.algorithm());
            byte[] privateKey = keyPair.getPrivate().getEncoded();
            byte[] subjectPublicKeyInfo = keyPair.getPublic().getEncoded();
            while (true) {
                KeyHandle handle = nextHandle();
                if (recoveryIndex.isReserved(handle)) {
                    continue;
                }
                try {
                    publishExclusively(
                            handle,
                            privateKey,
                            MaterialKind.ASYMMETRIC_PKCS8);
                    recoveryIndex.appendCommitted(handle, metadata, subjectPublicKeyInfo, privateKey);
                    return new CustodiedKey(handle, subjectPublicKeyInfo);
                } catch (FinalPathCollision collision) {
                    // Generate a fresh opaque handle and retry without replacing existing custody.
                }
            }
        } catch (GeneralSecurityException | IOException failure) {
            throw new KeyCustodyFailure("Restricted plaintext key generation or storage failed", failure);
        }
    }

    private CustodiedKey generateAndStoreAes256(KeyMetadata metadata)
            throws GeneralSecurityException, IOException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256, secureRandom);
        SecretKey generated = generator.generateKey();
        byte[] secretKey = generated.getEncoded();
        if (secretKey == null || secretKey.length != 32) {
            throw new GeneralSecurityException("Java AES KeyGenerator did not produce exactly 256 bits");
        }
        byte[] nonceFixedField = new byte[8];
        secureRandom.nextBytes(nonceFixedField);
        return storeRawSecret(metadata, secretKey, nonceFixedField, 0L);
    }

    /**
     * Exercises the real raw-secret publication boundary with acceptance-controlled material.
     * Production generation always uses the Java AES key generator and CSPRNG nonce bytes.
     */
    public CustodiedKey storeRawSecretForAcceptance(
            KeyMetadata metadata,
            byte[] secretKey,
            byte[] nonceFixedField,
            long initialNextCounter) {
        try {
            return storeRawSecret(metadata, secretKey, nonceFixedField, initialNextCounter);
        } catch (GeneralSecurityException | IOException failure) {
            throw new KeyCustodyFailure("Restricted plaintext raw-secret storage failed", failure);
        }
    }

    private CustodiedKey storeRawSecret(
            KeyMetadata metadata,
            byte[] secretKey,
            byte[] nonceFixedField,
            long initialNextCounter) throws GeneralSecurityException, IOException {
        requireRawSecretMaterialAcknowledgement();
        recoveryIndex.validateSecretMaterialForPublication(
                metadata, secretKey, nonceFixedField, initialNextCounter);
        while (true) {
            KeyHandle handle = nextHandle();
            if (recoveryIndex.isReserved(handle)) {
                continue;
            }
            try {
                publishExclusively(
                        handle, secretKey, MaterialKind.RAW_AES_256);
                recoveryIndex.appendSecretCommitted(
                        handle, metadata, secretKey, nonceFixedField, initialNextCounter);
                return new CustodiedKey(handle, new byte[0]);
            } catch (FinalPathCollision collision) {
                // Keep the same generated key and nonce context while allocating a fresh handle.
            }
        }
    }

    private void requireRawSecretMaterialAcknowledgement() {
        if (!unencryptedPrivateAndSecretKeysAcknowledged) {
            throw PlaintextCustodyConfigurationFailure.missingAcknowledgement(
                    PlainFileKeyStoreConfiguration.PRIVATE_AND_SECRET_ACKNOWLEDGEMENT_CONFIGURATION_KEY);
        }
    }

    @Override
    public void commitMetadataTransition(KeyHandle keyHandle, KeyMetadata metadata) {
        try {
            recoveryIndex.appendMetadataTransition(keyHandle, metadata);
        } catch (GeneralSecurityException | IOException failure) {
            throw new KeyCustodyFailure("Restricted custody metadata transition failed", failure);
        }
    }

    @Override
    public RecoveredCustodiedKey recoverCommitted(KeyHandle keyHandle) {
        return recoveryIndex.recoverCommitted(keyHandle);
    }

    @Override
    public List<RecoveredCustodiedKey> recoverAllCommitted() {
        return recoveryIndex.recoverAllCommitted();
    }

    public byte[] loadCommittedRawAes256(KeyHandle keyHandle) {
        try {
            verifyCustodyDirectoryBoundary();
            verifyRestrictedPosixAttributes(custodyDirectory, DIRECTORY_PERMISSIONS);
            rejectAccessGrantingAcl(custodyDirectory);
            return recoveryIndex.loadCommittedRawAes256(keyHandle);
        } catch (IOException failure) {
            throw new KeyCustodyFailure("Committed raw AES-256 custody access failed", failure);
        }
    }

    public PrivateKey loadEcPrivateKey(KeyHandle keyHandle) {
        return loadPrivateKey(keyHandle, KmsKeyAlgorithm.EC_P256);
    }

    /** Reads post-quantum material bound to the exact committed public identity. */
    public PrivateKey loadPostQuantumPrivateKey(KeyHandle keyHandle, KmsKeyAlgorithm algorithm) {
        if (!JcaPostQuantumKeyProvider.supports(algorithm)) {
            throw new IllegalArgumentException("Expected a supported post-quantum key algorithm");
        }
        return loadPrivateKey(keyHandle, algorithm);
    }

    private PrivateKey loadPrivateKey(KeyHandle keyHandle, KmsKeyAlgorithm algorithm) {
        Objects.requireNonNull(keyHandle, "keyHandle");
        Path keyPath = custodyDirectory.resolve(keyHandle.token() + ".pk8");
        byte[] privateKeyBytes = null;
        try {
            verifyCustodyDirectoryBoundary();
            BasicFileAttributes attributes = readAttributesWithoutFollowing(keyPath);
            if (!attributes.isRegularFile() || attributes.isSymbolicLink()) {
                throw new IOException("Signing key path is symbolic or non-regular");
            }
            verifyRestrictedPosixAttributes(keyPath, FILE_PERMISSIONS);
            privateKeyBytes = readOwnedPrivateKeyDescriptor(keyPath, attributes.size());
            if (JcaPostQuantumKeyProvider.supports(algorithm)) {
                var recovered = recoverCommitted(keyHandle);
                var key = JcaPostQuantumKeyProvider.decodePrivate(algorithm, privateKeyBytes);
                if (recovered.metadata().algorithm() != algorithm
                        || !Arrays.equals(recovered.subjectPublicKeyInfo(), JcaPostQuantumKeyProvider.publicKeyInfo(key))) {
                    throw new GeneralSecurityException("Signing key does not match the committed post-quantum key identity");
                }
                return key;
            }
            return KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(privateKeyBytes));
        } catch (GeneralSecurityException | IOException failure) {
            throw new KeyCustodyFailure("Restricted plaintext signing key recovery failed", failure);
        } finally {
            if (privateKeyBytes != null) {
                Arrays.fill(privateKeyBytes, (byte) 0);
            }
        }
    }

    @Override
    public KeyMetadata appendDestroyingIntent(
            KeyHandle keyHandle,
            DestructionOperationId operationId,
            String callerIdentity,
            Instant requestedAt) {
        try {
            return recoveryIndex.appendDestroyingIntent(
                    keyHandle, operationId, callerIdentity, requestedAt);
        } catch (IOException failure) {
            throw new KeyCustodyFailure("Cannot durably append DESTROYING intent", failure);
        }
    }

    @Override
    public KeyMaterialDestructionReceipt destroy(
            KeyHandle keyHandle, DestructionOperationId operationId) {
        try {
            DestructionMaterial material =
                    recoveryIndex.destructionMaterial(keyHandle, operationId);
            verifyCustodyDirectoryBoundary();
            Path keyPath = custodyDirectory.resolve(
                    keyHandle.token() + material.materialKind().suffix());
            BasicFileAttributes initial = readAttributesIfPresentWithoutFollowing(keyPath);
            if (initial != null) {
                if (!initial.isRegularFile() || initial.isSymbolicLink()) {
                    throw new IOException("Destroy target is symbolic or non-regular");
                }
                verifyRestrictedPosixAttributes(keyPath, FILE_PERMISSIONS);
                byte[] materialBytes = readOwnedPrivateKeyDescriptor(keyPath, initial.size());
                try {
                    if (!MessageDigest.isEqual(
                            material.materialDigest(),
                            MessageDigest.getInstance("SHA-256").digest(materialBytes))) {
                        throw new IOException("Destroy target does not match committed custody identity");
                    }
                    // The journal already validated this exact material identity. Do not create a
                    // new usable JCA private- or secret-key capability while preparing terminal unlink.
                } finally {
                    Arrays.fill(materialBytes, (byte) 0);
                }
                BasicFileAttributes beforeUnlink = readAttributesWithoutFollowing(keyPath);
                if (!beforeUnlink.isRegularFile()
                        || beforeUnlink.isSymbolicLink()
                        || !Objects.equals(initial.fileKey(), beforeUnlink.fileKey())) {
                    throw new IOException("Destroy target identity changed before unlink");
                }
                publicationDurability.unlinkAfterClosingCapabilities(keyPath);
            }
            // An absent path is trusted only because destructionMaterial matched the durable
            // DESTROYING identity. Re-force the directory to establish durable namespace absence.
            publicationDurability.forceDirectory(custodyDirectory);
            return new KeyMaterialDestructionReceipt(
                    DestructionAssuranceReport.forRestrictedPlaintextCompletion(
                            "PlainFileKeyStoreAdapter",
                            "logical KMS destruction and provider-scoped namespace removal"));
        } catch (GeneralSecurityException | IOException failure) {
            throw new KeyCustodyFailure("Restricted plaintext provider destruction failed", failure);
        }
    }

    @Override
    public KeyDestructionTombstone appendDestroyedTombstone(
            KeyHandle keyHandle,
            DestructionOperationId operationId,
            String callerIdentity,
            Instant requestedAt,
            Instant completedAt,
            KeyMaterialDestructionReceipt receipt) {
        try {
            return recoveryIndex.appendDestroyedTombstone(
                    keyHandle,
                    operationId,
                    callerIdentity,
                    requestedAt,
                    completedAt,
                    receipt);
        } catch (IOException failure) {
            throw new KeyCustodyFailure("Cannot durably append DESTROYED tombstone", failure);
        }
    }

    @Override
    public Optional<KeyDestructionTombstone> findTombstone(KeyHandle keyHandle) {
        return recoveryIndex.findTombstone(keyHandle);
    }

    @Override
    public Optional<KeyDestructionTombstone> findTombstoneByOperationId(
            DestructionOperationId operationId) {
        return recoveryIndex.findTombstoneByOperationId(operationId);
    }

    @Override
    public Optional<KeyDestructionRecoveryState> findDestructionRecovery(KeyHandle keyHandle) {
        return recoveryIndex.findDestructionRecovery(keyHandle);
    }

    private static byte[] readOwnedPrivateKeyDescriptor(Path keyPath, long expectedSize) throws IOException {
        if (expectedSize < 1 || expectedSize > 16 * 1024L) {
            throw new IOException("Destroy target PKCS#8 size is outside the custody bound");
        }
        ByteBuffer bytes = ByteBuffer.allocate(Math.toIntExact(expectedSize));
        try (FileChannel descriptor = FileChannel.open(
                keyPath, Set.of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS))) {
            while (bytes.hasRemaining() && descriptor.read(bytes) >= 0) {
                // Read through the owned no-follow descriptor before it is closed and unlinked.
            }
            if (descriptor.read(ByteBuffer.allocate(1)) != -1 || bytes.hasRemaining()) {
                throw new IOException("Destroy target changed size while its descriptor was held");
            }
        }
        return bytes.array();
    }

    private KeyPair generateKeyPair(KmsKeyAlgorithm algorithm) throws GeneralSecurityException {
        if (JcaPostQuantumKeyProvider.supports(algorithm)) return JcaPostQuantumKeyProvider.generate(algorithm);
        if (algorithm != KmsKeyAlgorithm.EC_P256) {
            throw new GeneralSecurityException("Unsupported provider-neutral key algorithm: " + algorithm);
        }
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"), secureRandom);
        return generator.generateKeyPair();
    }

    private KeyHandle nextHandle() {
        return new KeyHandle(handleTokenGenerator.nextToken());
    }

    private static String nextCSPRNGToken(SecureRandom secureRandom) {
        byte[] entropy = new byte[16];
        secureRandom.nextBytes(entropy);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(entropy);
    }

    private void publishExclusively(
            KeyHandle handle,
            byte[] material,
            MaterialKind materialKind) throws IOException {
        verifyCustodyDirectoryBoundary();
        Path destination = custodyDirectory.resolve(handle.token() + materialKind.suffix());
        rejectUnsafeFinalPathOrReportCollision(destination);
        CreatedPendingFile pending = createRestrictedPendingFile(materialKind.suffix());
        boolean published = false;
        try {
            publicationDurability.writeAndForce(pending.path(), material);
            try {
                publicationDurability.publishAtomicallyWithoutReplacement(pending.path(), destination);
            } catch (FileAlreadyExistsException collision) {
                rejectUnsafeFinalPathOrReportCollision(destination);
                throw new FinalPathCollision(collision);
            }
            verifyRegularPath(destination, "Published key path");
            verifyRestrictedPosixAttributes(destination, FILE_PERMISSIONS);
            publicationDurability.forceDirectory(custodyDirectory);
            published = true;
        } finally {
            if (!published) {
                deletePendingFileOnlyIfIdentityMatches(pending);
            }
        }
    }

    private CreatedPendingFile createRestrictedPendingFile(String suffix) throws IOException {
        Path pending = custodyDirectory.resolve(
                ".pending-key-" + pendingFileTokenGenerator.nextToken() + suffix);
        try {
            FileAttribute<Set<PosixFilePermission>> permissions =
                    PosixFilePermissions.asFileAttribute(FILE_PERMISSIONS);
            Files.createFile(pending, permissions);
            verifyRestrictedPosixAttributes(pending, FILE_PERMISSIONS);
        } catch (FileAlreadyExistsException collision) {
            rejectUnsafePendingPath(pending);
            throw collision;
        }
        BasicFileAttributes attributes = readAttributesWithoutFollowing(pending);
        if (!attributes.isRegularFile()) {
            throw new IOException("Exclusively created pending key path is not regular: " + pending);
        }
        return new CreatedPendingFile(pending, attributes.fileKey());
    }

    private void rejectUnsafeFinalPathOrReportCollision(Path destination) throws IOException {
        BasicFileAttributes attributes = readAttributesIfPresentWithoutFollowing(destination);
        if (attributes == null) {
            return;
        }
        if (!attributes.isRegularFile()) {
            throw new IOException("Final key path is symbolic or non-regular: " + destination);
        }
        throw new FinalPathCollision(null);
    }

    private void rejectUnsafePendingPath(Path pending) throws IOException {
        BasicFileAttributes attributes = readAttributesIfPresentWithoutFollowing(pending);
        if (attributes != null && !attributes.isRegularFile()) {
            throw new IOException("Pending key path is symbolic or non-regular: " + pending);
        }
    }

    private void deletePendingFileOnlyIfIdentityMatches(CreatedPendingFile pending) throws IOException {
        BasicFileAttributes attributes = readAttributesIfPresentWithoutFollowing(pending.path());
        if (attributes != null
                && attributes.isRegularFile()
                && Objects.equals(pending.fileKey(), attributes.fileKey())) {
            Files.delete(pending.path());
        }
    }

    private void verifyCustodyDirectoryBoundary() throws IOException {
        rejectSymbolicLinkComponents(custodyDirectory);
        BasicFileAttributes attributes = readAttributesWithoutFollowing(custodyDirectory);
        if (!attributes.isDirectory() || attributes.isSymbolicLink() || attributes.fileKey() == null) {
            throw new IOException("Custody path is not a stable non-symbolic-link directory");
        }
    }

    private void verifyRegularPath(Path path, String role) throws IOException {
        if (!readAttributesWithoutFollowing(path).isRegularFile()) {
            throw new IOException(role + " is symbolic or non-regular: " + path);
        }
    }

    private static BasicFileAttributes readAttributesWithoutFollowing(Path path) throws IOException {
        return Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
    }

    private static BasicFileAttributes readAttributesIfPresentWithoutFollowing(Path path) throws IOException {
        try {
            return readAttributesWithoutFollowing(path);
        } catch (java.nio.file.NoSuchFileException absent) {
            return null;
        }
    }

    private void prepareRestrictedDirectory() {
        try {
            rejectSymbolicLinkComponents(custodyDirectory.getParent());
            BasicFileAttributes existing =
                    readAttributesIfPresentWithoutFollowing(custodyDirectory);
            if (existing != null) {
                verifyCustodyDirectoryBoundary();
            } else {
                FileAttribute<Set<PosixFilePermission>> permissions =
                        PosixFilePermissions.asFileAttribute(DIRECTORY_PERMISSIONS);
                Files.createDirectories(custodyDirectory, permissions);
                verifyCustodyDirectoryBoundary();
            }
            Files.setPosixFilePermissions(custodyDirectory, DIRECTORY_PERMISSIONS);
            verifyRestrictedPosixAttributes(custodyDirectory, DIRECTORY_PERMISSIONS);
            rejectAccessGrantingAcl(custodyDirectory);
        } catch (IOException failure) {
            throw new KeyCustodyFailure("Cannot prepare restricted plaintext custody directory", failure);
        }
    }

    private void rejectAccessGrantingAcl(Path path) throws IOException {
        AclFileAttributeView acl = Files.getFileAttributeView(
                path, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (acl == null) {
            return;
        }
        for (AclEntry entry : acl.getAcl()) {
            if (!entry.principal().equals(expectedFilesystemOwner)
                    && !entry.permissions().isEmpty()
                    && entry.type() == java.nio.file.attribute.AclEntryType.ALLOW) {
                throw new IOException("Custody path has an access-granting ACL: " + path);
            }
        }
    }

    private static void rejectSymbolicLinkComponents(Path path) throws IOException {
        if (path == null) {
            return;
        }
        Path absolute = path.toAbsolutePath().normalize();
        Path current = absolute.getRoot();
        for (Path component : absolute) {
            current = current.resolve(component);
            BasicFileAttributes attributes = readAttributesIfPresentWithoutFollowing(current);
            if (attributes != null && attributes.isSymbolicLink()) {
                throw new IOException("Custody path contains a symbolic-link component: " + current);
            }
        }
    }

    private void verifyRestrictedPosixAttributes(
            Path path, Set<PosixFilePermission> requiredPermissions) throws IOException {
        PosixFileAttributes attributes =
                Files.readAttributes(path, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!attributes.permissions().equals(requiredPermissions)) {
            throw new IOException("Custody path does not have required owner-only POSIX permissions: " + path);
        }
        if (!attributes.owner().equals(expectedFilesystemOwner)) {
            throw new IOException("Custody path is not owned by the configured process principal: " + path);
        }
    }

    private static UserPrincipal resolveExpectedProcessOwner(
            PlainFileKeyStoreConfiguration configuration) {
        try {
            String effectiveProcessOwner = ProcessHandle.current().info().user()
                    .orElseThrow(() -> new IOException("Effective KMS process owner is unavailable"));
            var lookupService = configuration.custodyDirectory()
                    .getFileSystem()
                    .getUserPrincipalLookupService();
            UserPrincipal configuredOwner =
                    lookupService.lookupPrincipalByName(configuration.expectedFilesystemOwner());
            UserPrincipal effectiveOwner = lookupService.lookupPrincipalByName(effectiveProcessOwner);
            if (!configuredOwner.equals(effectiveOwner)) {
                throw new IOException("Configured filesystem owner does not match the effective KMS process owner");
            }
            return configuredOwner;
        } catch (IOException failure) {
            throw new KeyCustodyFailure("Cannot validate restricted plaintext custody ownership", failure);
        }
    }

    private void validateExistingCustodyBoundary() {
        try {
            rejectSymbolicLinkComponents(custodyDirectory.getParent());
            if (readAttributesIfPresentWithoutFollowing(custodyDirectory) != null) {
                verifyCustodyDirectoryBoundary();
            }
        } catch (IOException failure) {
            throw new KeyCustodyFailure("Cannot validate restricted plaintext custody boundary", failure);
        }
    }

    private void requireSupportedFilesystem(CustodyFilesystemCapabilityProbe filesystemCapabilityProbe) {
        try {
            if (!filesystemCapabilityProbe.supportsRequiredPosixAttributes(custodyDirectory)) {
                throw PlaintextCustodyConfigurationFailure.unsupportedFilesystem();
            }
        } catch (IOException failure) {
            throw new KeyCustodyFailure("Cannot probe restricted plaintext custody filesystem", failure);
        }
    }

    private record CreatedPendingFile(Path path, Object fileKey) {
    }

    private static final class FinalPathCollision extends IOException {
        private FinalPathCollision(IOException cause) {
            super("Final key path already exists", cause);
        }
    }
}
