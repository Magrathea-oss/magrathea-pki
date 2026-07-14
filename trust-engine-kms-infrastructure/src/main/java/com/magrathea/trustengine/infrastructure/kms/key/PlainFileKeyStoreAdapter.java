package com.magrathea.trustengine.infrastructure.kms.key;

import com.magrathea.trustengine.application.kms.key.CustodiedKey;
import com.magrathea.trustengine.application.kms.key.DestructionAssuranceReport;
import com.magrathea.trustengine.application.kms.key.KeyCustodyPort;
import com.magrathea.trustengine.application.kms.key.KeyDestructionLifecyclePort;
import com.magrathea.trustengine.application.kms.key.KeyDestructionRecoveryState;
import com.magrathea.trustengine.application.kms.key.KeyDestructionTombstone;
import com.magrathea.trustengine.application.kms.key.KeyMaterialDestructionPort;
import com.magrathea.trustengine.application.kms.key.KeyMaterialDestructionReceipt;
import com.magrathea.trustengine.application.kms.key.RecoverableKeyCustodyPort;
import com.magrathea.trustengine.application.kms.key.RecoveredCustodiedKey;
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
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Restricted, non-compliant plaintext private-key custody for explicitly selected bootstrap and
 * development environments only.
 *
 * <p>This adapter stores unencrypted PKCS#8 private-key bytes. It makes no regulated-production
 * custody or compliance claim and must not be selected where encrypted software custody or
 * hardware-backed custody is required.</p>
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
    private final OpaqueHandleTokenGenerator handleTokenGenerator;
    private final PendingFileTokenGenerator pendingFileTokenGenerator;
    private final CustodyPublicationDurability publicationDurability;
    private final UserPrincipal expectedFilesystemOwner;
    private final CustodyRecoveryIndex recoveryIndex;

    private PlainFileKeyStoreAdapter(
            Path custodyDirectory,
            SecureRandom secureRandom,
            OpaqueHandleTokenGenerator handleTokenGenerator,
            PendingFileTokenGenerator pendingFileTokenGenerator,
            CustodyPublicationDurability publicationDurability,
            RecoveryIndexDurability recoveryIndexDurability,
            UserPrincipal expectedFilesystemOwner,
            CustodyFilesystemCapabilityProbe filesystemCapabilityProbe) {
        this.custodyDirectory = custodyDirectory.toAbsolutePath().normalize();
        this.secureRandom = secureRandom;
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
        configuration.validateForStartup();
        SecureRandom secureRandom = new SecureRandom();
        return new PlainFileKeyStoreAdapter(
                configuration.custodyDirectory(),
                secureRandom,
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
                handleTokenGenerator,
                pendingFileTokenGenerator,
                publicationDurability,
                new FileChannelRecoveryIndexDurability(),
                resolveExpectedProcessOwner(configuration),
                filesystemCapabilityProbe);
    }

    @Override
    public CustodiedKey generateAndStore(KeyMetadata metadata) {
        try {
            KeyPair keyPair = generateKeyPair(metadata.algorithm());
            byte[] privateKey = keyPair.getPrivate().getEncoded();
            byte[] subjectPublicKeyInfo = keyPair.getPublic().getEncoded();
            while (true) {
                KeyHandle handle = nextHandle();
                if (recoveryIndex.isReserved(handle)) {
                    continue;
                }
                try {
                    publishExclusively(handle, privateKey);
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

    PrivateKey loadEcPrivateKey(KeyHandle keyHandle) {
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
            return KeyFactory.getInstance("EC")
                    .generatePrivate(new PKCS8EncodedKeySpec(privateKeyBytes));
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
            CustodyRecoveryIndex.DestructionMaterial material =
                    recoveryIndex.destructionMaterial(keyHandle, operationId);
            verifyCustodyDirectoryBoundary();
            Path keyPath = custodyDirectory.resolve(keyHandle.token() + ".pk8");
            BasicFileAttributes initial = readAttributesIfPresentWithoutFollowing(keyPath);
            if (initial != null) {
                if (!initial.isRegularFile() || initial.isSymbolicLink()) {
                    throw new IOException("Destroy target is symbolic or non-regular");
                }
                verifyRestrictedPosixAttributes(keyPath, FILE_PERMISSIONS);
                byte[] privateKeyBytes = readOwnedPrivateKeyDescriptor(keyPath, initial.size());
                try {
                    if (!MessageDigest.isEqual(
                            material.privateKeyDigest(),
                            MessageDigest.getInstance("SHA-256").digest(privateKeyBytes))) {
                        throw new IOException("Destroy target does not match committed PKCS#8 identity");
                    }
                    // The journal already validated this exact digest as PKCS#8. Do not create a
                    // new usable JCA private-key capability while preparing terminal unlink.
                } finally {
                    Arrays.fill(privateKeyBytes, (byte) 0);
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

    private void publishExclusively(KeyHandle handle, byte[] privateKey) throws IOException {
        verifyCustodyDirectoryBoundary();
        Path destination = custodyDirectory.resolve(handle.token() + ".pk8");
        rejectUnsafeFinalPathOrReportCollision(destination);
        CreatedPendingFile pending = createRestrictedPendingFile();
        boolean published = false;
        try {
            publicationDurability.writeAndForce(pending.path(), privateKey);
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

    private CreatedPendingFile createRestrictedPendingFile() throws IOException {
        Path pending = custodyDirectory.resolve(".pending-key-" + pendingFileTokenGenerator.nextToken() + ".pk8");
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
        BasicFileAttributes attributes = readAttributesWithoutFollowing(custodyDirectory);
        if (!attributes.isDirectory() || attributes.isSymbolicLink()) {
            throw new IOException("Custody path is not a non-symbolic-link directory");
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
        } catch (IOException failure) {
            throw new KeyCustodyFailure("Cannot prepare restricted plaintext custody directory", failure);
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
