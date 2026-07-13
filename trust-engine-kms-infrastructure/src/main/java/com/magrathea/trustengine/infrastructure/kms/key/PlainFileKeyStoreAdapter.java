package com.magrathea.trustengine.infrastructure.kms.key;

import com.magrathea.trustengine.application.kms.key.CustodiedKey;
import com.magrathea.trustengine.application.kms.key.KeyCustodyPort;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import java.io.IOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.Objects;
import java.util.Set;

/**
 * Restricted, non-compliant plaintext private-key custody for explicitly selected bootstrap and
 * development environments only.
 *
 * <p>This adapter stores unencrypted PKCS#8 private-key bytes. It makes no regulated-production
 * custody or compliance claim and must not be selected where encrypted software custody or
 * hardware-backed custody is required.</p>
 */
public final class PlainFileKeyStoreAdapter implements KeyCustodyPort {
    private static final Set<PosixFilePermission> DIRECTORY_PERMISSIONS =
            PosixFilePermissions.fromString("rwx------");
    private static final Set<PosixFilePermission> FILE_PERMISSIONS =
            PosixFilePermissions.fromString("rw-------");

    private final Path custodyDirectory;
    private final SecureRandom secureRandom;
    private final OpaqueHandleTokenGenerator handleTokenGenerator;
    private final CustodyPublicationDurability publicationDurability;
    private final UserPrincipal expectedFilesystemOwner;

    private PlainFileKeyStoreAdapter(
            Path custodyDirectory,
            SecureRandom secureRandom,
            OpaqueHandleTokenGenerator handleTokenGenerator,
            CustodyPublicationDurability publicationDurability,
            UserPrincipal expectedFilesystemOwner) {
        this.custodyDirectory = custodyDirectory.toAbsolutePath().normalize();
        this.secureRandom = secureRandom;
        this.handleTokenGenerator = Objects.requireNonNull(handleTokenGenerator, "handleTokenGenerator");
        this.publicationDurability = Objects.requireNonNull(publicationDurability, "publicationDurability");
        this.expectedFilesystemOwner = Objects.requireNonNull(expectedFilesystemOwner, "expectedFilesystemOwner");
        prepareRestrictedDirectory();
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
                () -> nextCSPRNGHandleToken(secureRandom),
                new FileChannelCustodyPublicationDurability(),
                resolveExpectedProcessOwner(configuration));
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
        configuration.validateForStartup();
        return new PlainFileKeyStoreAdapter(
                configuration.custodyDirectory(),
                new SecureRandom(),
                handleTokenGenerator,
                publicationDurability,
                resolveExpectedProcessOwner(configuration));
    }

    @Override
    public CustodiedKey generateAndStore(KmsKeyAlgorithm algorithm) {
        try {
            KeyPair keyPair = generateKeyPair(algorithm);
            byte[] privateKey = keyPair.getPrivate().getEncoded();
            while (true) {
                KeyHandle handle = nextHandle();
                try {
                    publishExclusively(handle, privateKey);
                    return new CustodiedKey(handle, keyPair.getPublic().getEncoded());
                } catch (FileAlreadyExistsException collision) {
                    // Generate a fresh opaque handle and retry without replacing existing custody.
                }
            }
        } catch (GeneralSecurityException | IOException failure) {
            throw new KeyCustodyFailure("Restricted plaintext key generation or storage failed", failure);
        }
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

    private static String nextCSPRNGHandleToken(SecureRandom secureRandom) {
        byte[] entropy = new byte[16];
        secureRandom.nextBytes(entropy);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(entropy);
    }

    private void publishExclusively(KeyHandle handle, byte[] privateKey) throws IOException {
        Path destination = custodyDirectory.resolve(handle.token() + ".pk8");
        Path pending = createRestrictedPendingFile();
        boolean published = false;
        try {
            publicationDurability.writeAndForce(pending, privateKey);
            publicationDurability.publishAtomicallyWithoutReplacement(pending, destination);
            if (supportsPosixPermissions(custodyDirectory)) {
                verifyRestrictedPosixAttributes(destination, FILE_PERMISSIONS);
            }
            publicationDurability.forceDirectory(custodyDirectory);
            published = true;
        } finally {
            if (!published) {
                Files.deleteIfExists(pending);
            }
        }
    }

    private Path createRestrictedPendingFile() throws IOException {
        if (supportsPosixPermissions(custodyDirectory)) {
            FileAttribute<Set<PosixFilePermission>> permissions =
                    PosixFilePermissions.asFileAttribute(FILE_PERMISSIONS);
            Path pending = Files.createTempFile(custodyDirectory, ".pending-key-", ".pk8", permissions);
            verifyRestrictedPosixAttributes(pending, FILE_PERMISSIONS);
            return pending;
        }
        Path pending = Files.createTempFile(custodyDirectory, ".pending-key-", ".pk8");
        pending.toFile().setReadable(false, false);
        pending.toFile().setWritable(false, false);
        pending.toFile().setExecutable(false, false);
        pending.toFile().setReadable(true, true);
        pending.toFile().setWritable(true, true);
        return pending;
    }

    private void prepareRestrictedDirectory() {
        try {
            Path existingParent = custodyDirectory.getParent();
            if (existingParent != null && supportsPosixPermissions(existingParent)) {
                FileAttribute<Set<PosixFilePermission>> permissions =
                        PosixFilePermissions.asFileAttribute(DIRECTORY_PERMISSIONS);
                Files.createDirectories(custodyDirectory, permissions);
            } else {
                Files.createDirectories(custodyDirectory);
            }
            if (!Files.isDirectory(custodyDirectory, LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("Custody path is not a non-symbolic-link directory");
            }
            if (supportsPosixPermissions(custodyDirectory)) {
                Files.setPosixFilePermissions(custodyDirectory, DIRECTORY_PERMISSIONS);
                verifyRestrictedPosixAttributes(custodyDirectory, DIRECTORY_PERMISSIONS);
            } else {
                custodyDirectory.toFile().setReadable(false, false);
                custodyDirectory.toFile().setWritable(false, false);
                custodyDirectory.toFile().setExecutable(false, false);
                custodyDirectory.toFile().setReadable(true, true);
                custodyDirectory.toFile().setWritable(true, true);
                custodyDirectory.toFile().setExecutable(true, true);
            }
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

    private static boolean supportsPosixPermissions(Path path) throws IOException {
        return Files.getFileStore(path).supportsFileAttributeView("posix");
    }
}
