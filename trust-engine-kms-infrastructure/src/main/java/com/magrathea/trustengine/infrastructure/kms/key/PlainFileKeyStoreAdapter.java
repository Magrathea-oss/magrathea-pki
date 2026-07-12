package com.magrathea.trustengine.infrastructure.kms.key;

import com.magrathea.trustengine.application.kms.key.CustodiedKey;
import com.magrathea.trustengine.application.kms.key.KeyCustodyPort;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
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

    private PlainFileKeyStoreAdapter(
            Path custodyDirectory,
            SecureRandom secureRandom,
            OpaqueHandleTokenGenerator handleTokenGenerator) {
        this.custodyDirectory = custodyDirectory.toAbsolutePath().normalize();
        this.secureRandom = secureRandom;
        this.handleTokenGenerator = Objects.requireNonNull(handleTokenGenerator, "handleTokenGenerator");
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
                () -> nextCSPRNGHandleToken(secureRandom));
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
        return new PlainFileKeyStoreAdapter(
                configuration.custodyDirectory(), new SecureRandom(), handleTokenGenerator);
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
            try (OutputStream output = Files.newOutputStream(
                    pending, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
                output.write(privateKey);
            }
            try {
                Files.createLink(destination, pending);
                Files.delete(pending);
            } catch (UnsupportedOperationException unsupportedHardLinks) {
                Files.move(pending, destination);
            }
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
            return Files.createTempFile(custodyDirectory, ".pending-key-", ".pk8", permissions);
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
            Files.createDirectories(custodyDirectory);
            if (!Files.isDirectory(custodyDirectory, LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("Custody path is not a non-symbolic-link directory");
            }
            if (supportsPosixPermissions(custodyDirectory)) {
                Files.setPosixFilePermissions(custodyDirectory, DIRECTORY_PERMISSIONS);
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

    private static boolean supportsPosixPermissions(Path path) throws IOException {
        return Files.getFileStore(path).supportsFileAttributeView("posix");
    }
}
