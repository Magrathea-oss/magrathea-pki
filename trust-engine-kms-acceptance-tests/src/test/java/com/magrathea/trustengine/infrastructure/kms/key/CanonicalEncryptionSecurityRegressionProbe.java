package com.magrathea.trustengine.infrastructure.kms.key;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.kms.key.EncryptionProviderFailureException;
import com.magrathea.trustengine.application.kms.key.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.encryption.MagraeadEnvelope;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/** Real adapter probes for the independently reviewed REQ-KMS-ENCRYPTION-001 regressions. */
public final class CanonicalEncryptionSecurityRegressionProbe {
    private static final byte[] CANONICAL_HEADER = {
        0x4d, 0x4b, 0x41, 0x4f, 0x00, 0x01, 0x00, 0x08
    };

    private CanonicalEncryptionSecurityRegressionProbe() {
    }

    public static void verifyRedBoundaries(
            Path root,
            PlainFileKeyStoreAdapter custody,
            RestrictedLocalEncryptionAuditOutboxAdapter terminalAudit,
            KeyHandle handle) {
        List<String> missing = new ArrayList<>();
        probe(missing, "canonical format-1 audit authority", () ->
                assertArrayEquals(
                        CANONICAL_HEADER,
                        firstEightBytes(terminalAudit.outboxPath()),
                        "terminal audit must use the existing MKAO format-1 authority"));
        probe(missing, "RAW_AES_256 hard-link rejection", () ->
                rawAesHardLinkMustPreventProvider(root, custody, handle));
        probe(missing, "terminal-audit hard-link rejection", () ->
                auditHardLinkMustPreventCommit(root, terminalAudit, handle));
        probe(missing, "custody ancestor-symlink rejection", () ->
                custodyAncestorSymlinkMustFail(root, handle));
        assertTrue(missing.isEmpty(), () -> "Uncorrected independent-review regressions: " + missing);
    }

    private static void rawAesHardLinkMustPreventProvider(
            Path root, PlainFileKeyStoreAdapter custody, KeyHandle handle) throws IOException {
        Path material = root.resolve("custody").resolve(handle.token() + ".aes256");
        Files.createLink(root.resolve("raw-aes-hard-link"), material);
        byte[] nonce = new byte[12];
        byte[] plaintext = "hard-link-probe".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        byte[] aad = MagraeadEnvelope.canonicalAad(handle, plaintext.length);
        RestrictedLocalJcaAesGcmEncryptionAdapter provider =
                new RestrictedLocalJcaAesGcmEncryptionAdapter(custody);
        assertThrows(
                EncryptionProviderFailureException.class,
                () -> provider.encrypt(
                        handle,
                        KmsEncryptionScheme.AES_256_GCM,
                        nonce,
                        aad,
                        plaintext),
                "a linked RAW_AES_256 file must fail before JCA provider use");
    }

    private static void auditHardLinkMustPreventCommit(
            Path root,
            RestrictedLocalEncryptionAuditOutboxAdapter terminalAudit,
            KeyHandle handle) throws IOException {
        Files.createLink(root.resolve("terminal-audit-hard-link"), terminalAudit.outboxPath());
        assertThrows(
                RuntimeException.class,
                () -> terminalAudit.commitSuccessfulEncrypt(
                        "data-service", handle, KmsEncryptionScheme.AES_256_GCM),
                "a linked terminal audit authority must prevent commitment and release");
    }

    private static void custodyAncestorSymlinkMustFail(Path root, KeyHandle handle)
            throws IOException {
        Path alias = root.resolve("custody-ancestor-alias");
        Files.createSymbolicLink(alias, root);
        String owner = Files.getOwner(root, LinkOption.NOFOLLOW_LINKS).getName();
        PlainFileKeyStoreConfiguration configuration = new PlainFileKeyStoreConfiguration(
                alias.resolve("custody-through-symlink"),
                true,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                owner);
        assertThrows(
                RuntimeException.class,
                () -> PlainFileKeyStoreAdapter.selectedForAcceptance(
                        configuration, () -> handle.token()),
                "a symbolic-link ancestor must not establish a custody boundary");
    }

    private static byte[] firstEightBytes(Path path) throws IOException {
        byte[] bytes = Files.readAllBytes(path);
        return java.util.Arrays.copyOf(bytes, CANONICAL_HEADER.length);
    }

    private static void probe(List<String> missing, String name, CheckedProbe probe) {
        try {
            probe.run();
        } catch (AssertionError | Exception failure) {
            missing.add(name + " [" + failure.getClass().getSimpleName() + "]");
        }
    }

    @FunctionalInterface
    private interface CheckedProbe {
        void run() throws Exception;
    }
}
