package com.magrathea.trustengine.canonicalencryption001;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.kms.encryption.EncryptionProviderFailureException;
import com.magrathea.trustengine.application.kms.audit.KeyAuditEvent;
import com.magrathea.trustengine.application.kms.audit.KeyAuditEventType;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.kms.encryption.AesKeyUseAuditEvent;
import com.magrathea.trustengine.kms.encryption.AesKeyUseAuditEventType;
import com.magrathea.trustengine.kms.encryption.AesKeyUseAuditOutcome;
import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.encryption.AuditEnvelopeCodecAdapter;
import com.magrathea.trustengine.infrastructure.kms.encryption.RestrictedLocalJcaAesGcmEncryptionAdapter;
import com.magrathea.trustengine.infrastructure.kms.key.LinuxNoFollowFileDescriptor;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KeyOrigin;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import com.magrathea.trustengine.kms.policy.PolicyOperation;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;

/** Real adapter probes for the independently reviewed REQ-KMS-ENCRYPTION-001 regressions. */
public final class CanonicalEncryptionSecurityValidationAdapter {
    private static final byte[] CANONICAL_HEADER = {
        0x4d, 0x4b, 0x41, 0x4f, 0x00, 0x01, 0x00, 0x08
    };
    private static final Instant AUDITED_AT = Instant.parse("2026-07-19T10:01:00Z");
    private static final byte[] SECRET = sequence(32, 0x41);
    private static final byte[] FIXED_FIELD = sequence(8, 0x61);

    private CanonicalEncryptionSecurityValidationAdapter() {
    }

    public static void verifyCorrectedBoundaries(
            Path root,
            PlainFileKeyStoreAdapter custody,
            RestrictedLocalKeyAuditOutboxAdapter terminalAudit,
            KeyHandle handle) {
        List<String> missing = new ArrayList<>();
        probe(missing, "canonical v4 fields and exact reopen", () ->
                canonicalV4MustPersistAndReopenExactly(terminalAudit, handle));
        probe(missing, "legacy frame prefix preservation", () ->
                legacyFramesMustRemainUnchanged(root.resolve("legacy-audit"), handle));
        probe(missing, "corrupt/torn/unknown/inconsistent v4 refusal", () ->
                malformedV4MustFailClosed(root.resolve("invalid-v4"), terminalAudit.outboxPath()));
        probe(missing, "RAW_AES_256 hard-link rejection", () ->
                rawAesHardLinkMustPreventProvider(root, custody, handle));
        probe(missing, "RAW_AES_256 symlink rejection", () ->
                rawAesSymlinkMustPreventProvider(root, handle));
        probe(missing, "RAW_AES_256 identity-swap rejection", () ->
                rawAesIdentitySwapMustPreventProvider(root, handle));
        probe(missing, "RAW_AES_256 descriptor-open swap rejection", () ->
                rawAesDescriptorOpenSwapMustPreventProvider(root, handle));
        probe(missing, "native descriptor-open errno preservation", () ->
                nativeDescriptorOpenFailureMustPreserveErrno(root, handle));
        probe(missing, "native descriptor-close errno and cleanup", () ->
                nativeDescriptorCloseFailureMustFailClosed(root, handle));
        probe(missing, "RAW_AES_256 descriptor close evidence", () ->
                rawAesDescriptorsMustClose(root, handle));
        probe(missing, "RAW_AES_256 permission rejection", () ->
                rawAesPermissionMustPreventProvider(root, handle));
        probe(missing, "terminal-audit hard-link rejection", () ->
                auditHardLinkMustPreventCommit(root, terminalAudit, handle));
        probe(missing, "terminal-audit ancestor-symlink rejection", () ->
                auditAncestorSymlinkMustFail(root));
        probe(missing, "terminal-audit mode rejection", () ->
                auditModeMustFail(root.resolve("audit-mode"), handle));
        probe(missing, "terminal-audit ACL rejection", () ->
                auditAclMustFail(root.resolve("audit-acl"), handle));
        probe(missing, "terminal-audit directory mode rejection at commit", () ->
                auditDirectoryModeMustFailAtCommit(root.resolve("audit-directory-mode"), handle));
        probe(missing, "terminal-audit directory ACL rejection at commit", () ->
                auditDirectoryAclMustFailAtCommit(root.resolve("audit-directory-acl"), handle));
        probe(missing, "terminal-audit admitted inode replacement rejection", () ->
                auditInodeReplacementMustFail(root.resolve("audit-inode-replacement"), handle));
        probe(missing, "terminal-audit parent identity replacement rejection", () ->
                auditParentIdentityReplacementMustFail(
                        root.resolve("audit-parent-replacement"), handle));
        probe(missing, "custody ancestor-symlink rejection", () ->
                custodyAncestorSymlinkMustFail(root, handle));
        assertTrue(missing.isEmpty(), () -> "Uncorrected independent-review regressions: " + missing);
    }

    private static void canonicalV4MustPersistAndReopenExactly(
            RestrictedLocalKeyAuditOutboxAdapter terminalAudit, KeyHandle handle) throws Exception {
        byte[] stored = Files.readAllBytes(terminalAudit.outboxPath());
        assertArrayEquals(CANONICAL_HEADER, Arrays.copyOf(stored, CANONICAL_HEADER.length));
        ByteBuffer frame = ByteBuffer.wrap(stored, CANONICAL_HEADER.length,
                stored.length - CANONICAL_HEADER.length).slice();
        int frameLength = frame.getInt();
        assertEquals(frame.remaining(), frameLength);
        assertEquals(4, Short.toUnsignedInt(frame.getShort()));
        assertEquals("KEY_USED_FOR_ENCRYPT", readBounded(frame));
        assertEquals(handle.token(), readBounded(frame));
        assertEquals("data-service", readBounded(frame));
        assertEquals("ENCRYPT", readBounded(frame));
        assertEquals("AES_256_GCM", readBounded(frame));
        assertEquals("SUCCESS", readBounded(frame));
        assertEquals(AUDITED_AT.getEpochSecond(), frame.getLong());
        assertEquals(AUDITED_AT.getNano(), frame.getInt());
        byte[] actualChecksum = new byte[32];
        frame.get(actualChecksum);
        assertFalse(frame.hasRemaining());
        assertArrayEquals(
                MessageDigest.getInstance("SHA-256").digest(Arrays.copyOfRange(
                        stored, CANONICAL_HEADER.length, stored.length - 32)),
                actualChecksum);

        AesKeyUseAuditEvent expected = new AesKeyUseAuditEvent(
                handle,
                "data-service",
                PolicyOperation.ENCRYPT,
                KmsEncryptionScheme.AES_256_GCM,
                AUDITED_AT);
        assertEquals(List.of(expected), terminalAudit.readCommittedKeyUses());
        RestrictedLocalKeyAuditOutboxAdapter reopened =
                new RestrictedLocalKeyAuditOutboxAdapter(terminalAudit.outboxPath().getParent());
        assertEquals(List.of(expected), reopened.readCommittedKeyUses());
        assertEquals(AesKeyUseAuditEventType.KEY_USED_FOR_ENCRYPT,
                reopened.readCommittedKeyUses().getFirst().type());
        assertEquals(AesKeyUseAuditOutcome.SUCCESS,
                reopened.readCommittedKeyUses().getFirst().outcome());
    }

    private static void legacyFramesMustRemainUnchanged(Path directory, KeyHandle handle)
            throws Exception {
        RestrictedLocalKeyAuditOutboxAdapter outbox =
                new RestrictedLocalKeyAuditOutboxAdapter(directory);
        outbox.record(new KeyAuditEvent(
                KeyAuditEventType.KEY_CREATED, handle, "generation-service", AUDITED_AT));
        byte[] versionOne = Files.readAllBytes(outbox.outboxPath());
        outbox.record(new KeyAuditEvent(
                KeyAuditEventType.KEY_CREATED, handle, "generation-service", AUDITED_AT.plusSeconds(1)));
        byte[] oldFrames = Files.readAllBytes(outbox.outboxPath());
        assertArrayEquals(versionOne, Arrays.copyOf(oldFrames, versionOne.length));
        outbox.commitKeyUse(new AesKeyUseAuditEvent(
                handle,
                "data-service",
                PolicyOperation.ENCRYPT,
                KmsEncryptionScheme.AES_256_GCM,
                AUDITED_AT.plusSeconds(2)));
        byte[] withVersionFour = Files.readAllBytes(outbox.outboxPath());
        assertArrayEquals(oldFrames, Arrays.copyOf(withVersionFour, oldFrames.length));
        assertArrayEquals(CANONICAL_HEADER, Arrays.copyOf(withVersionFour, CANONICAL_HEADER.length));
        RestrictedLocalKeyAuditOutboxAdapter reopened =
                new RestrictedLocalKeyAuditOutboxAdapter(directory);
        assertEquals(2, reopened.readCommitted().size());
        assertEquals(1, reopened.readCommittedKeyUses().size());
    }

    private static void malformedV4MustFailClosed(Path root, Path validPath) throws Exception {
        byte[] valid = Files.readAllBytes(validPath);
        assertInvalidV4(root.resolve("checksum"), mutate(valid, bytes ->
                bytes[bytes.length - 1] ^= 0x01));
        assertInvalidV4(root.resolve("torn"), Arrays.copyOf(valid, valid.length - 1));
        assertInvalidV4(root.resolve("unknown"), mutateAndChecksum(valid, bytes ->
                ByteBuffer.wrap(bytes).putShort(12, (short) 5)));

        FieldOffsets offsets = locateV4Fields(valid);
        assertInvalidV4(root.resolve("type-operation"), mutateAndChecksum(valid, bytes ->
                replaceAscii(bytes, offsets.operationOffset(), "DECRYPT")));
        assertInvalidV4(root.resolve("scheme"), mutateAndChecksum(valid, bytes ->
                replaceAscii(bytes, offsets.schemeOffset(), "AES_256_BAD")));
        assertInvalidV4(root.resolve("outcome"), mutateAndChecksum(valid, bytes ->
                replaceAscii(bytes, offsets.outcomeOffset(), "FAILURE")));
    }

    private static void assertInvalidV4(Path directory, byte[] bytes) throws IOException {
        Files.createDirectories(directory);
        Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString("rwx------"));
        Path outbox = directory.resolve(RestrictedLocalKeyAuditOutboxAdapter.FILE_NAME);
        Files.write(outbox, bytes);
        Files.setPosixFilePermissions(outbox, PosixFilePermissions.fromString("rw-------"));
        assertThrows(RuntimeException.class,
                () -> new RestrictedLocalKeyAuditOutboxAdapter(directory));
    }

    private static void rawAesHardLinkMustPreventProvider(
            Path root, PlainFileKeyStoreAdapter custody, KeyHandle handle) throws IOException {
        Path material = root.resolve("custody").resolve(handle.token() + ".aes256");
        Path link = root.resolve("raw-aes-hard-link");
        Files.createLink(link, material);
        try {
            assertProviderRejected(custody, handle, "a linked RAW_AES_256 file");
        } finally {
            Files.deleteIfExists(link);
        }
    }

    private static void rawAesSymlinkMustPreventProvider(Path root, KeyHandle handle)
            throws Exception {
        CustodyFixture fixture = custodyFixture(root.resolve("raw-symlink"), handle);
        Path material = fixture.material();
        Path original = material.resolveSibling("original.aes256");
        Files.move(material, original);
        Files.createSymbolicLink(material, original.getFileName());
        assertProviderRejected(fixture.custody(), handle, "a symbolic RAW_AES_256 file");
    }

    private static void rawAesIdentitySwapMustPreventProvider(Path root, KeyHandle handle)
            throws Exception {
        CustodyFixture fixture = custodyFixture(root.resolve("raw-identity"), handle);
        Path material = fixture.material();
        byte[] exact = Files.readAllBytes(material);
        Files.move(material, material.resolveSibling("replaced.aes256"));
        Files.write(material, exact);
        Arrays.fill(exact, (byte) 0);
        Files.setPosixFilePermissions(material, PosixFilePermissions.fromString("rw-------"));
        assertProviderRejected(fixture.custody(), handle, "a replacement RAW_AES_256 identity");
    }

    private static void rawAesDescriptorOpenSwapMustPreventProvider(Path root, KeyHandle handle)
            throws Exception {
        CustodyFixture fixture = custodyFixture(root.resolve("raw-descriptor-swap"), handle);
        Path material = fixture.material();
        byte[] exact = Files.readAllBytes(material);
        Path admitted = material.resolveSibling("descriptor-admitted.aes256");
        int descriptorsBefore = LinuxDescriptorValidationAdapter.openDescriptorCount();
        LinuxDescriptorValidationAdapter.runBeforeOpenOnce(() -> {
            try {
                Files.move(material, admitted);
                Files.write(material, exact);
                Files.setPosixFilePermissions(
                        material, PosixFilePermissions.fromString("rw-------"));
            } catch (IOException failure) {
                throw new IllegalStateException("Cannot install descriptor-open swap fixture", failure);
            }
        });
        try {
            assertProviderRejected(
                    fixture.custody(), handle, "a swap between pathname precheck and descriptor open");
            assertArrayEquals(exact, Files.readAllBytes(admitted));
            assertArrayEquals(exact, Files.readAllBytes(material));
        } finally {
            Arrays.fill(exact, (byte) 0);
        }
        assertEquals(descriptorsBefore,
                LinuxDescriptorValidationAdapter.openDescriptorCount(),
                "descriptor-open rejection must close its native descriptor");
    }

    private static void nativeDescriptorOpenFailureMustPreserveErrno(
            Path root, KeyHandle handle) throws Exception {
        CustodyFixture fixture = custodyFixture(root.resolve("raw-native-open-failure"), handle);
        Path material = fixture.material();
        Path admitted = material.resolveSibling("native-open-admitted.aes256");
        byte[] exact = Files.readAllBytes(material);
        int descriptorsBefore = LinuxDescriptorValidationAdapter.openDescriptorCount();
        LinuxDescriptorValidationAdapter.runBeforeOpenOnce(() -> {
            try {
                Files.move(material, admitted);
            } catch (IOException failure) {
                throw new IllegalStateException("Cannot install native-open failure fixture", failure);
            }
        });

        IOException failure = assertThrows(
                IOException.class,
                () -> LinuxNoFollowFileDescriptor.open(material, StandardOpenOption.READ));
        assertEquals("Linux no-follow descriptor open failed with errno 2", failure.getMessage());
        assertEquals(descriptorsBefore,
                LinuxDescriptorValidationAdapter.openDescriptorCount(),
                "a failed native open must create no tracked descriptor effect");
        assertFalse(Files.exists(material, LinkOption.NOFOLLOW_LINKS));
        assertArrayEquals(exact, Files.readAllBytes(admitted));
        Files.move(admitted, material);
        assertArrayEquals(exact, Files.readAllBytes(material));
        Arrays.fill(exact, (byte) 0);
    }

    private static void nativeDescriptorCloseFailureMustFailClosed(
            Path root, KeyHandle handle) throws Exception {
        CustodyFixture fixture = custodyFixture(root.resolve("raw-native-close-failure"), handle);
        byte[] exact = Files.readAllBytes(fixture.material());
        int descriptorsBefore = LinuxDescriptorValidationAdapter.openDescriptorCount();
        LinuxDescriptorValidationAdapter.invalidateBeforeCloseOnce();

        IOException failure = assertThrows(
                IOException.class,
                () -> LinuxNoFollowFileDescriptor.open(
                        fixture.material(), StandardOpenOption.READ));
        assertEquals("Linux descriptor close failed with errno 9", failure.getMessage());
        assertEquals(0, failure.getSuppressed().length);
        assertEquals(descriptorsBefore,
                LinuxDescriptorValidationAdapter.openDescriptorCount(),
                "a failed close acknowledgement must still retire the tracked descriptor");
        assertArrayEquals(exact, Files.readAllBytes(fixture.material()));
        Arrays.fill(exact, (byte) 0);
    }

    private static void rawAesDescriptorsMustClose(Path root, KeyHandle handle)
            throws Exception {
        CustodyFixture fixture = custodyFixture(root.resolve("raw-descriptor-close"), handle);
        int descriptorsBefore = LinuxDescriptorValidationAdapter.openDescriptorCount();
        byte[] plaintext = "descriptor-close".getBytes(StandardCharsets.UTF_8);
        byte[] aad = new AuditEnvelopeCodecAdapter().canonicalAad(handle, plaintext.length);
        new RestrictedLocalJcaAesGcmEncryptionAdapter(fixture.custody()).encrypt(
                handle,
                KmsEncryptionScheme.AES_256_GCM,
                new byte[12],
                aad,
                plaintext);
        assertEquals(descriptorsBefore,
                LinuxDescriptorValidationAdapter.openDescriptorCount(),
                "successful RAW_AES_256 reads must close their native descriptor");
    }

    private static void rawAesPermissionMustPreventProvider(Path root, KeyHandle handle)
            throws Exception {
        CustodyFixture fixture = custodyFixture(root.resolve("raw-mode"), handle);
        Files.setPosixFilePermissions(
                fixture.material(), PosixFilePermissions.fromString("rw-r-----"));
        assertProviderRejected(fixture.custody(), handle, "a group-readable RAW_AES_256 file");
    }

    private static void assertProviderRejected(
            PlainFileKeyStoreAdapter custody, KeyHandle handle, String role) {
        byte[] plaintext = "custody-probe".getBytes(StandardCharsets.UTF_8);
        byte[] aad = new AuditEnvelopeCodecAdapter().canonicalAad(handle, plaintext.length);
        assertThrows(
                EncryptionProviderFailureException.class,
                () -> new RestrictedLocalJcaAesGcmEncryptionAdapter(custody).encrypt(
                        handle,
                        KmsEncryptionScheme.AES_256_GCM,
                        new byte[12],
                        aad,
                        plaintext),
                role + " must fail before ciphertext output");
    }

    private static void auditHardLinkMustPreventCommit(
            Path root,
            RestrictedLocalKeyAuditOutboxAdapter terminalAudit,
            KeyHandle handle) throws IOException {
        Path link = root.resolve("terminal-audit-hard-link");
        Files.createLink(link, terminalAudit.outboxPath());
        try {
            assertThrows(
                    RuntimeException.class,
                    () -> terminalAudit.commitSuccessfulEncrypt(
                            "data-service", handle, KmsEncryptionScheme.AES_256_GCM),
                    "a linked terminal audit authority must prevent commitment and release");
        } finally {
            Files.deleteIfExists(link);
        }
    }

    private static void auditAncestorSymlinkMustFail(Path root) throws IOException {
        Path target = root.resolve("audit-ancestor-target");
        Files.createDirectory(target,
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        Path alias = root.resolve("audit-ancestor-alias");
        Files.createSymbolicLink(alias, target);
        assertThrows(RuntimeException.class,
                () -> new RestrictedLocalKeyAuditOutboxAdapter(alias.resolve("terminal")));
    }

    private static void auditModeMustFail(Path directory, KeyHandle handle) throws IOException {
        RestrictedLocalKeyAuditOutboxAdapter outbox =
                new RestrictedLocalKeyAuditOutboxAdapter(directory);
        Files.setPosixFilePermissions(
                outbox.outboxPath(), PosixFilePermissions.fromString("rw-r-----"));
        assertThrows(RuntimeException.class,
                () -> outbox.commitSuccessfulEncrypt(
                        "data-service", handle, KmsEncryptionScheme.AES_256_GCM));
    }

    private static void auditAclMustFail(Path directory, KeyHandle handle) throws Exception {
        RestrictedLocalKeyAuditOutboxAdapter outbox =
                new RestrictedLocalKeyAuditOutboxAdapter(directory);
        Process process = new ProcessBuilder(
                        "setfacl", "-m", "u:nobody:r", outbox.outboxPath().toString())
                .redirectErrorStream(true)
                .start();
        int exit = process.waitFor();
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertEquals(0, exit, output);
        assertThrows(RuntimeException.class,
                () -> outbox.commitSuccessfulEncrypt(
                        "data-service", handle, KmsEncryptionScheme.AES_256_GCM));
    }

    private static void auditDirectoryModeMustFailAtCommit(Path directory, KeyHandle handle)
            throws IOException {
        RestrictedLocalKeyAuditOutboxAdapter outbox =
                new RestrictedLocalKeyAuditOutboxAdapter(directory);
        byte[] admitted = Files.readAllBytes(outbox.outboxPath());
        Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString("rwxrwxrwx"));
        assertThrows(RuntimeException.class,
                () -> outbox.commitSuccessfulEncrypt(
                        "data-service", handle, KmsEncryptionScheme.AES_256_GCM));
        assertArrayEquals(admitted, Files.readAllBytes(outbox.outboxPath()));
    }

    private static void auditDirectoryAclMustFailAtCommit(Path directory, KeyHandle handle)
            throws Exception {
        RestrictedLocalKeyAuditOutboxAdapter outbox =
                new RestrictedLocalKeyAuditOutboxAdapter(directory);
        byte[] admitted = Files.readAllBytes(outbox.outboxPath());
        Process process = new ProcessBuilder(
                        "setfacl", "-m", "u:nobody:rwx", directory.toString())
                .redirectErrorStream(true)
                .start();
        int exit = process.waitFor();
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertEquals(0, exit, output);
        assertThrows(RuntimeException.class,
                () -> outbox.commitSuccessfulEncrypt(
                        "data-service", handle, KmsEncryptionScheme.AES_256_GCM));
        assertArrayEquals(admitted, Files.readAllBytes(outbox.outboxPath()));
    }

    private static void auditInodeReplacementMustFail(Path directory, KeyHandle handle)
            throws IOException {
        RestrictedLocalKeyAuditOutboxAdapter outbox =
                new RestrictedLocalKeyAuditOutboxAdapter(directory);
        byte[] admitted = Files.readAllBytes(outbox.outboxPath());
        Files.move(outbox.outboxPath(), directory.resolve("admitted-outbox.bin"));
        Files.write(outbox.outboxPath(), admitted);
        Files.setPosixFilePermissions(
                outbox.outboxPath(), PosixFilePermissions.fromString("rw-------"));
        assertThrows(RuntimeException.class,
                () -> outbox.commitSuccessfulEncrypt(
                        "data-service", handle, KmsEncryptionScheme.AES_256_GCM));
        assertArrayEquals(admitted, Files.readAllBytes(outbox.outboxPath()));
        assertArrayEquals(admitted, Files.readAllBytes(directory.resolve("admitted-outbox.bin")));
    }

    private static void auditParentIdentityReplacementMustFail(Path parent, KeyHandle handle)
            throws IOException {
        Files.createDirectory(parent,
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        Path directory = parent.resolve("terminal");
        RestrictedLocalKeyAuditOutboxAdapter outbox =
                new RestrictedLocalKeyAuditOutboxAdapter(directory);
        byte[] admitted = Files.readAllBytes(outbox.outboxPath());
        Path displaced = parent.resolveSibling(parent.getFileName() + "-admitted");
        Files.move(parent, displaced);
        Files.createDirectory(parent,
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        Files.createDirectory(directory,
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        Files.write(outbox.outboxPath(), admitted);
        Files.setPosixFilePermissions(
                outbox.outboxPath(), PosixFilePermissions.fromString("rw-------"));
        assertThrows(RuntimeException.class,
                () -> outbox.commitSuccessfulEncrypt(
                        "data-service", handle, KmsEncryptionScheme.AES_256_GCM));
        assertArrayEquals(admitted, Files.readAllBytes(outbox.outboxPath()));
        assertArrayEquals(admitted, Files.readAllBytes(
                displaced.resolve("terminal").resolve(RestrictedLocalKeyAuditOutboxAdapter.FILE_NAME)));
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

    private static CustodyFixture custodyFixture(Path root, KeyHandle handle) throws Exception {
        Files.createDirectories(root);
        Files.setPosixFilePermissions(root, PosixFilePermissions.fromString("rwx------"));
        Path directory = root.resolve("custody");
        String owner = Files.getOwner(root, LinkOption.NOFOLLOW_LINKS).getName();
        PlainFileKeyStoreAdapter custody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                new PlainFileKeyStoreConfiguration(
                        directory,
                        true,
                        true,
                        PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                        owner),
                () -> handle.token());
        KeyMetadata pending = new KeyMetadata(
                KmsKeyAlgorithm.AES_256,
                Set.of(KmsKeyUsage.ENCRYPT),
                "security-probe-key",
                KeyLifecycleState.PENDING_AUDIT,
                KeyOrigin.GENERATED,
                AUDITED_AT.minusSeconds(60));
        custody.storeRawSecretForAcceptance(pending, SECRET, FIXED_FIELD, 0L);
        custody.commitMetadataTransition(handle, pending.completeAuditBackedActivation());
        return new CustodyFixture(custody, directory.resolve(handle.token() + ".aes256"));
    }

    private static FieldOffsets locateV4Fields(byte[] bytes) {
        ByteBuffer frame = ByteBuffer.wrap(bytes);
        frame.position(CANONICAL_HEADER.length + Integer.BYTES + Short.BYTES);
        skipBounded(frame); // event type
        skipBounded(frame); // handle
        skipBounded(frame); // caller
        int operationLength = Short.toUnsignedInt(frame.getShort());
        int operationOffset = frame.position();
        frame.position(operationOffset + operationLength);
        int schemeLength = Short.toUnsignedInt(frame.getShort());
        int schemeOffset = frame.position();
        frame.position(schemeOffset + schemeLength);
        int outcomeLength = Short.toUnsignedInt(frame.getShort());
        int outcomeOffset = frame.position();
        assertEquals(7, operationLength);
        assertEquals(11, schemeLength);
        assertEquals(7, outcomeLength);
        return new FieldOffsets(operationOffset, schemeOffset, outcomeOffset);
    }

    private static String readBounded(ByteBuffer bytes) {
        int length = Short.toUnsignedInt(bytes.getShort());
        byte[] value = new byte[length];
        bytes.get(value);
        return new String(value, StandardCharsets.UTF_8);
    }

    private static void skipBounded(ByteBuffer bytes) {
        int length = Short.toUnsignedInt(bytes.getShort());
        bytes.position(bytes.position() + length);
    }

    private static byte[] mutate(byte[] source, ByteMutation mutation) {
        byte[] changed = source.clone();
        mutation.apply(changed);
        return changed;
    }

    private static byte[] mutateAndChecksum(byte[] source, ByteMutation mutation)
            throws Exception {
        byte[] changed = mutate(source, mutation);
        byte[] checksum = MessageDigest.getInstance("SHA-256").digest(Arrays.copyOfRange(
                changed, CANONICAL_HEADER.length, changed.length - 32));
        System.arraycopy(checksum, 0, changed, changed.length - 32, checksum.length);
        return changed;
    }

    private static void replaceAscii(byte[] bytes, int offset, String replacement) {
        byte[] encoded = replacement.getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(encoded, 0, bytes, offset, encoded.length);
    }

    private static byte[] sequence(int length, int start) {
        byte[] value = new byte[length];
        for (int index = 0; index < length; index++) {
            value[index] = (byte) (start + index);
        }
        return value;
    }

    private static void probe(List<String> missing, String name, CheckedProbe probe) {
        try {
            probe.run();
        } catch (AssertionError | Exception failure) {
            missing.add(name + " [" + failure.getClass().getSimpleName()
                    + ": " + failure.getMessage() + "]");
        }
    }

    private record CustodyFixture(PlainFileKeyStoreAdapter custody, Path material) {
    }

    private record FieldOffsets(int operationOffset, int schemeOffset, int outcomeOffset) {
    }

    @FunctionalInterface
    private interface ByteMutation {
        void apply(byte[] bytes);
    }

    @FunctionalInterface
    private interface CheckedProbe {
        void run() throws Exception;
    }
}
