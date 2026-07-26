package com.magrathea.trustengine.infrastructure.kms.lifecycle;

import com.magrathea.trustengine.infrastructure.kms.key.LinuxNoFollowFileDescriptor;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Objects;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Integrity verification for the custody recovery index and its material files.
 * <p>
 * Owns all boundary, identity, and transition validation logic that was formerly
 * embedded in {@link CustodyRecoveryIndex}.
 */
final class RecoveryIndexVerifier {
    static final Set<PosixFilePermission> DIRECTORY_PERMISSIONS =
            PosixFilePermissions.fromString("rwx------");
    static final Set<PosixFilePermission> FILE_PERMISSIONS =
            PosixFilePermissions.fromString("rw-------");

    private final Path custodyDirectory;
    private final Path journal;
    private final UserPrincipal expectedOwner;
    private final List<ComponentIdentity> admittedPathComponents;
    private final LinuxNoFollowFileDescriptor.ObjectIdentity admittedDirectoryIdentity;
    private final Map<KeyHandle, MaterialFileIdentity> admittedMaterialIdentities;
    private final RecoveryIndexSerializer serializer;

    RecoveryIndexVerifier(
            Path custodyDirectory,
            Path journal,
            UserPrincipal expectedOwner,
            List<ComponentIdentity> admittedPathComponents,
            LinuxNoFollowFileDescriptor.ObjectIdentity admittedDirectoryIdentity,
            Map<KeyHandle, MaterialFileIdentity> admittedMaterialIdentities,
            RecoveryIndexSerializer serializer) {
        this.custodyDirectory = custodyDirectory;
        this.journal = journal;
        this.expectedOwner = expectedOwner;
        this.admittedPathComponents = admittedPathComponents;
        this.admittedDirectoryIdentity = admittedDirectoryIdentity;
        this.admittedMaterialIdentities = admittedMaterialIdentities;
        this.serializer = serializer;
    }

    /**
     * Captures the identity of every path component from root to the custody directory.
     */
    static List<ComponentIdentity> capturePathComponentIdentities(Path path)
            throws IOException {
        List<ComponentIdentity> identities = new ArrayList<>();
        Path current = path.getRoot();
        identities.add(new ComponentIdentity(
                current,
                LinuxNoFollowFileDescriptor.pathnameIdentity(current).objectIdentity()));
        for (Path component : path) {
            current = current.resolve(component);
            if (Files.isSymbolicLink(current)) {
                throw new IOException("Custody path contains a symbolic-link component");
            }
            identities.add(new ComponentIdentity(
                    current,
                    LinuxNoFollowFileDescriptor.pathnameIdentity(current).objectIdentity()));
        }
        return List.copyOf(identities);
    }

    /**
     * Verifies that the custody directory is canonical, has no symlinks, and matches
     * the admitted owner-only permissions.
     */
    void verifyCustodyDirectoryBoundary() throws IOException {
        if (!custodyDirectory.equals(custodyDirectory.toRealPath())) {
            throw new IOException("Custody directory has a non-canonical alias");
        }
        for (ComponentIdentity admitted : admittedPathComponents) {
            if (Files.isSymbolicLink(admitted.path())) {
                throw new IOException("Custody path contains a symbolic-link component");
            }
            LinuxNoFollowFileDescriptor.ObjectIdentity current = LinuxNoFollowFileDescriptor
                    .pathnameIdentity(admitted.path())
                    .objectIdentity();
            if (!admitted.identity().equals(current)) {
                throw new IOException("Custody path component identity changed");
            }
        }
        LinuxNoFollowFileDescriptor.Identity directory =
                LinuxNoFollowFileDescriptor.pathnameIdentity(custodyDirectory);
        if (!directory.directory()
                || !directory.owner().equals(expectedOwner)
                || !directory.permissions().equals(DIRECTORY_PERMISSIONS)
                || !admittedDirectoryIdentity.equals(directory.objectIdentity())) {
            throw new IOException("Custody directory is not the admitted owner-only directory");
        }
        rejectAccessGrantingAcl(custodyDirectory);
    }

    /**
     * Verifies the journal file is a regular file with the correct owner and permissions.
     */
    void verifyJournalBoundary() throws IOException {
        BasicFileAttributes basic = Files.readAttributes(
                journal, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!basic.isRegularFile() || basic.isSymbolicLink()) {
            throw new IOException("Custody recovery journal is symbolic or non-regular");
        }
        PosixFileAttributes posix = Files.readAttributes(
                journal, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!posix.owner().equals(expectedOwner) || !posix.permissions().equals(FILE_PERMISSIONS)) {
            throw new IOException("Custody recovery journal violates owner-only boundary");
        }
    }

    /**
     * Validates all latest entries in the handle map against their material files.
     */
    void validateLatestMaterial(Map<KeyHandle, RecoveryIndexEntry> latestByHandle)
            throws IOException {
        for (RecoveryIndexEntry record : latestByHandle.values()) {
            KeyHandle handle = record.recovered().keyHandle();
            KeyLifecycleState state = record.recovered().metadata().state();
            Path materialPath = keyPath(handle, record.materialKind());
            if (state == KeyLifecycleState.DESTROYED) {
                if (readAttributesIfPresent(materialPath) != null) {
                    throw new IOException("Destroyed handle still has addressable custody material");
                }
                admittedMaterialIdentities.remove(handle);
                continue;
            }
            if (state == KeyLifecycleState.DESTROYING
                    && readAttributesIfPresent(materialPath) == null) {
                continue;
            }
            MaterialFileIdentity identity = materialIdentity(materialPath);
            MaterialFileIdentity admitted = admittedMaterialIdentities.get(handle);
            if (admitted != null && !admitted.equals(identity)) {
                throw new IOException(
                        "Committed custody material identity differs from admitted recovery identity");
            }
            byte[] material = readAndValidateMaterialFile(
                    handle, record.materialKind(), record.materialDigest());
            try {
                validateMaterialIdentity(
                        record.materialKind(),
                        record.recovered().metadata().algorithm(),
                        material,
                        record.recovered().subjectPublicKeyInfo(),
                        record.nonceFixedField(),
                        record.initialNextCounter());
            } catch (GeneralSecurityException failure) {
                throw new IOException(
                        "Custody recovery key identity validation failed", failure);
            } finally {
                Arrays.fill(material, (byte) 0);
            }
            MaterialFileIdentity validatedIdentity = materialIdentity(materialPath);
            if (!identity.equals(validatedIdentity)) {
                throw new IOException(
                        "Committed custody material identity changed during validation");
            }
            admittedMaterialIdentities.putIfAbsent(handle, identity);
        }
    }

    /**
     * Validates that a metadata transition between two entries for the same handle is legal.
     */
    void validateTransitionRecord(RecoveryIndexEntry previous, RecoveryIndexEntry current)
            throws IOException {
        KeyMetadata priorMetadata = previous.recovered().metadata();
        KeyMetadata currentMetadata = current.recovered().metadata();
        if (currentMetadata.state() != KeyLifecycleState.DESTROYED
                && (!Arrays.equals(
                                previous.recovered().subjectPublicKeyInfo(),
                                current.recovered().subjectPublicKeyInfo())
                        || previous.materialKind() != current.materialKind()
                        || !Arrays.equals(previous.nonceFixedField(), current.nonceFixedField())
                        || previous.initialNextCounter() != current.initialNextCounter())) {
            throw new IOException(
                    "Custody metadata transition changed the committed material identity");
        }
        if (!expectedTransition(priorMetadata, currentMetadata.state()).equals(currentMetadata)) {
            throw new IOException(
                    "Custody recovery journal contains an illegal metadata transition");
        }
        if (currentMetadata.state() == KeyLifecycleState.DESTROYING
                && current.priorState() != priorMetadata.state()) {
            throw new IOException(
                    "DESTROYING intent does not preserve its prior lifecycle state");
        }
        if (currentMetadata.state() == KeyLifecycleState.DESTROYED
                && (!Objects.equals(previous.operationId(), current.operationId())
                        || !Objects.equals(previous.callerIdentity(), current.callerIdentity())
                        || !Objects.equals(previous.requestedAt(), current.requestedAt())
                        || previous.priorState() != current.priorState())) {
            throw new IOException(
                    "DESTROYED tombstone does not preserve its destruction intent identity");
        }
    }

    /**
     * Computes the expected metadata after a lifecycle transition.
     */
    KeyMetadata expectedTransition(
            KeyMetadata metadata, KeyLifecycleState requestedTarget) throws IOException {
        try {
            if (metadata.state() == KeyLifecycleState.PENDING_AUDIT) {
                return metadata.completeAuditBackedActivation();
            }
            if (metadata.state() == KeyLifecycleState.ENABLED
                    && requestedTarget == KeyLifecycleState.DISABLED) {
                return metadata.completeOperatorDisable();
            }
            if (metadata.state() == KeyLifecycleState.ENABLED
                    || metadata.state() == KeyLifecycleState.DISABLED) {
                return metadata.beginTerminalDestruction();
            }
            if (metadata.state() == KeyLifecycleState.DESTROYING) {
                return metadata.completeTerminalDestruction();
            }
        } catch (RuntimeException rejected) {
            throw new IOException(
                    "Custody recovery journal transition source rejected target", rejected);
        }
        throw new IOException(
                "Custody recovery journal transition source has no approved transition");
    }

    /**
     * Verifies the material file identity (owner, permissions, device, link count, etc.).
     */
    MaterialFileIdentity materialIdentity(Path path) throws IOException {
        verifyCustodyDirectoryBoundary();
        LinuxNoFollowFileDescriptor.Identity identity =
                LinuxNoFollowFileDescriptor.pathnameIdentity(path);
        LinuxNoFollowFileDescriptor.Identity directoryIdentity =
                LinuxNoFollowFileDescriptor.pathnameIdentity(custodyDirectory);
        if (!identity.regularFile()
                || identity.linkCount() != 1L
                || !identity.owner().equals(expectedOwner)
                || !identity.permissions().equals(FILE_PERMISSIONS)
                || identity.device() != directoryIdentity.device()) {
            throw new IOException(
                    "Committed custody material violates its bounded owner-only identity");
        }
        rejectAccessGrantingAcl(path);
        return new MaterialFileIdentity(identity);
    }

    /**
     * Reads the material file and validates its SHA-256 digest matches the expected digest.
     */
    byte[] readAndValidateMaterialFile(
            KeyHandle handle, MaterialKind materialKind, byte[] expectedDigest) throws IOException {
        byte[] material = readMaterialFile(handle, materialKind);
        if (!MessageDigest.isEqual(expectedDigest, serializer.sha256(material))) {
            Arrays.fill(material, (byte) 0);
            throw new IOException("Committed custody material tagged digest mismatch");
        }
        return material;
    }

    /**
     * Reads the raw bytes of a material file with identity checks before and after.
     */
    byte[] readMaterialFile(KeyHandle handle, MaterialKind materialKind) throws IOException {
        verifyCustodyDirectoryBoundary();
        Path keyPath = keyPath(handle, materialKind);
        MaterialFileIdentity admittedIdentity = admittedMaterialIdentities.get(handle);
        MaterialFileIdentity before = materialIdentity(keyPath);
        if (admittedIdentity != null && !admittedIdentity.equals(before)) {
            throw new IOException(
                    "Committed custody material identity differs from admitted recovery identity");
        }
        long maximumSize = materialKind == MaterialKind.RAW_AES_256
                ? 32L : RecoveryIndexSerializer.MAX_PRIVATE_KEY_BYTES;
        if (before.identity().size() < 1 || before.identity().size() > maximumSize) {
            throw new IOException("Committed custody material file exceeds its bounded size");
        }

        ByteBuffer bounded = ByteBuffer.allocate(Math.toIntExact(maximumSize + 1L));
        try {
            try (FileChannel descriptor = LinuxNoFollowFileDescriptor.open(
                    keyPath, StandardOpenOption.READ)) {
                while (bounded.hasRemaining()) {
                    int read = descriptor.read(bounded);
                    if (read < 0) {
                        break;
                    }
                }
            }

            verifyCustodyDirectoryBoundary();
            MaterialFileIdentity after = materialIdentity(keyPath);
            if (!before.equals(after)
                    || (admittedIdentity != null && !admittedIdentity.equals(after))) {
                throw new IOException(
                        "Committed custody material identity changed during descriptor read");
            }
            int bytesRead = bounded.position();
            if (bytesRead != before.identity().size()
                    || (materialKind == MaterialKind.RAW_AES_256 && bytesRead != 32)) {
                throw new IOException(
                        "RAW_AES_256 custody material must be exactly 32 stable bytes");
            }
            admittedMaterialIdentities.putIfAbsent(handle, before);
            return Arrays.copyOf(bounded.array(), bytesRead);
        } finally {
            Arrays.fill(bounded.array(), (byte) 0);
        }
    }

    /**
     * Validates that material identity matches the expected shape for its kind and algorithm.
     */
    void validateMaterialIdentity(
            MaterialKind materialKind,
            KmsKeyAlgorithm algorithm,
            byte[] materialBytes,
            byte[] subjectPublicKeyInfo,
            byte[] nonceFixedField,
            long initialNextCounter) throws GeneralSecurityException, IOException {
        serializer.validateTypedRecordShape(
                materialKind, algorithm, subjectPublicKeyInfo, nonceFixedField, initialNextCounter);
        if (materialKind == MaterialKind.RAW_AES_256) {
            if (materialBytes.length != 32) {
                throw new IOException("RAW_AES_256 material must be exactly 32 bytes");
            }
            return;
        }
        serializer.validateKeyIdentity(algorithm, materialBytes, subjectPublicKeyInfo);
    }

    private void rejectAccessGrantingAcl(Path path) throws IOException {
        AclFileAttributeView acl = Files.getFileAttributeView(
                path, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (acl == null) {
            return;
        }
        for (AclEntry entry : acl.getAcl()) {
            if (!entry.principal().equals(expectedOwner)
                    && !entry.permissions().isEmpty()
                    && entry.type() == AclEntryType.ALLOW) {
                throw new IOException("Committed custody material has an access-granting ACL");
            }
        }
    }

    Path keyPath(KeyHandle handle, MaterialKind materialKind) {
        return custodyDirectory.resolve(handle.token() + materialKind.suffix());
    }

    static BasicFileAttributes readAttributesIfPresent(Path path) throws IOException {
        try {
            return Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        } catch (NoSuchFileException absent) {
            return null;
        }
    }
}
