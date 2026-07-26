package com.magrathea.trustengine.infrastructure.kms.nonce;

import com.magrathea.trustengine.infrastructure.kms.nonce.KmsOsAccountIdentity;
import com.magrathea.trustengine.infrastructure.kms.nonce.NonceTransitionDurability;
import com.magrathea.trustengine.infrastructure.kms.nonce.NonceStorageQualification;
import java.io.IOException;
import java.nio.file.FileStore;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Map;
import java.util.Set;

/**
 * Integrity verification for nonce authority paths and files.
 * <p>
 * Owns root validation, directory boundary checks, file identity verification,
 * symlink rejection, and ACL inspection.
 */
final class NonceAuthorityVerifier {
    static final Set<PosixFilePermission> DIRECTORY_PERMISSIONS =
            PosixFilePermissions.fromString("rwx------");
    static final Set<PosixFilePermission> FILE_PERMISSIONS =
            PosixFilePermissions.fromString("rw-------");

    private final Path root;
    private final KmsOsAccountIdentity kmsAccountIdentity;
    private final NonceStorageQualification storageQualification;
    private final NonceTransitionDurability durability;

    NonceAuthorityVerifier(
            Path root,
            KmsOsAccountIdentity kmsAccountIdentity,
            NonceStorageQualification storageQualification,
            NonceTransitionDurability durability) {
        this.root = root;
        this.kmsAccountIdentity = kmsAccountIdentity;
        this.storageQualification = storageQualification;
        this.durability = durability;
    }

    /**
     * Validates the root directory boundary.
     */
    void validateRoot() throws IOException {
        validateNoSymlinkComponents(root);
        FileIdentity identity = validateDirectoryMetadata(
                root, DIRECTORY_PERMISSIONS);
        BasicFileAttributes basic = Files.readAttributes(
                root, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!storageQualification.matches(
                root, basic.fileKey(), identity.device(), durability)) {
            throw new IOException("Nonce root storage qualification failed");
        }
    }

    /**
     * Validates a nonce authority directory.
     */
    FileIdentity validateDirectory(Path directory) throws IOException {
        if (!directory.startsWith(root)
                || !root.equals(directory.getParent())) {
            throw new IOException("Nonce directory outside root");
        }
        validateNoSymlinkComponents(directory);
        FileIdentity identity = validateDirectoryMetadata(
                directory, DIRECTORY_PERMISSIONS);
        requireSameStore(root, directory);
        return identity;
    }

    /**
     * Validates directory metadata (permissions, owner, ACL).
     */
    FileIdentity validateDirectoryMetadata(
            Path path, Set<PosixFilePermission> permissions) throws IOException {
        BasicFileAttributes basic = Files.readAttributes(
                path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!basic.isDirectory() || basic.isSymbolicLink()) {
            throw new IOException("Nonce path is not a regular directory");
        }
        PosixFileAttributeView view = Files.getFileAttributeView(
                path, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (view == null) {
            throw new IOException("Nonce path has no POSIX attributes");
        }
        PosixFileAttributes attributes = view.readAttributes();
        if (!attributes.permissions().equals(permissions)
                || !kmsAccountIdentity.matches(attributes.owner())) {
            throw new IOException("Nonce path permission or owner mismatch");
        }
        rejectAccessGrantingAcl(path, kmsAccountIdentity.accountName());
        return fileIdentity(path);
    }

    /**
     * Validates authority file metadata.
     */
    FileIdentity validateAuthorityMetadata(Path path) throws IOException {
        BasicFileAttributes basic = Files.readAttributes(
                path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!basic.isRegularFile() || basic.isSymbolicLink()) {
            throw new IOException("Nonce authority is not a regular file");
        }
        PosixFileAttributes attributes = Files.readAttributes(
                path, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!attributes.permissions().equals(FILE_PERMISSIONS)
                || !kmsAccountIdentity.matches(attributes.owner())) {
            throw new IOException("Nonce authority permission or owner mismatch");
        }
        Map<String, Object> unix = Files.readAttributes(
                path, "unix:dev,ino,nlink", LinkOption.NOFOLLOW_LINKS);
        if (((Number) unix.get("nlink")).longValue() != 1L) {
            throw new IOException("Nonce authority has unexpected link count");
        }
        rejectAccessGrantingAcl(path, kmsAccountIdentity.accountName());
        requireSameStore(root, path);
        return new FileIdentity(
                ((Number) unix.get("dev")).longValue(),
                ((Number) unix.get("ino")).longValue(),
                ((Number) unix.get("nlink")).longValue());
    }

    /**
     * Validates that a path has no symbolic-link components.
     */
    void validateNoSymlinkComponents(Path path) throws IOException {
        Path current = path.getRoot();
        if (current == null) {
            throw new IOException("Nonce path has no root component");
        }
        for (Path component : path) {
            current = current.resolve(component);
            if (Files.isSymbolicLink(current)) {
                throw new IOException("Nonce path contains a symbolic link");
            }
        }
        if (!path.toRealPath(LinkOption.NOFOLLOW_LINKS).equals(path)) {
            throw new IOException("Nonce path has a non-canonical alias");
        }
    }

    /**
     * Rejects ACL entries that grant access to non-owner principals.
     */
    void rejectAccessGrantingAcl(Path path, String ownerName) throws IOException {
        AclFileAttributeView acl = Files.getFileAttributeView(
                path, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (acl == null) {
            return;
        }
        for (AclEntry entry : acl.getAcl()) {
            if (!entry.principal().getName().equals(ownerName)
                    && !entry.permissions().isEmpty()) {
                throw new IOException("Nonce path has an access-granting ACL");
            }
        }
    }

    /**
     * Requires that two paths are on the same filesystem store.
     */
    void requireSameStore(Path left, Path right) throws IOException {
        FileStore leftStore = Files.getFileStore(left);
        FileStore rightStore = Files.getFileStore(right);
        long rightDevice = fileIdentity(right).device();
        if (!leftStore.equals(rightStore)
                || !storageQualification.matchesPath(
                        right, rightDevice, durability)) {
            throw new IOException("Nonce paths are on different stores");
        }
    }

    /**
     * Verifies that an observed authority path identity is stable.
     */
    void requireStableIdentity(
            Path path, FileIdentity expectedIdentity) throws IOException {
        FileIdentity current = validateAuthorityMetadata(path);
        if (!current.equals(expectedIdentity)) {
            throw new IOException("Nonce authority identity changed");
        }
    }

    // --- File identity ---

    FileIdentity fileIdentity(Path path) throws IOException {
        Map<String, Object> unix = Files.readAttributes(
                path, "unix:dev,ino,nlink", LinkOption.NOFOLLOW_LINKS);
        return new FileIdentity(
                ((Number) unix.get("dev")).longValue(),
                ((Number) unix.get("ino")).longValue(),
                ((Number) unix.get("nlink")).longValue());
    }

    record FileIdentity(long device, long inode, long links) {
    }
}
