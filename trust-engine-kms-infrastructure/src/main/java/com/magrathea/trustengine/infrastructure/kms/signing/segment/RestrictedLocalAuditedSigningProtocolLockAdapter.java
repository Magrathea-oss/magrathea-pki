package com.magrathea.trustengine.infrastructure.kms.signing.segment;

import com.magrathea.trustengine.application.kms.signing.AuditedSigningProtocolLock;
import com.magrathea.trustengine.application.kms.signing.SigningJournalLockUnavailableException;
import com.magrathea.trustengine.infrastructure.kms.signing.durability.SigningResultJournalFailure;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.util.HashSet;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Restricted owner-only local file lock for the complete audited-signing protocol.
 *
 * <p>Acquisition is nonblocking. A JVM lock serializes same-process contenders before an exclusive
 * {@link FileChannel#tryLock()} establishes local OS-process ownership. The persistent empty lock
 * file is no-follow opened and checked for stable identity, one link, current ownership, and
 * owner-only permissions. This adapter makes no cross-host or hostile-privileged resistance claim.</p>
 *
 * <p>Traceability: UC-KMS-SIGN, REQ-KMS-KEY-AUDIT-012, ADR-0011; {@code
 * features/kms/key-audit.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class RestrictedLocalAuditedSigningProtocolLockAdapter
        implements AuditedSigningProtocolLock {
    public static final String FILE_NAME = "audited-signing-protocol-v1.lock";

    private static final Set<PosixFilePermission> DIRECTORY_PERMISSIONS =
            PosixFilePermissions.fromString("rwx------");
    private static final Set<PosixFilePermission> FILE_PERMISSIONS =
            PosixFilePermissions.fromString("rw-------");
    private static final ConcurrentHashMap<Path, ReentrantLock> JVM_LOCKS =
            new ConcurrentHashMap<>();

    private final Path directory;
    private final Path lockFile;
    private final UserPrincipal processOwner;
    private final ReentrantLock jvmLock;

    public RestrictedLocalAuditedSigningProtocolLockAdapter(Path signingJournalDirectory) {
        directory = Objects.requireNonNull(signingJournalDirectory, "signingJournalDirectory")
                .toAbsolutePath()
                .normalize();
        lockFile = directory.resolve(FILE_NAME);
        processOwner = resolveProcessOwner();
        jvmLock = JVM_LOCKS.computeIfAbsent(lockFile, ignored -> new ReentrantLock());
        try {
            ensureRestrictedBoundary();
        } catch (IOException failure) {
            throw new SigningResultJournalFailure(
                    "Cannot initialize audited-signing protocol lock", failure);
        }
    }

    @Override
    public Lease acquire() {
        if (jvmLock.isHeldByCurrentThread() || !jvmLock.tryLock()) {
            throw new SigningJournalLockUnavailableException();
        }

        FileChannel channel = null;
        try {
            verifyDirectoryBoundary();
            verifyLockFileBoundary();
            channel = openStableLockFile();
            FileLock operatingSystemLock;
            try {
                operatingSystemLock = channel.tryLock();
            } catch (OverlappingFileLockException unavailable) {
                throw new SigningJournalLockUnavailableException();
            }
            if (operatingSystemLock == null) {
                throw new SigningJournalLockUnavailableException();
            }
            verifyLockFileBoundary();
            return new ExclusiveLease(channel, operatingSystemLock, jvmLock);
        } catch (SigningJournalLockUnavailableException unavailable) {
            closeQuietly(channel);
            jvmLock.unlock();
            throw unavailable;
        } catch (IOException failure) {
            closeQuietly(channel);
            jvmLock.unlock();
            throw new SigningResultJournalFailure(
                    "Cannot acquire audited-signing protocol lock", failure);
        }
    }

    public Path lockFilePath() {
        return lockFile;
    }

    private void ensureRestrictedBoundary() throws IOException {
        BasicFileAttributes existingDirectory = readAttributesIfPresent(directory);
        if (existingDirectory == null) {
            try {
                Files.createDirectory(
                        directory,
                        PosixFilePermissions.asFileAttribute(DIRECTORY_PERMISSIONS));
            } catch (FileAlreadyExistsException concurrentCreation) {
                // Validate the concurrently created boundary below.
            }
        }
        verifyDirectoryBoundary();

        try {
            Files.createFile(lockFile, PosixFilePermissions.asFileAttribute(FILE_PERMISSIONS));
        } catch (FileAlreadyExistsException existing) {
            // Validate the persistent lock file below.
        }
        verifyLockFileBoundary();
    }

    private void verifyDirectoryBoundary() throws IOException {
        BasicFileAttributes basic = readAttributes(directory);
        PosixFileAttributeView view = Files.getFileAttributeView(
                directory, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (view == null) {
            throw new IOException("POSIX signing-journal lock directory is required");
        }
        var posix = view.readAttributes();
        if (!basic.isDirectory()
                || basic.isSymbolicLink()
                || !posix.permissions().equals(DIRECTORY_PERMISSIONS)
                || !posix.owner().equals(processOwner)) {
            throw new IOException("Signing-journal lock directory boundary is unsafe");
        }
    }

    private void verifyLockFileBoundary() throws IOException {
        BasicFileAttributes basic = readAttributes(lockFile);
        PosixFileAttributeView view = Files.getFileAttributeView(
                lockFile, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (view == null) {
            throw new IOException("POSIX signing-journal lock file is required");
        }
        var posix = view.readAttributes();
        Object linkCount = Files.getAttribute(lockFile, "unix:nlink", LinkOption.NOFOLLOW_LINKS);
        if (!basic.isRegularFile()
                || basic.isSymbolicLink()
                || !posix.permissions().equals(FILE_PERMISSIONS)
                || !posix.owner().equals(processOwner)
                || !(linkCount instanceof Number count)
                || count.longValue() != 1L) {
            throw new IOException("Signing-journal lock file boundary is unsafe");
        }
    }

    private FileChannel openStableLockFile() throws IOException {
        BasicFileAttributes before = readAttributes(lockFile);
        Set<OpenOption> options = new HashSet<>();
        options.add(StandardOpenOption.READ);
        options.add(StandardOpenOption.WRITE);
        options.add(LinkOption.NOFOLLOW_LINKS);
        FileChannel channel = FileChannel.open(lockFile, options);
        BasicFileAttributes after = readAttributes(lockFile);
        if (before.fileKey() == null || !before.fileKey().equals(after.fileKey())) {
            channel.close();
            throw new IOException("Signing-journal lock file identity changed");
        }
        return channel;
    }

    private UserPrincipal resolveProcessOwner() {
        try {
            String userName = ProcessHandle.current().info().user()
                    .orElseThrow(() -> new IOException("KMS process owner is unavailable"));
            return directory.getFileSystem()
                    .getUserPrincipalLookupService()
                    .lookupPrincipalByName(userName);
        } catch (IOException failure) {
            throw new SigningResultJournalFailure(
                    "Cannot resolve audited-signing protocol lock owner", failure);
        }
    }

    private static BasicFileAttributes readAttributes(Path path) throws IOException {
        return Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
    }

    private static BasicFileAttributes readAttributesIfPresent(Path path) throws IOException {
        try {
            return readAttributes(path);
        } catch (NoSuchFileException absent) {
            return null;
        }
    }

    private static void closeQuietly(FileChannel channel) {
        if (channel != null) {
            try {
                channel.close();
            } catch (IOException ignored) {
                // Preserve the acquisition failure.
            }
        }
    }

    private static final class ExclusiveLease implements Lease {
        private final FileChannel channel;
        private final FileLock operatingSystemLock;
        private final ReentrantLock jvmLock;
        private final AtomicBoolean closed = new AtomicBoolean();

        private ExclusiveLease(
                FileChannel channel,
                FileLock operatingSystemLock,
                ReentrantLock jvmLock) {
            this.channel = channel;
            this.operatingSystemLock = operatingSystemLock;
            this.jvmLock = jvmLock;
        }

        @Override
        public void close() {
            if (!closed.compareAndSet(false, true)) {
                return;
            }
            IOException closeFailure = null;
            try {
                operatingSystemLock.release();
            } catch (IOException failure) {
                closeFailure = failure;
            }
            try {
                channel.close();
            } catch (IOException failure) {
                if (closeFailure == null) {
                    closeFailure = failure;
                } else {
                    closeFailure.addSuppressed(failure);
                }
            } finally {
                jvmLock.unlock();
            }
            if (closeFailure != null) {
                throw new SigningResultJournalFailure(
                        "Cannot release audited-signing protocol lock", closeFailure);
            }
        }
    }
}
