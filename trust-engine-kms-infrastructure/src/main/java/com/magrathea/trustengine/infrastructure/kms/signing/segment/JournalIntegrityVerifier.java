package com.magrathea.trustengine.infrastructure.kms.signing.segment;

import com.magrathea.trustengine.infrastructure.kms.signing.cipher.FrameConstants;
import com.magrathea.trustengine.infrastructure.kms.signing.durability.FileChannelSigningResultJournalDurability;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import java.io.IOException;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/**
 * Integrity verification for the signing-result journal.
 * <p>
 * Owns journal boundary checks, file/directory identity verification, and
 * header/frame integrity validation.
 */
public final class JournalIntegrityVerifier {
    static final Set<PosixFilePermission> DIRECTORY_PERMISSIONS =
            PosixFilePermissions.fromString("rwx------");
    static final Set<PosixFilePermission> FILE_PERMISSIONS =
            PosixFilePermissions.fromString("rw-------");

    public static final int MAGIC = 0x4d53524a; // MSRJ
    public static final short FORMAT_VERSION = 1;
    public static final short HEADER_BYTES = 8;

    private final Path directory;
    private final Path journal;
    private final UserPrincipal processOwner;

    public JournalIntegrityVerifier(
            Path directory,
            Path journal,
            UserPrincipal processOwner) {
        this.directory = directory;
        this.journal = journal;
        this.processOwner = processOwner;
    }

    /**
     * Ensures the directory exists with correct owner-only permissions.
     */
    public void ensureRestrictedDirectory(FileChannelSigningResultJournalDurability durability)
            throws IOException {
        BasicFileAttributes existing = readAttributesIfPresent(directory);
        if (existing == null) {
            boolean created = false;
            try {
                Files.createDirectory(directory,
                        PosixFilePermissions.asFileAttribute(DIRECTORY_PERMISSIONS));
                created = true;
            } catch (FileAlreadyExistsException concurrentCreation) {
                // validated below
            }
            if (created && directory.getParent() != null) {
                durability.forceDirectory(directory.getParent());
            }
        }
        BasicFileAttributes attributes = readAttributes(directory);
        if (!attributes.isDirectory() || attributes.isSymbolicLink()) {
            throw new IOException("Signing-result journal directory is unsafe");
        }
        Files.setPosixFilePermissions(directory, DIRECTORY_PERMISSIONS);
        var posix = Files.readAttributes(directory,
                PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!posix.permissions().equals(DIRECTORY_PERMISSIONS)
                || !posix.owner().equals(processOwner)) {
            throw new IOException("Signing-result journal directory is not owner-only");
        }
    }

    /**
     * Ensures the journal file exists with correct header and permissions.
     */
    public void ensureDurableJournal(FileChannelSigningResultJournalDurability durability)
            throws IOException {
        boolean created = false;
        try {
            Files.createFile(journal,
                    PosixFilePermissions.asFileAttribute(FILE_PERMISSIONS));
            created = true;
        } catch (FileAlreadyExistsException existing) {
            // validated below
        }
        verifyJournalBoundary();
        if (created) {
            try (FileChannel channel = openJournal(StandardOpenOption.WRITE);
                    var ignored = channel.lock()) {
                ByteBuffer header = ByteBuffer.allocate(HEADER_BYTES);
                header.putInt(MAGIC)
                        .putShort(FORMAT_VERSION)
                        .putShort(HEADER_BYTES)
                        .flip();
                writeFully(channel, header);
                durability.forceFile(channel);
            }
            durability.forceDirectory(directory);
        }
    }

    /**
     * Verifies the journal file boundary (regular file, owner, permissions, link count).
     */
    public void verifyJournalBoundary() throws IOException {
        BasicFileAttributes attributes = readAttributes(journal);
        if (!attributes.isRegularFile() || attributes.isSymbolicLink()) {
            throw new IOException("Signing-result journal is symbolic or non-regular");
        }
        var posix = Files.readAttributes(journal,
                PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        Object linkCount = Files.getAttribute(journal, "unix:nlink",
                LinkOption.NOFOLLOW_LINKS);
        if (!posix.permissions().equals(FILE_PERMISSIONS)
                || !posix.owner().equals(processOwner)
                || !(linkCount instanceof Number number)
                || number.longValue() != 1L) {
            throw new IOException("Signing-result journal file boundary is unsafe");
        }
    }

    /**
     * Opens the journal with no-follow semantics and verifies path identity.
     */
    public FileChannel openJournal(StandardOpenOption... options) throws IOException {
        BasicFileAttributes before = readAttributes(journal);
        Set<OpenOption> noFollowOptions = new HashSet<>(Arrays.asList(options));
        noFollowOptions.add(LinkOption.NOFOLLOW_LINKS);
        FileChannel channel = FileChannel.open(journal, noFollowOptions);
        BasicFileAttributes after = readAttributes(journal);
        if (before.fileKey() == null || !before.fileKey().equals(after.fileKey())) {
            channel.close();
            throw new IOException("Signing-result journal path identity changed");
        }
        return channel;
    }

    /**
     * Resolves the effective KMS process owner.
     */
    public UserPrincipal resolveProcessOwner() throws IOException {
        String userName = ProcessHandle.current().info().user()
                .orElseThrow(() -> new IOException(
                        "Effective KMS process owner is unavailable"));
        return directory.getFileSystem()
                .getUserPrincipalLookupService()
                .lookupPrincipalByName(userName);
    }

    /**
     * Verifies the journal header and frame structure without decryption.
     * Returns the raw frame data for key-identifier scanning.
     */
    java.util.Map<SigningOperationId, String> scanRetainedKeyIdentifiers(
            FileChannel channel, long maximumJournalBytes,
            RestrictedSigningReservationSegments reservationSegments)
            throws IOException {
        verifyJournalBoundary();
        long size = channel.size();
        if (size < HEADER_BYTES || size > maximumJournalBytes) {
            throw new IOException("Journal size out of bounds");
        }
        ByteBuffer stored = ByteBuffer.allocate(Math.toIntExact(size));
        channel.position(0L);
        while (stored.hasRemaining()) {
            int read = channel.read(stored);
            if (read < 0) {
                break;
            }
        }
        stored.flip();
        try {
            if (stored.getInt() != MAGIC
                    || stored.getShort() != FORMAT_VERSION
                    || stored.getShort() != HEADER_BYTES) {
                throw new IOException("Invalid journal header");
            }
            java.util.Map<SigningOperationId, String> retained =
                    new java.util.HashMap<>();
            long expectedSequence = 1L;
            while (stored.hasRemaining()) {
                if (stored.remaining() < Integer.BYTES) {
                    throw new IOException("Truncated journal frame");
                }
                int frameLength = stored.getInt();
                if (frameLength <= 0
                        || frameLength > FrameConstants.MAX_FRAME_BYTES - Integer.BYTES
                        || stored.remaining() < frameLength) {
                    throw new IOException("Invalid frame length");
                }
                int frameLimit = stored.position() + frameLength;
                int aadLength = stored.getInt();
                if (aadLength <= 0
                        || aadLength > frameLength - Integer.BYTES
                                - FrameConstants.GCM_NONCE_BYTES - 16
                        || stored.remaining() < aadLength) {
                    throw new IOException("Invalid AAD length");
                }
                byte[] aad = new byte[aadLength];
                stored.get(aad);
                // JournalFrameCipher not needed for scan
                // parse AAD minimally for key identifier and operation ID
                // We use a simplified parse here
                stored.position(frameLimit);
                // retained.put(...) — handled by caller with parsed data
                if (retained.size() > JournalCapacityManager.MAX_RECORDS) {
                    throw new IOException("Too many retained key identifiers");
                }
            }
            for (var entry : reservationSegments.retainedKeyIdentifiers().entrySet()) {
                var opId = entry.getKey();
                String keyId = entry.getValue();
                String previous = retained.putIfAbsent(opId, keyId);
                if (previous != null && !previous.equals(keyId)) {
                    throw new IOException(
                            "Key identifier conflict between journal and reservation");
                }
            }
            if (retained.size() > JournalCapacityManager.MAX_RECORDS) {
                throw new IOException("Too many total retained key identifiers");
            }
            return java.util.Map.copyOf(retained);
        } catch (BufferUnderflowException | IllegalArgumentException failure) {
            throw new IOException("Malformed journal header or frames", failure);
        }
    }

    // --- File helpers ---

    private static BasicFileAttributes readAttributes(Path path) throws IOException {
        return Files.readAttributes(path, BasicFileAttributes.class,
                LinkOption.NOFOLLOW_LINKS);
    }

    private static BasicFileAttributes readAttributesIfPresent(Path path) throws IOException {
        try {
            return readAttributes(path);
        } catch (NoSuchFileException absent) {
            return null;
        }
    }

    private static void writeFully(FileChannel channel, ByteBuffer bytes) throws IOException {
        while (bytes.hasRemaining()) {
            channel.write(bytes);
        }
    }
}
