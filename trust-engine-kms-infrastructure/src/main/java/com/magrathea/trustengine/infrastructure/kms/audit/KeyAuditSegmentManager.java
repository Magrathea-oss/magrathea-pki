package com.magrathea.trustengine.infrastructure.kms.audit;

import com.magrathea.trustengine.kms.encryption.AesKeyUseAuditEvent;
import com.magrathea.trustengine.infrastructure.kms.audit.events.AuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.audit.events.CommittedKeyAuditRecord;
import com.magrathea.trustengine.infrastructure.kms.key.LinuxNoFollowFileDescriptor;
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
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;

/**
 * Boundary and segment management for the key audit outbox.
 * <p>
 * Owns directory/file boundary verification, path identity tracking, and
 * outbox header/frame parsing.
 */
final class KeyAuditSegmentManager {
    static final Set<PosixFilePermission> DIRECTORY_PERMISSIONS =
            PosixFilePermissions.fromString("rwx------");
    static final Set<PosixFilePermission> FILE_PERMISSIONS =
            PosixFilePermissions.fromString("rw-------");

    private final Path directory;
    private final Path outbox;
    private final UserPrincipal processOwner;
    private List<ComponentIdentity> admittedPathComponents = List.of();
    private LinuxNoFollowFileDescriptor.ObjectIdentity admittedDirectoryIdentity;
    private LinuxNoFollowFileDescriptor.ObjectIdentity admittedOutboxIdentity;

    KeyAuditSegmentManager(
            Path directory,
            Path outbox,
            UserPrincipal processOwner) {
        this.directory = directory;
        this.outbox = outbox;
        this.processOwner = processOwner;
    }

    void admitDirectoryBoundary() throws IOException {
        admittedPathComponents = capturePathComponentIdentities(directory);
        admittedDirectoryIdentity = LinuxNoFollowFileDescriptor
                .pathnameIdentity(directory)
                .objectIdentity();
    }

    /* package */ void admitOutboxIdentity() throws IOException {
        admittedOutboxIdentity = LinuxNoFollowFileDescriptor
                .pathnameIdentity(outbox)
                .objectIdentity();
    }

    /**
     * Ensures the directory exists with correct owner-only permissions.
     */
    void ensureRestrictedDirectory(
            AuditOutboxDurability durability) throws IOException {
        rejectSymbolicLinkComponents(directory.getParent());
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
            Path parent = directory.getParent();
            if (created && parent != null) {
                durability.forceDirectory(parent);
            }
        }
        rejectSymbolicLinkComponents(directory);
        BasicFileAttributes attributes = readAttributes(directory);
        if (!attributes.isDirectory() || attributes.isSymbolicLink()) {
            throw new IOException(
                    "Audit outbox directory is symbolic or non-directory");
        }
        var posixAttributes = Files.readAttributes(directory,
                PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!posixAttributes.permissions().equals(DIRECTORY_PERMISSIONS)
                || !posixAttributes.owner().equals(processOwner)) {
            throw new IOException(
                    "Audit outbox directory is not restricted to the KMS process owner");
        }
        rejectAccessGrantingAcl(directory);
    }

    /**
     * Ensures the outbox file exists with correct header and permissions.
     */
    void ensureDurableOutbox(
            AuditOutboxDurability durability) throws IOException {
        boolean created = false;
        try {
            Files.createFile(outbox,
                    PosixFilePermissions.asFileAttribute(FILE_PERMISSIONS));
            created = true;
        } catch (FileAlreadyExistsException existing) {
            // validated below
        }
        verifyCanonicalBoundary();
        if (created) {
            try (FileChannel channel = openOutbox(StandardOpenOption.WRITE);
                    var ignored = channel.lock()) {
                ByteBuffer header = ByteBuffer.allocate(
                        KeyAuditRecordSerializer.HEADER_BYTES);
                header.putInt(KeyAuditRecordSerializer.MAGIC)
                        .putShort(KeyAuditRecordSerializer.FORMAT_VERSION)
                        .putShort(KeyAuditRecordSerializer.HEADER_BYTES)
                        .flip();
                writeFully(channel, header);
                durability.forceFile(channel);
                durability.forceDirectory(directory);
            }
        }
    }

    /**
     * Opens the outbox with no-follow semantics.
     */
    FileChannel openOutbox(StandardOpenOption... options) throws IOException {
        verifyCanonicalBoundary();
        FileChannel channel = LinuxNoFollowFileDescriptor.open(outbox, options);
        try {
            verifyCanonicalBoundary();
            return channel;
        } catch (IOException failure) {
            channel.close();
            throw failure;
        }
    }

    /**
     * Verifies the full canonical boundary for directory and outbox.
     */
    void verifyCanonicalBoundary() throws IOException {
        rejectSymbolicLinkComponents(directory);
        if (!directory.equals(directory.toRealPath())) {
            throw new IOException(
                    "Audit outbox directory has a non-canonical alias");
        }
        for (ComponentIdentity admitted : admittedPathComponents) {
            LinuxNoFollowFileDescriptor.ObjectIdentity current =
                    LinuxNoFollowFileDescriptor
                            .pathnameIdentity(admitted.path())
                            .objectIdentity();
            if (!admitted.identity().equals(current)) {
                throw new IOException(
                        "Audit outbox path component identity changed");
            }
        }

        LinuxNoFollowFileDescriptor.Identity directoryFacts =
                LinuxNoFollowFileDescriptor.pathnameIdentity(directory);
        if (!directoryFacts.directory()
                || !directoryFacts.permissions().equals(DIRECTORY_PERMISSIONS)
                || !directoryFacts.owner().equals(processOwner)
                || (admittedDirectoryIdentity != null
                        && !admittedDirectoryIdentity.equals(
                                directoryFacts.objectIdentity()))) {
            throw new IOException(
                    "Audit outbox directory is not the admitted owner-only directory");
        }
        rejectAccessGrantingAcl(directory);

        LinuxNoFollowFileDescriptor.Identity outboxFacts =
                LinuxNoFollowFileDescriptor.pathnameIdentity(outbox);
        if (!outboxFacts.regularFile()
                || outboxFacts.linkCount() != 1L
                || !outboxFacts.permissions().equals(FILE_PERMISSIONS)
                || !outboxFacts.owner().equals(processOwner)
                || outboxFacts.device() != directoryFacts.device()
                || (admittedOutboxIdentity != null
                        && !admittedOutboxIdentity.equals(
                                outboxFacts.objectIdentity()))) {
            throw new IOException(
                    "Audit outbox is not the admitted owner-only regular file");
        }
        rejectAccessGrantingAcl(outbox);
    }

    /**
     * Parses the outbox and returns records, key-use events, and committed byte offset.
     */
    KeyAuditParsedOutbox parse(
            FileChannel channel,
            long maxOutboxBytes,
            KeyAuditRecordSerializer serializer) throws IOException {
        verifyCanonicalBoundary();
        long size = channel.size();
        if (size < KeyAuditRecordSerializer.HEADER_BYTES
                || size > maxOutboxBytes) {
            throw new IOException(
                    "Audit outbox size is outside supported bounds");
        }
        ByteBuffer stored = ByteBuffer.allocate(Math.toIntExact(size));
        channel.position(0L);
        while (stored.hasRemaining()) {
            verifyCanonicalBoundary();
            int read = channel.read(stored);
            if (read < 0) {
                break;
            }
        }
        verifyCanonicalBoundary();
        stored.flip();
        if (stored.getInt() != KeyAuditRecordSerializer.MAGIC
                || stored.getShort() != KeyAuditRecordSerializer.FORMAT_VERSION
                || stored.getShort() != KeyAuditRecordSerializer.HEADER_BYTES) {
            throw new IOException("Unsupported audit outbox header");
        }

        List<CommittedKeyAuditRecord> records = new ArrayList<>();
        List<AesKeyUseAuditEvent> keyUseEvents = new ArrayList<>();
        long committedBytes = KeyAuditRecordSerializer.HEADER_BYTES;
        while (stored.hasRemaining()) {
            if (stored.remaining() < Integer.BYTES) {
                break;
            }
            stored.mark();
            int frameLength = stored.getInt();
            if (frameLength < KeyAuditRecordSerializer.CHECKSUM_BYTES + 24
                    || frameLength > KeyAuditRecordSerializer.MAX_FRAME_BYTES
                            - Integer.BYTES) {
                throw new IOException(
                        "Malformed or out-of-bounds audit frame length");
            }
            if (stored.remaining() < frameLength) {
                break;
            }
            stored.reset();
            byte[] frame = new byte[Integer.BYTES + frameLength];
            stored.get(frame);
            KeyAuditRecordSerializer.DecodedFrame decoded =
                    serializer.decodeFrame(frame);
            if (decoded.keyAuditRecord() != null) {
                records.add(decoded.keyAuditRecord());
            } else {
                keyUseEvents.add(decoded.keyUseEvent());
            }
            committedBytes = stored.position();
        }
        return new KeyAuditParsedOutbox(records, keyUseEvents, committedBytes);
    }

    // --- File helpers ---

    private void rejectAccessGrantingAcl(Path path) throws IOException {
        AclFileAttributeView acl = Files.getFileAttributeView(
                path, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (acl == null) {
            return;
        }
        for (AclEntry entry : acl.getAcl()) {
            if (!entry.principal().equals(processOwner)
                    && !entry.permissions().isEmpty()
                    && entry.type() == AclEntryType.ALLOW) {
                throw new IOException(
                        "Audit outbox boundary has an access-granting ACL");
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
            BasicFileAttributes attrs = readAttributesIfPresent(current);
            if (attrs == null) {
                continue;
            }
            if (attrs.isSymbolicLink()) {
                throw new IOException(
                        "Audit outbox path contains a symbolic-link component");
            }
        }
    }

    private static List<ComponentIdentity> capturePathComponentIdentities(Path path)
            throws IOException {
        List<ComponentIdentity> identities = new ArrayList<>();
        Path current = path.getRoot();
        identities.add(new ComponentIdentity(
                current,
                LinuxNoFollowFileDescriptor.pathnameIdentity(current).objectIdentity()));
        for (Path component : path) {
            current = current.resolve(component);
            identities.add(new ComponentIdentity(
                    current,
                    LinuxNoFollowFileDescriptor.pathnameIdentity(current).objectIdentity()));
        }
        return List.copyOf(identities);
    }

    private static BasicFileAttributes readAttributes(Path path) throws IOException {
        return Files.readAttributes(path, BasicFileAttributes.class,
                LinkOption.NOFOLLOW_LINKS);
    }

    private static BasicFileAttributes readAttributesIfPresent(Path path)
            throws IOException {
        try {
            return readAttributes(path);
        } catch (NoSuchFileException absent) {
            return null;
        }
    }

    private static void writeFully(FileChannel channel, ByteBuffer bytes)
            throws IOException {
        while (bytes.hasRemaining()) {
            channel.write(bytes);
        }
    }

    // --- Data records ---

    record ComponentIdentity(
            Path path, LinuxNoFollowFileDescriptor.ObjectIdentity identity) {
    }

    record KeyAuditParsedOutbox(
            List<CommittedKeyAuditRecord> records,
            List<AesKeyUseAuditEvent> keyUseEvents,
            long committedBytes) {
    }
}
