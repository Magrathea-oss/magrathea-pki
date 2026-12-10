package com.magrathea.trustengine.infrastructure.kms.signing.journal;

import com.magrathea.trustengine.application.kms.signing.SigningJournalIntegrityException;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeys;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Immutable-name primary/recovery capacity segments belonging to one logical v1 result journal.
 *
 * <p>Each reservation creates and physically fills both fixed-size files before its journal record
 * can commit. A terminal write replaces only uncommitted capacity-fill bytes in one selected slot;
 * its fixed-position commit trailer is written last. A primary slot without a complete trailer is
 * preserved as torn evidence and never blocks the independently reserved recovery slot.</p>
 */
final class RestrictedSigningResultSegments {
    static final int SLOT_BYTES = 4096;
    static final String PRIMARY_SUFFIX = "-primary.slot";
    static final String RECOVERY_SUFFIX = "-recovery.slot";

    private static final String PREFIX = "signing-result-journal-v1-";
    private static final int TRAILER_MAGIC = 0x4d535243; // MSRC
    private static final short TRAILER_VERSION = 1;
    private static final int DIGEST_BYTES = 32;
    private static final int TRAILER_BYTES = Integer.BYTES
            + Short.BYTES + Short.BYTES + Integer.BYTES + DIGEST_BYTES;
    private static final byte[] FILL_DOMAIN =
            SigningReservationTextEncoder.ascii("MAG_MSRJ_RESERVED_SEGMENT_FILL_V1");
    private static final byte[] COMMITMENT_DOMAIN =
            SigningReservationTextEncoder.ascii("MAG_MSRJ_RESERVED_SEGMENT_COMMITMENT_V1");
    private static final Set<PosixFilePermission> FILE_PERMISSIONS =
            PosixFilePermissions.fromString("rw-------");

    private final Path directory;
    private final SigningResultJournalDurability durability;
    private final UserPrincipal processOwner;

    RestrictedSigningResultSegments(
            Path directory,
            SigningResultJournalDurability durability,
            UserPrincipal processOwner) {
        this.directory = Objects.requireNonNull(directory, "directory");
        this.durability = Objects.requireNonNull(durability, "durability");
        this.processOwner = Objects.requireNonNull(processOwner, "processOwner");
    }

    void reserve(String reservationCommitment, SigningResultJournalKeys keys)
            throws IOException, GeneralSecurityException {
        byte[] primaryFill = initialFill(keys, reservationCommitment, Role.PRIMARY);
        byte[] recoveryFill = initialFill(keys, reservationCommitment, Role.RECOVERY);
        createOrValidateSlot(path(reservationCommitment, Role.PRIMARY), primaryFill);
        createOrValidateSlot(path(reservationCommitment, Role.RECOVERY), recoveryFill);
        durability.forceDirectory(directory);
    }

    SegmentPair read(String reservationCommitment, SigningResultJournalKeys keys)
            throws IOException, GeneralSecurityException {
        return read(reservationCommitment, keys, false);
    }

    SegmentPair read(
            String reservationCommitment,
            SigningResultJournalKeys keys,
            boolean reestablishDurability) throws IOException, GeneralSecurityException {
        return new SegmentPair(
                readSlot(
                        reservationCommitment,
                        keys,
                        Role.PRIMARY,
                        true,
                        reestablishDurability),
                readSlot(
                        reservationCommitment,
                        keys,
                        Role.RECOVERY,
                        true,
                        reestablishDurability));
    }

    String commit(
            String reservationCommitment,
            SigningResultJournalKeys keys,
            Role role,
            byte[] encryptedFrame) throws IOException, GeneralSecurityException {
        Objects.requireNonNull(encryptedFrame, "encryptedFrame");
        if (encryptedFrame.length == 0 || encryptedFrame.length > maximumFrameBytes()) {
            throw new SigningJournalIntegrityException();
        }
        Slot current = readSlot(reservationCommitment, keys, role, true, false);
        if (current.status() != Status.EMPTY) {
            throw new SigningJournalIntegrityException();
        }

        byte[] fill = initialFill(keys, reservationCommitment, role);
        byte[] trailer = trailer(role, encryptedFrame);
        Path selected = path(reservationCommitment, role);
        try (FileChannel channel = open(selected, StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            verifyExactFill(channel, fill);
            channel.position(0L);
            durability.writeReservedTerminal(
                    channel,
                    ByteBuffer.wrap(encryptedFrame),
                    SLOT_BYTES - TRAILER_BYTES,
                    ByteBuffer.wrap(trailer));
            durability.forceTerminalCommit(channel);
        }
        return commitment(encryptedFrame, trailer);
    }

    long additionalCapacityRequired(String reservationCommitment) {
        long missingSlots = Arrays.stream(Role.values())
                .map(role -> path(reservationCommitment, role))
                .filter(path -> !Files.exists(path, LinkOption.NOFOLLOW_LINKS))
                .count();
        return Math.multiplyExact(missingSlots, SLOT_BYTES);
    }

    long allocatedCapacity() throws IOException {
        long count = 0L;
        try (var entries = Files.list(directory)) {
            for (Path entry : entries.toList()) {
                String name = entry.getFileName().toString();
                if (name.equals(RestrictedLocalSigningResultJournalAdapter.FILE_NAME)) {
                    continue;
                }
                if (RestrictedSigningReservationSegments.isReservationSegmentName(name)) {
                    continue;
                }
                if (!isSegmentName(name)) {
                    throw new SigningJournalIntegrityException();
                }
                verifyBoundary(entry, false);
                count = Math.addExact(count, SLOT_BYTES);
            }
        }
        return count;
    }

    List<Path> paths() throws IOException {
        try (var entries = Files.list(directory)) {
            return entries.sorted().toList();
        }
    }

    byte[] assignedNonce(
            SigningResultJournalKeys keys,
            String reservationCommitment,
            Role role,
            int nonceBytes) throws GeneralSecurityException, IOException {
        byte[] derived = keyedBytes(
                keys.requestBindingKey(), reservationCommitment, role, nonceBytes, (byte) 0x4e);
        return Arrays.copyOf(derived, nonceBytes);
    }

    private void createOrValidateSlot(Path slot, byte[] fill) throws IOException {
        boolean created = false;
        try {
            Files.createFile(slot, PosixFilePermissions.asFileAttribute(FILE_PERMISSIONS));
            created = true;
        } catch (FileAlreadyExistsException existing) {
            // An exact immutable capacity allocation is reusable; it is never replaced.
        }
        if (created) {
            try (FileChannel channel = open(slot, StandardOpenOption.READ, StandardOpenOption.WRITE);
                    var ignored = channel.lock()) {
                writeFully(channel, ByteBuffer.wrap(fill));
                durability.forceReservedCapacity(channel);
            }
        } else {
            try (FileChannel channel = open(slot, StandardOpenOption.READ, StandardOpenOption.WRITE);
                    var ignored = channel.lock()) {
                verifyExactFill(channel, fill);
            }
        }
        verifyBoundary(slot, true);
    }

    private Slot readSlot(
            String reservationCommitment,
            SigningResultJournalKeys keys,
            Role role,
            boolean requireFullAllocation,
            boolean reestablishDurability) throws IOException, GeneralSecurityException {
        Path slotPath = path(reservationCommitment, role);
        verifyBoundary(slotPath, requireFullAllocation);
        byte[] stored = new byte[SLOT_BYTES];
        try (FileChannel channel = open(slotPath, StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            ByteBuffer input = ByteBuffer.wrap(stored);
            while (input.hasRemaining()) {
                int read = channel.read(input);
                if (read < 0) {
                    break;
                }
            }
            if (input.hasRemaining() || channel.size() != SLOT_BYTES) {
                throw new SigningJournalIntegrityException();
            }
        }
        byte[] fill = initialFill(keys, reservationCommitment, role);
        if (MessageDigest.isEqual(stored, fill)) {
            return new Slot(Status.EMPTY, null, null);
        }

        int trailerOffset = SLOT_BYTES - TRAILER_BYTES;
        byte[] storedTrailer = Arrays.copyOfRange(stored, trailerOffset, SLOT_BYTES);
        byte[] fillTrailer = Arrays.copyOfRange(fill, trailerOffset, SLOT_BYTES);
        if (MessageDigest.isEqual(storedTrailer, fillTrailer)) {
            return new Slot(Status.TORN, null, null);
        }

        int frameBytes = declaredFrameBytes(stored);
        byte[] frame = Arrays.copyOf(stored, frameBytes);
        byte[] expectedTrailer = trailer(role, frame);
        if (!MessageDigest.isEqual(storedTrailer, expectedTrailer)) {
            if (isTrailingPrefix(storedTrailer, expectedTrailer, fillTrailer)) {
                return new Slot(Status.TORN, null, null);
            }
            throw new SigningJournalIntegrityException();
        }
        if (!MessageDigest.isEqual(
                Arrays.copyOfRange(stored, frameBytes, trailerOffset),
                Arrays.copyOfRange(fill, frameBytes, trailerOffset))) {
            throw new SigningJournalIntegrityException();
        }
        if (reestablishDurability) {
            try (FileChannel channel = open(
                            slotPath, StandardOpenOption.READ, StandardOpenOption.WRITE);
                    var ignored = channel.lock()) {
                durability.forceTerminalCommit(channel);
            }
        }
        return new Slot(Status.COMMITTED, frame, commitment(frame, expectedTrailer));
    }

    private static int declaredFrameBytes(byte[] stored) {
        try {
            int frameLength = ByteBuffer.wrap(stored).getInt();
            int frameBytes = Math.addExact(Integer.BYTES, frameLength);
            if (frameLength <= 0 || frameBytes > maximumFrameBytes()) {
                throw new SigningJournalIntegrityException();
            }
            return frameBytes;
        } catch (ArithmeticException failure) {
            throw new SigningJournalIntegrityException();
        }
    }

    private static int maximumFrameBytes() {
        return Math.min(
                RestrictedLocalSigningResultJournalAdapter.MAX_FRAME_BYTES,
                SLOT_BYTES - TRAILER_BYTES);
    }

    private static boolean isTrailingPrefix(
            byte[] actual,
            byte[] expected,
            byte[] fill) {
        for (int split = 1; split < actual.length; split++) {
            if (Arrays.equals(actual, 0, split, expected, 0, split)
                    && Arrays.equals(actual, split, actual.length, fill, split, fill.length)) {
                return true;
            }
        }
        return false;
    }

    // @TODO: replace with proper FORMAT parser/encoder
    private static byte[] trailer(Role role, byte[] frame) {
        ByteBuffer trailer = ByteBuffer.allocate(TRAILER_BYTES);
        trailer.putInt(TRAILER_MAGIC)
                .putShort(TRAILER_VERSION)
                .putShort(role.identity())
                .putInt(frame.length)
                .put(sha256(frame));
        return trailer.array();
    }

    private static String commitment(byte[] frame, byte[] trailer) {
        MessageDigest digest = sha256Digest();
        digest.update(COMMITMENT_DOMAIN);
        digest.update(frame);
        digest.update(trailer);
        return HexFormat.of().formatHex(digest.digest());
    }

    private static byte[] initialFill(
            SigningResultJournalKeys keys,
            String reservationCommitment,
            Role role) throws GeneralSecurityException, IOException {
        return keyedBytes(
                keys.requestBindingKey(), reservationCommitment, role, SLOT_BYTES, (byte) 0x46);
    }

    // @TODO: replace with proper FORMAT parser/encoder
    private static byte[] keyedBytes(
            byte[] key,
            String reservationCommitment,
            Role role,
            int length,
            byte purpose) throws GeneralSecurityException, IOException {
        byte[] commitmentBytes = reservationCommitmentBytes(reservationCommitment);
        ByteArrayOutputStream output = new ByteArrayOutputStream(length);
        for (int counter = 0; output.size() < length; counter++) {
            ByteArrayOutputStream inputBytes = new ByteArrayOutputStream();
            try (DataOutputStream input = new DataOutputStream(inputBytes)) {
                input.writeInt(FILL_DOMAIN.length);
                input.write(FILL_DOMAIN);
                input.writeByte(purpose);
                input.writeShort(role.identity());
                input.writeInt(commitmentBytes.length);
                input.write(commitmentBytes);
                input.writeInt(counter);
            }
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            byte[] block = mac.doFinal(inputBytes.toByteArray());
            output.write(block, 0, Math.min(block.length, length - output.size()));
        }
        return output.toByteArray();
    }

    private void verifyExactFill(FileChannel channel, byte[] fill) throws IOException {
        ByteBuffer stored = ByteBuffer.allocate(SLOT_BYTES);
        channel.position(0L);
        while (stored.hasRemaining()) {
            int read = channel.read(stored);
            if (read < 0) {
                break;
            }
        }
        if (stored.hasRemaining() || !MessageDigest.isEqual(stored.array(), fill)) {
            throw new SigningJournalIntegrityException();
        }
    }

    private FileChannel open(Path slot, StandardOpenOption... options) throws IOException {
        BasicFileAttributes before = attributes(slot);
        Set<OpenOption> noFollow = new HashSet<>(Arrays.asList(options));
        noFollow.add(LinkOption.NOFOLLOW_LINKS);
        FileChannel channel = FileChannel.open(slot, noFollow);
        BasicFileAttributes after = attributes(slot);
        if (before.fileKey() == null || !before.fileKey().equals(after.fileKey())) {
            channel.close();
            throw new SigningJournalIntegrityException();
        }
        return channel;
    }

    private void verifyBoundary(Path slot, boolean requireFullAllocation) throws IOException {
        BasicFileAttributes attributes = attributes(slot);
        if (!attributes.isRegularFile() || attributes.isSymbolicLink()) {
            throw new SigningJournalIntegrityException();
        }
        var posix = Files.readAttributes(
                slot, java.nio.file.attribute.PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        Object linkCount = Files.getAttribute(slot, "unix:nlink", LinkOption.NOFOLLOW_LINKS);
        if (!posix.permissions().equals(FILE_PERMISSIONS)
                || !posix.owner().equals(processOwner)
                || !(linkCount instanceof Number links)
                || links.longValue() != 1L
                || attributes.size() > SLOT_BYTES) {
            throw new SigningJournalIntegrityException();
        }
        if (requireFullAllocation && attributes.size() != SLOT_BYTES) {
            throw new SigningJournalIntegrityException();
        }
    }

    private static byte[] reservationCommitmentBytes(String reservationCommitment) {
        if (reservationCommitment == null || !reservationCommitment.matches("[0-9a-f]{64}")) {
            throw new SigningJournalIntegrityException();
        }
        return SigningReservationTextEncoder.ascii(reservationCommitment);
    }

    private Path path(String reservationCommitment, Role role) {
        if (reservationCommitment == null || !reservationCommitment.matches("[0-9a-f]{64}")) {
            throw new SigningJournalIntegrityException();
        }
        return directory.resolve(PREFIX + reservationCommitment + role.suffix());
    }

    private static boolean isSegmentName(String name) {
        if (!name.startsWith(PREFIX)) {
            return false;
        }
        String suffix = name.endsWith(PRIMARY_SUFFIX) ? PRIMARY_SUFFIX
                : name.endsWith(RECOVERY_SUFFIX) ? RECOVERY_SUFFIX : null;
        if (suffix == null) {
            return false;
        }
        String commitment = name.substring(PREFIX.length(), name.length() - suffix.length());
        return commitment.matches("[0-9a-f]{64}");
    }

    private static BasicFileAttributes attributes(Path path) throws IOException {
        return Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
    }

    private static byte[] sha256(byte[] value) {
        return sha256Digest().digest(value);
    }

    private static MessageDigest sha256Digest() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (java.security.NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 is unavailable", impossible);
        }
    }

    private static void writeFully(FileChannel channel, ByteBuffer bytes) throws IOException {
        while (bytes.hasRemaining()) {
            channel.write(bytes);
        }
    }

    enum Role {
        PRIMARY((short) 3, PRIMARY_SUFFIX),
        RECOVERY((short) 4, RECOVERY_SUFFIX);

        private final short identity;
        private final String suffix;

        Role(short identity, String suffix) {
            this.identity = identity;
            this.suffix = suffix;
        }

        short identity() {
            return identity;
        }

        String suffix() {
            return suffix;
        }
    }

    enum Status {
        EMPTY,
        TORN,
        COMMITTED
    }

    record Slot(Status status, byte[] frame, String commitment) {
    }

    record SegmentPair(Slot primary, Slot recovery) {
    }
}
