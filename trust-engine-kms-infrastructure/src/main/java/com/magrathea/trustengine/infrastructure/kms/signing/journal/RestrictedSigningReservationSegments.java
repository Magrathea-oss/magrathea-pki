package com.magrathea.trustengine.infrastructure.kms.signing.journal;

import com.magrathea.trustengine.application.kms.signing.SigningJournalIntegrityException;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeyProvider;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeys;
import com.magrathea.trustengine.application.kms.signing.SigningResultReplayUnavailableException;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.BufferUnderflowException;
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
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Fixed immutable-name primary/recovery persistence for one logical reservation. */
final class RestrictedSigningReservationSegments {
    static final int SLOT_BYTES = RestrictedSigningResultSegments.SLOT_BYTES;
    static final int MAX_KEY_IDENTIFIER_BYTES = 128;
    static final String PRIMARY_SUFFIX = "-reservation-primary.slot";
    static final String RECOVERY_SUFFIX = "-reservation-recovery.slot";

    private static final String PREFIX = "signing-result-journal-v1-";
    private static final int ALLOCATION_MAGIC = 0x4d535241; // MSRA
    private static final short ALLOCATION_VERSION = 2;
    private static final int TRAILER_MAGIC = 0x4d535252; // MSRR
    private static final short TRAILER_VERSION = 1;
    private static final int DIGEST_BYTES = 32;
    private static final int METADATA_BYTES = 512;
    private static final int METADATA_MAC_BYTES = 32;
    private static final int TRAILER_BYTES = Integer.BYTES
            + Short.BYTES + Short.BYTES + Integer.BYTES + DIGEST_BYTES;
    private static final int METADATA_OFFSET = SLOT_BYTES - TRAILER_BYTES - METADATA_BYTES;
    private static final int MAX_OPERATION_ID_BYTES = 64;
    private static final int BINDING_TAG_BYTES = 32;
    private static final int COMMITMENT_BYTES = 64;
    private static final int INITIAL_TIME_NONCE_BYTES = 12;
    private static final int INITIAL_TIME_TAG_BITS = 128;
    private static final int MAX_ENCRYPTED_INITIAL_TIME_BYTES = 64;
    private static final byte TIMED_INITIAL_REQUEST = 1;
    private static final byte LEGACY_UNTIMED_REQUEST = 0;
    private static final byte[] LOCATOR_DOMAIN =
            SigningReservationTextEncoder.ascii("MAG_MSRJ_RESERVATION_LOCATOR_V1");
    private static final byte[] METADATA_DOMAIN =
            SigningReservationTextEncoder.ascii("MAG_MSRJ_RESERVATION_ALLOCATION_V2");
    private static final byte[] INITIAL_TIME_NONCE_DOMAIN =
            SigningReservationTextEncoder.ascii("MAG_MSRJ_RESERVATION_INITIAL_TIME_NONCE_V1");
    private static final byte[] INITIAL_TIME_AAD_DOMAIN =
            SigningReservationTextEncoder.ascii("MAG_MSRJ_RESERVATION_INITIAL_TIME_AAD_V1");
    private static final byte[] FILL_DOMAIN =
            SigningReservationTextEncoder.ascii("MAG_MSRJ_RESERVATION_FILL_V1");
    private static final byte[] COMMITMENT_DOMAIN =
            SigningReservationTextEncoder.ascii("MAG_MSRJ_RESERVATION_SEGMENT_COMMITMENT_V1");
    private static final Set<PosixFilePermission> FILE_PERMISSIONS =
            PosixFilePermissions.fromString("rw-------");

    private final Path directory;
    private final SigningResultJournalDurability durability;
    private final UserPrincipal processOwner;

    RestrictedSigningReservationSegments(
            Path directory,
            SigningResultJournalDurability durability,
            UserPrincipal processOwner) {
        this.directory = Objects.requireNonNull(directory, "directory");
        this.durability = Objects.requireNonNull(durability, "durability");
        this.processOwner = Objects.requireNonNull(processOwner, "processOwner");
    }

    String locator(SigningOperationId operationId) {
        MessageDigest digest = sha256Digest();
        digest.update(LOCATOR_DOMAIN);
        byte[] token = SigningReservationTextEncoder.ascii(operationId.token());
        digest.update(ByteBuffer.allocate(Integer.BYTES).putInt(token.length).array());
        digest.update(token);
        return HexFormat.of().formatHex(digest.digest());
    }

    void ensureAllocated(
            Allocation allocation,
            SigningResultJournalKeys keys) throws IOException, GeneralSecurityException {
        requireAllocation(allocation);
        createOrValidate(allocation, keys, Role.PRIMARY);
        createOrValidate(allocation, keys, Role.RECOVERY);
        durability.forceDirectory(directory);
    }

    Pair read(Allocation allocation, SigningResultJournalKeys keys)
            throws IOException, GeneralSecurityException {
        return read(allocation, keys, false);
    }

    Pair read(
            Allocation allocation,
            SigningResultJournalKeys keys,
            boolean reestablishDurability) throws IOException, GeneralSecurityException {
        requireAllocation(allocation);
        return new Pair(
                readSlot(allocation, keys, Role.PRIMARY, true, reestablishDurability),
                readSlot(allocation, keys, Role.RECOVERY, true, reestablishDurability));
    }

    List<StoredAllocation> readAll(
            SigningResultJournalKeyProvider keyProvider,
            boolean reestablishDurability) throws IOException, GeneralSecurityException {
        List<StoredAllocation> result = new ArrayList<>();
        for (String locator : locators()) {
            Path primaryPath = path(locator, Role.PRIMARY);
            Path recoveryPath = path(locator, Role.RECOVERY);
            if (!Files.exists(primaryPath, LinkOption.NOFOLLOW_LINKS)
                    || !Files.exists(recoveryPath, LinkOption.NOFOLLOW_LINKS)) {
                continue;
            }
            RawMetadata raw = rawMetadata(primaryPath);
            RawMetadata sibling = rawMetadata(recoveryPath);
            if (!raw.sameLogicalAllocation(sibling)
                    || raw.role() != Role.PRIMARY
                    || sibling.role() != Role.RECOVERY) {
                throw new SigningJournalIntegrityException();
            }
            SigningResultJournalKeys keys = historicalKeys(keyProvider, raw.keyIdentifier());
            Allocation allocation = raw.toAllocation(locator, keys);
            Pair pair = read(allocation, keys, reestablishDurability);
            result.add(new StoredAllocation(allocation, pair));
        }
        return List.copyOf(result);
    }

    Map<SigningOperationId, Instant> retainedInitialRequestTimes(
            SigningResultJournalKeyProvider keyProvider) throws IOException, GeneralSecurityException {
        Map<SigningOperationId, Instant> retained = new HashMap<>();
        for (StoredAllocation stored : readAll(keyProvider, false)) {
            Instant initialRequestTime = stored.allocation().initialRequestTime();
            if (initialRequestTime != null
                    && retained.putIfAbsent(
                                    stored.allocation().operationId(), initialRequestTime)
                            != null) {
                throw new SigningJournalIntegrityException();
            }
        }
        return Map.copyOf(retained);
    }

    Map<SigningOperationId, String> retainedKeyIdentifiers() throws IOException {
        Map<SigningOperationId, String> retained = new HashMap<>();
        for (String locator : locators()) {
            Path primaryPath = path(locator, Role.PRIMARY);
            Path recoveryPath = path(locator, Role.RECOVERY);
            RawMetadata primary = Files.exists(primaryPath, LinkOption.NOFOLLOW_LINKS)
                    ? rawMetadata(primaryPath)
                    : null;
            RawMetadata recovery = Files.exists(recoveryPath, LinkOption.NOFOLLOW_LINKS)
                    ? rawMetadata(recoveryPath)
                    : null;
            RawMetadata retainedMetadata = primary != null ? primary : recovery;
            if (retainedMetadata == null
                    || (primary != null && primary.role() != Role.PRIMARY)
                    || (recovery != null && recovery.role() != Role.RECOVERY)
                    || (primary != null && recovery != null
                            && !primary.sameLogicalAllocation(recovery))
                    || !locator(retainedMetadata.operationId()).equals(locator)) {
                throw new SigningJournalIntegrityException();
            }
            String prior = retained.putIfAbsent(
                    retainedMetadata.operationId(), retainedMetadata.keyIdentifier());
            if (prior != null && !prior.equals(retainedMetadata.keyIdentifier())) {
                throw new SigningJournalIntegrityException();
            }
        }
        return Map.copyOf(retained);
    }

    String commit(
            Allocation allocation,
            SigningResultJournalKeys keys,
            Role role,
            byte[] encryptedFrame) throws IOException, GeneralSecurityException {
        Pair pair = read(allocation, keys);
        Slot current = role == Role.PRIMARY ? pair.primary() : pair.recovery();
        if (current.status() != Status.EMPTY) {
            throw new SigningJournalIntegrityException();
        }
        if (role == Role.PRIMARY && pair.recovery().status() != Status.EMPTY) {
            throw new SigningJournalIntegrityException();
        }
        if (role == Role.RECOVERY && pair.primary().status() != Status.TORN) {
            throw new SigningJournalIntegrityException();
        }
        if (encryptedFrame.length == 0 || encryptedFrame.length > maximumFrameBytes()) {
            throw new SigningJournalIntegrityException();
        }

        byte[] fill = initialFill(allocation, keys, role);
        byte[] trailer = trailer(role, encryptedFrame);
        Path selected = path(allocation.locator(), role);
        try (FileChannel channel = open(selected, StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            verifyExactFill(channel, fill);
            channel.position(0L);
            durability.writeReservedReservation(
                    channel,
                    ByteBuffer.wrap(encryptedFrame),
                    SLOT_BYTES - TRAILER_BYTES,
                    ByteBuffer.wrap(trailer));
            durability.forceReservationCommit(channel);
        }
        return commitment(encryptedFrame, trailer);
    }

    byte[] assignedNonce(
            SigningResultJournalKeys keys,
            Allocation allocation,
            Role role,
            int nonceBytes) throws GeneralSecurityException, IOException {
        return Arrays.copyOf(keyedBytes(
                keys.requestBindingKey(), allocation, role, nonceBytes, (byte) 0x4e), nonceBytes);
    }

    long allocatedCapacity() throws IOException {
        return Math.multiplyExact((long) segmentPaths().size(), SLOT_BYTES);
    }

    int allocationCount() throws IOException {
        return locators().size();
    }

    long additionalCapacityRequired(String locator) {
        long missingSlots = Arrays.stream(Role.values())
                .map(role -> path(locator, role))
                .filter(path -> !Files.exists(path, LinkOption.NOFOLLOW_LINKS))
                .count();
        return Math.multiplyExact(missingSlots, SLOT_BYTES);
    }

    static boolean isReservationSegmentName(String name) {
        return locatorFromName(name, Role.PRIMARY) != null
                || locatorFromName(name, Role.RECOVERY) != null;
    }

    private void createOrValidate(
            Allocation allocation,
            SigningResultJournalKeys keys,
            Role role) throws IOException, GeneralSecurityException {
        Path selected = path(allocation.locator(), role);
        byte[] fill = initialFill(allocation, keys, role);
        boolean created = false;
        try {
            Files.createFile(selected, PosixFilePermissions.asFileAttribute(FILE_PERMISSIONS));
            created = true;
        } catch (FileAlreadyExistsException existing) {
            // Exact immutable allocation is validated below and is never replaced.
        }
        if (created) {
            try (FileChannel channel = open(selected, StandardOpenOption.READ, StandardOpenOption.WRITE);
                    var ignored = channel.lock()) {
                writeFully(channel, ByteBuffer.wrap(fill));
                durability.forceReservedCapacity(channel);
            }
        } else {
            readSlot(allocation, keys, role, true, false);
        }
        verifyBoundary(selected, true);
    }

    private Slot readSlot(
            Allocation allocation,
            SigningResultJournalKeys keys,
            Role role,
            boolean requireFullAllocation,
            boolean reestablishDurability) throws IOException, GeneralSecurityException {
        Path selected = path(allocation.locator(), role);
        verifyBoundary(selected, requireFullAllocation);
        byte[] stored = readExactSlot(selected);
        byte[] fill = initialFill(allocation, keys, role);
        verifyMetadata(stored, allocation, keys, role);
        if (MessageDigest.isEqual(stored, fill)) {
            return new Slot(Status.EMPTY, null, null);
        }

        int trailerOffset = SLOT_BYTES - TRAILER_BYTES;
        byte[] storedTrailer = Arrays.copyOfRange(stored, trailerOffset, SLOT_BYTES);
        byte[] fillTrailer = Arrays.copyOfRange(fill, trailerOffset, SLOT_BYTES);
        if (MessageDigest.isEqual(storedTrailer, fillTrailer)) {
            requireOnlyFrameRegionChanged(stored, fill);
            return new Slot(Status.TORN, null, null);
        }

        int frameBytes = declaredFrameBytes(stored);
        byte[] frame = Arrays.copyOf(stored, frameBytes);
        byte[] expectedTrailer = trailer(role, frame);
        if (!MessageDigest.isEqual(storedTrailer, expectedTrailer)) {
            if (isTrailingPrefix(storedTrailer, expectedTrailer, fillTrailer)) {
                requireOnlyFrameRegionChanged(stored, fill);
                return new Slot(Status.TORN, null, null);
            }
            throw new SigningJournalIntegrityException();
        }
        if (!MessageDigest.isEqual(
                Arrays.copyOfRange(stored, frameBytes, METADATA_OFFSET),
                Arrays.copyOfRange(fill, frameBytes, METADATA_OFFSET))) {
            throw new SigningJournalIntegrityException();
        }
        if (reestablishDurability) {
            try (FileChannel channel = open(
                            selected, StandardOpenOption.READ, StandardOpenOption.WRITE);
                    var ignored = channel.lock()) {
                durability.forceReservationCommit(channel);
            }
        }
        return new Slot(Status.COMMITTED, frame, commitment(frame, expectedTrailer));
    }

    private static void requireOnlyFrameRegionChanged(byte[] stored, byte[] fill) {
        if (!MessageDigest.isEqual(
                Arrays.copyOfRange(stored, METADATA_OFFSET, SLOT_BYTES),
                Arrays.copyOfRange(fill, METADATA_OFFSET, SLOT_BYTES))) {
            throw new SigningJournalIntegrityException();
        }
    }

    private byte[] initialFill(
            Allocation allocation,
            SigningResultJournalKeys keys,
            Role role) throws GeneralSecurityException, IOException {
        byte[] fill = keyedBytes(
                keys.requestBindingKey(), allocation, role, SLOT_BYTES, (byte) 0x46);
        byte[] metadata = metadata(allocation, keys, role);
        System.arraycopy(metadata, 0, fill, METADATA_OFFSET, metadata.length);
        return fill;
    }

    // @TODO: replace with proper FORMAT parser/encoder
    private static byte[] metadata(
            Allocation allocation,
            SigningResultJournalKeys keys,
            Role role) throws GeneralSecurityException, IOException {
        ByteArrayOutputStream encoded = new ByteArrayOutputStream();
        try (DataOutputStream output = new DataOutputStream(encoded)) {
            output.writeInt(ALLOCATION_MAGIC);
            output.writeShort(ALLOCATION_VERSION);
            output.writeShort(role.identity());
            output.writeInt(allocation.terminalCapacityBytes());
            writeBounded(output, SigningReservationTextEncoder.utf8(
                    keys.keyIdentifier(), MAX_KEY_IDENTIFIER_BYTES, "key identifier"),
                    MAX_KEY_IDENTIFIER_BYTES);
            writeBounded(output, SigningReservationTextEncoder.ascii(allocation.operationId().token()),
                    MAX_OPERATION_ID_BYTES);
            writeBounded(output, allocation.requestBindingTag(), BINDING_TAG_BYTES);
            writeBounded(output, SigningReservationTextEncoder.ascii(allocation.reservationCommitment()),
                    COMMITMENT_BYTES);
            writeBounded(
                    output,
                    encryptInitialRequestTime(allocation, keys),
                    MAX_ENCRYPTED_INITIAL_TIME_BYTES);
        }
        byte[] prefix = encoded.toByteArray();
        if (prefix.length + METADATA_MAC_BYTES > METADATA_BYTES) {
            throw new SigningJournalIntegrityException();
        }
        ByteBuffer result = ByteBuffer.allocate(METADATA_BYTES);
        result.put(prefix);
        result.position(METADATA_BYTES - METADATA_MAC_BYTES);
        result.put(hmac(keys.requestBindingKey(), METADATA_DOMAIN, prefix));
        return result.array();
    }

    // @TODO: replace with proper FORMAT parser/encoder
    private RawMetadata rawMetadata(Path path) throws IOException {
        verifyBoundary(path, true);
        byte[] stored = readExactSlot(path);
        try {
            ByteBuffer input = ByteBuffer.wrap(stored, METADATA_OFFSET, METADATA_BYTES).slice();
            if (input.getInt() != ALLOCATION_MAGIC || input.getShort() != ALLOCATION_VERSION) {
                throw new SigningJournalIntegrityException();
            }
            Role role = Role.fromIdentity(input.getShort());
            int capacity = input.getInt();
            String keyIdentifier = SigningReservationTextDecoder.utf8(
                    readBounded(input, MAX_KEY_IDENTIFIER_BYTES), MAX_KEY_IDENTIFIER_BYTES);
            SigningOperationId operationId = new SigningOperationId(SigningReservationTextDecoder.ascii(
                    readBounded(input, MAX_OPERATION_ID_BYTES)));
            byte[] bindingTag = readBounded(input, BINDING_TAG_BYTES);
            String commitment = SigningReservationTextDecoder.ascii(
                    readBounded(input, COMMITMENT_BYTES));
            byte[] encryptedInitialRequestTime =
                    readBounded(input, MAX_ENCRYPTED_INITIAL_TIME_BYTES);
            int prefixBytes = input.position();
            byte[] prefix = Arrays.copyOfRange(
                    stored, METADATA_OFFSET, METADATA_OFFSET + prefixBytes);
            byte[] mac = Arrays.copyOfRange(
                    stored,
                    METADATA_OFFSET + METADATA_BYTES - METADATA_MAC_BYTES,
                    METADATA_OFFSET + METADATA_BYTES);
            if (bindingTag.length != BINDING_TAG_BYTES
                    || !commitment.matches("[0-9a-f]{64}")) {
                throw new SigningJournalIntegrityException();
            }
            return new RawMetadata(
                    role,
                    capacity,
                    keyIdentifier,
                    operationId,
                    bindingTag,
                    commitment,
                    encryptedInitialRequestTime,
                    prefix,
                    mac);
        } catch (BufferUnderflowException | IllegalArgumentException failure) {
            throw new SigningJournalIntegrityException();
        }
    }

    private static void verifyMetadata(
            byte[] stored,
            Allocation allocation,
            SigningResultJournalKeys keys,
            Role role) throws GeneralSecurityException, IOException {
        RawMetadata raw = rawMetadataBytes(stored);
        byte[] expectedMetadata = metadata(allocation, keys, role);
        byte[] storedMetadata = Arrays.copyOfRange(
                stored, METADATA_OFFSET, METADATA_OFFSET + METADATA_BYTES);
        if (raw.role() != role
                || raw.terminalCapacityBytes() != allocation.terminalCapacityBytes()
                || !raw.keyIdentifier().equals(keys.keyIdentifier())
                || !raw.operationId().equals(allocation.operationId())
                || !MessageDigest.isEqual(raw.requestBindingTag(), allocation.requestBindingTag())
                || !raw.reservationCommitment().equals(allocation.reservationCommitment())
                || !MessageDigest.isEqual(storedMetadata, expectedMetadata)
                || !MessageDigest.isEqual(
                        raw.mac(), hmac(keys.requestBindingKey(), METADATA_DOMAIN, raw.prefix()))) {
            throw new SigningJournalIntegrityException();
        }
    }

    // @TODO: replace with proper FORMAT parser/encoder
    private static RawMetadata rawMetadataBytes(byte[] stored) {
        try {
            ByteBuffer input = ByteBuffer.wrap(stored, METADATA_OFFSET, METADATA_BYTES).slice();
            if (input.getInt() != ALLOCATION_MAGIC || input.getShort() != ALLOCATION_VERSION) {
                throw new SigningJournalIntegrityException();
            }
            Role role = Role.fromIdentity(input.getShort());
            int capacity = input.getInt();
            String keyIdentifier = SigningReservationTextDecoder.utf8(
                    readBounded(input, MAX_KEY_IDENTIFIER_BYTES), MAX_KEY_IDENTIFIER_BYTES);
            SigningOperationId operationId = new SigningOperationId(SigningReservationTextDecoder.ascii(
                    readBounded(input, MAX_OPERATION_ID_BYTES)));
            byte[] bindingTag = readBounded(input, BINDING_TAG_BYTES);
            String commitment = SigningReservationTextDecoder.ascii(
                    readBounded(input, COMMITMENT_BYTES));
            byte[] encryptedInitialRequestTime =
                    readBounded(input, MAX_ENCRYPTED_INITIAL_TIME_BYTES);
            int prefixBytes = input.position();
            byte[] prefix = Arrays.copyOfRange(
                    stored, METADATA_OFFSET, METADATA_OFFSET + prefixBytes);
            byte[] mac = Arrays.copyOfRange(
                    stored,
                    METADATA_OFFSET + METADATA_BYTES - METADATA_MAC_BYTES,
                    METADATA_OFFSET + METADATA_BYTES);
            return new RawMetadata(
                    role,
                    capacity,
                    keyIdentifier,
                    operationId,
                    bindingTag,
                    commitment,
                    encryptedInitialRequestTime,
                    prefix,
                    mac);
        } catch (BufferUnderflowException | IllegalArgumentException failure) {
            throw new SigningJournalIntegrityException();
        }
    }

    private Set<String> locators() throws IOException {
        Map<String, Set<Role>> found = new HashMap<>();
        for (Path path : segmentPaths()) {
            String name = path.getFileName().toString();
            Role role = name.endsWith(PRIMARY_SUFFIX) ? Role.PRIMARY : Role.RECOVERY;
            String locator = locatorFromName(name, role);
            if (locator == null || !found.computeIfAbsent(locator, ignored -> new HashSet<>()).add(role)) {
                throw new SigningJournalIntegrityException();
            }
        }
        return Set.copyOf(found.keySet());
    }

    private List<Path> segmentPaths() throws IOException {
        try (var paths = Files.list(directory)) {
            return paths.filter(path -> isReservationSegmentName(
                            path.getFileName().toString()))
                    .sorted()
                    .toList();
        }
    }

    private static String locatorFromName(String name, Role role) {
        String suffix = role.suffix();
        if (!name.startsWith(PREFIX) || !name.endsWith(suffix)) {
            return null;
        }
        String locator = name.substring(PREFIX.length(), name.length() - suffix.length());
        return locator.matches("[0-9a-f]{64}") ? locator : null;
    }

    private Path path(String locator, Role role) {
        if (locator == null || !locator.matches("[0-9a-f]{64}")) {
            throw new SigningJournalIntegrityException();
        }
        return directory.resolve(PREFIX + locator + role.suffix());
    }

    private void verifyBoundary(Path path, boolean requireFullAllocation) throws IOException {
        BasicFileAttributes attributes = attributes(path);
        if (!attributes.isRegularFile() || attributes.isSymbolicLink()) {
            throw new SigningJournalIntegrityException();
        }
        var posix = Files.readAttributes(
                path, java.nio.file.attribute.PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        Object linkCount = Files.getAttribute(path, "unix:nlink", LinkOption.NOFOLLOW_LINKS);
        if (!posix.permissions().equals(FILE_PERMISSIONS)
                || !posix.owner().equals(processOwner)
                || !(linkCount instanceof Number links)
                || links.longValue() != 1L
                || attributes.size() > SLOT_BYTES
                || (requireFullAllocation && attributes.size() != SLOT_BYTES)) {
            throw new SigningJournalIntegrityException();
        }
    }

    private FileChannel open(Path path, StandardOpenOption... options) throws IOException {
        BasicFileAttributes before = attributes(path);
        Set<OpenOption> noFollow = new HashSet<>(Arrays.asList(options));
        noFollow.add(LinkOption.NOFOLLOW_LINKS);
        FileChannel channel = FileChannel.open(path, noFollow);
        BasicFileAttributes after = attributes(path);
        if (before.fileKey() == null || !before.fileKey().equals(after.fileKey())) {
            channel.close();
            throw new SigningJournalIntegrityException();
        }
        return channel;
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
        return Math.min(RestrictedLocalSigningResultJournalAdapter.MAX_FRAME_BYTES, METADATA_OFFSET);
    }

    private static boolean isTrailingPrefix(byte[] actual, byte[] expected, byte[] fill) {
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

    // @TODO: replace with proper FORMAT parser/encoder
    private static byte[] keyedBytes(
            byte[] key,
            Allocation allocation,
            Role role,
            int length,
            byte purpose) throws GeneralSecurityException, IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream(length);
        for (int counter = 0; output.size() < length; counter++) {
            ByteArrayOutputStream inputBytes = new ByteArrayOutputStream();
            try (DataOutputStream input = new DataOutputStream(inputBytes)) {
                input.writeInt(FILL_DOMAIN.length);
                input.write(FILL_DOMAIN);
                input.writeByte(purpose);
                input.writeShort(role.identity());
                input.writeInt(allocation.locator().length());
                input.write(SigningReservationTextEncoder.ascii(allocation.locator()));
                input.writeInt(allocation.reservationCommitment().length());
                input.write(SigningReservationTextEncoder.ascii(allocation.reservationCommitment()));
                input.writeInt(counter);
            }
            byte[] block = hmac(key, new byte[0], inputBytes.toByteArray());
            output.write(block, 0, Math.min(block.length, length - output.size()));
        }
        return output.toByteArray();
    }

    private static byte[] hmac(byte[] key, byte[] domain, byte[] value)
            throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        mac.update(domain);
        return mac.doFinal(value);
    }

    // @TODO: replace with proper FORMAT parser/encoder
    private static byte[] encryptInitialRequestTime(
            Allocation allocation,
            SigningResultJournalKeys keys) throws GeneralSecurityException {
        byte[] plaintext = allocation.initialRequestTime() == null
                ? new byte[] {LEGACY_UNTIMED_REQUEST}
                : ByteBuffer.allocate(Byte.BYTES + Long.BYTES + Integer.BYTES)
                        .put(TIMED_INITIAL_REQUEST)
                        .putLong(allocation.initialRequestTime().getEpochSecond())
                        .putInt(allocation.initialRequestTime().getNano())
                        .array();
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(
                Cipher.ENCRYPT_MODE,
                new SecretKeySpec(keys.encryptionKey(), "AES"),
                new GCMParameterSpec(
                        INITIAL_TIME_TAG_BITS,
                        initialTimeNonce(allocation.reservationCommitment(), keys)));
        cipher.updateAAD(initialTimeAad(allocation.reservationCommitment()));
        return cipher.doFinal(plaintext);
    }

    // @TODO: replace with proper FORMAT parser/encoder
    private static Instant decryptInitialRequestTime(
            RawMetadata raw,
            SigningResultJournalKeys keys) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(
                Cipher.DECRYPT_MODE,
                new SecretKeySpec(keys.encryptionKey(), "AES"),
                new GCMParameterSpec(
                        INITIAL_TIME_TAG_BITS,
                        initialTimeNonce(raw.reservationCommitment(), keys)));
        cipher.updateAAD(initialTimeAad(raw.reservationCommitment()));
        byte[] plaintext;
        try {
            plaintext = cipher.doFinal(raw.encryptedInitialRequestTime());
        } catch (AEADBadTagException authenticationFailure) {
            throw new SigningJournalIntegrityException();
        }
        try {
            ByteBuffer input = ByteBuffer.wrap(plaintext);
            byte version = input.get();
            if (version == LEGACY_UNTIMED_REQUEST && !input.hasRemaining()) {
                return null;
            }
            if (version != TIMED_INITIAL_REQUEST
                    || input.remaining() != Long.BYTES + Integer.BYTES) {
                throw new SigningJournalIntegrityException();
            }
            return Instant.ofEpochSecond(input.getLong(), input.getInt());
        } catch (BufferUnderflowException | IllegalArgumentException failure) {
            throw new SigningJournalIntegrityException();
        }
    }

    private static byte[] initialTimeNonce(
            String reservationCommitment,
            SigningResultJournalKeys keys) throws GeneralSecurityException {
        return Arrays.copyOf(
                hmac(
                        keys.requestBindingKey(),
                        INITIAL_TIME_NONCE_DOMAIN,
                        SigningReservationTextEncoder.ascii(reservationCommitment)),
                INITIAL_TIME_NONCE_BYTES);
    }

    private static byte[] initialTimeAad(String reservationCommitment) {
        ByteBuffer aad = ByteBuffer.allocate(
                INITIAL_TIME_AAD_DOMAIN.length + COMMITMENT_BYTES);
        return aad.put(INITIAL_TIME_AAD_DOMAIN)
                .put(SigningReservationTextEncoder.ascii(reservationCommitment))
                .array();
    }

    private static SigningResultJournalKeys historicalKeys(
            SigningResultJournalKeyProvider provider,
            String keyIdentifier) {
        try {
            SigningResultJournalKeys keys = provider.historicalKeysFor(keyIdentifier);
            if (keys == null || !keys.keyIdentifier().equals(keyIdentifier)) {
                throw new SigningResultReplayUnavailableException();
            }
            return keys;
        } catch (RuntimeException unavailable) {
            throw new SigningResultReplayUnavailableException();
        }
    }

    private static void requireAllocation(Allocation allocation) {
        if (allocation == null
                || !allocation.locator().matches("[0-9a-f]{64}")
                || !allocation.reservationCommitment().matches("[0-9a-f]{64}")
                || allocation.requestBindingTag().length != BINDING_TAG_BYTES
                || allocation.terminalCapacityBytes() != 2 * RestrictedSigningResultSegments.SLOT_BYTES) {
            throw new SigningJournalIntegrityException();
        }
    }

    private static byte[] readBounded(ByteBuffer input, int maximum) {
        int length = Short.toUnsignedInt(input.getShort());
        if (length == 0 || length > maximum || input.remaining() < length) {
            throw new SigningJournalIntegrityException();
        }
        byte[] value = new byte[length];
        input.get(value);
        return value;
    }

    private static void writeBounded(DataOutputStream output, byte[] value, int maximum)
            throws IOException {
        if (value.length == 0 || value.length > maximum) {
            throw new SigningJournalIntegrityException();
        }
        output.writeShort(value.length);
        output.write(value);
    }

    private byte[] readExactSlot(Path path) throws IOException {
        ByteBuffer stored = ByteBuffer.allocate(SLOT_BYTES);
        try (FileChannel channel = open(path, StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            while (stored.hasRemaining()) {
                int read = channel.read(stored);
                if (read < 0) {
                    break;
                }
            }
            if (stored.hasRemaining() || channel.size() != SLOT_BYTES) {
                throw new SigningJournalIntegrityException();
            }
        }
        return stored.array();
    }

    private static void verifyExactFill(FileChannel channel, byte[] fill) throws IOException {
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
        PRIMARY((short) 5, PRIMARY_SUFFIX),
        RECOVERY((short) 6, RECOVERY_SUFFIX);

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

        static Role fromIdentity(short identity) {
            return Arrays.stream(values())
                    .filter(role -> role.identity == identity)
                    .findFirst()
                    .orElseThrow(SigningJournalIntegrityException::new);
        }
    }

    enum Status {
        EMPTY,
        TORN,
        COMMITTED
    }

    record Allocation(
            String locator,
            SigningOperationId operationId,
            String keyIdentifier,
            byte[] requestBindingTag,
            int terminalCapacityBytes,
            String reservationCommitment,
            Instant initialRequestTime) {
        Allocation {
            requestBindingTag = requestBindingTag.clone();
        }

        @Override
        public byte[] requestBindingTag() {
            return requestBindingTag.clone();
        }
    }

    record Slot(Status status, byte[] frame, String physicalCommitment) {
    }

    record Pair(Slot primary, Slot recovery) {
    }

    record StoredAllocation(Allocation allocation, Pair pair) {
    }

    private record RawMetadata(
            Role role,
            int terminalCapacityBytes,
            String keyIdentifier,
            SigningOperationId operationId,
            byte[] requestBindingTag,
            String reservationCommitment,
            byte[] encryptedInitialRequestTime,
            byte[] prefix,
            byte[] mac) {
        boolean sameLogicalAllocation(RawMetadata other) {
            return terminalCapacityBytes == other.terminalCapacityBytes
                    && keyIdentifier.equals(other.keyIdentifier)
                    && operationId.equals(other.operationId)
                    && MessageDigest.isEqual(requestBindingTag, other.requestBindingTag)
                    && reservationCommitment.equals(other.reservationCommitment)
                    && MessageDigest.isEqual(
                            encryptedInitialRequestTime,
                            other.encryptedInitialRequestTime);
        }

        Allocation toAllocation(
                String locator,
                SigningResultJournalKeys keys) throws GeneralSecurityException {
            return new Allocation(
                    locator,
                    operationId,
                    keyIdentifier,
                    requestBindingTag,
                    terminalCapacityBytes,
                    reservationCommitment,
                    decryptInitialRequestTime(this, keys));
        }
    }
}
