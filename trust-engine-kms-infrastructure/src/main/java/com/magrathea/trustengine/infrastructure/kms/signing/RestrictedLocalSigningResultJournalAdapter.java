package com.magrathea.trustengine.infrastructure.kms.signing;

import com.magrathea.trustengine.application.kms.signing.CommittedAuditedSigningOperation;
import com.magrathea.trustengine.application.kms.signing.CommittedSigningOperation;
import com.magrathea.trustengine.application.kms.signing.CommittedSigningReservation;
import com.magrathea.trustengine.application.kms.signing.SigningJournalCapacityExhaustedException;
import com.magrathea.trustengine.application.kms.signing.SigningJournalIntegrityException;
import com.magrathea.trustengine.application.kms.signing.SigningOperationIdConflictException;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournal;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeyProvider;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeys;
import com.magrathea.trustengine.application.kms.signing.SigningResultReplayUnavailableException;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.signing.SigningFailureResult;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;
import com.magrathea.trustengine.kms.signing.SigningUncertainResult;
import java.io.IOException;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.attribute.UserPrincipal;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;
import javax.crypto.AEADBadTagException;

/**
 * Owner-only, no-follow, bounded local AES-256-GCM signing-result journal.
 *
 * <p>The adapter stores only an authenticated operation identity and request-binding HMAC in
 * cleartext framing. Exact terminal payloads are ciphertext. Each durable reservation physically
 * fills immutable-name primary and recovery reservation and terminal segment slots before its
 * reservation frame commits. Reservations no longer append to the main file: a complete primary
 * reservation is re-forced unchanged after a failed force report, while a torn primary is preserved
 * and exact retry commits the same authenticated logical reservation in its sibling recovery slot.
 * A complete primary result is likewise re-forced unchanged; restart preserves a torn primary
 * result and may commit uncertainty only in its sibling recovery slot. The files remain one bounded
 * logical journal and no committed or torn v1 evidence is truncated, replaced, rewritten, or
 * reclaimed.
 * This is a restricted local replay store, not an audit archive, WORM storage, rollback protection,
 * or a signing coordinator.</p>
 *
 * <p>Traceability: UC-KMS-SIGN, REQ-KMS-KEY-AUDIT-009 through REQ-KMS-KEY-AUDIT-011,
 * REQ-KMS-KEY-AUDIT-015 through REQ-KMS-KEY-AUDIT-017, ADR-0011;
 * {@code features/kms/key-audit.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class RestrictedLocalSigningResultJournalAdapter implements SigningResultJournal {
    public static final String FILE_NAME = "signing-result-journal-v1.bin";
    public static final int MAX_FRAME_BYTES = JournalFrameCipher.MAX_FRAME_BYTES;
    public static final long MAX_JOURNAL_BYTES = JournalCapacityManager.MAX_JOURNAL_BYTES;
    public static final int MAX_RECORDS = JournalCapacityManager.MAX_RECORDS;
    public static final int SEGMENT_SLOT_BYTES = RestrictedSigningResultSegments.SLOT_BYTES;
    public static final String PRIMARY_SEGMENT_SUFFIX =
            RestrictedSigningResultSegments.PRIMARY_SUFFIX;
    public static final String RECOVERY_SEGMENT_SUFFIX =
            RestrictedSigningResultSegments.RECOVERY_SUFFIX;
    public static final String PRIMARY_RESERVATION_SUFFIX =
            RestrictedSigningReservationSegments.PRIMARY_SUFFIX;
    public static final String RECOVERY_RESERVATION_SUFFIX =
            RestrictedSigningReservationSegments.RECOVERY_SUFFIX;

    private final Path directory;
    private final Path journal;
    private final SigningResultJournalKeyProvider keyProvider;
    private final SecureRandom secureRandom;
    private final SigningResultJournalDurability durability;
    private final JournalCapacityManager capacityManager;
    private final JournalIntegrityVerifier integrityVerifier;
    private final JournalFrameCipher cipher;
    private final JournalSegmentReader segmentReader;
    private final JournalSegmentWriter segmentWriter;
    private final ReentrantLock processLock;
    private final RestrictedSigningResultSegments segments;
    private final RestrictedSigningReservationSegments reservationSegments;

    public RestrictedLocalSigningResultJournalAdapter(
            Path directory,
            SigningResultJournalKeyProvider keyProvider) {
        this(
                directory,
                keyProvider,
                new SecureRandom(),
                new FileChannelSigningResultJournalDurability(),
                MAX_JOURNAL_BYTES);
    }

    public RestrictedLocalSigningResultJournalAdapter(
            Path directory,
            SigningResultJournalKeyProvider keyProvider,
            long maximumJournalBytes) {
        this(
                directory,
                keyProvider,
                new SecureRandom(),
                new FileChannelSigningResultJournalDurability(),
                maximumJournalBytes);
    }

    public RestrictedLocalSigningResultJournalAdapter(
            Path directory,
            SigningResultJournalKeyProvider keyProvider,
            SigningResultJournalDurability durability) {
        this(directory, keyProvider, new SecureRandom(), durability, MAX_JOURNAL_BYTES);
    }

    RestrictedLocalSigningResultJournalAdapter(
            Path directory,
            SigningResultJournalKeyProvider keyProvider,
            SecureRandom secureRandom) {
        this(
                directory,
                keyProvider,
                secureRandom,
                new FileChannelSigningResultJournalDurability(),
                MAX_JOURNAL_BYTES);
    }

    private RestrictedLocalSigningResultJournalAdapter(
            Path directory,
            SigningResultJournalKeyProvider keyProvider,
            SecureRandom secureRandom,
            SigningResultJournalDurability durability,
            long maximumJournalBytes) {
        this.directory = Objects.requireNonNull(directory, "directory")
                .toAbsolutePath().normalize();
        this.journal = this.directory.resolve(FILE_NAME);
        this.keyProvider = Objects.requireNonNull(keyProvider, "keyProvider");
        this.secureRandom = Objects.requireNonNull(secureRandom, "secureRandom");
        this.durability = Objects.requireNonNull(durability, "durability");
        this.capacityManager = new JournalCapacityManager(maximumJournalBytes);
        this.cipher = new JournalFrameCipher(secureRandom);
        this.processLock = PROCESS_LOCKS.computeIfAbsent(journal,
                ignored -> new ReentrantLock());
        this.segments = new RestrictedSigningResultSegments(
                this.directory, this.durability, resolveProcessOwner());
        this.reservationSegments = new RestrictedSigningReservationSegments(
                this.directory, this.durability, resolveProcessOwner());
        this.integrityVerifier = new JournalIntegrityVerifier(
                this.directory, this.journal, resolveProcessOwner());
        this.segmentReader = new JournalSegmentReader(
                this.segments, this.reservationSegments, this.cipher);
        this.segmentWriter = new JournalSegmentWriter(
                this.segments, this.reservationSegments, this.cipher);

        processLock.lock();
        try {
            integrityVerifier.ensureRestrictedDirectory(
                    (FileChannelSigningResultJournalDurability) this.durability);
            integrityVerifier.ensureDurableJournal(
                    (FileChannelSigningResultJournalDurability) this.durability);
            try (FileChannel channel = openJournal(
                    StandardOpenOption.READ, StandardOpenOption.WRITE);
                    var ignored = channel.lock()) {
                try {
                    parseComplete(channel, true);
                } catch (SigningResultReplayUnavailableException unavailable) {
                    scanRetainedKeyIdentifiers(channel);
                }
            }
        } catch (SigningJournalIntegrityException integrityFailure) {
            throw integrityFailure;
        } catch (IOException | GeneralSecurityException failure) {
            throw new SigningResultJournalFailure(
                    "Cannot initialize restricted signing-result journal", failure);
        } finally {
            processLock.unlock();
        }
    }

    @Override
    public void reserve(SigningRequestBinding binding) {
        appendReservation(binding, null);
    }

    @Override
    public String reserveAudited(
            SigningRequestBinding binding,
            Instant initialRequestTime) {
        return appendReservation(
                binding,
                Objects.requireNonNull(initialRequestTime, "initialRequestTime"));
    }

    private String appendReservation(
            SigningRequestBinding binding,
            Instant initialRequestTime) {
        Objects.requireNonNull(binding, "binding");
        processLock.lock();
        try (FileChannel channel = openJournal(
                StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            ParsedJournal parsed = parseComplete(channel);
            CommittedResult occupied = parsed.records().stream()
                    .filter(record -> record.operationId().equals(binding.operationId()))
                    .findFirst()
                    .orElse(null);
            if (occupied != null) {
                SigningResultJournalKeys occupiedKeys =
                        requireKeys(occupied.keyIdentifier());
                byte[] requestedTag = cipher.requestBindingTag(
                        binding, occupiedKeys.requestBindingKey());
                if (!MessageDigest.isEqual(
                        requestedTag, occupied.requestBindingTag())) {
                    throw new SigningOperationIdConflictException();
                }
                if (!occupied.reservation()) {
                    throw new SigningResultJournalFailure(
                            "A terminal result already occupies this signing operation");
                }
                if (!Objects.equals(
                        initialRequestTime, occupied.initialRequestTime())) {
                    throw new SigningJournalIntegrityException();
                }
                return occupied.frameCommitment();
            }
            if (operationCount(parsed) >= MAX_RECORDS
                    || segmentReader.allocationCount() >= MAX_RECORDS) {
                throw new SigningJournalCapacityExhaustedException();
            }

            String retainedKeyIdentifier = segmentReader.retainedKeyIdentifiers()
                    .get(binding.operationId());
            SigningResultJournalKeys keys = retainedKeyIdentifier == null
                    ? requireCurrentKeys()
                    : requireKeys(retainedKeyIdentifier);
            byte[] bindingTag = cipher.requestBindingTag(
                    binding, keys.requestBindingKey());
            String locator = segmentReader.locator(binding.operationId());
            String reservationCommitment = cipher.fixedReservationCommitment(
                    keys.keyIdentifier(),
                    binding.operationId(),
                    bindingTag,
                    2 * SEGMENT_SLOT_BYTES,
                    initialRequestTime);

            RestrictedSigningReservationSegments.Allocation allocation =
                    new RestrictedSigningReservationSegments.Allocation(
                            locator,
                            binding.operationId(),
                            keys.keyIdentifier(),
                            bindingTag,
                            2 * SEGMENT_SLOT_BYTES,
                            reservationCommitment,
                            initialRequestTime);

            long additionalCapacity = Math.addExact(
                    segmentReader.additionalReservationCapacity(locator),
                    segmentReader.additionalSegmentCapacity(reservationCommitment));
            capacityManager.checkProjected(
                    channel.size(),
                    additionalCapacity,
                    0L);

            segmentWriter.ensureAllocated(allocation, keys);
            segmentWriter.reserveSegment(reservationCommitment, keys);
            RestrictedSigningReservationSegments.Pair pair =
                    segmentReader.readReservationPair(allocation, keys);
            RestrictedSigningReservationSegments.Role role;
            if (pair.primary().status()
                    == RestrictedSigningReservationSegments.Status.EMPTY) {
                role = RestrictedSigningReservationSegments.Role.PRIMARY;
            } else if (pair.primary().status()
                            == RestrictedSigningReservationSegments.Status.TORN
                    && pair.recovery().status()
                            == RestrictedSigningReservationSegments.Status.EMPTY) {
                role = RestrictedSigningReservationSegments.Role.RECOVERY;
            } else {
                throw new SigningJournalIntegrityException();
            }
            byte[] nonce = segmentReader.assignedReservationNonce(
                    keys, allocation, role, JournalFrameCipher.GCM_NONCE_BYTES);
            byte[] frame = cipher.encryptFrame(
                    0L,
                    role.identity(),
                    binding.operationId(),
                    bindingTag,
                    cipher.encodeReservationPayload(initialRequestTime),
                    nonce,
                    keys);
            segmentWriter.commitReservation(allocation, keys, role, frame);
            return reservationCommitment;
        } catch (SigningJournalIntegrityException
                | SigningJournalCapacityExhaustedException
                | SigningOperationIdConflictException
                | SigningResultJournalFailure failure) {
            throw failure;
        } catch (IOException | GeneralSecurityException | ArithmeticException failure) {
            throw new SigningResultJournalFailure(
                    "Cannot reserve signing terminal-result capacity", failure);
        } finally {
            processLock.unlock();
        }
    }

    @Override
    public void commit(SigningRequestBinding binding, SigningTerminalResult result) {
        appendTerminal(binding, result, null, null, null);
    }

    @Override
    public String commitAudited(
            SigningRequestBinding binding,
            SigningTerminalResult result,
            String intentCommitment,
            Instant initialRequestTime,
            Instant completionTime) {
        try {
            cipher.requireCommitment(intentCommitment);
            return appendTerminal(
                    binding,
                    result,
                    intentCommitment,
                    Objects.requireNonNull(initialRequestTime, "initialRequestTime"),
                    Objects.requireNonNull(completionTime, "completionTime"));
        } catch (IOException failure) {
            throw new SigningResultJournalFailure(
                    "Cannot durably commit signing terminal result", failure);
        }
    }

    private String appendTerminal(
            SigningRequestBinding binding,
            SigningTerminalResult result,
            String intentCommitment,
            Instant initialRequestTime,
            Instant completionTime) {
        Objects.requireNonNull(binding, "binding");
        Objects.requireNonNull(result, "result");
        processLock.lock();
        try (FileChannel channel = openJournal(
                StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            ParsedJournal parsed = parseComplete(channel);
            if (parsed.records().stream().anyMatch(record ->
                    !record.reservation()
                            && record.operationId().equals(binding.operationId()))) {
                throw new SigningResultJournalFailure(
                        "A terminal result already occupies this signing operation");
            }
            CommittedResult reservation = parsed.records().stream()
                    .filter(record -> record.reservation()
                            && record.operationId().equals(binding.operationId()))
                    .findFirst()
                    .orElse(null);
            if (intentCommitment != null
                    && (reservation == null
                            || !initialRequestTime.equals(
                                    reservation.initialRequestTime()))) {
                throw new SigningJournalIntegrityException();
            }
            if (reservation == null && operationCount(parsed) >= MAX_RECORDS) {
                throw new SigningJournalCapacityExhaustedException();
            }

            SigningResultJournalKeys keys = reservation == null
                    ? requireCurrentKeys()
                    : requireKeys(reservation.keyIdentifier());
            byte[] bindingTag = cipher.requestBindingTag(
                    binding, keys.requestBindingKey());
            if (reservation != null && !MessageDigest.isEqual(
                    bindingTag, reservation.requestBindingTag())) {
                throw new SigningJournalIntegrityException();
            }
            byte[] plaintext = cipher.encodeTerminalPayload(
                    binding, result, intentCommitment,
                    initialRequestTime, completionTime);
            if (reservation != null) {
                RestrictedSigningResultSegments.Role role =
                        result instanceof SigningUncertainResult
                                ? RestrictedSigningResultSegments.Role.RECOVERY
                                : RestrictedSigningResultSegments.Role.PRIMARY;
                byte[] nonce = segmentReader.assignedSegmentNonce(
                        keys, reservation.frameCommitment(),
                        role, JournalFrameCipher.GCM_NONCE_BYTES);
                byte[] frame = cipher.encryptFrame(
                        reservation.sequence(),
                        role.identity(),
                        binding.operationId(),
                        bindingTag,
                        plaintext,
                        nonce,
                        keys);
                return segmentWriter.commitSegment(
                        reservation.frameCommitment(), keys, role, frame);
            }

            byte[] nonce = cipher.uniqueNonce(parsed.nonces());
            byte[] frame = cipher.encryptFrame(
                    parsed.nextMainSequence(),
                    JournalFrameCipher.TERMINAL_RESULT_FRAME,
                    binding.operationId(),
                    bindingTag,
                    plaintext,
                    nonce,
                    keys);
            long projectedBytes = Math.addExact(
                    Math.addExact(channel.size(),
                            segmentReader.allocatedCapacity()),
                    frame.length);
            if (frame.length > MAX_FRAME_BYTES
                    || projectedBytes > capacityManager.maximumJournalBytes()) {
                throw new SigningJournalCapacityExhaustedException();
            }
            channel.position(channel.size());
            writeFully(channel, ByteBuffer.wrap(frame));
            durability.forceTerminalCommit(channel);
            return cipher.frameCommitment(
                    JournalFrameCipher.TERMINAL_COMMITMENT_DOMAIN, frame);
        } catch (SigningJournalIntegrityException
                | SigningJournalCapacityExhaustedException
                | SigningResultJournalFailure failure) {
            throw failure;
        } catch (IOException | GeneralSecurityException | ArithmeticException failure) {
            throw new SigningResultJournalFailure(
                    "Cannot durably commit signing terminal result", failure);
        } finally {
            processLock.unlock();
        }
    }

    @Override
    public Optional<CommittedSigningReservation> findCommittedReservation(
            SigningRequestBinding binding) {
        Objects.requireNonNull(binding, "binding");
        processLock.lock();
        try (FileChannel channel = openJournal(
                StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            CommittedResult reservation = parseComplete(channel).records().stream()
                    .filter(candidate -> candidate.reservation()
                            && candidate.operationId().equals(binding.operationId()))
                    .findFirst()
                    .orElse(null);
            if (reservation == null) {
                return Optional.empty();
            }
            SigningResultJournalKeys keys = requireKeys(reservation.keyIdentifier());
            byte[] expectedBinding = cipher.requestBindingTag(
                    binding, keys.requestBindingKey());
            if (!MessageDigest.isEqual(
                    expectedBinding, reservation.requestBindingTag())) {
                throw new SigningOperationIdConflictException();
            }
            if (reservation.initialRequestTime() == null) {
                throw new SigningJournalIntegrityException();
            }
            return Optional.of(new CommittedSigningReservation(
                    binding,
                    reservation.initialRequestTime(),
                    reservation.frameCommitment()));
        } catch (SigningJournalIntegrityException
                | SigningOperationIdConflictException
                | SigningResultJournalFailure failure) {
            throw failure;
        } catch (IOException | GeneralSecurityException failure) {
            throw new SigningResultJournalFailure(
                    "Cannot find committed signing reservation", failure);
        } finally {
            processLock.unlock();
        }
    }

    @Override
    public Optional<String> retainedKeyIdentifier(SigningOperationId operationId) {
        Objects.requireNonNull(operationId, "operationId");
        processLock.lock();
        try (FileChannel channel = openJournal(
                StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            return Optional.ofNullable(
                    scanRetainedKeyIdentifiers(channel).get(operationId));
        } catch (SigningJournalIntegrityException
                | SigningResultJournalFailure failure) {
            throw failure;
        } catch (IOException failure) {
            throw new SigningResultJournalFailure(
                    "Cannot inspect retained signing-result key identity", failure);
        } finally {
            processLock.unlock();
        }
    }

    @Override
    public Optional<Instant> retainedInitialRequestTime(
            SigningOperationId operationId) {
        Objects.requireNonNull(operationId, "operationId");
        processLock.lock();
        try (FileChannel channel = openJournal(
                StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            parseComplete(channel);
            return Optional.ofNullable(segmentReader.retainedInitialRequestTimes(
                    keyProvider).get(operationId));
        } catch (SigningJournalIntegrityException
                | SigningResultJournalFailure failure) {
            throw failure;
        } catch (IOException | GeneralSecurityException failure) {
            throw new SigningResultJournalFailure(
                    "Cannot recover retained signing initial request time", failure);
        } finally {
            processLock.unlock();
        }
    }

    @Override
    public Optional<CommittedSigningOperation> findCommittedOperation(
            SigningOperationId operationId) {
        Objects.requireNonNull(operationId, "operationId");
        processLock.lock();
        try (FileChannel channel = openJournal(
                StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            return parseComplete(channel).records().stream()
                    .filter(candidate -> !candidate.reservation()
                            && candidate.operationId().equals(operationId))
                    .findFirst()
                    .map(record -> new CommittedSigningOperation(
                            record.binding(), record.result()));
        } catch (SigningJournalIntegrityException
                | SigningResultJournalFailure failure) {
            throw failure;
        } catch (IOException | GeneralSecurityException failure) {
            throw new SigningResultJournalFailure(
                    "Cannot find committed signing operation", failure);
        } finally {
            processLock.unlock();
        }
    }

    @Override
    public Optional<CommittedAuditedSigningOperation> findCommittedAuditedOperation(
            SigningOperationId operationId) {
        Objects.requireNonNull(operationId, "operationId");
        processLock.lock();
        try (FileChannel channel = openJournal(
                StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            ParsedJournal parsed = parseComplete(channel);
            CommittedResult terminal = parsed.records().stream()
                    .filter(candidate -> !candidate.reservation()
                            && candidate.operationId().equals(operationId)
                            && candidate.intentCommitment() != null)
                    .findFirst()
                    .orElse(null);
            if (terminal == null) {
                return Optional.empty();
            }
            CommittedResult reservation = parsed.records().stream()
                    .filter(candidate -> candidate.reservation()
                            && candidate.operationId().equals(operationId))
                    .findFirst()
                    .orElseThrow(SigningJournalIntegrityException::new);
            if (reservation.initialRequestTime() == null
                    || terminal.initialRequestTime() == null
                    || terminal.completionTime() == null
                    || !reservation.initialRequestTime().equals(
                            terminal.initialRequestTime())) {
                throw new SigningJournalIntegrityException();
            }
            return Optional.of(new CommittedAuditedSigningOperation(
                    terminal.binding(),
                    terminal.result(),
                    terminal.initialRequestTime(),
                    terminal.completionTime(),
                    reservation.frameCommitment(),
                    terminal.intentCommitment(),
                    terminal.frameCommitment()));
        } catch (SigningJournalIntegrityException
                | SigningResultJournalFailure failure) {
            throw failure;
        } catch (IOException | GeneralSecurityException failure) {
            throw new SigningResultJournalFailure(
                    "Cannot find committed audited signing operation", failure);
        } finally {
            processLock.unlock();
        }
    }

    @Override
    public SigningTerminalResult committedResult(SigningRequestBinding binding) {
        Objects.requireNonNull(binding, "binding");
        processLock.lock();
        try (FileChannel channel = openJournal(
                StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            ParsedJournal parsed = parseComplete(channel);
            CommittedResult record = parsed.records().stream()
                    .filter(candidate -> !candidate.reservation()
                            && candidate.operationId().equals(binding.operationId()))
                    .findFirst()
                    .orElseThrow(() -> new SigningResultJournalFailure(
                            "No committed terminal result exists"));
            SigningResultJournalKeys keys = requireKeys(record.keyIdentifier());
            byte[] expectedBinding = cipher.requestBindingTag(
                    binding, keys.requestBindingKey());
            if (!MessageDigest.isEqual(
                    expectedBinding, record.requestBindingTag())) {
                throw new SigningJournalIntegrityException();
            }
            return record.result();
        } catch (SigningJournalIntegrityException
                | SigningResultJournalFailure failure) {
            throw failure;
        } catch (IOException | GeneralSecurityException failure) {
            throw new SigningResultJournalFailure(
                    "Cannot reopen committed signing terminal result", failure);
        } finally {
            processLock.unlock();
        }
    }

    public Path journalPath() {
        return journal;
    }

    public long maximumJournalBytes() {
        return capacityManager.maximumJournalBytes();
    }

    public List<Path> logicalJournalPaths() throws IOException {
        processLock.lock();
        try {
            return segmentReader.segmentPaths();
        } finally {
            processLock.unlock();
        }
    }

    // --- Internal parsing and decryption ---

    private ParsedJournal parseComplete(FileChannel channel)
            throws IOException, GeneralSecurityException {
        return parseComplete(channel, false);
    }

    private ParsedJournal parseComplete(
            FileChannel channel,
            boolean reestablishDurability)
            throws IOException, GeneralSecurityException {
        integrityVerifier.verifyJournalBoundary();
        long size = channel.size();
        if (size < JournalIntegrityVerifier.HEADER_BYTES
                || size > capacityManager.maximumJournalBytes()) {
            throw new SigningJournalIntegrityException();
        }
        try {
            long allocated = segmentReader.allocatedCapacity();
            if (Math.addExact(size, allocated)
                    > capacityManager.maximumJournalBytes()) {
                throw new SigningJournalIntegrityException();
            }
        } catch (ArithmeticException failure) {
            throw new SigningJournalIntegrityException();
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
            if (stored.getInt() != JournalIntegrityVerifier.MAGIC
                    || stored.getShort()
                            != JournalIntegrityVerifier.FORMAT_VERSION
                    || stored.getShort()
                            != JournalIntegrityVerifier.HEADER_BYTES) {
                throw new SigningJournalIntegrityException();
            }
            List<CommittedResult> records = new ArrayList<>();
            Set<String> nonces = new HashSet<>();
            Set<SigningOperationId> operationIds = new HashSet<>();
            Set<SigningOperationId> reservations = new HashSet<>();
            Set<SigningOperationId> terminals = new HashSet<>();
            long expectedSequence = 1L;
            while (stored.hasRemaining()) {
                if (stored.remaining() < Integer.BYTES) {
                    throw new SigningJournalIntegrityException();
                }
                int frameLength = stored.getInt();
                if (frameLength <= 0
                        || frameLength > MAX_FRAME_BYTES - Integer.BYTES
                        || stored.remaining() < frameLength) {
                    throw new SigningJournalIntegrityException();
                }
                byte[] frame = new byte[Integer.BYTES + frameLength];
                ByteBuffer.wrap(frame).putInt(frameLength);
                stored.get(frame, Integer.BYTES, frameLength);
                CommittedResult record = decryptFrame(
                        frame, expectedSequence++);
                if (record.frameType()
                        != JournalFrameCipher.TERMINAL_RESULT_FRAME
                        && record.frameType()
                                != JournalFrameCipher.RESERVATION_FRAME) {
                    throw new SigningJournalIntegrityException();
                }
                if (!nonces.add(HexFormat.of().formatHex(record.nonce()))) {
                    throw new SigningJournalIntegrityException();
                }
                if (record.reservation()) {
                    if (!reservations.add(record.operationId())
                            || terminals.contains(record.operationId())) {
                        throw new SigningJournalIntegrityException();
                    }
                } else if (!terminals.add(record.operationId())) {
                    throw new SigningJournalIntegrityException();
                }
                operationIds.add(record.operationId());
                records.add(record);
                if (operationIds.size() > MAX_RECORDS
                        || records.size() > MAX_RECORDS * 2) {
                    throw new SigningJournalIntegrityException();
                }
            }
            ParsedJournal main = new ParsedJournal(
                    List.copyOf(records), Set.copyOf(nonces), expectedSequence);
            return mergeSegmentRecords(
                    main, channel, reestablishDurability, nonces, reservations, terminals);
        } catch (BufferUnderflowException | IllegalArgumentException failure) {
            throw new SigningJournalIntegrityException();
        }
    }

    private ParsedJournal mergeSegmentRecords(
            ParsedJournal main,
            FileChannel channel,
            boolean reestablishDurability,
            Set<String> nonces,
            Set<SigningOperationId> reservations,
            Set<SigningOperationId> terminals)
            throws IOException, GeneralSecurityException {
        List<CommittedResult> records = new ArrayList<>(main.records());
        Set<String> allNonces = new HashSet<>(main.nonces());

        for (RestrictedSigningReservationSegments.StoredAllocation stored
                : reservationSegments.readAll(
                        keyProvider, reestablishDurability)) {
            RestrictedSigningReservationSegments.Allocation allocation =
                    stored.allocation();
            SigningResultJournalKeys keys = requireKeys(
                    allocation.keyIdentifier());
            for (RestrictedSigningReservationSegments.Role role
                    : RestrictedSigningReservationSegments.Role.values()) {
                byte[] assignedNonce = segmentReader.assignedReservationNonce(
                        keys, allocation, role, JournalFrameCipher.GCM_NONCE_BYTES);
                if (!allNonces.add(HexFormat.of().formatHex(assignedNonce))) {
                    throw new SigningJournalIntegrityException();
                }
            }
            RestrictedSigningReservationSegments.Pair pair = stored.pair();
            if ((pair.primary().status()
                            == RestrictedSigningReservationSegments.Status.EMPTY
                    && pair.recovery().status()
                            != RestrictedSigningReservationSegments.Status.EMPTY)
                    || (pair.primary().status()
                                    == RestrictedSigningReservationSegments.Status.COMMITTED
                            && pair.recovery().status()
                                    != RestrictedSigningReservationSegments.Status.EMPTY)
                    || pair.recovery().status()
                            == RestrictedSigningReservationSegments.Status.TORN) {
                throw new SigningJournalIntegrityException();
            }
            RestrictedSigningReservationSegments.Slot committedSlot =
                    pair.primary().status()
                                    == RestrictedSigningReservationSegments.Status.COMMITTED
                            ? pair.primary()
                            : pair.recovery().status()
                                            == RestrictedSigningReservationSegments.Status.COMMITTED
                                    ? pair.recovery()
                                    : null;
            if (committedSlot == null) {
                continue;
            }
            CommittedResult decoded = decryptFrame(committedSlot.frame(), 0L);
            short expectedType = committedSlot == pair.primary()
                    ? JournalFrameCipher.PRIMARY_RESERVATION_SEGMENT
                    : JournalFrameCipher.RECOVERY_RESERVATION_SEGMENT;
            byte[] expectedNonce = segmentReader.assignedReservationNonce(
                    keys,
                    allocation,
                    committedSlot == pair.primary()
                            ? RestrictedSigningReservationSegments.Role.PRIMARY
                            : RestrictedSigningReservationSegments.Role.RECOVERY,
                    JournalFrameCipher.GCM_NONCE_BYTES);
            if (decoded.frameType() != expectedType
                    || !decoded.reservation()
                    || !decoded.operationId().equals(allocation.operationId())
                    || !decoded.keyIdentifier().equals(allocation.keyIdentifier())
                    || !MessageDigest.isEqual(
                            decoded.requestBindingTag(),
                            allocation.requestBindingTag())
                    || !MessageDigest.isEqual(
                            decoded.nonce(), expectedNonce)
                    || !reservations.add(decoded.operationId())) {
                throw new SigningJournalIntegrityException();
            }
            records.add(new CommittedResult(
                    0L,
                    decoded.frameType(),
                    decoded.operationId(),
                    decoded.keyIdentifier(),
                    decoded.requestBindingTag(),
                    null,
                    decoded.nonce(),
                    null,
                    true,
                    decoded.initialRequestTime(),
                    null,
                    allocation.reservationCommitment(),
                    null));
        }

        List<CommittedResult> committedReservations = records.stream()
                .filter(CommittedResult::reservation)
                .toList();
        for (CommittedResult reservation : committedReservations) {
            SigningResultJournalKeys keys = requireKeys(
                    reservation.keyIdentifier());
            RestrictedSigningResultSegments.SegmentPair pair =
                    segmentReader.readSegmentPair(
                            reservation.frameCommitment(), keys,
                            reestablishDurability);
            for (RestrictedSigningResultSegments.Role role
                    : RestrictedSigningResultSegments.Role.values()) {
                byte[] assignedNonce = segmentReader.assignedSegmentNonce(
                        keys, reservation.frameCommitment(), role,
                        JournalFrameCipher.GCM_NONCE_BYTES);
                if (!allNonces.add(HexFormat.of().formatHex(assignedNonce))) {
                    throw new SigningJournalIntegrityException();
                }
            }

            CommittedResult primary = committedSegment(
                    pair.primary(), reservation, keys,
                    RestrictedSigningResultSegments.Role.PRIMARY);
            CommittedResult recovery = committedSegment(
                    pair.recovery(), reservation, keys,
                    RestrictedSigningResultSegments.Role.RECOVERY);
            if (pair.recovery().status()
                            == RestrictedSigningResultSegments.Status.TORN
                    || (primary != null
                            && pair.recovery().status()
                                    != RestrictedSigningResultSegments.Status.EMPTY)
                    || (primary != null
                            && primary.result()
                                    instanceof SigningUncertainResult)
                    || (recovery != null
                            && !(recovery.result()
                                    instanceof SigningUncertainResult))
                    || (primary != null && recovery != null)) {
                throw new SigningJournalIntegrityException();
            }
            CommittedResult terminal = primary != null ? primary : recovery;
            if (terminal != null) {
                if (!terminals.add(terminal.operationId())) {
                    throw new SigningJournalIntegrityException();
                }
                records.add(terminal);
            }
        }
        if (reservations.size() > MAX_RECORDS
                || records.size() > MAX_RECORDS * 2) {
            throw new SigningJournalIntegrityException();
        }
        return new ParsedJournal(
                List.copyOf(records), Set.copyOf(allNonces), main.nextMainSequence());
    }

    private CommittedResult committedSegment(
            RestrictedSigningResultSegments.Slot slot,
            CommittedResult reservation,
            SigningResultJournalKeys keys,
            RestrictedSigningResultSegments.Role role)
            throws IOException, GeneralSecurityException {
        if (slot.status() != RestrictedSigningResultSegments.Status.COMMITTED) {
            return null;
        }
        CommittedResult terminal = decryptFrame(
                slot.frame(), reservation.sequence());
        byte[] assignedNonce = segmentReader.assignedSegmentNonce(
                keys, reservation.frameCommitment(), role,
                JournalFrameCipher.GCM_NONCE_BYTES);
        if (terminal.frameType() != role.identity()
                || !terminal.operationId().equals(reservation.operationId())
                || !terminal.keyIdentifier().equals(reservation.keyIdentifier())
                || !MessageDigest.isEqual(terminal.nonce(), assignedNonce)
                || !MessageDigest.isEqual(
                        terminal.requestBindingTag(),
                        reservation.requestBindingTag())
                || !Objects.equals(
                        terminal.initialRequestTime(),
                        reservation.initialRequestTime())) {
            throw new SigningJournalIntegrityException();
        }
        return new CommittedResult(
                terminal.sequence(),
                terminal.frameType(),
                terminal.operationId(),
                terminal.keyIdentifier(),
                terminal.requestBindingTag(),
                terminal.binding(),
                terminal.nonce(),
                terminal.result(),
                false,
                terminal.initialRequestTime(),
                terminal.completionTime(),
                slot.commitment(),
                terminal.intentCommitment());
    }

    private CommittedResult decryptFrame(byte[] frame, long expectedSequence)
            throws GeneralSecurityException, IOException {
        SigningResultJournalKeys keys = null;
        // First parse AAD to extract key identifier
        try {
            ByteBuffer input = ByteBuffer.wrap(frame);
            int frameLength = input.getInt();
            if (frameLength != input.remaining()) {
                throw new SigningJournalIntegrityException();
            }
            int aadLength = input.getInt();
            if (aadLength <= 0
                    || aadLength > frameLength - Integer.BYTES
                            - JournalFrameCipher.GCM_NONCE_BYTES - 16) {
                throw new SigningJournalIntegrityException();
            }
            byte[] aad = new byte[aadLength];
            input.get(aad);
            JournalFrameCipher.JournalParsedAad parsedAad =
                    cipher.parseAad(aad, frameLength, expectedSequence);
            keys = requireKeys(parsedAad.keyIdentifier());

            // Decrypt using the cipher
            input.position(Integer.BYTES + Integer.BYTES + aadLength);
            byte[] nonce = new byte[parsedAad.nonceLength()];
            input.get(nonce);
            byte[] ciphertext = new byte[parsedAad.ciphertextLength()];
            input.get(ciphertext);

            JournalFrameCipher.JournalDecryptedFrame decrypted =
                    cipher.decryptFrame(frame, expectedSequence, keys);
            byte[] plaintext = decrypted.plaintext();
            boolean reservation = JournalFrameCipher.isReservationFrame(
                    parsedAad.frameType());
            Instant reservationInitialRequestTime = reservation
                    ? cipher.decodeReservationPayload(plaintext)
                    : null;
            JournalFrameCipher.JournalDecodedTerminal terminal = reservation
                    ? null
                    : cipher.decodeTerminalPayload(
                            parsedAad.operationId(), plaintext);
            if (terminal != null) {
                byte[] recoveredBindingTag = cipher.requestBindingTag(
                        terminal.binding(), keys.requestBindingKey());
                if (!MessageDigest.isEqual(
                        recoveredBindingTag, parsedAad.requestBindingTag())) {
                    throw new SigningJournalIntegrityException();
                }
            }
            return new CommittedResult(
                    expectedSequence,
                    parsedAad.frameType(),
                    parsedAad.operationId(),
                    parsedAad.keyIdentifier(),
                    parsedAad.requestBindingTag(),
                    terminal == null ? null : terminal.binding(),
                    nonce,
                    terminal == null ? null : terminal.result(),
                    reservation,
                    reservation
                            ? reservationInitialRequestTime
                            : terminal.initialRequestTime(),
                    terminal == null ? null : terminal.completionTime(),
                    cipher.frameCommitment(
                            reservation
                                    ? JournalFrameCipher.RESERVATION_COMMITMENT_DOMAIN
                                    : JournalFrameCipher.TERMINAL_COMMITMENT_DOMAIN,
                            frame),
                    terminal == null ? null : terminal.intentCommitment());
        } catch (BufferUnderflowException | IllegalArgumentException failure) {
            throw new SigningJournalIntegrityException();
        }
    }

    private java.util.Map<SigningOperationId, String> scanRetainedKeyIdentifiers(
            FileChannel channel) throws IOException {
        integrityVerifier.verifyJournalBoundary();
        long size = channel.size();
        if (size < JournalIntegrityVerifier.HEADER_BYTES
                || size > capacityManager.maximumJournalBytes()) {
            throw new SigningJournalIntegrityException();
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
            if (stored.getInt() != JournalIntegrityVerifier.MAGIC
                    || stored.getShort()
                            != JournalIntegrityVerifier.FORMAT_VERSION
                    || stored.getShort()
                            != JournalIntegrityVerifier.HEADER_BYTES) {
                throw new SigningJournalIntegrityException();
            }
            java.util.Map<SigningOperationId, String> retained =
                    new java.util.HashMap<>();
            long expectedSequence = 1L;
            while (stored.hasRemaining()) {
                if (stored.remaining() < Integer.BYTES) {
                    throw new SigningJournalIntegrityException();
                }
                int frameLength = stored.getInt();
                if (frameLength <= 0
                        || frameLength > MAX_FRAME_BYTES - Integer.BYTES
                        || stored.remaining() < frameLength) {
                    throw new SigningJournalIntegrityException();
                }
                int frameLimit = stored.position() + frameLength;
                int aadLength = stored.getInt();
                if (aadLength <= 0
                        || aadLength > frameLength - Integer.BYTES
                                - JournalFrameCipher.GCM_NONCE_BYTES - 16
                        || stored.remaining() < aadLength) {
                    throw new SigningJournalIntegrityException();
                }
                byte[] aad = new byte[aadLength];
                stored.get(aad);
                JournalFrameCipher.JournalParsedAad parsedAad =
                        cipher.parseAad(aad, frameLength, expectedSequence++);
                if (stored.position()
                                + parsedAad.nonceLength()
                                + parsedAad.ciphertextLength()
                        != frameLimit) {
                    throw new SigningJournalIntegrityException();
                }
                stored.position(frameLimit);
                String previous = retained.putIfAbsent(
                        parsedAad.operationId(), parsedAad.keyIdentifier());
                if (previous != null
                        && !previous.equals(parsedAad.keyIdentifier())) {
                    throw new SigningJournalIntegrityException();
                }
                if (retained.size() > MAX_RECORDS) {
                    throw new SigningJournalIntegrityException();
                }
            }
            segmentReader.retainedKeyIdentifiers().forEach((opId, keyId) -> {
                String previous = retained.putIfAbsent(opId, keyId);
                if (previous != null && !previous.equals(keyId)) {
                    throw new SigningJournalIntegrityException();
                }
            });
            if (retained.size() > MAX_RECORDS) {
                throw new SigningJournalIntegrityException();
            }
            return java.util.Map.copyOf(retained);
        } catch (BufferUnderflowException | IllegalArgumentException failure) {
            throw new SigningJournalIntegrityException();
        }
    }

    private static long operationCount(ParsedJournal parsed) {
        return parsed.records().stream()
                .map(CommittedResult::operationId)
                .distinct()
                .count();
    }

    // --- Key resolution ---

    private SigningResultJournalKeys requireCurrentKeys() {
        SigningResultJournalKeys keys = keyProvider.currentKeys();
        if (keys == null) {
            throw new SigningResultJournalFailure(
                    "External signing-result journal keys are unavailable");
        }
        return keys;
    }

    private SigningResultJournalKeys requireKeys(String keyIdentifier) {
        try {
            SigningResultJournalKeys keys =
                    keyProvider.historicalKeysFor(keyIdentifier);
            if (keys == null
                    || !keys.keyIdentifier().equals(keyIdentifier)) {
                throw new SigningResultReplayUnavailableException();
            }
            return keys;
        } catch (RuntimeException unavailable) {
            throw new SigningResultReplayUnavailableException();
        }
    }

    // --- File helpers ---

    private FileChannel openJournal(StandardOpenOption... options) throws IOException {
        return integrityVerifier.openJournal(options);
    }

    private UserPrincipal resolveProcessOwner() {
        try {
            return integrityVerifier.resolveProcessOwner();
        } catch (IOException failure) {
            throw new SigningResultJournalFailure(
                    "Cannot resolve signing-result journal owner", failure);
        }
    }

    private static void writeFully(FileChannel channel, ByteBuffer bytes) throws IOException {
        while (bytes.hasRemaining()) {
            channel.write(bytes);
        }
    }

    // --- Internal records ---

    private static final ConcurrentHashMap<Path, ReentrantLock> PROCESS_LOCKS =
            new ConcurrentHashMap<>();

    private record ParsedJournal(
            List<CommittedResult> records,
            Set<String> nonces,
            long nextMainSequence) {
    }

    private record CommittedResult(
            long sequence,
            short frameType,
            SigningOperationId operationId,
            String keyIdentifier,
            byte[] requestBindingTag,
            SigningRequestBinding binding,
            byte[] nonce,
            SigningTerminalResult result,
            boolean reservation,
            Instant initialRequestTime,
            Instant completionTime,
            String frameCommitment,
            String intentCommitment) {
    }
}
