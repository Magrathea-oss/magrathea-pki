package com.magrathea.trustengine.infrastructure.kms.signing.journal;

import com.magrathea.trustengine.application.kms.signing.SigningJournalCapacityExhaustedException;
import com.magrathea.trustengine.application.kms.signing.SigningJournalIntegrityException;
import com.magrathea.trustengine.application.kms.signing.SigningOperationIdConflictException;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournal;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeyProvider;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeys;
import com.magrathea.trustengine.application.kms.signing.SigningResultReplayUnavailableException;
import com.magrathea.trustengine.application.kms.signing.SigningSuccessResult;
import com.magrathea.trustengine.infrastructure.kms.signing.FixedWidthSigningRequestFingerprintCodecAdapter;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.signing.SigningFailureCode;
import com.magrathea.trustengine.kms.signing.SigningFailureResult;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import com.magrathea.trustengine.kms.signing.SigningOperationKind;
import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningRequestFingerprint;
import com.magrathea.trustengine.kms.signing.SigningScheme;
import com.magrathea.trustengine.kms.signing.SigningSuccessPayload;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;
import com.magrathea.trustengine.kms.signing.SigningUncertainResult;
import com.magrathea.trustengine.kms.signing.journal.SigningJournalEvent;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.CharBuffer;
import java.nio.charset.Charset;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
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
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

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
    public static final int GCM_NONCE_BYTES = 12;
    public static final int MAX_FRAME_BYTES = 2048;
    public static final long MAX_JOURNAL_BYTES = 16L * 1024L * 1024L;
    public static final int MAX_RECORDS = 10_000;
    public static final int SEGMENT_SLOT_BYTES = RestrictedSigningResultSegments.SLOT_BYTES;
    public static final String PRIMARY_SEGMENT_SUFFIX = RestrictedSigningResultSegments.PRIMARY_SUFFIX;
    public static final String RECOVERY_SEGMENT_SUFFIX = RestrictedSigningResultSegments.RECOVERY_SUFFIX;
    public static final String PRIMARY_RESERVATION_SUFFIX =
            RestrictedSigningReservationSegments.PRIMARY_SUFFIX;
    public static final String RECOVERY_RESERVATION_SUFFIX =
            RestrictedSigningReservationSegments.RECOVERY_SUFFIX;

    private static final int MAGIC = 0x4d53524a; // MSRJ
    private static final short FORMAT_VERSION = 1;
    private static final short HEADER_BYTES = 8;
    private static final short FRAME_VERSION = 1;
    private static final short TERMINAL_RESULT_FRAME = 1;
    private static final short RESERVATION_FRAME = 2;
    private static final short PRIMARY_RESULT_SEGMENT = 3;
    private static final short RECOVERY_RESULT_SEGMENT = 4;
    private static final short PRIMARY_RESERVATION_SEGMENT = 5;
    private static final short RECOVERY_RESERVATION_SEGMENT = 6;
    private static final byte LEGACY_RESERVATION_MARKER = 1;
    private static final byte TIMED_RESERVATION_PAYLOAD_VERSION = 2;
    private static final int TIMED_RESERVATION_PLAINTEXT_BYTES =
            Byte.BYTES + Long.BYTES + Integer.BYTES;
    private static final int GCM_TAG_BITS = 128;
    private static final int REQUEST_BINDING_BYTES = 32;
    private static final int REQUEST_FINGERPRINT_BYTES = 32;
    private static final FixedWidthSigningRequestFingerprintCodecAdapter FINGERPRINT_CODEC =
            new FixedWidthSigningRequestFingerprintCodecAdapter();
    private static final int MAX_OPERATION_ID_BYTES = 64;
    private static final int MAX_RESULT_PLAINTEXT_BYTES = 128;
    private static final int MAX_TERMINAL_PLAINTEXT_BYTES = 1024;
    private static final int MAX_CALLER_IDENTITY_BYTES = 512;
    private static final int MAX_KEY_HANDLE_BYTES = 255;
    private static final int MAX_OPERATION_KIND_BYTES = 32;
    private static final int MAX_SIGNING_SCHEME_BYTES = 64;
    private static final byte LEGACY_TERMINAL_PAYLOAD_VERSION = 1;
    private static final byte LINKED_TERMINAL_PAYLOAD_VERSION = 2;
    private static final byte TIMED_LINKED_TERMINAL_PAYLOAD_VERSION = 3;
    private static final int COMMITMENT_BYTES = 64;
    private static final byte SUCCESS_RESULT = 1;
    private static final byte FAILURE_RESULT = 2;
    private static final byte UNCERTAIN_RESULT = 3;
    private static final byte[] BINDING_DOMAIN =
            asciiBytes("MAG_MSRJ_REQUEST_BINDING_V1");
    private static final byte[] RESERVATION_COMMITMENT_DOMAIN =
            asciiBytes("MAG_MSRJ_RESERVATION_FRAME_COMMITMENT_V1");
    private static final byte[] FIXED_RESERVATION_COMMITMENT_DOMAIN =
            asciiBytes("MAG_MSRJ_FIXED_RESERVATION_COMMITMENT_V1");
    private static final byte[] TIMED_RESERVATION_COMMITMENT_DOMAIN =
            asciiBytes("MAG_MSRJ_TIMED_RESERVATION_COMMITMENT_V1");
    private static final byte[] TERMINAL_COMMITMENT_DOMAIN =
            asciiBytes("MAG_MSRJ_TERMINAL_FRAME_COMMITMENT_V1");
    private static final Set<PosixFilePermission> DIRECTORY_PERMISSIONS =
            PosixFilePermissions.fromString("rwx------");
    private static final Set<PosixFilePermission> FILE_PERMISSIONS =
            PosixFilePermissions.fromString("rw-------");
    private static final ConcurrentHashMap<Path, ReentrantLock> PROCESS_LOCKS = new ConcurrentHashMap<>();

    private final Path directory;
    private final Path journal;
    private final SigningResultJournalKeyProvider keyProvider;
    private final SecureRandom secureRandom;
    private final SigningResultJournalDurability durability;
    private final long maximumJournalBytes;
    private final ReentrantLock processLock;
    private final UserPrincipal processOwner;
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

    /** Creates a real journal with an immutable total-capacity limit. */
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

    /** Creates a real journal with an observing durability boundary for acceptance validation. */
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
        this.directory = Objects.requireNonNull(directory, "directory").toAbsolutePath().normalize();
        this.journal = this.directory.resolve(FILE_NAME);
        this.keyProvider = Objects.requireNonNull(keyProvider, "keyProvider");
        this.secureRandom = Objects.requireNonNull(secureRandom, "secureRandom");
        this.durability = Objects.requireNonNull(durability, "durability");
        if (maximumJournalBytes < HEADER_BYTES || maximumJournalBytes > MAX_JOURNAL_BYTES) {
            throw new IllegalArgumentException("Signing-result journal capacity is outside fixed bounds");
        }
        this.maximumJournalBytes = maximumJournalBytes;
        this.processLock = PROCESS_LOCKS.computeIfAbsent(journal, ignored -> new ReentrantLock());
        this.processOwner = resolveProcessOwner();
        this.segments = new RestrictedSigningResultSegments(
                this.directory, this.durability, this.processOwner);
        this.reservationSegments = new RestrictedSigningReservationSegments(
                this.directory, this.durability, this.processOwner);

        processLock.lock();
        try {
            ensureRestrictedDirectory();
            ensureDurableJournal();
            try (FileChannel channel = openJournal(StandardOpenOption.READ, StandardOpenOption.WRITE);
                    var ignored = channel.lock()) {
                try {
                    parseComplete(channel, true);
                } catch (SigningResultReplayUnavailableException unavailableHistoricalKey) {
                    scanRetainedKeyIdentifiers(channel);
                }
            }
        } catch (SigningJournalIntegrityException integrityFailure) {
            throw integrityFailure;
        } catch (IOException | GeneralSecurityException failure) {
            throw new SigningResultJournalFailure("Cannot initialize restricted signing-result journal", failure);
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
        try (FileChannel channel = openJournal(StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            ParsedJournal parsed = parseComplete(channel);
            CommittedResult occupied = parsed.records().stream()
                    .filter(record -> record.operationId().equals(binding.operationId()))
                    .findFirst()
                    .orElse(null);
            if (occupied != null) {
                SigningResultJournalKeys occupiedKeys = requireKeys(occupied.keyIdentifier());
                byte[] requestedTag = requestBindingTag(binding, occupiedKeys.requestBindingKey());
                if (!MessageDigest.isEqual(requestedTag, occupied.requestBindingTag())) {
                    throw new SigningOperationIdConflictException();
                }
                if (!occupied.reservation()) {
                    throw new SigningResultJournalFailure(
                            "A terminal result already occupies this signing operation");
                }
                if (!Objects.equals(initialRequestTime, occupied.initialRequestTime())) {
                    throw new SigningJournalIntegrityException();
                }
                return occupied.frameCommitment();
            }
            if (operationCount(parsed) >= MAX_RECORDS
                    || reservationSegments.allocationCount() >= MAX_RECORDS) {
                throw new SigningJournalCapacityExhaustedException();
            }

            String retainedKeyIdentifier = reservationSegments
                    .retainedKeyIdentifiers()
                    .get(binding.operationId());
            SigningResultJournalKeys keys = retainedKeyIdentifier == null
                    ? requireCurrentKeys()
                    : requireKeys(retainedKeyIdentifier);
            byte[] bindingTag = requestBindingTag(binding, keys.requestBindingKey());
            String locator = reservationSegments.locator(binding.operationId());
            String reservationCommitment = fixedReservationCommitment(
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
                    reservationSegments.additionalCapacityRequired(locator),
                    segments.additionalCapacityRequired(reservationCommitment));
            long projectedBytes = Math.addExact(
                    Math.addExact(
                            Math.addExact(channel.size(), segments.allocatedCapacity()),
                            reservationSegments.allocatedCapacity()),
                    additionalCapacity);
            if (projectedBytes > maximumJournalBytes) {
                throw new SigningJournalCapacityExhaustedException();
            }

            reservationSegments.ensureAllocated(allocation, keys);
            segments.reserve(reservationCommitment, keys);
            RestrictedSigningReservationSegments.Pair pair =
                    reservationSegments.read(allocation, keys);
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
            byte[] nonce = reservationSegments.assignedNonce(
                    keys, allocation, role, GCM_NONCE_BYTES);
            byte[] frame = encryptFrame(
                    0L,
                    role.identity(),
                    binding.operationId(),
                    bindingTag,
                    encodeReservationPayload(initialRequestTime),
                    nonce,
                    keys);
            reservationSegments.commit(allocation, keys, role, frame);
            return reservationCommitment;
        } catch (SigningJournalIntegrityException
                | SigningJournalCapacityExhaustedException
                | SigningOperationIdConflictException
                | SigningResultJournalFailure failure) {
            throw failure;
        } catch (IOException | GeneralSecurityException | ArithmeticException failure) {
            throw new SigningResultJournalFailure("Cannot reserve signing terminal-result capacity", failure);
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
        requireCommitment(intentCommitment);
        return appendTerminal(
                binding,
                result,
                intentCommitment,
                Objects.requireNonNull(initialRequestTime, "initialRequestTime"),
                Objects.requireNonNull(completionTime, "completionTime"));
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
        try (FileChannel channel = openJournal(StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            ParsedJournal parsed = parseComplete(channel);
            if (parsed.records().stream().anyMatch(record ->
                    !record.reservation()
                            && record.operationId().equals(binding.operationId()))) {
                throw new SigningResultJournalFailure("A terminal result already occupies this signing operation");
            }
            CommittedResult reservation = parsed.records().stream()
                    .filter(record -> record.reservation()
                            && record.operationId().equals(binding.operationId()))
                    .findFirst()
                    .orElse(null);
            if (intentCommitment != null
                    && (reservation == null
                            || !initialRequestTime.equals(reservation.initialRequestTime()))) {
                throw new SigningJournalIntegrityException();
            }
            if (reservation == null && operationCount(parsed) >= MAX_RECORDS) {
                throw new SigningJournalCapacityExhaustedException();
            }

            SigningResultJournalKeys keys = reservation == null
                    ? requireCurrentKeys()
                    : requireKeys(reservation.keyIdentifier());
            byte[] bindingTag = requestBindingTag(binding, keys.requestBindingKey());
            if (reservation != null
                    && !MessageDigest.isEqual(bindingTag, reservation.requestBindingTag())) {
                throw new SigningJournalIntegrityException();
            }
            byte[] plaintext = encodeTerminalPayload(
                    binding,
                    result,
                    intentCommitment,
                    initialRequestTime,
                    completionTime);
            if (reservation != null) {
                RestrictedSigningResultSegments.Role role = result instanceof SigningUncertainResult
                        ? RestrictedSigningResultSegments.Role.RECOVERY
                        : RestrictedSigningResultSegments.Role.PRIMARY;
                byte[] nonce = segments.assignedNonce(
                        keys,
                        reservation.frameCommitment(),
                        role,
                        GCM_NONCE_BYTES);
                byte[] frame = encryptFrame(
                        reservation.sequence(),
                        role.identity(),
                        binding.operationId(),
                        bindingTag,
                        plaintext,
                        nonce,
                        keys);
                return segments.commit(
                        reservation.frameCommitment(), keys, role, frame);
            }

            byte[] nonce = uniqueNonce(parsed.nonces());
            byte[] frame = encryptFrame(
                    parsed.nextMainSequence(),
                    TERMINAL_RESULT_FRAME,
                    binding.operationId(),
                    bindingTag,
                    plaintext,
                    nonce,
                    keys);
            long projectedBytes = Math.addExact(
                    Math.addExact(channel.size(), segments.allocatedCapacity()), frame.length);
            if (frame.length > MAX_FRAME_BYTES || projectedBytes > maximumJournalBytes) {
                throw new SigningJournalCapacityExhaustedException();
            }
            channel.position(channel.size());
            writeFully(channel, ByteBuffer.wrap(frame));
            durability.forceTerminalCommit(channel);
            return frameCommitment(TERMINAL_COMMITMENT_DOMAIN, frame);
        } catch (SigningJournalIntegrityException
                | SigningJournalCapacityExhaustedException
                | SigningResultJournalFailure failure) {
            throw failure;
        } catch (IOException | GeneralSecurityException | ArithmeticException failure) {
            throw new SigningResultJournalFailure("Cannot durably commit signing terminal result", failure);
        } finally {
            processLock.unlock();
        }
    }

    @Override
    public Optional<SigningJournalEvent.SigningSlotReserved> findCommittedReservation(
            SigningRequestBinding binding) {
        Objects.requireNonNull(binding, "binding");
        processLock.lock();
        try (FileChannel channel = openJournal(StandardOpenOption.READ, StandardOpenOption.WRITE);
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
            byte[] expectedBinding = requestBindingTag(binding, keys.requestBindingKey());
            if (!MessageDigest.isEqual(expectedBinding, reservation.requestBindingTag())) {
                throw new SigningOperationIdConflictException();
            }
            if (reservation.initialRequestTime() == null) {
                throw new SigningJournalIntegrityException();
            }
            return Optional.of(new SigningJournalEvent.SigningSlotReserved(
                    binding,
                    reservation.initialRequestTime(),
                    reservation.frameCommitment()));
        } catch (SigningJournalIntegrityException
                | SigningOperationIdConflictException
                | SigningResultJournalFailure failure) {
            throw failure;
        } catch (IOException | GeneralSecurityException failure) {
            throw new SigningResultJournalFailure("Cannot find committed signing reservation", failure);
        } finally {
            processLock.unlock();
        }
    }

    @Override
    public Optional<String> retainedKeyIdentifier(SigningOperationId operationId) {
        Objects.requireNonNull(operationId, "operationId");
        processLock.lock();
        try (FileChannel channel = openJournal(StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            return Optional.ofNullable(scanRetainedKeyIdentifiers(channel).get(operationId));
        } catch (SigningJournalIntegrityException | SigningResultJournalFailure failure) {
            throw failure;
        } catch (IOException failure) {
            throw new SigningResultJournalFailure(
                    "Cannot inspect retained signing-result key identity", failure);
        } finally {
            processLock.unlock();
        }
    }

    @Override
    public Optional<Instant> retainedInitialRequestTime(SigningOperationId operationId) {
        Objects.requireNonNull(operationId, "operationId");
        processLock.lock();
        try (FileChannel channel = openJournal(StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            parseComplete(channel);
            return Optional.ofNullable(
                    reservationSegments
                            .retainedInitialRequestTimes(keyProvider)
                            .get(operationId));
        } catch (SigningJournalIntegrityException | SigningResultJournalFailure failure) {
            throw failure;
        } catch (IOException | GeneralSecurityException failure) {
            throw new SigningResultJournalFailure(
                    "Cannot recover retained signing initial request time", failure);
        } finally {
            processLock.unlock();
        }
    }

    @Override
    public Optional<SigningJournalEvent.SigningCommitted> findCommittedOperation(
            SigningOperationId operationId) {
        return findCurrentCommitted(operationId, false);
    }

    @Override
    public Optional<SigningJournalEvent.SigningCommitted> findCommittedAuditedOperation(
            SigningOperationId operationId) {
        return findCurrentCommitted(operationId, true);
    }

    private Optional<SigningJournalEvent.SigningCommitted> findCurrentCommitted(
            SigningOperationId operationId,
            boolean auditedOnly) {
        Objects.requireNonNull(operationId, "operationId");
        processLock.lock();
        try (FileChannel channel = openJournal(StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            ParsedJournal parsed = parseComplete(channel);
            CommittedResult terminal = parsed.records().stream()
                    .filter(candidate -> !candidate.reservation()
                            && candidate.operationId().equals(operationId)
                            && (!auditedOnly || candidate.intentCommitment() != null))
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
                    || terminal.intentCommitment() == null
                    || !reservation.initialRequestTime().equals(terminal.initialRequestTime())) {
                throw new SigningJournalIntegrityException();
            }
            return Optional.of(new SigningJournalEvent.SigningCommitted(
                    terminal.binding(),
                    terminal.result(),
                    terminal.initialRequestTime(),
                    terminal.completionTime(),
                    reservation.frameCommitment(),
                    terminal.intentCommitment(),
                    terminal.frameCommitment()));
        } catch (SigningJournalIntegrityException | SigningResultJournalFailure failure) {
            throw failure;
        } catch (IOException | GeneralSecurityException failure) {
            throw new SigningResultJournalFailure("Cannot find committed signing operation", failure);
        } finally {
            processLock.unlock();
        }
    }

    @Override
    public SigningTerminalResult committedResult(SigningRequestBinding binding) {
        Objects.requireNonNull(binding, "binding");
        processLock.lock();
        try (FileChannel channel = openJournal(StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            ParsedJournal parsed = parseComplete(channel);
            CommittedResult record = parsed.records().stream()
                    .filter(candidate -> !candidate.reservation()
                            && candidate.operationId().equals(binding.operationId()))
                    .findFirst()
                    .orElseThrow(() -> new SigningResultJournalFailure("No committed terminal result exists"));
            SigningResultJournalKeys keys = requireKeys(record.keyIdentifier());
            byte[] expectedBinding = requestBindingTag(binding, keys.requestBindingKey());
            if (!MessageDigest.isEqual(expectedBinding, record.requestBindingTag())) {
                throw new SigningJournalIntegrityException();
            }
            return record.result();
        } catch (SigningJournalIntegrityException | SigningResultJournalFailure failure) {
            throw failure;
        } catch (IOException | GeneralSecurityException failure) {
            throw new SigningResultJournalFailure("Cannot reopen committed signing terminal result", failure);
        } finally {
            processLock.unlock();
        }
    }

    public Path journalPath() {
        return journal;
    }

    public long maximumJournalBytes() {
        return maximumJournalBytes;
    }

    /** Returns every physical file that belongs to this one logical result journal. */
    public List<Path> logicalJournalPaths() throws IOException {
        processLock.lock();
        try {
            return segments.paths();
        } finally {
            processLock.unlock();
        }
    }

    // @TODO: replace with proper FORMAT parser/encoder
    private byte[] encryptFrame(
            long sequence,
            short frameType,
            SigningOperationId operationId,
            byte[] bindingTag,
            byte[] plaintext,
            byte[] nonce,
            SigningResultJournalKeys keys) throws GeneralSecurityException, IOException {
        byte[] keyIdentifier = boundedUtf8(
                keys.keyIdentifier(), RestrictedSigningReservationSegments.MAX_KEY_IDENTIFIER_BYTES,
                "key identifier");
        byte[] operationToken = boundedUtf8(operationId.token(), MAX_OPERATION_ID_BYTES, "operation identity");
        int ciphertextLength = plaintext.length + GCM_TAG_BITS / Byte.SIZE;
        int aadLength = Integer.BYTES
                + Short.BYTES + Short.BYTES + Long.BYTES
                + Short.BYTES + keyIdentifier.length
                + Short.BYTES + operationToken.length
                + Short.BYTES + bindingTag.length
                + Short.BYTES + Integer.BYTES;
        int frameLength = Integer.BYTES + aadLength + nonce.length + ciphertextLength;
        if (Integer.BYTES + frameLength > MAX_FRAME_BYTES) {
            throw new IOException("Signing-result frame exceeds bound");
        }

        ByteBuffer aadBuffer = ByteBuffer.allocate(aadLength);
        aadBuffer.putInt(frameLength)
                .putShort(FRAME_VERSION)
                .putShort(frameType)
                .putLong(sequence);
        putBounded(aadBuffer, keyIdentifier);
        putBounded(aadBuffer, operationToken);
        putBounded(aadBuffer, bindingTag);
        aadBuffer.putShort((short) nonce.length).putInt(ciphertextLength);
        byte[] aad = aadBuffer.array();

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(
                Cipher.ENCRYPT_MODE,
                new SecretKeySpec(keys.encryptionKey(), "AES"),
                new GCMParameterSpec(GCM_TAG_BITS, nonce));
        cipher.updateAAD(aad);
        byte[] ciphertext = cipher.doFinal(plaintext);

        ByteBuffer frame = ByteBuffer.allocate(Integer.BYTES + frameLength);
        frame.putInt(frameLength).putInt(aad.length).put(aad).put(nonce).put(ciphertext);
        return frame.array();
    }

    private static int frameSize(
            String keyIdentifier,
            SigningOperationId operationId,
            int plaintextBytes) throws IOException {
        byte[] encodedKeyIdentifier = boundedUtf8(
                keyIdentifier, RestrictedSigningReservationSegments.MAX_KEY_IDENTIFIER_BYTES,
                "key identifier");
        byte[] operationToken = boundedUtf8(
                operationId.token(), MAX_OPERATION_ID_BYTES, "operation identity");
        int aadLength = Integer.BYTES
                + Short.BYTES + Short.BYTES + Long.BYTES
                + Short.BYTES + encodedKeyIdentifier.length
                + Short.BYTES + operationToken.length
                + Short.BYTES + REQUEST_BINDING_BYTES
                + Short.BYTES + Integer.BYTES;
        int ciphertextLength = plaintextBytes + GCM_TAG_BITS / Byte.SIZE;
        return Integer.BYTES + Integer.BYTES + aadLength + GCM_NONCE_BYTES + ciphertextLength;
    }

    private ParsedJournal parseComplete(FileChannel channel)
            throws IOException, GeneralSecurityException {
        return parseComplete(channel, false);
    }

    private ParsedJournal parseComplete(
            FileChannel channel,
            boolean reestablishDurability) throws IOException, GeneralSecurityException {
        ParsedJournal main = parse(channel);
        try {
            long allocated = Math.addExact(
                    segments.allocatedCapacity(), reservationSegments.allocatedCapacity());
            if (Math.addExact(channel.size(), allocated) > maximumJournalBytes) {
                throw new SigningJournalIntegrityException();
            }
        } catch (ArithmeticException failure) {
            throw new SigningJournalIntegrityException();
        }
        List<CommittedResult> records = new ArrayList<>(main.records());
        Set<String> nonces = new HashSet<>(main.nonces());
        Set<SigningOperationId> reservations = records.stream()
                .filter(CommittedResult::reservation)
                .map(CommittedResult::operationId)
                .collect(java.util.stream.Collectors.toCollection(HashSet::new));
        Set<SigningOperationId> terminals = records.stream()
                .filter(record -> !record.reservation())
                .map(CommittedResult::operationId)
                .collect(java.util.stream.Collectors.toCollection(HashSet::new));

        for (RestrictedSigningReservationSegments.StoredAllocation stored
                : reservationSegments.readAll(keyProvider, reestablishDurability)) {
            RestrictedSigningReservationSegments.Allocation allocation = stored.allocation();
            SigningResultJournalKeys keys = requireKeys(allocation.keyIdentifier());
            for (RestrictedSigningReservationSegments.Role role
                    : RestrictedSigningReservationSegments.Role.values()) {
                byte[] assignedNonce = reservationSegments.assignedNonce(
                        keys, allocation, role, GCM_NONCE_BYTES);
                if (!nonces.add(HexFormat.of().formatHex(assignedNonce))) {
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
                    ? PRIMARY_RESERVATION_SEGMENT
                    : RECOVERY_RESERVATION_SEGMENT;
            byte[] expectedNonce = reservationSegments.assignedNonce(
                    keys,
                    allocation,
                    committedSlot == pair.primary()
                            ? RestrictedSigningReservationSegments.Role.PRIMARY
                            : RestrictedSigningReservationSegments.Role.RECOVERY,
                    GCM_NONCE_BYTES);
            if (decoded.frameType() != expectedType
                    || !decoded.reservation()
                    || !decoded.operationId().equals(allocation.operationId())
                    || !decoded.keyIdentifier().equals(allocation.keyIdentifier())
                    || !MessageDigest.isEqual(
                            decoded.requestBindingTag(), allocation.requestBindingTag())
                    || !MessageDigest.isEqual(decoded.nonce(), expectedNonce)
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
            SigningResultJournalKeys keys = requireKeys(reservation.keyIdentifier());
            RestrictedSigningResultSegments.SegmentPair pair =
                    segments.read(
                            reservation.frameCommitment(), keys, reestablishDurability);
            for (RestrictedSigningResultSegments.Role role
                    : RestrictedSigningResultSegments.Role.values()) {
                byte[] assignedNonce = segments.assignedNonce(
                        keys, reservation.frameCommitment(), role, GCM_NONCE_BYTES);
                if (!nonces.add(HexFormat.of().formatHex(assignedNonce))) {
                    throw new SigningJournalIntegrityException();
                }
            }

            CommittedResult primary = committedSegment(
                    pair.primary(), reservation, keys, RestrictedSigningResultSegments.Role.PRIMARY);
            CommittedResult recovery = committedSegment(
                    pair.recovery(), reservation, keys, RestrictedSigningResultSegments.Role.RECOVERY);
            if (pair.recovery().status() == RestrictedSigningResultSegments.Status.TORN
                    || (primary != null
                            && pair.recovery().status()
                                    != RestrictedSigningResultSegments.Status.EMPTY)
                    || (primary != null && primary.result() instanceof SigningUncertainResult)
                    || (recovery != null
                            && !(recovery.result() instanceof SigningUncertainResult))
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
        if (reservations.size() > MAX_RECORDS || records.size() > MAX_RECORDS * 2) {
            throw new SigningJournalIntegrityException();
        }
        return new ParsedJournal(
                List.copyOf(records), Set.copyOf(nonces), main.nextMainSequence());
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
        CommittedResult terminal = decryptFrame(slot.frame(), reservation.sequence());
        byte[] assignedNonce = segments.assignedNonce(
                keys, reservation.frameCommitment(), role, GCM_NONCE_BYTES);
        if (terminal.frameType() != role.identity()
                || !terminal.operationId().equals(reservation.operationId())
                || !terminal.keyIdentifier().equals(reservation.keyIdentifier())
                || !MessageDigest.isEqual(terminal.nonce(), assignedNonce)
                || !MessageDigest.isEqual(
                        terminal.requestBindingTag(), reservation.requestBindingTag())
                || !Objects.equals(
                        terminal.initialRequestTime(), reservation.initialRequestTime())) {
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

    // @TODO: replace with proper FORMAT parser/encoder
    private java.util.Map<SigningOperationId, String> scanRetainedKeyIdentifiers(
            FileChannel channel) throws IOException {
        verifyJournalBoundary();
        long size = channel.size();
        if (size < HEADER_BYTES || size > maximumJournalBytes) {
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
            if (stored.getInt() != MAGIC
                    || stored.getShort() != FORMAT_VERSION
                    || stored.getShort() != HEADER_BYTES) {
                throw new SigningJournalIntegrityException();
            }
            java.util.Map<SigningOperationId, String> retained = new java.util.HashMap<>();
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
                        || aadLength > frameLength - Integer.BYTES - GCM_NONCE_BYTES - 16
                        || stored.remaining() < aadLength) {
                    throw new SigningJournalIntegrityException();
                }
                byte[] aad = new byte[aadLength];
                stored.get(aad);
                ParsedAad parsedAad = parseAad(aad, frameLength, expectedSequence++);
                if (stored.position()
                                + parsedAad.nonceLength()
                                + parsedAad.ciphertextLength()
                        != frameLimit) {
                    throw new SigningJournalIntegrityException();
                }
                stored.position(frameLimit);
                String previous = retained.putIfAbsent(
                        parsedAad.operationId(), parsedAad.keyIdentifier());
                if (previous != null && !previous.equals(parsedAad.keyIdentifier())) {
                    throw new SigningJournalIntegrityException();
                }
                if (retained.size() > MAX_RECORDS) {
                    throw new SigningJournalIntegrityException();
                }
            }
            reservationSegments.retainedKeyIdentifiers().forEach((operationId, keyIdentifier) -> {
                String previous = retained.putIfAbsent(operationId, keyIdentifier);
                if (previous != null && !previous.equals(keyIdentifier)) {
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

    // @TODO: replace with proper FORMAT parser/encoder
    private ParsedJournal parse(FileChannel channel) throws IOException, GeneralSecurityException {
        verifyJournalBoundary();
        long size = channel.size();
        if (size < HEADER_BYTES || size > maximumJournalBytes) {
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
            if (stored.getInt() != MAGIC
                    || stored.getShort() != FORMAT_VERSION
                    || stored.getShort() != HEADER_BYTES) {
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
                CommittedResult record = decryptFrame(frame, expectedSequence++);
                if (record.frameType() != TERMINAL_RESULT_FRAME
                        && record.frameType() != RESERVATION_FRAME) {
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
                if (operationIds.size() > MAX_RECORDS || records.size() > MAX_RECORDS * 2) {
                    throw new SigningJournalIntegrityException();
                }
            }
            return new ParsedJournal(
                    List.copyOf(records), Set.copyOf(nonces), expectedSequence);
        } catch (BufferUnderflowException | IllegalArgumentException failure) {
            throw new SigningJournalIntegrityException();
        }
    }

    // @TODO: replace with proper FORMAT parser/encoder
    private CommittedResult decryptFrame(byte[] frame, long expectedSequence)
            throws GeneralSecurityException, IOException {
        try {
            ByteBuffer input = ByteBuffer.wrap(frame);
            int frameLength = input.getInt();
            if (frameLength != input.remaining()) {
                throw new SigningJournalIntegrityException();
            }
            int aadLength = input.getInt();
            if (aadLength <= 0 || aadLength > frameLength - Integer.BYTES - GCM_NONCE_BYTES - 16) {
                throw new SigningJournalIntegrityException();
            }
            byte[] aad = new byte[aadLength];
            input.get(aad);
            ParsedAad parsedAad = parseAad(aad, frameLength, expectedSequence);
            if (input.remaining() != parsedAad.nonceLength() + parsedAad.ciphertextLength()) {
                throw new SigningJournalIntegrityException();
            }
            byte[] nonce = new byte[parsedAad.nonceLength()];
            input.get(nonce);
            byte[] ciphertext = new byte[parsedAad.ciphertextLength()];
            input.get(ciphertext);

            SigningResultJournalKeys keys = requireKeys(parsedAad.keyIdentifier());
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(
                    Cipher.DECRYPT_MODE,
                    new SecretKeySpec(keys.encryptionKey(), "AES"),
                    new GCMParameterSpec(GCM_TAG_BITS, nonce));
            cipher.updateAAD(aad);
            byte[] plaintext;
            try {
                plaintext = cipher.doFinal(ciphertext);
            } catch (AEADBadTagException authenticationFailure) {
                throw new SigningJournalIntegrityException();
            }
            boolean reservation = isReservationFrame(parsedAad.frameType());
            int maximumPlaintextBytes = reservation
                    ? TIMED_RESERVATION_PLAINTEXT_BYTES
                    : MAX_TERMINAL_PLAINTEXT_BYTES;
            if (plaintext.length > maximumPlaintextBytes) {
                throw new SigningJournalIntegrityException();
            }
            Instant reservationInitialRequestTime = reservation
                    ? decodeReservationPayload(plaintext)
                    : null;
            DecodedTerminal terminal = reservation
                    ? null
                    : decodeTerminalPayload(parsedAad.operationId(), plaintext);
            if (terminal != null) {
                byte[] recoveredBindingTag = requestBindingTag(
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
                    frameCommitment(
                            reservation ? RESERVATION_COMMITMENT_DOMAIN : TERMINAL_COMMITMENT_DOMAIN,
                            frame),
                    terminal == null ? null : terminal.intentCommitment());
        } catch (BufferUnderflowException | IllegalArgumentException failure) {
            throw new SigningJournalIntegrityException();
        }
    }

    // @TODO: replace with proper FORMAT parser/encoder
    private static ParsedAad parseAad(byte[] aad, int frameLength, long expectedSequence) {
        try {
            ByteBuffer input = ByteBuffer.wrap(aad);
            if (input.getInt() != frameLength || input.getShort() != FRAME_VERSION) {
                throw new SigningJournalIntegrityException();
            }
            short frameType = input.getShort();
            if ((frameType != TERMINAL_RESULT_FRAME
                            && frameType != RESERVATION_FRAME
                            && frameType != PRIMARY_RESULT_SEGMENT
                            && frameType != RECOVERY_RESULT_SEGMENT
                            && frameType != PRIMARY_RESERVATION_SEGMENT
                            && frameType != RECOVERY_RESERVATION_SEGMENT)
                    || input.getLong() != expectedSequence) {
                throw new SigningJournalIntegrityException();
            }
            String keyIdentifier = readBoundedUtf8(
                    input, RestrictedSigningReservationSegments.MAX_KEY_IDENTIFIER_BYTES);
            SigningOperationId operationId = new SigningOperationId(
                    readBoundedUtf8(input, MAX_OPERATION_ID_BYTES));
            byte[] requestBindingTag = readBounded(input, REQUEST_BINDING_BYTES);
            if (requestBindingTag.length != REQUEST_BINDING_BYTES) {
                throw new SigningJournalIntegrityException();
            }
            int nonceLength = Short.toUnsignedInt(input.getShort());
            int ciphertextLength = input.getInt();
            int maximumPlaintextBytes = isReservationFrame(frameType)
                    ? TIMED_RESERVATION_PLAINTEXT_BYTES
                    : MAX_TERMINAL_PLAINTEXT_BYTES;
            if (nonceLength != GCM_NONCE_BYTES
                    || ciphertextLength < GCM_TAG_BITS / Byte.SIZE
                    || ciphertextLength > maximumPlaintextBytes + GCM_TAG_BITS / Byte.SIZE
                    || input.hasRemaining()) {
                throw new SigningJournalIntegrityException();
            }
            return new ParsedAad(
                    frameType,
                    keyIdentifier,
                    operationId,
                    requestBindingTag,
                    nonceLength,
                    ciphertextLength);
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

    private static boolean isReservationFrame(short frameType) {
        return frameType == RESERVATION_FRAME
                || frameType == PRIMARY_RESERVATION_SEGMENT
                || frameType == RECOVERY_RESERVATION_SEGMENT;
    }

    // @TODO: replace with proper FORMAT parser/encoder
    private static String fixedReservationCommitment(
            String keyIdentifier,
            SigningOperationId operationId,
            byte[] requestBindingTag,
            int terminalCapacityBytes,
            Instant initialRequestTime) throws IOException {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(initialRequestTime == null
                    ? FIXED_RESERVATION_COMMITMENT_DOMAIN
                    : TIMED_RESERVATION_COMMITMENT_DOMAIN);
            updateCanonical(digest, boundedUtf8(
                    keyIdentifier,
                    RestrictedSigningReservationSegments.MAX_KEY_IDENTIFIER_BYTES,
                    "key identifier"));
            updateCanonical(digest, asciiBytes(operationId.token()));
            updateCanonical(digest, requestBindingTag);
            digest.update(ByteBuffer.allocate(Integer.BYTES)
                    .putInt(terminalCapacityBytes)
                    .array());
            if (initialRequestTime != null) {
                digest.update(encodedInstant(initialRequestTime));
            }
            return HexFormat.of().formatHex(digest.digest());
        } catch (java.security.NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 is unavailable", impossible);
        }
    }

    // @TODO: replace with proper FORMAT parser/encoder
    private static byte[] encodeReservationPayload(Instant initialRequestTime) {
        if (initialRequestTime == null) {
            return new byte[] {LEGACY_RESERVATION_MARKER};
        }
        return ByteBuffer.allocate(TIMED_RESERVATION_PLAINTEXT_BYTES)
                .put(TIMED_RESERVATION_PAYLOAD_VERSION)
                .put(encodedInstant(initialRequestTime))
                .array();
    }

    // @TODO: replace with proper FORMAT parser/encoder
    private static Instant decodeReservationPayload(byte[] plaintext) {
        try {
            if (plaintext.length == Byte.BYTES
                    && plaintext[0] == LEGACY_RESERVATION_MARKER) {
                return null;
            }
            if (plaintext.length != TIMED_RESERVATION_PLAINTEXT_BYTES) {
                throw new SigningJournalIntegrityException();
            }
            ByteBuffer input = ByteBuffer.wrap(plaintext);
            if (input.get() != TIMED_RESERVATION_PAYLOAD_VERSION) {
                throw new SigningJournalIntegrityException();
            }
            return readInstant(input);
        } catch (BufferUnderflowException | IllegalArgumentException failure) {
            throw new SigningJournalIntegrityException();
        }
    }

    private static void updateCanonical(MessageDigest digest, byte[] value) {
        digest.update(ByteBuffer.allocate(Integer.BYTES).putInt(value.length).array());
        digest.update(value);
    }

    private static byte[] encodedInstant(Instant value) {
        return ByteBuffer.allocate(Long.BYTES + Integer.BYTES)
                .putLong(value.getEpochSecond())
                .putInt(value.getNano())
                .array();
    }

    private static Instant readInstant(ByteBuffer input) {
        return Instant.ofEpochSecond(input.getLong(), input.getInt());
    }

    // @TODO: replace with proper FORMAT parser/encoder
    private static byte[] encodeTerminalPayload(
            SigningRequestBinding binding,
            SigningTerminalResult result,
            String intentCommitment,
            Instant initialRequestTime,
            Instant completionTime) throws IOException {
        ByteArrayOutputStream encoded = new ByteArrayOutputStream();
        try (DataOutputStream output = new DataOutputStream(encoded)) {
            output.writeByte(intentCommitment == null
                    ? LEGACY_TERMINAL_PAYLOAD_VERSION
                    : TIMED_LINKED_TERMINAL_PAYLOAD_VERSION);
            if (intentCommitment != null) {
                writeBounded(output, asciiBytes(intentCommitment), COMMITMENT_BYTES);
                output.write(encodedInstant(initialRequestTime));
                output.write(encodedInstant(completionTime));
            }
            writeBounded(output, boundedUtf8(
                    binding.callerIdentity(), MAX_CALLER_IDENTITY_BYTES, "caller identity"),
                    MAX_CALLER_IDENTITY_BYTES);
            writeBounded(output, boundedUtf8(
                    binding.keyHandle().token(), MAX_KEY_HANDLE_BYTES, "key handle"),
                    MAX_KEY_HANDLE_BYTES);
            writeBounded(output, asciiBytes(binding.operationKind().wireToken()),
                    MAX_OPERATION_KIND_BYTES);
            writeBounded(output, asciiBytes(binding.signingScheme().wireToken()),
                    MAX_SIGNING_SCHEME_BYTES);
            writeBounded(output, FINGERPRINT_CODEC.encode(binding.fingerprint()),
                    REQUEST_FINGERPRINT_BYTES);
            writeBounded(output, encodeResult(result), MAX_RESULT_PLAINTEXT_BYTES);
        }
        byte[] plaintext = encoded.toByteArray();
        if (plaintext.length > MAX_TERMINAL_PLAINTEXT_BYTES) {
            throw new IOException("Signing terminal payload exceeds plaintext bound");
        }
        return plaintext;
    }

    // @TODO: replace with proper FORMAT parser/encoder
    private static DecodedTerminal decodeTerminalPayload(
            SigningOperationId operationId,
            byte[] plaintext) throws IOException {
        try {
            ByteBuffer input = ByteBuffer.wrap(plaintext);
            byte payloadVersion = input.get();
            if (payloadVersion != LEGACY_TERMINAL_PAYLOAD_VERSION
                    && payloadVersion != LINKED_TERMINAL_PAYLOAD_VERSION
                    && payloadVersion != TIMED_LINKED_TERMINAL_PAYLOAD_VERSION) {
                throw new SigningJournalIntegrityException();
            }
            boolean linked = payloadVersion == LINKED_TERMINAL_PAYLOAD_VERSION
                    || payloadVersion == TIMED_LINKED_TERMINAL_PAYLOAD_VERSION;
            String intentCommitment = linked
                    ? readBoundedAscii(input, COMMITMENT_BYTES)
                    : null;
            if (intentCommitment != null) {
                requireCommitment(intentCommitment);
            }
            Instant initialRequestTime = payloadVersion == TIMED_LINKED_TERMINAL_PAYLOAD_VERSION
                    ? readInstant(input)
                    : null;
            Instant completionTime = payloadVersion == TIMED_LINKED_TERMINAL_PAYLOAD_VERSION
                    ? readInstant(input)
                    : null;
            String callerIdentity = readBoundedUtf8(input, MAX_CALLER_IDENTITY_BYTES);
            KeyHandle keyHandle = new KeyHandle(readBoundedUtf8(input, MAX_KEY_HANDLE_BYTES));
            SigningOperationKind operationKind = SigningOperationKind.findByWireToken(
                            readBoundedAscii(input, MAX_OPERATION_KIND_BYTES))
                    .orElseThrow(SigningJournalIntegrityException::new);
            SigningScheme signingScheme = SigningScheme.findByWireToken(
                            readBoundedAscii(input, MAX_SIGNING_SCHEME_BYTES))
                    .orElseThrow(SigningJournalIntegrityException::new);
            SigningRequestFingerprint fingerprint = FINGERPRINT_CODEC.decode(
                    readBounded(input, REQUEST_FINGERPRINT_BYTES));
            SigningTerminalResult result = decodeResult(
                    readBounded(input, MAX_RESULT_PLAINTEXT_BYTES));
            if (input.hasRemaining()) {
                throw new SigningJournalIntegrityException();
            }
            return new DecodedTerminal(
                    new SigningRequestBinding(
                            operationId,
                            callerIdentity,
                            keyHandle,
                            operationKind,
                            signingScheme,
                            fingerprint),
                    result,
                    intentCommitment,
                    initialRequestTime,
                    completionTime);
        } catch (BufferUnderflowException | IllegalArgumentException failure) {
            throw new SigningJournalIntegrityException();
        }
    }

    // @TODO: replace with proper FORMAT parser/encoder
    private static byte[] encodeResult(SigningTerminalResult result) throws IOException {
        ByteArrayOutputStream encoded = new ByteArrayOutputStream();
        try (DataOutputStream output = new DataOutputStream(encoded)) {
            switch (result) {
                case SigningSuccessPayload payload -> {
                    if (!(payload instanceof SigningSuccessResult success)) {
                        throw new IOException("Unsupported signing success payload");
                    }
                    output.writeByte(SUCCESS_RESULT);
                    byte[] signature = success.derSignature();
                    output.writeShort(signature.length);
                    output.write(signature);
                }
                case SigningFailureResult failure -> {
                    output.writeByte(FAILURE_RESULT);
                    byte[] code = asciiBytes(failure.code().wireToken());
                    output.writeShort(code.length);
                    output.write(code);
                }
                case SigningUncertainResult ignored -> output.writeByte(UNCERTAIN_RESULT);
            }
        }
        byte[] plaintext = encoded.toByteArray();
        if (plaintext.length > MAX_RESULT_PLAINTEXT_BYTES) {
            throw new IOException("Signing result exceeds plaintext bound");
        }
        return plaintext;
    }

    // @TODO: replace with proper FORMAT parser/encoder
    private static SigningTerminalResult decodeResult(byte[] plaintext) throws IOException {
        try {
            ByteBuffer input = ByteBuffer.wrap(plaintext);
            int resultType = Byte.toUnsignedInt(input.get());
            SigningTerminalResult result = switch (resultType) {
                case SUCCESS_RESULT -> new SigningSuccessResult(readBounded(input, 72));
                case FAILURE_RESULT -> {
                    String token = readBoundedAscii(input, 64);
                    yield new SigningFailureResult(SigningFailureCode.findByWireToken(token)
                            .orElseThrow(SigningJournalIntegrityException::new));
                }
                case UNCERTAIN_RESULT -> new SigningUncertainResult();
                default -> throw new SigningJournalIntegrityException();
            };
            if (input.hasRemaining()) {
                throw new SigningJournalIntegrityException();
            }
            return result;
        } catch (BufferUnderflowException | IllegalArgumentException failure) {
            throw new SigningJournalIntegrityException();
        }
    }

    // @TODO: replace with proper FORMAT parser/encoder
    private static byte[] requestBindingTag(SigningRequestBinding binding, byte[] key)
            throws GeneralSecurityException, IOException {
        ByteArrayOutputStream canonicalBytes = new ByteArrayOutputStream();
        try (DataOutputStream canonical = new DataOutputStream(canonicalBytes)) {
            writeCanonical(canonical, BINDING_DOMAIN);
            writeCanonical(canonical, asciiBytes(binding.operationId().token()));
            writeCanonical(canonical, boundedUtf8(
                    binding.callerIdentity(), MAX_CALLER_IDENTITY_BYTES, "caller identity"));
            writeCanonical(canonical, boundedUtf8(
                    binding.keyHandle().token(), MAX_KEY_HANDLE_BYTES, "key handle"));
            writeCanonical(canonical, asciiBytes(binding.operationKind().wireToken()));
            writeCanonical(canonical, asciiBytes(binding.signingScheme().wireToken()));
            writeCanonical(canonical, FINGERPRINT_CODEC.encode(binding.fingerprint()));
        }
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(canonicalBytes.toByteArray());
    }

    private byte[] uniqueNonce(Set<String> existingNonces) {
        byte[] nonce = new byte[GCM_NONCE_BYTES];
        do {
            secureRandom.nextBytes(nonce);
        } while (existingNonces.contains(HexFormat.of().formatHex(nonce)));
        return nonce;
    }

    private SigningResultJournalKeys requireCurrentKeys() {
        SigningResultJournalKeys keys = keyProvider.currentKeys();
        if (keys == null) {
            throw new SigningResultJournalFailure("External signing-result journal keys are unavailable");
        }
        return keys;
    }

    private SigningResultJournalKeys requireKeys(String keyIdentifier) {
        try {
            SigningResultJournalKeys keys = keyProvider.historicalKeysFor(keyIdentifier);
            if (keys == null || !keys.keyIdentifier().equals(keyIdentifier)) {
                throw new SigningResultReplayUnavailableException();
            }
            return keys;
        } catch (RuntimeException unavailable) {
            throw new SigningResultReplayUnavailableException();
        }
    }

    private void ensureRestrictedDirectory() throws IOException {
        BasicFileAttributes existing = readAttributesIfPresent(directory);
        if (existing == null) {
            boolean created = false;
            try {
                Files.createDirectory(directory, PosixFilePermissions.asFileAttribute(DIRECTORY_PERMISSIONS));
                created = true;
            } catch (FileAlreadyExistsException concurrentCreation) {
                // The boundary is validated below.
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
        var posix = Files.readAttributes(
                directory, java.nio.file.attribute.PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!posix.permissions().equals(DIRECTORY_PERMISSIONS)
                || !posix.owner().equals(processOwner)) {
            throw new IOException("Signing-result journal directory is not owner-only");
        }
    }

    private void ensureDurableJournal() throws IOException {
        boolean created = false;
        try {
            Files.createFile(journal, PosixFilePermissions.asFileAttribute(FILE_PERMISSIONS));
            created = true;
        } catch (FileAlreadyExistsException existing) {
            // Existing file is boundary-checked and authenticated below.
        }
        verifyJournalBoundary();
        if (created) {
            try (FileChannel channel = openJournal(StandardOpenOption.WRITE);
                    var ignored = channel.lock()) {
                ByteBuffer header = ByteBuffer.allocate(HEADER_BYTES);
                header.putInt(MAGIC).putShort(FORMAT_VERSION).putShort(HEADER_BYTES).flip();
                writeFully(channel, header);
                durability.forceFile(channel);
            }
            durability.forceDirectory(directory);
        }
    }

    private FileChannel openJournal(StandardOpenOption... options) throws IOException {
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

    private void verifyJournalBoundary() throws IOException {
        BasicFileAttributes attributes = readAttributes(journal);
        if (!attributes.isRegularFile() || attributes.isSymbolicLink()) {
            throw new IOException("Signing-result journal is symbolic or non-regular");
        }
        var posix = Files.readAttributes(
                journal, java.nio.file.attribute.PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        Object linkCount = Files.getAttribute(journal, "unix:nlink", LinkOption.NOFOLLOW_LINKS);
        if (!posix.permissions().equals(FILE_PERMISSIONS)
                || !posix.owner().equals(processOwner)
                || !(linkCount instanceof Number number)
                || number.longValue() != 1L) {
            throw new IOException("Signing-result journal file boundary is unsafe");
        }
    }

    private UserPrincipal resolveProcessOwner() {
        try {
            String userName = ProcessHandle.current().info().user()
                    .orElseThrow(() -> new IOException("Effective KMS process owner is unavailable"));
            return directory.getFileSystem().getUserPrincipalLookupService().lookupPrincipalByName(userName);
        } catch (IOException failure) {
            throw new SigningResultJournalFailure("Cannot resolve signing-result journal owner", failure);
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

    // @TODO: replace with proper FORMAT parser/encoder
    private static byte[] boundedUtf8(String value, int maximum, String role) throws IOException {
        try {
            ByteBuffer strict = StandardCharsets.UTF_8.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(Objects.requireNonNull(value, role)));
            byte[] encoded = new byte[strict.remaining()];
            strict.get(encoded);
            if (encoded.length == 0 || encoded.length > maximum) {
                throw new IOException("Signing-result " + role + " exceeds bound");
            }
            return encoded;
        } catch (CharacterCodingException malformedText) {
            throw new IOException("Signing-result " + role + " is not strict UTF-8", malformedText);
        }
    }

    // @TODO: replace with proper FORMAT parser/encoder
    private static byte[] asciiBytes(String value) {
        try {
            ByteBuffer strict = StandardCharsets.US_ASCII.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(Objects.requireNonNull(value, "wire token")));
            byte[] encoded = new byte[strict.remaining()];
            strict.get(encoded);
            return encoded;
        } catch (CharacterCodingException malformedText) {
            throw new IllegalArgumentException("Signing-result token is not US-ASCII", malformedText);
        }
    }

    private static String readBoundedUtf8(ByteBuffer input, int maximum) {
        return readBoundedText(input, maximum, StandardCharsets.UTF_8);
    }

    private static String readBoundedAscii(ByteBuffer input, int maximum) {
        return readBoundedText(input, maximum, StandardCharsets.US_ASCII);
    }

    // @TODO: replace with proper FORMAT parser/encoder
    private static String readBoundedText(ByteBuffer input, int maximum, Charset charset) {
        try {
            return charset.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(readBounded(input, maximum)))
                    .toString();
        } catch (CharacterCodingException malformedText) {
            throw new SigningJournalIntegrityException();
        }
    }

    private static byte[] readBounded(ByteBuffer input, int maximum) {
        int length = Short.toUnsignedInt(input.getShort());
        if (length > maximum || input.remaining() < length) {
            throw new SigningJournalIntegrityException();
        }
        byte[] value = new byte[length];
        input.get(value);
        return value;
    }

    private static void putBounded(ByteBuffer output, byte[] value) {
        output.putShort((short) value.length).put(value);
    }

    private static void writeBounded(DataOutputStream output, byte[] value, int maximum)
            throws IOException {
        if (value.length > maximum || value.length > Short.MAX_VALUE) {
            throw new IOException("Signing terminal field exceeds bound");
        }
        output.writeShort(value.length);
        output.write(value);
    }

    private static void writeCanonical(DataOutputStream output, byte[] value) throws IOException {
        output.writeInt(value.length);
        output.write(value);
    }

    private static String frameCommitment(byte[] domain, byte[] frame) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(domain);
            digest.update(frame);
            return HexFormat.of().formatHex(digest.digest());
        } catch (java.security.NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 is unavailable", impossible);
        }
    }

    private static void requireCommitment(String commitment) {
        if (commitment == null || !commitment.matches("[0-9a-f]{64}")) {
            throw new SigningJournalIntegrityException();
        }
    }

    private static void writeFully(FileChannel channel, ByteBuffer bytes) throws IOException {
        while (bytes.hasRemaining()) {
            channel.write(bytes);
        }
    }

    private record ParsedJournal(
            List<CommittedResult> records,
            Set<String> nonces,
            long nextMainSequence) {
    }

    private record ParsedAad(
            short frameType,
            String keyIdentifier,
            SigningOperationId operationId,
            byte[] requestBindingTag,
            int nonceLength,
            int ciphertextLength) {
    }

    private record DecodedTerminal(
            SigningRequestBinding binding,
            SigningTerminalResult result,
            String intentCommitment,
            Instant initialRequestTime,
            Instant completionTime) {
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
