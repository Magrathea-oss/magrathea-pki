package com.magrathea.trustengine.infrastructure.kms.audit;

import com.magrathea.trustengine.application.kms.audit.AuditEventIdentityConflictException;
import com.magrathea.trustengine.application.kms.audit.KeyAuditEvent;
import com.magrathea.trustengine.application.kms.audit.KeyAuditEventType;
import com.magrathea.trustengine.application.kms.audit.KeyAuditPort;
import com.magrathea.trustengine.application.kms.audit.KeyAuditQueryPort;
import com.magrathea.trustengine.application.kms.audit.KeyDestructionAuditPort;
import com.magrathea.trustengine.application.kms.encryption.DecryptionTerminalAuditPort;
import com.magrathea.trustengine.application.kms.encryption.EncryptionTerminalAuditPort;

import com.magrathea.trustengine.kms.encryption.AesKeyUseAuditEvent;
import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.infrastructure.kms.audit.events.AuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.audit.events.CommittedKeyAuditRecord;
import com.magrathea.trustengine.infrastructure.kms.audit.events.FileChannelAuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.audit.events.KeyAuditOutboxFailure;

import com.magrathea.trustengine.kms.policy.PolicyOperation;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.attribute.UserPrincipal;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.time.Clock;
import java.nio.file.attribute.UserPrincipal;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Restricted owner-only local append-only outbox for KMS audit events.
 *
 * <p>Traceability: UC-AUDIT-REVIEW, REQ-KMS-KEY-AUDIT-001, REQ-KMS-KEY-AUDIT-003,
 * and REQ-KMS-KEY-AUDIT-005;
 * {@code features/kms/key-audit.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class RestrictedLocalKeyAuditOutboxAdapter
        implements KeyAuditPort, KeyAuditQueryPort, KeyDestructionAuditPort,
        EncryptionTerminalAuditPort, DecryptionTerminalAuditPort {
    public static final String FILE_NAME = "key-audit-outbox-v1.bin";
    public static final long MAX_OUTBOX_BYTES = 16L * 1024L * 1024L;
    public static final int MAX_FRAME_BYTES = KeyAuditRecordSerializer.MAX_FRAME_BYTES;
    public static final int MAX_HANDLE_BYTES = KeyAuditRecordSerializer.MAX_HANDLE_BYTES;
    public static final int MAX_CALLER_IDENTITY_BYTES =
            KeyAuditRecordSerializer.MAX_CALLER_IDENTITY_BYTES;
    public static final int MAX_CORRELATION_IDENTITY_BYTES =
            KeyAuditRecordSerializer.MAX_CORRELATION_IDENTITY_BYTES;
    public static final int MAX_OPERATION_ID_BYTES =
            KeyAuditRecordSerializer.MAX_OPERATION_ID_BYTES;
    public static final int MAX_ASSURANCE_SCOPE_BYTES =
            KeyAuditRecordSerializer.MAX_ASSURANCE_SCOPE_BYTES;
    public static final int MAX_TERMINAL_OUTCOME_BYTES =
            KeyAuditRecordSerializer.MAX_TERMINAL_OUTCOME_BYTES;

    private static final ConcurrentHashMap<Path, ReentrantLock> PROCESS_LOCKS =
            new ConcurrentHashMap<>();
    private final Path directory;
    private final Path outbox;
    private final AuditOutboxDurability durability;
    private final Clock clock;
    private final ReentrantLock processLock;
    private final KeyAuditRecordSerializer serializer;
    private final KeyAuditSegmentManager segmentManager;

    public RestrictedLocalKeyAuditOutboxAdapter(Path directory) {
        this(directory, Clock.systemUTC(), new FileChannelAuditOutboxDurability());
    }

    public RestrictedLocalKeyAuditOutboxAdapter(
            Path directory, AuditOutboxDurability durability) {
        this(directory, Clock.systemUTC(), durability);
    }

    public RestrictedLocalKeyAuditOutboxAdapter(
            Path directory, Clock clock, AuditOutboxDurability durability) {
        this.directory = Objects.requireNonNull(directory, "directory")
                .toAbsolutePath().normalize();
        this.outbox = this.directory.resolve(FILE_NAME);
        this.clock = Objects.requireNonNull(clock, "clock");
        this.durability = Objects.requireNonNull(durability, "durability");
        this.processLock = PROCESS_LOCKS.computeIfAbsent(
                outbox, ignored -> new ReentrantLock());
        this.serializer = new KeyAuditRecordSerializer();
        this.segmentManager = new KeyAuditSegmentManager(
                this.directory, this.outbox, resolveProcessOwner());
        processLock.lock();
        try {
            segmentManager.ensureRestrictedDirectory(durability);
            segmentManager.admitDirectoryBoundary();
            segmentManager.ensureDurableOutbox(durability);
            segmentManager.admitOutboxIdentity();
            validateExistingContent();
        } catch (IOException failure) {
            throw new KeyAuditOutboxFailure(
                    "Cannot initialize restricted local key audit outbox", failure);
        } finally {
            processLock.unlock();
        }
    }

    @Override
    public void record(KeyAuditEvent event) {
        append(event, false);
    }

    @Override
    public void commitSuccessfulEncrypt(
            String callerIdentity, KeyHandle keyHandle,
            KmsEncryptionScheme encryptionScheme) {
        commitKeyUse(new AesKeyUseAuditEvent(
                keyHandle,
                callerIdentity,
                PolicyOperation.ENCRYPT,
                encryptionScheme,
                clock.instant()));
    }

    @Override
    public void commitSuccessfulDecrypt(
            String callerIdentity, KeyHandle keyHandle,
            KmsEncryptionScheme encryptionScheme) {
        commitKeyUse(new AesKeyUseAuditEvent(
                keyHandle,
                callerIdentity,
                PolicyOperation.DECRYPT,
                encryptionScheme,
                clock.instant()));
    }

    public void commitKeyUse(AesKeyUseAuditEvent event) {
        byte[] frame;
        try {
            frame = serializer.encodeKeyUseFrame(
                    Objects.requireNonNull(event, "event"));
        } catch (IOException failure) {
            throw new KeyAuditOutboxFailure(
                    "Cannot encode bounded AES key-use audit event", failure);
        }
        appendEncoded(frame);
    }

    public List<AesKeyUseAuditEvent> readCommittedKeyUses() {
        processLock.lock();
        try (FileChannel channel = segmentManager.openOutbox(
                StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            return List.copyOf(
                    segmentManager.parse(channel, MAX_OUTBOX_BYTES, serializer)
                            .keyUseEvents());
        } catch (IOException failure) {
            throw new KeyAuditOutboxFailure(
                    "Cannot read committed AES key-use audit events", failure);
        } finally {
            processLock.unlock();
        }
    }

    @Override
    public void recordDestructionOnce(KeyAuditEvent event) {
        if (event.type() != KeyAuditEventType.KEY_DESTROYED) {
            throw new IllegalArgumentException(
                    "Destruction outbox boundary requires KEY_DESTROYED");
        }
        append(event, true);
    }

    @Override
    public boolean containsCommittedDestruction(KeyAuditEvent event) {
        if (event.type() != KeyAuditEventType.KEY_DESTROYED) {
            throw new IllegalArgumentException(
                    "Destruction outbox boundary requires KEY_DESTROYED");
        }
        return containsCommitted(event);
    }

    private void append(KeyAuditEvent event,
                        boolean uniqueDestructionOperation) {
        byte[] frame;
        try {
            frame = serializer.encodeFrame(
                    Objects.requireNonNull(event, "event"));
        } catch (IOException failure) {
            throw new KeyAuditOutboxFailure(
                    "Cannot encode bounded key audit event", failure);
        }

        processLock.lock();
        try (FileChannel channel = segmentManager.openOutbox(
                StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            KeyAuditSegmentManager.KeyAuditParsedOutbox parsed =
                    segmentManager.parse(channel, MAX_OUTBOX_BYTES, serializer);
            long committedBytes = parsed.committedBytes();
            if (committedBytes != channel.size()) {
                throw new IOException(
                        "Audit outbox has an unrepaired trailing torn append");
            }
            if (uniqueDestructionOperation) {
                CommittedKeyAuditRecord committedIdentity =
                        parsed.records().stream()
                                .filter(record -> event.destructionOperationId()
                                        .equals(record.destructionOperationId()))
                                .findFirst()
                                .orElse(null);
                if (committedIdentity != null) {
                    if (sameContent(committedIdentity, event)) {
                        return;
                    }
                    throw new AuditEventIdentityConflictException(
                            event.destructionOperationId());
                }
            }
            if (committedBytes + frame.length > MAX_OUTBOX_BYTES) {
                throw new IOException("Audit outbox capacity exceeded");
            }
            segmentManager.verifyCanonicalBoundary();
            channel.position(committedBytes);
            segmentManager.verifyCanonicalBoundary();
            writeFully(channel, ByteBuffer.wrap(frame));
            segmentManager.verifyCanonicalBoundary();
            durability.forceFile(channel);
            segmentManager.verifyCanonicalBoundary();
        } catch (IOException failure) {
            throw new KeyAuditOutboxFailure(
                    "Cannot durably append key audit event", failure);
        } finally {
            processLock.unlock();
        }
    }

    private void appendEncoded(byte[] frame) {
        processLock.lock();
        try (FileChannel channel = segmentManager.openOutbox(
                StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            KeyAuditSegmentManager.KeyAuditParsedOutbox parsed =
                    segmentManager.parse(channel, MAX_OUTBOX_BYTES, serializer);
            long committedBytes = parsed.committedBytes();
            if (committedBytes != channel.size()) {
                throw new IOException(
                        "Audit outbox has an unrepaired trailing torn append");
            }
            if (committedBytes + frame.length > MAX_OUTBOX_BYTES) {
                throw new IOException("Audit outbox capacity exceeded");
            }
            segmentManager.verifyCanonicalBoundary();
            channel.position(committedBytes);
            segmentManager.verifyCanonicalBoundary();
            writeFully(channel, ByteBuffer.wrap(frame));
            segmentManager.verifyCanonicalBoundary();
            durability.forceFile(channel);
            segmentManager.verifyCanonicalBoundary();
        } catch (IOException failure) {
            throw new KeyAuditOutboxFailure(
                    "Cannot durably append AES key-use audit event", failure);
        } finally {
            processLock.unlock();
        }
    }

    @Override
    public boolean containsCommitted(KeyAuditEvent expectedEvent) {
        Objects.requireNonNull(expectedEvent, "expectedEvent");
        return readCommitted().stream().anyMatch(
                record -> sameContent(record, expectedEvent));
    }

    private static boolean sameContent(
            CommittedKeyAuditRecord record, KeyAuditEvent event) {
        return record.type() == event.type()
                && record.keyHandle().equals(event.keyHandle())
                && record.callerIdentity().equals(event.callerIdentity())
                && record.occurredAt().equals(event.occurredAt())
                && Objects.equals(
                        record.destructionOperationId(),
                        event.destructionOperationId())
                && Objects.equals(
                        record.assuranceScope(), event.assuranceScope())
                && Objects.equals(
                        record.terminalOutcome(), event.terminalOutcome());
    }

    public List<CommittedKeyAuditRecord> readCommitted() {
        processLock.lock();
        try (FileChannel channel = segmentManager.openOutbox(
                StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            return List.copyOf(
                    segmentManager.parse(channel, MAX_OUTBOX_BYTES, serializer)
                            .records());
        } catch (IOException failure) {
            throw new KeyAuditOutboxFailure(
                    "Cannot read committed key audit events", failure);
        } finally {
            processLock.unlock();
        }
    }

    public Path outboxPath() {
        return outbox;
    }

    private void validateExistingContent() throws IOException {
        processLock.lock();
        try (FileChannel channel = segmentManager.openOutbox(
                StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            KeyAuditSegmentManager.KeyAuditParsedOutbox parsed =
                    segmentManager.parse(channel, MAX_OUTBOX_BYTES, serializer);
            if (parsed.committedBytes() != channel.size()) {
                throw new IOException(
                        "Audit outbox ends with a trailing torn frame");
            }
        } finally {
            processLock.unlock();
        }
    }

    private UserPrincipal resolveProcessOwner() {
        try {
            String userName = ProcessHandle.current().info().user()
                    .orElseThrow(() -> new IOException(
                            "Effective KMS process owner is unavailable"));
            return directory.getFileSystem()
                    .getUserPrincipalLookupService()
                    .lookupPrincipalByName(userName);
        } catch (IOException failure) {
            throw new KeyAuditOutboxFailure(
                    "Cannot resolve KMS process owner for audit outbox", failure);
        }
    }

    private static void writeFully(FileChannel channel, ByteBuffer bytes)
            throws IOException {
        while (bytes.hasRemaining()) {
            channel.write(bytes);
        }
    }

    // --- Lock registry ---

}
