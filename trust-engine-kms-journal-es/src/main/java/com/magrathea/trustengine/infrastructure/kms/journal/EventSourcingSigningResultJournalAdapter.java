package com.magrathea.trustengine.infrastructure.kms.journal;

import com.magrathea.trustengine.application.kms.signing.SigningResultJournal;
import com.magrathea.trustengine.application.kms.signing.SigningRequestFingerprintCodecPort;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;
import com.magrathea.trustengine.kms.signing.journal.CommitAuditedSigningCommand;
import com.magrathea.trustengine.kms.signing.journal.CommitSigningCommand;
import com.magrathea.trustengine.kms.signing.journal.ReserveAuditedSigningCommand;
import com.magrathea.trustengine.kms.signing.journal.ReserveSigningCommand;
import com.magrathea.trustengine.kms.signing.journal.SigningJournalEvent;
import reactor.core.publisher.Flux;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * Adapter that bridges the reactive {@link EventSourcingSigningResultJournal}
 * to the blocking {@link SigningResultJournal} interface.
 *
 * <p>Uses {@code .block()} calls which are acceptable in infrastructure adapter
 * code but forbidden in application code.</p>
 */
public final class EventSourcingSigningResultJournalAdapter implements SigningResultJournal {

    private static final Duration BLOCK_TIMEOUT = Duration.ofSeconds(5);

    private final EventSourcingSigningResultJournal journal;
    private final Path journalPath;

    public EventSourcingSigningResultJournalAdapter(
            Path journalPath,
            com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeyProvider keyProvider,
            SecureRandom secureRandom,
            com.magrathea.trustengine.infrastructure.kms.journal.durability.FileChannelDurability durability,
            long maxJournalBytes,
            SigningRequestFingerprintCodecPort fingerprintCodec) {
        this.journalPath = journalPath;
        this.journal = new EventSourcingSigningResultJournal(
                journalPath, keyProvider, secureRandom, durability, maxJournalBytes, fingerprintCodec);
        journal.initialize().blockLast(BLOCK_TIMEOUT);
    }

    public EventSourcingSigningResultJournalAdapter(
            Path journalPath,
            com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeyProvider keyProvider,
            SecureRandom secureRandom,
            SigningRequestFingerprintCodecPort fingerprintCodec) {
        this(journalPath, keyProvider, secureRandom,
                new com.magrathea.trustengine.infrastructure.kms.journal.durability.FileChannelDurability(),
                262144L, fingerprintCodec); // Default max journal bytes = 256KB
    }

    public EventSourcingSigningResultJournalAdapter(
            Path journalPath,
            com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeyProvider keyProvider,
            SecureRandom secureRandom,
            long maxJournalBytes,
            SigningRequestFingerprintCodecPort fingerprintCodec) {
        this(journalPath, keyProvider, secureRandom,
                new com.magrathea.trustengine.infrastructure.kms.journal.durability.FileChannelDurability(),
                maxJournalBytes, fingerprintCodec);
    }

    // --- SigningResultJournal implementation ---

    @Override
    public void reserve(SigningRequestBinding binding) {
        journal.reserve(new ReserveSigningCommand(binding))
                .blockLast(BLOCK_TIMEOUT);
    }

    @Override
    public String reserveAudited(SigningRequestBinding binding, Instant initialRequestTime) {
        Flux<SigningJournalEvent> events = journal.reserveAudited(
                new ReserveAuditedSigningCommand(binding, initialRequestTime));
        SigningJournalEvent event = events.blockLast(BLOCK_TIMEOUT);
        if (event instanceof SigningJournalEvent.SigningSlotReserved reserved) {
            return reserved.reservationCommitment();
        }
        throw new IllegalStateException("Expected SigningSlotReserved event");
    }

    @Override
    public void commit(SigningRequestBinding binding, SigningTerminalResult result) {
        journal.commit(new CommitSigningCommand(binding, result))
                .blockLast(BLOCK_TIMEOUT);
    }

    @Override
    public String commitAudited(
            SigningRequestBinding binding,
            SigningTerminalResult result,
            String intentCommitment,
            Instant initialRequestTime,
            Instant completionTime) {
        Flux<SigningJournalEvent> events = journal.commitAudited(
                new CommitAuditedSigningCommand(
                        binding, result, intentCommitment,
                        initialRequestTime, completionTime));
        SigningJournalEvent event = events.blockLast(BLOCK_TIMEOUT);
        if (event instanceof SigningJournalEvent.SigningCommitted committed) {
            return committed.terminalResultCommitment();
        }
        throw new IllegalStateException("Expected SigningCommitted event");
    }

    @Override
    public Optional<SigningJournalEvent.SigningSlotReserved> findCommittedReservation(
            SigningRequestBinding binding) {
        List<SigningJournalEvent> events = journal.findCommittedReservation(binding)
                .collectList()
                .block(BLOCK_TIMEOUT);
        if (events == null || events.isEmpty()) return Optional.empty();
        SigningJournalEvent event = events.getFirst();
        if (event instanceof SigningJournalEvent.SigningSlotReserved reserved) {
            return Optional.of(reserved);
        }
        return Optional.empty();
    }

    @Override
    public Optional<String> retainedKeyIdentifier(SigningOperationId operationId) {
        // Derive the key identifier from the committed operation binding
        List<SigningJournalEvent> events = journal.findCommittedOperation(operationId)
                .collectList()
                .block(BLOCK_TIMEOUT);
        if (events == null || events.isEmpty()) return Optional.empty();
        SigningJournalEvent event = events.getFirst();
        if (event instanceof SigningJournalEvent.SigningCommitted committed) {
            return Optional.of(committed.binding().keyHandle().token());
        }
        if (event instanceof SigningJournalEvent.SigningSlotReserved reserved) {
            if (reserved.binding() != null) {
                return Optional.of(reserved.binding().keyHandle().token());
            }
        }
        return Optional.empty();
    }

    @Override
    public Optional<Instant> retainedInitialRequestTime(SigningOperationId operationId) {
        List<SigningJournalEvent> events = journal.retainedInitialRequestTime(operationId)
                .collectList()
                .block(BLOCK_TIMEOUT);
        if (events == null || events.isEmpty()) return Optional.empty();
        SigningJournalEvent event = events.getFirst();
        if (event instanceof SigningJournalEvent.SigningSlotReserved reserved) {
            return Optional.of(reserved.initialRequestTime());
        }
        return Optional.empty();
    }

    @Override
    public Optional<SigningJournalEvent.SigningCommitted> findCommittedOperation(
            SigningOperationId operationId) {
        List<SigningJournalEvent> events = journal.findCommittedOperation(operationId)
                .collectList()
                .block(BLOCK_TIMEOUT);
        if (events == null || events.isEmpty()) return Optional.empty();
        SigningJournalEvent event = events.getFirst();
        if (event instanceof SigningJournalEvent.SigningCommitted committed) {
            return Optional.of(committed);
        }
        return Optional.empty();
    }

    @Override
    public Optional<SigningJournalEvent.SigningCommitted> findCommittedAuditedOperation(
            SigningOperationId operationId) {
        List<SigningJournalEvent> events = journal.findCommittedAuditedOperation(operationId)
                .collectList()
                .block(BLOCK_TIMEOUT);
        if (events == null || events.isEmpty()) return Optional.empty();
        SigningJournalEvent event = events.getFirst();
        if (event instanceof SigningJournalEvent.SigningCommitted committed) {
            return Optional.of(committed);
        }
        return Optional.empty();
    }

    @Override
    public SigningTerminalResult committedResult(SigningRequestBinding binding) {
        List<SigningJournalEvent> events = journal.committedResult(binding)
                .collectList()
                .block(BLOCK_TIMEOUT);
        if (events == null || events.isEmpty()) {
            throw new IllegalStateException("No committed result found");
        }
        SigningJournalEvent event = events.getFirst();
        if (event instanceof SigningJournalEvent.SigningCommitted committed) {
            return committed.terminalResult();
        }
        throw new IllegalStateException("Expected SigningCommitted event");
    }

    // --- Additional methods for acceptance tests ---

    public Path journalPath() {
        return journalPath;
    }

    public long maximumJournalBytes() {
        return 262144L; // Default max bytes
    }

    public List<Path> logicalJournalPaths() {
        // The ES journal uses a single file, not segment files
        return List.of(journalPath);
    }
}
