package com.magrathea.trustengine.infrastructure.kms.journal;

import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeyProvider;
import com.magrathea.trustengine.application.kms.signing.SigningRequestFingerprintCodecPort;
import com.magrathea.trustengine.infrastructure.kms.journal.durability.FileChannelDurability;
import com.magrathea.trustengine.infrastructure.kms.journal.ops.JournalOpCommit;
import com.magrathea.trustengine.infrastructure.kms.journal.ops.JournalOpInit;
import com.magrathea.trustengine.infrastructure.kms.journal.ops.JournalOpQuery;
import com.magrathea.trustengine.infrastructure.kms.journal.ops.JournalOpReserve;
import com.magrathea.trustengine.application.kms.signing.journal.SigningResultJournalRepository;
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
import java.time.Instant;

/**
 * Event-sourcing implementation of the signing result journal repository.
 *
 * <p>Uses non-blocking I/O ({@code AsynchronousFileChannel}) and {@code DataBuffer}
 * for buffer management. All operations return {@code Flux<SigningJournalEvent>}.
 * The only subscriber is Spring WebFlux.</p>
 *
 * <p>This implementation is standalone and does not depend on the infrastructure-layer
 * {@code RestrictedLocalSigningResultJournalAdapter}.</p>
 */
public final class EventSourcingSigningResultJournal implements SigningResultJournalRepository {

    private final JournalOpInit init;
    private final JournalOpReserve reserveOps;
    private final JournalOpCommit commitOps;
    private final JournalOpQuery queryOps;

    public EventSourcingSigningResultJournal(
            Path journalPath,
            SigningResultJournalKeyProvider keyProvider,
            SecureRandom secureRandom,
            FileChannelDurability durability,
            long maxJournalBytes,
            SigningRequestFingerprintCodecPort fingerprintCodec) {
        this.init = new JournalOpInit(
                journalPath, keyProvider, secureRandom, durability, maxJournalBytes);
        this.reserveOps = new JournalOpReserve(
                journalPath, keyProvider, secureRandom, fingerprintCodec);
        this.commitOps = new JournalOpCommit(
                journalPath, keyProvider, secureRandom, fingerprintCodec);
        this.queryOps = new JournalOpQuery(
                journalPath, keyProvider, fingerprintCodec);
    }

    /**
     * Ensures the journal is initialized before use.
     */
    public Flux<Void> initialize() {
        return init.initialize().thenMany(Flux.empty());
    }

    @Override
    public Flux<SigningJournalEvent> reserve(ReserveSigningCommand command) {
        return reserveOps.reserve(command.binding(), null);
    }

    @Override
    public Flux<SigningJournalEvent> reserveAudited(ReserveAuditedSigningCommand command) {
        return reserveOps.reserve(command.binding(), command.initialRequestTime());
    }

    @Override
    public Flux<SigningJournalEvent> commit(CommitSigningCommand command) {
        return commitOps.commit(
                command.binding(),
                command.result(),
                null,
                null,
                null);
    }

    @Override
    public Flux<SigningJournalEvent> commitAudited(CommitAuditedSigningCommand command) {
        return commitOps.commit(
                command.binding(),
                command.result(),
                command.intentCommitment(),
                command.initialRequestTime(),
                command.completionTime());
    }

    @Override
    public Flux<SigningJournalEvent> findCommittedReservation(SigningRequestBinding binding) {
        return queryOps.findCommittedReservation(binding);
    }

    @Override
    public Flux<SigningJournalEvent> retainedKeyIdentifier(SigningOperationId operationId) {
        return queryOps.retainedKeyIdentifier(operationId);
    }

    @Override
    public Flux<SigningJournalEvent> retainedInitialRequestTime(SigningOperationId operationId) {
        // Reuses findCommittedOperation and extracts initialRequestTime
        return queryOps.findCommittedOperation(operationId).map(event -> {
            if (event instanceof SigningJournalEvent.SigningCommitted committed) {
                return new SigningJournalEvent.SigningSlotReserved(
                        null,
                        committed.initialRequestTime(),
                        committed.reservationCommitment());
            }
            return event;
        });
    }

    @Override
    public Flux<SigningJournalEvent> findCommittedOperation(SigningOperationId operationId) {
        return queryOps.findCommittedOperation(operationId);
    }

    @Override
    public Flux<SigningJournalEvent> findCommittedAuditedOperation(SigningOperationId operationId) {
        // Filters committed operations that have intentCommitment
        return queryOps.findCommittedOperation(operationId).filter(event -> {
            if (event instanceof SigningJournalEvent.SigningCommitted committed) {
                return committed.intentCommitment() != null
                        && committed.intentCommitment().matches("[0-9a-f]{64}");
            }
            return false;
        });
    }

    @Override
    public Flux<SigningJournalEvent> committedResult(SigningRequestBinding binding) {
        return queryOps.committedResult(binding);
    }

    @Override
    public Flux<SigningJournalEvent> replay() {
        return queryOps.replay();
    }
}
