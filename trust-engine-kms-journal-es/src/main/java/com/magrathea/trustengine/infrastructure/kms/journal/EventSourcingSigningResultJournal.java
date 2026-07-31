package com.magrathea.trustengine.infrastructure.kms.journal;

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

/**
 * Event-sourcing implementation of the signing result journal repository.
 *
 * <p>Uses frame-cipher, segment, ops, codec, and durability components for
 * non-blocking I/O over an encrypted append-only journal file.</p>
 */
public final class EventSourcingSigningResultJournal implements SigningResultJournalRepository {

    // TODO: inject cipher, segment, ops, codec, durability components

    @Override
    public Flux<SigningJournalEvent> reserve(ReserveSigningCommand command) {
        return Flux.error(new UnsupportedOperationException("Not yet implemented"));
    }

    @Override
    public Flux<SigningJournalEvent> reserveAudited(ReserveAuditedSigningCommand command) {
        return Flux.error(new UnsupportedOperationException("Not yet implemented"));
    }

    @Override
    public Flux<SigningJournalEvent> commit(CommitSigningCommand command) {
        return Flux.error(new UnsupportedOperationException("Not yet implemented"));
    }

    @Override
    public Flux<SigningJournalEvent> commitAudited(CommitAuditedSigningCommand command) {
        return Flux.error(new UnsupportedOperationException("Not yet implemented"));
    }

    @Override
    public Flux<SigningJournalEvent> findCommittedReservation(SigningRequestBinding binding) {
        return Flux.error(new UnsupportedOperationException("Not yet implemented"));
    }

    @Override
    public Flux<SigningJournalEvent> retainedKeyIdentifier(SigningOperationId operationId) {
        return Flux.error(new UnsupportedOperationException("Not yet implemented"));
    }

    @Override
    public Flux<SigningJournalEvent> retainedInitialRequestTime(SigningOperationId operationId) {
        return Flux.error(new UnsupportedOperationException("Not yet implemented"));
    }

    @Override
    public Flux<SigningJournalEvent> findCommittedOperation(SigningOperationId operationId) {
        return Flux.error(new UnsupportedOperationException("Not yet implemented"));
    }

    @Override
    public Flux<SigningJournalEvent> findCommittedAuditedOperation(SigningOperationId operationId) {
        return Flux.error(new UnsupportedOperationException("Not yet implemented"));
    }

    @Override
    public Flux<SigningJournalEvent> committedResult(SigningRequestBinding binding) {
        return Flux.error(new UnsupportedOperationException("Not yet implemented"));
    }

    @Override
    public Flux<SigningJournalEvent> replay() {
        return Flux.error(new UnsupportedOperationException("Not yet implemented"));
    }
}
