package com.magrathea.trustengine.infrastructure.kms.journal;

import com.magrathea.trustengine.application.kms.signing.CommittedAuditedSigningOperation;
import com.magrathea.trustengine.application.kms.signing.CommittedSigningOperation;
import com.magrathea.trustengine.application.kms.signing.CommittedSigningReservation;
import com.magrathea.trustengine.application.kms.signing.journal.SigningResultJournalRepository;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;
import reactor.core.publisher.Mono;
import java.time.Instant;

/**
 * Event-sourcing implementation of {@link SigningResultJournalRepository}.
 *
 * <p>TODO: implement with frame-cipher, segment, ops components.</p>
 */
public final class EventSourcingSigningResultJournal implements SigningResultJournalRepository {

    @Override
    public Mono<CommittedSigningReservation> reserve(SigningRequestBinding binding) {
        return Mono.error(new UnsupportedOperationException("Not yet implemented"));
    }

    @Override
    public Mono<CommittedSigningReservation> reserveAudited(
            SigningRequestBinding binding, Instant initialRequestTime) {
        return Mono.error(new UnsupportedOperationException("Not yet implemented"));
    }

    @Override
    public Mono<CommittedSigningOperation> commit(
            SigningRequestBinding binding, SigningTerminalResult result) {
        return Mono.error(new UnsupportedOperationException("Not yet implemented"));
    }

    @Override
    public Mono<CommittedAuditedSigningOperation> commitAudited(
            SigningRequestBinding binding,
            SigningTerminalResult result,
            String intentCommitment,
            Instant initialRequestTime,
            Instant completionTime) {
        return Mono.error(new UnsupportedOperationException("Not yet implemented"));
    }

    @Override
    public Mono<CommittedSigningReservation> findCommittedReservation(SigningRequestBinding binding) {
        return Mono.error(new UnsupportedOperationException("Not yet implemented"));
    }

    @Override
    public Mono<String> retainedKeyIdentifier(SigningOperationId operationId) {
        return Mono.error(new UnsupportedOperationException("Not yet implemented"));
    }

    @Override
    public Mono<Instant> retainedInitialRequestTime(SigningOperationId operationId) {
        return Mono.error(new UnsupportedOperationException("Not yet implemented"));
    }

    @Override
    public Mono<CommittedSigningOperation> findCommittedOperation(SigningOperationId operationId) {
        return Mono.error(new UnsupportedOperationException("Not yet implemented"));
    }

    @Override
    public Mono<CommittedAuditedSigningOperation> findCommittedAuditedOperation(
            SigningOperationId operationId) {
        return Mono.error(new UnsupportedOperationException("Not yet implemented"));
    }

    @Override
    public Mono<SigningTerminalResult> committedResult(SigningRequestBinding binding) {
        return Mono.error(new UnsupportedOperationException("Not yet implemented"));
    }
}
