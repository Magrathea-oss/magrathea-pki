package com.magrathea.trustengine.application.kms.signing.journal;

import com.magrathea.trustengine.application.kms.signing.CommittedAuditedSigningOperation;
import com.magrathea.trustengine.application.kms.signing.CommittedSigningOperation;
import com.magrathea.trustengine.application.kms.signing.CommittedSigningReservation;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;
import reactor.core.publisher.Mono;
import java.time.Instant;

/**
 * Reactive repository port for the KMS signing result journal.
 *
 * <p>All operations return {@code Mono} to enable reactive composition over event-sourcing or
 * durable-stream backends. Implementations provide the actual durability and cryptographic
 * integrity mechanics.</p>
 */
public interface SigningResultJournalRepository {

    Mono<CommittedSigningReservation> reserve(SigningRequestBinding binding);

    Mono<CommittedSigningReservation> reserveAudited(
            SigningRequestBinding binding, Instant initialRequestTime);

    Mono<CommittedSigningOperation> commit(
            SigningRequestBinding binding, SigningTerminalResult result);

    Mono<CommittedAuditedSigningOperation> commitAudited(
            SigningRequestBinding binding,
            SigningTerminalResult result,
            String intentCommitment,
            Instant initialRequestTime,
            Instant completionTime);

    Mono<CommittedSigningReservation> findCommittedReservation(SigningRequestBinding binding);

    Mono<String> retainedKeyIdentifier(SigningOperationId operationId);

    Mono<Instant> retainedInitialRequestTime(SigningOperationId operationId);

    Mono<CommittedSigningOperation> findCommittedOperation(SigningOperationId operationId);

    Mono<CommittedAuditedSigningOperation> findCommittedAuditedOperation(
            SigningOperationId operationId);

    Mono<SigningTerminalResult> committedResult(SigningRequestBinding binding);
}
