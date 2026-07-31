package com.magrathea.trustengine.application.kms.signing.journal;

import com.magrathea.trustengine.kms.signing.SigningOperationId;
import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;
import com.magrathea.trustengine.kms.signing.journal.CommitAuditedSigningCommand;
import com.magrathea.trustengine.kms.signing.journal.CommitSigningCommand;
import com.magrathea.trustengine.kms.signing.journal.ReserveAuditedSigningCommand;
import com.magrathea.trustengine.kms.signing.journal.ReserveSigningCommand;
import com.magrathea.trustengine.kms.signing.journal.SigningJournalEvent;
import reactor.core.publisher.Flux;
import java.time.Instant;

/**
 * Reactive repository port for the KMS signing result journal.
 *
 * <p>All operations return {@code Flux<SigningJournalEvent>} to enable reactive composition
 * over event-sourcing or durable-stream backends. The only subscriber is Spring WebFlux.
 * Implementations provide the actual durability and cryptographic integrity mechanics.</p>
 */
public interface SigningResultJournalRepository {

    Flux<SigningJournalEvent> reserve(ReserveSigningCommand command);

    Flux<SigningJournalEvent> reserveAudited(ReserveAuditedSigningCommand command);

    Flux<SigningJournalEvent> commit(CommitSigningCommand command);

    Flux<SigningJournalEvent> commitAudited(CommitAuditedSigningCommand command);

    Flux<SigningJournalEvent> findCommittedReservation(SigningRequestBinding binding);

    Flux<SigningJournalEvent> retainedKeyIdentifier(SigningOperationId operationId);

    Flux<SigningJournalEvent> retainedInitialRequestTime(SigningOperationId operationId);

    Flux<SigningJournalEvent> findCommittedOperation(SigningOperationId operationId);

    Flux<SigningJournalEvent> findCommittedAuditedOperation(SigningOperationId operationId);

    Flux<SigningJournalEvent> committedResult(SigningRequestBinding binding);

    Flux<SigningJournalEvent> replay();
}
