package com.magrathea.trustengine.application.kms.signing;

import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningRequestBindingRelation;
import java.util.Objects;
/**
 * Applies canonical durable-binding admission for a signing operation identity.
 *
 * <p>The admission boundary compares the complete request binding before any reservation, audit
 * append, or provider call. It does not execute a signing operation or claim support for an
 * operation kind.</p>
 *
 * <p>Traceability: UC-KMS-SIGN, REQ-KMS-KEY-AUDIT-009;
 * {@code features/kms/key-audit.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class SigningOperationAdmission {
    private final SigningResultJournal journal;

    public SigningOperationAdmission(SigningResultJournal journal) {
        this.journal = Objects.requireNonNull(journal, "journal");
    }

    public void rejectConflict(SigningRequestBinding requestedBinding) {
        SigningRequestBinding requested = Objects.requireNonNull(requestedBinding, "requestedBinding");
        journal.findCommittedOperation(requested.operationId()).ifPresent(committed -> {
            if (committed.binding().relationTo(requested)
                    == SigningRequestBindingRelation.OPERATION_ID_CONFLICT) {
                throw new SigningOperationIdConflictException();
            }
        });
    }
}
