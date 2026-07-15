package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;
import java.util.Objects;

/** Authenticated linked request, result, and cross-store commitments recovered from the journal. */
public record CommittedAuditedSigningOperation(
        SigningRequestBinding binding,
        SigningTerminalResult terminalResult,
        String reservationCommitment,
        String intentCommitment,
        String terminalResultCommitment) {
    public CommittedAuditedSigningOperation {
        Objects.requireNonNull(binding, "binding");
        Objects.requireNonNull(terminalResult, "terminalResult");
        requireCommitment(reservationCommitment);
        requireCommitment(intentCommitment);
        requireCommitment(terminalResultCommitment);
    }

    private static void requireCommitment(String commitment) {
        if (commitment == null || !commitment.matches("[0-9a-f]{64}")) {
            throw new IllegalArgumentException("Invalid audited signing commitment");
        }
    }
}
