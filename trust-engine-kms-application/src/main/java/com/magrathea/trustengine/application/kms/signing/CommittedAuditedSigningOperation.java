package com.magrathea.trustengine.application.kms.signing;

import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;
import java.time.Instant;
import java.util.Objects;
/** Authenticated linked request, result, times, and cross-store commitments from the journal. */
public record CommittedAuditedSigningOperation(
        SigningRequestBinding binding,
        SigningTerminalResult terminalResult,
        Instant initialRequestTime,
        Instant completionTime,
        String reservationCommitment,
        String intentCommitment,
        String terminalResultCommitment) {
    public CommittedAuditedSigningOperation {
        Objects.requireNonNull(binding, "binding");
        Objects.requireNonNull(terminalResult, "terminalResult");
        Objects.requireNonNull(initialRequestTime, "initialRequestTime");
        Objects.requireNonNull(completionTime, "completionTime");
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
