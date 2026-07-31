package com.magrathea.trustengine.kms.signing.journal;

import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;
import java.time.Instant;

public record CommitAuditedSigningCommand(
        SigningRequestBinding binding,
        SigningTerminalResult result,
        String intentCommitment,
        Instant initialRequestTime,
        Instant completionTime) {
    public CommitAuditedSigningCommand {
        java.util.Objects.requireNonNull(binding, "binding");
        java.util.Objects.requireNonNull(result, "result");
        if (intentCommitment == null || !intentCommitment.matches("[0-9a-f]{64}")) {
            throw new IllegalArgumentException("Invalid intent commitment");
        }
        java.util.Objects.requireNonNull(initialRequestTime, "initialRequestTime");
        java.util.Objects.requireNonNull(completionTime, "completionTime");
    }
}
