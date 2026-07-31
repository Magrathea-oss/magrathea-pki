package com.magrathea.trustengine.kms.signing.journal;

import com.magrathea.trustengine.kms.signing.SigningOperationId;
import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;
import java.time.Instant;

public sealed interface SigningJournalEvent {
    SigningOperationId operationId();

    record SigningSlotReserved(
            SigningRequestBinding binding,
            Instant initialRequestTime,
            String reservationCommitment) implements SigningJournalEvent {
        public SigningSlotReserved {
            java.util.Objects.requireNonNull(binding, "binding");
            java.util.Objects.requireNonNull(initialRequestTime, "initialRequestTime");
            if (reservationCommitment == null || !reservationCommitment.matches("[0-9a-f]{64}")) {
                throw new IllegalArgumentException("Invalid reservation commitment");
            }
        }
        @Override public SigningOperationId operationId() { return binding.operationId(); }
    }

    record SigningCommitted(
            SigningRequestBinding binding,
            SigningTerminalResult terminalResult,
            Instant initialRequestTime,
            Instant completionTime,
            String reservationCommitment,
            String intentCommitment,
            String terminalResultCommitment) implements SigningJournalEvent {
        public SigningCommitted {
            java.util.Objects.requireNonNull(binding, "binding");
            java.util.Objects.requireNonNull(terminalResult, "terminalResult");
            java.util.Objects.requireNonNull(initialRequestTime, "initialRequestTime");
            java.util.Objects.requireNonNull(completionTime, "completionTime");
            requireCommitment(reservationCommitment, "reservationCommitment");
            requireCommitment(intentCommitment, "intentCommitment");
            requireCommitment(terminalResultCommitment, "terminalResultCommitment");
        }
        private static void requireCommitment(String c, String name) {
            if (c == null || !c.matches("[0-9a-f]{64}")) throw new IllegalArgumentException("Invalid " + name);
        }
        @Override public SigningOperationId operationId() { return binding.operationId(); }
    }
}
