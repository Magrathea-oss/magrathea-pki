package com.magrathea.trustengine.infrastructure.kms.signing.journal;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;
import java.time.Instant;
/**
 * A committed record from the signing-result journal (reservation or terminal).
 */
public record CommittedResult(
        long sequence,
        short frameType,
        SigningOperationId operationId,
        String keyIdentifier,
        byte[] requestBindingTag,
        SigningRequestBinding binding,
        byte[] nonce,
        SigningTerminalResult result,
        boolean reservation,
        Instant initialRequestTime,
        Instant completionTime,
        String frameCommitment,
        String intentCommitment) {
}
