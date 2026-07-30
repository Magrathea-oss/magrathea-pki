package com.magrathea.trustengine.infrastructure.kms.signing.cipher;

import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;
import java.time.Instant;

/**
 * Decoded terminal payload from a signing-result journal frame.
 */
public record JournalDecodedTerminal(
        SigningRequestBinding binding,
        SigningTerminalResult result,
        String intentCommitment,
        Instant initialRequestTime,
        Instant completionTime) {
}
