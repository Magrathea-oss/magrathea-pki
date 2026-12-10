package com.magrathea.trustengine.infrastructure.kms.audit;

import com.magrathea.trustengine.kms.signing.SigningTerminalOutcome;
import java.util.Objects;
import java.util.Optional;

/** Maps stable signing-audit tokens to semantic outcomes at the persistence boundary. */
public final class SigningTerminalOutcomeTokenCodec {
    public String encode(SigningTerminalOutcome outcome) {
        return switch (Objects.requireNonNull(outcome, "outcome must not be null")) {
            case SUCCESS -> "SUCCESS";
            case FAILURE -> "FAILURE";
            case OUTCOME_UNCERTAIN -> "OUTCOME_UNCERTAIN";
        };
    }

    public Optional<SigningTerminalOutcome> decode(String token) {
        if (token == null) {
            return Optional.empty();
        }
        return switch (token) {
            case "SUCCESS" -> Optional.of(SigningTerminalOutcome.SUCCESS);
            case "FAILURE" -> Optional.of(SigningTerminalOutcome.FAILURE);
            case "OUTCOME_UNCERTAIN" -> Optional.of(SigningTerminalOutcome.OUTCOME_UNCERTAIN);
            default -> Optional.empty();
        };
    }
}
