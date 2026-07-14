package com.magrathea.trustengine.kms.signing;

import java.util.Optional;

public enum SigningTerminalOutcome {
    /** The exact signature result is durably known. */
    SUCCESS("SUCCESS"),

    /** A definite provider failure produced no signature. */
    FAILURE("FAILURE"),

    /** The provider effect and result cannot be established; retry safety cannot be inferred. */
    OUTCOME_UNCERTAIN("OUTCOME_UNCERTAIN");

    private final String wireToken;

    SigningTerminalOutcome(String wireToken) {
        this.wireToken = wireToken;
    }

    public String wireToken() {
        return wireToken;
    }

    public static Optional<SigningTerminalOutcome> findByWireToken(String wireToken) {
        for (SigningTerminalOutcome outcome : values()) {
            if (outcome.wireToken.equals(wireToken)) {
                return Optional.of(outcome);
            }
        }
        return Optional.empty();
    }
}
