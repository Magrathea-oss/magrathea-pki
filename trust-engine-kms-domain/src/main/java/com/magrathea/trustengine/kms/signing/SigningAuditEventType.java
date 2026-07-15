package com.magrathea.trustengine.kms.signing;

import java.util.Optional;

public enum SigningAuditEventType {
    KEY_SIGNING_INTENT("KEY_SIGNING_INTENT"),
    KEY_USED_FOR_SIGN("KEY_USED_FOR_SIGN"),
    KEY_SIGNING_FAILED("KEY_SIGNING_FAILED"),
    KEY_SIGNING_OUTCOME_UNCERTAIN("KEY_SIGNING_OUTCOME_UNCERTAIN");

    private final String wireToken;

    SigningAuditEventType(String wireToken) {
        this.wireToken = wireToken;
    }

    public String wireToken() {
        return wireToken;
    }

    public SigningAuditEventPhase phase() {
        return switch (this) {
            case KEY_SIGNING_INTENT -> SigningAuditEventPhase.INTENT;
            case KEY_USED_FOR_SIGN, KEY_SIGNING_FAILED, KEY_SIGNING_OUTCOME_UNCERTAIN ->
                    SigningAuditEventPhase.TERMINAL;
        };
    }

    public Optional<SigningTerminalOutcome> terminalOutcome() {
        return switch (this) {
            case KEY_SIGNING_INTENT -> Optional.empty();
            case KEY_USED_FOR_SIGN -> Optional.of(SigningTerminalOutcome.SUCCESS);
            case KEY_SIGNING_FAILED -> Optional.of(SigningTerminalOutcome.FAILURE);
            case KEY_SIGNING_OUTCOME_UNCERTAIN ->
                    Optional.of(SigningTerminalOutcome.OUTCOME_UNCERTAIN);
        };
    }

    public static Optional<SigningAuditEventType> findByWireToken(String wireToken) {
        for (SigningAuditEventType eventType : values()) {
            if (eventType.wireToken.equals(wireToken)) {
                return Optional.of(eventType);
            }
        }
        return Optional.empty();
    }
}
