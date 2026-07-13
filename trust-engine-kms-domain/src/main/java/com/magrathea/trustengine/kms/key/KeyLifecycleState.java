package com.magrathea.trustengine.kms.key;

import java.util.Optional;

public enum KeyLifecycleState {
    ENABLED("ENABLED"),
    PENDING_AUDIT("PENDING_AUDIT"),
    DISABLED("DISABLED"),
    DESTROYING("DESTROYING"),
    DESTROYED("DESTROYED");

    private final String wireToken;

    private KeyLifecycleState(String wireToken) {
        this.wireToken = wireToken;
    }

    public String wireToken() {
        return wireToken;
    }

    public boolean permitsCryptographicUse() {
        return this == ENABLED;
    }

    public KeyLifecycleState completeAuditBackedActivation() {
        if (this != PENDING_AUDIT) {
            throw new KeyLifecycleTransitionRejectedException(this, ENABLED);
        }
        return ENABLED;
    }

    public KeyLifecycleState completeOperatorDisable() {
        if (this != ENABLED) {
            throw new KeyLifecycleTransitionRejectedException(this, DISABLED);
        }
        return DISABLED;
    }

    public KeyLifecycleState beginTerminalDestruction() {
        if (this != ENABLED && this != DISABLED) {
            throw new KeyLifecycleTransitionRejectedException(this, DESTROYING);
        }
        return DESTROYING;
    }

    public KeyLifecycleState completeTerminalDestruction() {
        if (this != DESTROYING) {
            throw new KeyLifecycleTransitionRejectedException(this, DESTROYED);
        }
        return DESTROYED;
    }

    public static Optional<KeyLifecycleState> findByWireToken(String wireToken) {
        for (KeyLifecycleState state : values()) {
            if (state.wireToken.equals(wireToken)) {
                return Optional.of(state);
            }
        }
        return Optional.empty();
    }
}
