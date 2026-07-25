package com.magrathea.trustengine.application.kms.destruction;

/** Sanitized fail-closed result when the active configured-policy snapshot cannot be acquired. */
public final class KeyPolicySnapshotUnavailableException extends RuntimeException {
    private static final String CODE = "KEY_POLICY_SNAPSHOT_UNAVAILABLE";

    public KeyPolicySnapshotUnavailableException() {
        super(CODE);
    }

    public String code() {
        return CODE;
    }
}
