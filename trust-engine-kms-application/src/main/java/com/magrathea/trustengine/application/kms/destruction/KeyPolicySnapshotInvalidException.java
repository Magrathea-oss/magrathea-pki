package com.magrathea.trustengine.application.kms.destruction;

/** Sanitized fail-closed result when the active configured-policy snapshot is invalid. */
public final class KeyPolicySnapshotInvalidException extends RuntimeException {
    private static final String CODE = "KEY_POLICY_SNAPSHOT_INVALID";

    public KeyPolicySnapshotInvalidException() {
        super(CODE);
    }

    public String code() {
        return CODE;
    }
}
