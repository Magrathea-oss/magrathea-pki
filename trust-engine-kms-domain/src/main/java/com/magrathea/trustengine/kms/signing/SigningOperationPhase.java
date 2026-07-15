package com.magrathea.trustengine.kms.signing;

public enum SigningOperationPhase {
    RESERVED,
    INTENT_COMMITTED,
    TERMINAL_RESULT_COMMITTED,
    TERMINAL_AUDIT_COMMITTED
}
