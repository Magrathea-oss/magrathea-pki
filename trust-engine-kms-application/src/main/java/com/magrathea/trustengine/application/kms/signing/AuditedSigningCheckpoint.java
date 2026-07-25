package com.magrathea.trustengine.application.kms.signing;

/** Reviewable crash-injection boundaries around durable audited-signing effects. */
public enum AuditedSigningCheckpoint {
    BEFORE_RESERVATION_COMMIT,
    AFTER_RESERVATION_COMMIT,
    AFTER_INTENT_COMMIT_BEFORE_PROVIDER,
    AFTER_PROVIDER_SUCCESS_BEFORE_RESULT_COMMIT,
    AFTER_SUCCESS_RESULT_COMMIT_BEFORE_AUDIT,
    AFTER_FAILURE_RESULT_COMMIT_BEFORE_AUDIT,
    AFTER_TERMINAL_AUDIT_COMMIT_BEFORE_RELEASE,
    AFTER_RESPONSE_RELEASE_BEFORE_LOCK_RELEASE
}
