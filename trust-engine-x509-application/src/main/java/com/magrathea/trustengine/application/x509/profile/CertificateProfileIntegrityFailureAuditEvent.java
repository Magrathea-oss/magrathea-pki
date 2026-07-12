package com.magrathea.trustengine.application.x509.profile;

import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import com.magrathea.trustengine.x509.profile.CertificateProfileIntegrityOutcome;
import java.time.Instant;
import java.util.Objects;

/** Immutable audit fact emitted when an approved profile's computed identity does not match. */
public record CertificateProfileIntegrityFailureAuditEvent(
        String profilePath,
        CertificateProfileId expectedProfileId,
        CertificateProfileId computedProfileId,
        String actorOrSystemIdentity,
        Instant timestamp,
        CertificateProfileIntegrityFailureReason reason,
        CertificateProfileIntegrityOutcome outcome) {

    public CertificateProfileIntegrityFailureAuditEvent {
        profilePath = requireText(profilePath, "profilePath");
        Objects.requireNonNull(expectedProfileId, "expectedProfileId must not be null");
        Objects.requireNonNull(computedProfileId, "computedProfileId must not be null");
        actorOrSystemIdentity = requireText(actorOrSystemIdentity, "actorOrSystemIdentity");
        Objects.requireNonNull(timestamp, "timestamp must not be null");
        Objects.requireNonNull(reason, "reason must not be null");
        Objects.requireNonNull(outcome, "outcome must not be null");
        if (reason != CertificateProfileIntegrityFailureReason.PROFILE_ID_MISMATCH) {
            throw new IllegalArgumentException("reason must be PROFILE_ID_MISMATCH");
        }
        if (outcome != CertificateProfileIntegrityOutcome.PROFILE_ID_MISMATCH) {
            throw new IllegalArgumentException("outcome must be PROFILE_ID_MISMATCH");
        }
        if (expectedProfileId.equals(computedProfileId)) {
            throw new IllegalArgumentException(
                    "expectedProfileId and computedProfileId must differ");
        }
    }

    private static String requireText(String value, String fieldName) {
        Objects.requireNonNull(value, fieldName + " must not be null");
        if (value.isBlank()) {
            throw new IllegalArgumentException(fieldName + " must not be blank");
        }
        return value;
    }
}
