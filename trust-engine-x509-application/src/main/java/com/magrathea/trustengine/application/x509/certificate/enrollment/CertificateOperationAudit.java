package com.magrathea.trustengine.application.x509.certificate.enrollment;

import java.time.Instant;
import java.util.Objects;

/** Authenticated actor and occurrence time attached to a committed PKI state change. */
public record CertificateOperationAudit(String actor, Instant occurredAt) {
    public CertificateOperationAudit {
        Objects.requireNonNull(occurredAt, "occurredAt");
        if (actor == null || actor.isBlank() || actor.length() > 256) {
            throw new IllegalArgumentException("Invalid certificate operation actor");
        }
    }
}
