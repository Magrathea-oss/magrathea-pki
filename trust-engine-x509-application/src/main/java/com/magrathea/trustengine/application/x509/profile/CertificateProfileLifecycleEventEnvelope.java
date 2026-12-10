package com.magrathea.trustengine.application.x509.profile;

import java.time.Instant;
import java.util.Objects;

/** Structured application envelope carrying lifecycle-event metadata and its payload. */
public record CertificateProfileLifecycleEventEnvelope(
        String eventId,
        String aggregateId,
        long aggregateVersion,
        CertificateProfileLifecycleEventType eventType,
        Instant occurredAt,
        String actor,
        String causationId,
        String correlationId,
        String schemaVersion,
        CertificateProfileRegisteredPayload payload) {

    public CertificateProfileLifecycleEventEnvelope {
        eventId = requireText(eventId, "eventId");
        aggregateId = requireText(aggregateId, "aggregateId");
        if (aggregateVersion < 1) {
            throw new IllegalArgumentException("aggregateVersion must be at least 1");
        }
        Objects.requireNonNull(eventType, "eventType");
        Objects.requireNonNull(occurredAt, "occurredAt");
        actor = requireText(actor, "actor");
        causationId = requireText(causationId, "causationId");
        correlationId = requireText(correlationId, "correlationId");
        schemaVersion = requireText(schemaVersion, "schemaVersion");
        Objects.requireNonNull(payload, "payload");
    }

    private static String requireText(String value, String field) {
        Objects.requireNonNull(value, field);
        if (value.isBlank()) {
            throw new IllegalArgumentException(field + " must not be blank");
        }
        return value;
    }
}
