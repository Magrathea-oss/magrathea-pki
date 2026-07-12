package com.magrathea.trustengine.application.x509.profile;

import com.magrathea.trustengine.x509.profile.CertificateProfileLifecycleEventType;
import com.magrathea.trustengine.x509.profile.CertificateProfileLifecycleState;
import java.util.Objects;

/** Typed input for registering a certificate-profile lifecycle change as an event envelope. */
public record RegisterCertificateProfileLifecycleChangeCommand(
        String aggregateId,
        long aggregateVersion,
        CertificateProfileLifecycleEventType eventType,
        String actor,
        String causationId,
        String correlationId,
        String schemaVersion,
        String profileId,
        String profilePath,
        CertificateProfileLifecycleState lifecycleState,
        String reason) {

    public RegisterCertificateProfileLifecycleChangeCommand {
        Objects.requireNonNull(eventType, "eventType must not be null");
        Objects.requireNonNull(lifecycleState, "lifecycleState must not be null");
    }
}
