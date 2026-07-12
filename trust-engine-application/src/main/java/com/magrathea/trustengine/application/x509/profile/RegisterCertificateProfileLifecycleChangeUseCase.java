package com.magrathea.trustengine.application.x509.profile;

import com.magrathea.trustengine.x509.profile.CertificateProfileLifecycleEventEnvelope;
import com.magrathea.trustengine.x509.profile.CertificateProfileRegisteredPayload;
import java.time.Clock;
import java.util.Objects;

/**
 * Creates the structured event envelope for one certificate-profile lifecycle registration.
 *
 * <p>Traceability: UC-X509-PROFILE; feature
 * {@code features/x509/certificate-profile-lifecycle.feature}; ARC42 requirements appendix,
 * REQ-X509-PROFILE-LIFECYCLE-001.
 *
 * <p>This use case only creates the envelope. It does not persist, publish, project, replay, or
 * place the event in a stream.
 */
public final class RegisterCertificateProfileLifecycleChangeUseCase {
    private final CertificateProfileLifecycleEventIdGeneratorPort eventIdGenerator;
    private final Clock clock;

    public RegisterCertificateProfileLifecycleChangeUseCase(
            CertificateProfileLifecycleEventIdGeneratorPort eventIdGenerator,
            Clock clock) {
        this.eventIdGenerator = Objects.requireNonNull(eventIdGenerator, "eventIdGenerator must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    public CertificateProfileLifecycleEventEnvelope register(
            RegisterCertificateProfileLifecycleChangeCommand command) {
        Objects.requireNonNull(command, "command must not be null");

        CertificateProfileRegisteredPayload payload = new CertificateProfileRegisteredPayload(
                command.profileId(),
                command.profilePath(),
                command.lifecycleState(),
                command.reason());
        return new CertificateProfileLifecycleEventEnvelope(
                eventIdGenerator.nextEventId(),
                command.aggregateId(),
                command.aggregateVersion(),
                command.eventType(),
                clock.instant(),
                command.actor(),
                command.causationId(),
                command.correlationId(),
                command.schemaVersion(),
                payload);
    }
}
