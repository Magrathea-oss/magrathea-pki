package com.magrathea.trustengine.application.kms.key;

import java.time.Clock;
import java.time.Instant;
import java.util.Objects;

/**
 * Completes one ordered provider-neutral terminal logical key destruction.
 *
 * <p>Traceability: REQ-KMS-KEY-LIFECYCLE-007, REQ-KMS-PLAINTEXT-CUSTODY-013,
 * and ADR-0010; {@code features/kms/key-lifecycle.feature} and
 * {@code features/kms/restricted-plaintext-custody.feature}; ARC42 requirements appendix,
 * KMS Key Lifecycle Management and Restricted Plaintext Custody.</p>
 */
public final class DestroyKeyUseCase {
    private final KeyDestructionAuthorizationPort authorizationPort;
    private final KeyDestructionLifecyclePort lifecyclePort;
    private final KeyMaterialDestructionPort materialPort;
    private final KeyDestructionAuditPort auditPort;
    private final KeyUseAdmissionPort admissionPort;
    private final Clock clock;

    public DestroyKeyUseCase(
            KeyDestructionAuthorizationPort authorizationPort,
            KeyDestructionLifecyclePort lifecyclePort,
            KeyMaterialDestructionPort materialPort,
            KeyDestructionAuditPort auditPort,
            KeyUseAdmissionPort admissionPort,
            Clock clock) {
        this.authorizationPort = Objects.requireNonNull(authorizationPort, "authorizationPort");
        this.lifecyclePort = Objects.requireNonNull(lifecyclePort, "lifecyclePort");
        this.materialPort = Objects.requireNonNull(materialPort, "materialPort");
        this.auditPort = Objects.requireNonNull(auditPort, "auditPort");
        this.admissionPort = Objects.requireNonNull(admissionPort, "admissionPort");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    public DestroyKeyResult destroy(DestroyKeyCommand command) {
        authorizationPort.authorize(command.authenticatedCallerIdentity(), command.keyHandle());
        Instant requestedAt = clock.instant();
        admissionPort.commitIntentCloseAndDrain(command.keyHandle(), () ->
                lifecyclePort.appendDestroyingIntent(
                        command.keyHandle(),
                        command.operationId(),
                        command.authenticatedCallerIdentity(),
                        requestedAt));

        KeyMaterialDestructionReceipt receipt =
                materialPort.destroy(command.keyHandle(), command.operationId());
        Instant completedAt = clock.instant();
        KeyDestructionTombstone tombstone = lifecyclePort.appendDestroyedTombstone(
                command.keyHandle(),
                command.operationId(),
                command.authenticatedCallerIdentity(),
                requestedAt,
                completedAt,
                receipt);
        auditPort.recordDestructionOnce(new KeyAuditEvent(
                KeyAuditEventType.KEY_DESTROYED,
                command.keyHandle(),
                command.authenticatedCallerIdentity(),
                completedAt,
                command.operationId(),
                receipt.assuranceScope()));
        return new DestroyKeyResult(
                tombstone.keyHandle(),
                tombstone.operationId(),
                tombstone.completedAt(),
                tombstone.assuranceScope());
    }
}
