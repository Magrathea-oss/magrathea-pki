package com.magrathea.trustengine.application.kms.destruction;

import java.time.Clock;
import java.util.Objects;

import com.magrathea.trustengine.application.kms.lifecycle.KeyUseAdmissionPort;
import com.magrathea.trustengine.application.kms.audit.KeyAuditEvent;
import com.magrathea.trustengine.application.kms.audit.KeyAuditEventType;
import com.magrathea.trustengine.application.kms.audit.KeyDestructionAuditPort;
/**
 * Completes or recognizes one durably established terminal key-destruction operation after restart.
 *
 * <p>Traceability: REQ-KMS-PLAINTEXT-CUSTODY-014 and ADR-0010;
 * {@code features/kms/restricted-plaintext-custody.feature}; ARC42 requirements appendix,
 * Restricted Plaintext Custody.</p>
 */
public final class RecoverKeyDestructionUseCase {
    private final KeyDestructionRecoveryAuthorizationPort authorizationPort;
    private final KeyDestructionLifecyclePort lifecyclePort;
    private final KeyMaterialDestructionPort materialPort;
    private final KeyDestructionAuditPort auditPort;
    private final KeyUseAdmissionPort admissionPort;
    private final Clock clock;

    public RecoverKeyDestructionUseCase(
            KeyDestructionRecoveryAuthorizationPort authorizationPort,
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

    public DestroyKeyResult recover(RecoverKeyDestructionCommand command) {
        authorizationPort.authorize(
                command.authenticatedRecoveryCallerIdentity(),
                command.keyHandle(),
                command.operationId());
        KeyDestructionRecoveryState recovery = lifecyclePort
                .findDestructionRecovery(command.keyHandle())
                .orElseThrow(() -> new IllegalStateException("No established destruction operation to recover"));
        if (!recovery.operationId().equals(command.operationId())) {
            throw new IllegalArgumentException("Recovery command does not match the established operation identity");
        }

        admissionPort.commitIntentCloseAndDrain(command.keyHandle(), () -> { });
        KeyDestructionTombstone tombstone = recovery.tombstone().orElseGet(() -> {
            KeyMaterialDestructionReceipt receipt =
                    materialPort.destroy(command.keyHandle(), command.operationId());
            return lifecyclePort.appendDestroyedTombstone(
                    recovery.keyHandle(),
                    recovery.operationId(),
                    recovery.originalCallerIdentity(),
                    recovery.requestedAt(),
                    clock.instant(),
                    receipt);
        });

        KeyAuditEvent event = new KeyAuditEvent(
                KeyAuditEventType.KEY_DESTROYED,
                tombstone.keyHandle(),
                tombstone.callerIdentity(),
                tombstone.completedAt(),
                tombstone.operationId(),
                tombstone.assuranceScope(),
                KeyDestructionAuditOutcome.SUCCESS);
        if (!auditPort.containsCommittedDestruction(event)) {
            auditPort.recordDestructionOnce(event);
        }
        return DestroyKeyResult.fromTombstone(tombstone);
    }
}
