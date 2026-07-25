package com.magrathea.trustengine.application.kms.destruction;

import java.time.Clock;
import java.time.Instant;
import java.util.Objects;

import com.magrathea.trustengine.application.kms.lifecycle.KeyAlreadyDestroyedException;
import com.magrathea.trustengine.application.kms.lifecycle.KeyUseAdmissionPort;
import com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey;
import com.magrathea.trustengine.application.kms.custody.RecoveredSecretCustodyContext;
import com.magrathea.trustengine.application.kms.custody.RecoverableKeyCustodyPort;
import com.magrathea.trustengine.application.kms.encryption.EncryptionNonceAllocationFailureException;
import com.magrathea.trustengine.application.kms.encryption.NonceAuthorityPort;
import com.magrathea.trustengine.application.kms.encryption.FailClosedNonceAuthorityPort;
import com.magrathea.trustengine.application.kms.encryption.LifecycleAdmittedAesProviderEntryPort;
import com.magrathea.trustengine.application.kms.audit.KeyAuditEvent;
import com.magrathea.trustengine.application.kms.audit.KeyAuditEventType;
import com.magrathea.trustengine.application.kms.audit.KeyDestructionAuditPort;
/**
 * Completes one ordered provider-neutral terminal logical key destruction.
 *
 * <p>Traceability: REQ-KMS-KEY-LIFECYCLE-007, REQ-KMS-KEY-AUDIT-003,
 * REQ-KMS-PLAINTEXT-CUSTODY-013, REQ-KMS-PLAINTEXT-CUSTODY-015,
 * REQ-KMS-PLAINTEXT-CUSTODY-016, REQ-KMS-ENCRYPTION-005, and ADR-0010;
 * {@code features/kms/key-lifecycle.feature}, {@code features/kms/key-audit.feature},
 * {@code features/kms/key-encryption.feature}, and
 * {@code features/kms/restricted-plaintext-custody.feature}; ARC42 requirements appendix,
 * KMS Key Lifecycle Management, Key Audit, and Restricted Plaintext Custody.</p>
 */
public final class DestroyKeyUseCase {
    private final KeyDestructionAuthorizationPort authorizationPort;
    private final KeyDestructionLifecyclePort lifecyclePort;
    private final KeyMaterialDestructionPort materialPort;
    private final KeyDestructionAuditPort auditPort;
    private final KeyUseAdmissionPort admissionPort;
    private final RecoverableKeyCustodyPort recoveryPort;
    private final NonceAuthorityPort nonceAuthority;
    private final Clock clock;

    public DestroyKeyUseCase(
            KeyDestructionAuthorizationPort authorizationPort,
            KeyDestructionLifecyclePort lifecyclePort,
            KeyMaterialDestructionPort materialPort,
            KeyDestructionAuditPort auditPort,
            KeyUseAdmissionPort admissionPort,
            Clock clock) {
        this(
                authorizationPort,
                lifecyclePort,
                materialPort,
                auditPort,
                admissionPort,
                recoverableLifecycleOrMaterial(lifecyclePort, materialPort),
                new FailClosedNonceAuthorityPort(),
                clock);
    }

    public DestroyKeyUseCase(
            KeyDestructionAuthorizationPort authorizationPort,
            KeyDestructionLifecyclePort lifecyclePort,
            KeyMaterialDestructionPort materialPort,
            KeyDestructionAuditPort auditPort,
            LifecycleAdmittedAesProviderEntryPort providerEntry,
            RecoverableKeyCustodyPort recoveryPort,
            NonceAuthorityPort nonceAuthority,
            Clock clock) {
        this(
                authorizationPort,
                lifecyclePort,
                materialPort,
                auditPort,
                requiredAdmissionPort(providerEntry),
                recoveryPort,
                nonceAuthority,
                clock);
    }

    private DestroyKeyUseCase(
            KeyDestructionAuthorizationPort authorizationPort,
            KeyDestructionLifecyclePort lifecyclePort,
            KeyMaterialDestructionPort materialPort,
            KeyDestructionAuditPort auditPort,
            KeyUseAdmissionPort admissionPort,
            RecoverableKeyCustodyPort recoveryPort,
            NonceAuthorityPort nonceAuthority,
            Clock clock) {
        this.authorizationPort = Objects.requireNonNull(authorizationPort, "authorizationPort");
        this.lifecyclePort = Objects.requireNonNull(lifecyclePort, "lifecyclePort");
        this.materialPort = Objects.requireNonNull(materialPort, "materialPort");
        this.auditPort = Objects.requireNonNull(auditPort, "auditPort");
        this.admissionPort = Objects.requireNonNull(admissionPort, "admissionPort");
        this.recoveryPort = Objects.requireNonNull(recoveryPort, "recoveryPort");
        this.nonceAuthority = Objects.requireNonNull(nonceAuthority, "nonceAuthority");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    public DestroyKeyResult destroy(DestroyKeyCommand command) {
        Objects.requireNonNull(command, "command");
        KeyDestructionTombstone completedOperation = lifecyclePort
                .findTombstoneByOperationId(command.operationId())
                .orElse(null);
        if (completedOperation != null) {
            return replayCompleted(command, completedOperation);
        }

        authorizationPort.authorize(command.authenticatedCallerIdentity(), command.keyHandle());
        if (lifecyclePort.findTombstone(command.keyHandle()).isPresent()) {
            throw new KeyAlreadyDestroyedException(command.keyHandle());
        }

        RecoveredSecretCustodyContext nonceContext = recoverSecretContext(command);
        Instant requestedAt = clock.instant();
        admissionPort.commitIntentCloseAndDrain(command.keyHandle(), () -> {
            if (nonceContext != null) {
                nonceAuthority.close(command.keyHandle(), nonceContext);
            }
            lifecyclePort.appendDestroyingIntent(
                    command.keyHandle(),
                    command.operationId(),
                    command.authenticatedCallerIdentity(),
                    requestedAt);
        });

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
        auditPort.recordDestructionOnce(auditEvent(tombstone));
        return DestroyKeyResult.fromTombstone(tombstone);
    }

    private RecoveredSecretCustodyContext recoverSecretContext(DestroyKeyCommand command) {
        RecoveredCustodiedKey recovered = Objects.requireNonNull(
                recoveryPort.recoverCommitted(command.keyHandle()), "recoveredKey");
        if (!command.keyHandle().equals(recovered.keyHandle())) {
            throw new EncryptionNonceAllocationFailureException();
        }
        if (recovered.metadata().algorithm()
                != com.magrathea.trustengine.kms.key.KmsKeyAlgorithm.AES_256) {
            return null;
        }
        return recovered.secretCustodyContext()
                .orElseThrow(EncryptionNonceAllocationFailureException::new);
    }

    private static KeyUseAdmissionPort requiredAdmissionPort(
            LifecycleAdmittedAesProviderEntryPort providerEntry) {
        LifecycleAdmittedAesProviderEntryPort boundary =
                Objects.requireNonNull(providerEntry, "providerEntry");
        return Objects.requireNonNull(
                boundary.keyUseAdmissionPort(), "providerEntry.keyUseAdmissionPort");
    }

    private static RecoverableKeyCustodyPort recoverableLifecycleOrMaterial(
            KeyDestructionLifecyclePort lifecyclePort,
            KeyMaterialDestructionPort materialPort) {
        if (lifecyclePort instanceof RecoverableKeyCustodyPort recoverableLifecycle) {
            return recoverableLifecycle;
        }
        if (materialPort instanceof RecoverableKeyCustodyPort recoverableMaterial) {
            return recoverableMaterial;
        }
        throw new IllegalArgumentException(
                "Key destruction requires recoverable custody for AES fail-closed admission");
    }

    private DestroyKeyResult replayCompleted(
            DestroyKeyCommand command, KeyDestructionTombstone tombstone) {
        if (!tombstone.keyHandle().equals(command.keyHandle())) {
            throw new DestructionOperationBindingConflictException(
                    command.operationId(),
                    command.keyHandle(),
                    "Destruction operation is bound to another KeyHandle");
        }
        if (!tombstone.callerIdentity().equals(command.authenticatedCallerIdentity())) {
            throw new DestructionCallerBindingConflictException(
                    command.operationId(),
                    command.keyHandle(),
                    command.authenticatedCallerIdentity());
        }
        if (!auditPort.containsCommittedDestruction(auditEvent(tombstone))) {
            throw new DestructionReplayUnavailableException(
                    command.operationId(),
                    "Matching durable KEY_DESTROYED evidence is unavailable");
        }
        // The transport request identity is deliberately absent from durable idempotency binding.
        return DestroyKeyResult.fromTombstone(tombstone);
    }

    private static KeyAuditEvent auditEvent(KeyDestructionTombstone tombstone) {
        return new KeyAuditEvent(
                KeyAuditEventType.KEY_DESTROYED,
                tombstone.keyHandle(),
                tombstone.callerIdentity(),
                tombstone.completedAt(),
                tombstone.operationId(),
                tombstone.assuranceScope(),
                KeyDestructionAuditOutcome.SUCCESS);
    }
}
