package com.magrathea.trustengine.kms.key;

import java.time.Instant;
import java.util.Set;

public record KeyMetadata(
        KmsKeyAlgorithm algorithm,
        Set<KmsKeyUsage> usages,
        String label,
        KeyLifecycleState state,
        KeyOrigin origin,
        Instant createdAt
) {
    public KeyMetadata {
        usages = Set.copyOf(usages);
    }

    public boolean permitsContentSigning() {
        return state.permitsCryptographicUse() && usages.contains(KmsKeyUsage.SIGN);
    }

    public KeyMetadata completeAuditBackedActivation() {
        return new KeyMetadata(
                algorithm, usages, label, state.completeAuditBackedActivation(), origin, createdAt);
    }

    public KeyMetadata completeOperatorDisable() {
        return new KeyMetadata(
                algorithm, usages, label, state.completeOperatorDisable(), origin, createdAt);
    }

    public KeyMetadata beginTerminalDestruction() {
        return new KeyMetadata(
                algorithm, usages, label, state.beginTerminalDestruction(), origin, createdAt);
    }

    public KeyMetadata completeTerminalDestruction() {
        return new KeyMetadata(
                algorithm, usages, label, state.completeTerminalDestruction(), origin, createdAt);
    }
}
