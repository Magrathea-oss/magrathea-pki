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
        if (algorithm == null || usages == null || label == null
                || state == null || origin == null || createdAt == null) {
            throw new InvalidKeyMetadataException();
        }

        try {
            usages = Set.copyOf(usages);
        } catch (NullPointerException invalidUsage) {
            throw new InvalidKeyMetadataException();
        }

        if (!algorithmAccepts(algorithm, usages)) {
            throw new InvalidKeyMetadataException();
        }
    }

    public boolean permitsContentSigning() {
        return (algorithm == KmsKeyAlgorithm.EC_P256
                || algorithm == KmsKeyAlgorithm.EC_P384
                || algorithm == KmsKeyAlgorithm.EC_P521
                || algorithm == KmsKeyAlgorithm.RSA_2048
                || algorithm == KmsKeyAlgorithm.RSA_4096)
                && usages.contains(KmsKeyUsage.SIGN)
                && state.permitsCryptographicUse();
    }

    public boolean permitsEncryption() {
        return algorithm == KmsKeyAlgorithm.AES_256
                && usages.contains(KmsKeyUsage.ENCRYPT)
                && state.permitsCryptographicUse();
    }

    public boolean permitsDecryption() {
        return algorithm == KmsKeyAlgorithm.AES_256
                && usages.contains(KmsKeyUsage.DECRYPT)
                && state.permitsCryptographicUse();
    }

    private static boolean algorithmAccepts(
            KmsKeyAlgorithm candidateAlgorithm, Set<KmsKeyUsage> candidateUsages) {
        return switch (candidateAlgorithm) {
            case RSA_2048, RSA_4096 -> candidateUsages.stream()
                    .allMatch(usage -> usage == KmsKeyUsage.SIGN || usage == KmsKeyUsage.VERIFY_SIGNATURE);
            case EC_P256, EC_P384, EC_P521 -> candidateUsages.stream()
                    .allMatch(usage -> usage == KmsKeyUsage.SIGN || usage == KmsKeyUsage.VERIFY_SIGNATURE);
            case AES_256 -> candidateUsages.stream()
                    .allMatch(usage -> usage == KmsKeyUsage.ENCRYPT || usage == KmsKeyUsage.DECRYPT);
        };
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
