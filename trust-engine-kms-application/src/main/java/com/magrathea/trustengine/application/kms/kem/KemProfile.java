package com.magrathea.trustengine.application.kms.kem;

import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import java.util.Objects;
import java.util.Set;

/** Versioned operation profile for the exact FIPS 203 parameter set. */
public record KemProfile(String revision, KmsKeyAlgorithm algorithm, Set<Operation> operations) {
    public KemProfile {
        if (revision == null || !revision.matches("sha256:[0-9a-f]{64}")) {
            throw new IllegalArgumentException("Invalid KEM profile revision");
        }
        Objects.requireNonNull(algorithm, "algorithm");
        ciphertextBytes(algorithm);
        operations = Set.copyOf(operations);
        if (operations.isEmpty()) throw new IllegalArgumentException("KEM operations are required");
    }

    public int ciphertextBytes() {
        return ciphertextBytes(algorithm);
    }

    private static int ciphertextBytes(KmsKeyAlgorithm algorithm) {
        return switch (algorithm) {
            case ML_KEM_512 -> 768;
            case ML_KEM_768 -> 1088;
            case ML_KEM_1024 -> 1568;
            default -> throw new IllegalArgumentException("Unsupported KEM algorithm");
        };
    }

    public enum Operation {
        ENCAPSULATE(KmsKeyUsage.ENCAPSULATE),
        DECAPSULATE(KmsKeyUsage.DECAPSULATE);

        private final KmsKeyUsage usage;

        Operation(KmsKeyUsage usage) {
            this.usage = usage;
        }

        public KmsKeyUsage usage() { return usage; }
    }
}
