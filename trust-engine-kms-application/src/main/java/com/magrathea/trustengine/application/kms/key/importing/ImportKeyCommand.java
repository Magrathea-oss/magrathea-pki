package com.magrathea.trustengine.application.kms.key.importing;

import com.magrathea.trustengine.kms.key.KmsKeyUsage;

import java.util.Set;

/**
 * Command to import an asymmetric private key into KMS custody.
 *
 * <p>Carries the raw PKCS#8 key material (PEM or DER), a human-readable label,
 * and the set of intended cryptographic usages.
 *
 * <p>Traceability: UC-KMS-KEY-IMPORT; feature {@code features/kms/key-import.feature};
 * ARC42 requirements appendix, REQ-KMS-KEY-IMPORT-001 through REQ-KMS-KEY-IMPORT-006.
 */
public record ImportKeyCommand(
        byte[] keyMaterial,
        String label,
        Set<KmsKeyUsage> usages) {

    public ImportKeyCommand {
        if (keyMaterial == null || keyMaterial.length == 0) {
            throw new IllegalArgumentException("keyMaterial must be non-empty");
        }
        if (label == null || label.isBlank()) {
            throw new IllegalArgumentException("label must be non-blank");
        }
        if (usages == null || usages.isEmpty()) {
            throw new IllegalArgumentException("usages must be non-empty");
        }
    }

    public byte[] keyMaterial() {
        return keyMaterial.clone();
    }
}
