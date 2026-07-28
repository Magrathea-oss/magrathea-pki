package com.magrathea.trustengine.kms.key.importing;

import com.magrathea.trustengine.kms.key.KmsKeyUsage;

import java.util.Set;

public record KeyImportRequest(
        byte[] keyMaterial,
        String label,
        Set<KmsKeyUsage> usages) {

    public KeyImportRequest {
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
