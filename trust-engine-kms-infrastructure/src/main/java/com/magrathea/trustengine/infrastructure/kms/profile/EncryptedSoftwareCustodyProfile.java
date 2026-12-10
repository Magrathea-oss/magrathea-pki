package com.magrathea.trustengine.infrastructure.kms.profile;

import java.util.Map;

/** Admits the exact versioned protection suite for the software custody repository. */
public final class EncryptedSoftwareCustodyProfile {
    private EncryptedSoftwareCustodyProfile() {}

    public static String admit(byte[] document) {
        byte[] source = document.clone();
        if (!KmsProfileYaml.read(source).equals(Map.of(
                "schemaVersion", "kms-encrypted-software-custody-v1",
                "protectionSuite", "AES-256-GCM-HKDF-SHA-256"))) {
            throw new IllegalArgumentException("Invalid encrypted software custody profile");
        }
        return KmsProfileYaml.revision(source);
    }
}
