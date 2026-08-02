package com.magrathea.trustengine.x509.ca.authority;

import java.util.UUID;

public record CaKeyGenerationId(UUID id) {

    public CaKeyGenerationId {
        if (id == null) {
            throw new IllegalArgumentException("id must not be null");
        }
    }

    public static CaKeyGenerationId random() {
        return new CaKeyGenerationId(UUID.randomUUID());
    }

    public static CaKeyGenerationId fromString(String uuidString) {
        if (uuidString == null) {
            throw new IllegalArgumentException("uuidString must not be null");
        }
        try {
            return new CaKeyGenerationId(UUID.fromString(uuidString));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid UUID string: " + uuidString, e);
        }
    }
}
