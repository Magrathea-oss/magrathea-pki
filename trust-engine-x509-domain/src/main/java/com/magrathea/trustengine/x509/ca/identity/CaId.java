package com.magrathea.trustengine.x509.ca.identity;

import java.util.UUID;

public record CaId(UUID id) {

    public CaId {
        if (id == null) {
            throw new IllegalArgumentException("id must not be null");
        }
    }

    public static CaId random() {
        return new CaId(UUID.randomUUID());
    }

    public static CaId fromString(String uuidString) {
        if (uuidString == null) {
            throw new IllegalArgumentException("uuidString must not be null");
        }
        try {
            return new CaId(UUID.fromString(uuidString));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid UUID string: " + uuidString, e);
        }
    }
}
