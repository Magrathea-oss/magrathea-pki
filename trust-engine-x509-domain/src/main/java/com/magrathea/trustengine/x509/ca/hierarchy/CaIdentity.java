package com.magrathea.trustengine.x509.ca.hierarchy;

public record CaIdentity(
        String subject,
        CaType type) {

    public CaIdentity {
        if (subject == null) {
            throw new IllegalArgumentException("subject must not be null");
        }
        if (type == null) {
            throw new IllegalArgumentException("type must not be null");
        }
    }
}
