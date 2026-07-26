package com.magrathea.trustengine.x509.profile;

public record BasicConstraints(boolean ca, int pathLength) {
    public BasicConstraints {
        if (!ca && pathLength != 0) {
            throw new IllegalArgumentException("pathLength must be 0 when ca is false");
        }
        if (pathLength < 0) {
            throw new IllegalArgumentException("pathLength must be non-negative");
        }
    }

    public BasicConstraints(boolean ca) {
        this(ca, 0);
    }
}
