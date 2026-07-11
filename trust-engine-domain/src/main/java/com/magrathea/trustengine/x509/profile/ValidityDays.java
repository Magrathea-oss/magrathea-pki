package com.magrathea.trustengine.x509.profile;

public record ValidityDays(int value) {
    public ValidityDays {
        if (value < 1 || value > 36500) {
            throw new IllegalArgumentException("Validity days must be between 1 and 36500");
        }
    }
}
