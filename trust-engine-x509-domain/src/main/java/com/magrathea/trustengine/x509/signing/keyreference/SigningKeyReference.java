package com.magrathea.trustengine.x509.signing.keyreference;

public record SigningKeyReference(String value) {
    public SigningKeyReference {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("SigningKeyReference value must be non-null and non-blank");
        }
    }
}
