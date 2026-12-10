package com.magrathea.trustengine.application.kms.profile;

/** Identity of the exact admitted base profile bytes. */
public record KeyBaseProfileRevision(String value) {
    public KeyBaseProfileRevision {
        if (value == null || !value.matches("sha256:[0-9a-f]{64}")) {
            throw new KeyBaseProfileException(KeyBaseProfileException.Reason.INVALID_REVISION);
        }
    }
}
