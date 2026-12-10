package com.magrathea.trustengine.application.kms.signing.profile;

import java.util.Objects;

/** Operation receipt binding the returned signature to its selected YAML revision. */
public record SignedContent(byte[] signature, String profileRevision) {
    public SignedContent {
        signature = signature.clone();
        Objects.requireNonNull(profileRevision, "profileRevision");
    }

    @Override
    public byte[] signature() {
        return signature.clone();
    }
}
