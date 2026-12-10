package com.magrathea.trustengine.application.kms.encryption.profile;

import java.util.Objects;

/** Released AES result bound to the exact admitted profile revision for this operation. */
public record AesContentReceipt(byte[] content, String profileRevision) {
    public AesContentReceipt {
        content = content.clone();
        Objects.requireNonNull(profileRevision, "profileRevision");
    }

    @Override
    public byte[] content() {
        return content.clone();
    }
}
