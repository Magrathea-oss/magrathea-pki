package com.magrathea.trustengine.application.kms.encryption;

import java.util.Objects;
/** Provider-neutral detached authenticated-encryption result containing no key material. */
public record AesGcmEncryptionResult(byte[] ciphertext, byte[] tag) {
    public AesGcmEncryptionResult {
        ciphertext = Objects.requireNonNull(ciphertext, "ciphertext").clone();
        tag = Objects.requireNonNull(tag, "tag").clone();
    }

    @Override
    public byte[] ciphertext() {
        return ciphertext.clone();
    }

    @Override
    public byte[] tag() {
        return tag.clone();
    }
}
