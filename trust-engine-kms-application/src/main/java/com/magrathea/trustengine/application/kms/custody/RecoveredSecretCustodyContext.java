package com.magrathea.trustengine.application.kms.custody;

import com.magrathea.trustengine.kms.encryption.NonceFixedField;
import java.util.Objects;
/** Non-secret nonce-allocation context recovered with raw AES-256 custody metadata. */
public record RecoveredSecretCustodyContext(
        NonceFixedField nonceFixedField,
        long initialNextCounter) {
    public RecoveredSecretCustodyContext {
        Objects.requireNonNull(nonceFixedField, "nonceFixedField");
    }
}
