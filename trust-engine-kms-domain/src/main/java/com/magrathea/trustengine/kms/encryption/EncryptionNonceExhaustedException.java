package com.magrathea.trustengine.kms.encryption;

public final class EncryptionNonceExhaustedException extends IllegalStateException {
    private static final AesOperationFailureCode CODE =
            AesOperationFailureCode.ENCRYPTION_NONCE_EXHAUSTED;
    private static final String MESSAGE = "No encryption nonce reservations remain";

    EncryptionNonceExhaustedException() {
        super(MESSAGE);
    }

    public String code() {
        return CODE.wireToken();
    }
}
