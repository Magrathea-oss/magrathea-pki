package com.magrathea.trustengine.kms.encryption;

public final class InvalidKmsEncryptionSchemeException extends IllegalArgumentException {
    private static final String CODE = "INVALID_KMS_ENCRYPTION_SCHEME";
    private static final String MESSAGE =
            "KmsEncryptionScheme wire token must be exactly AES_256_GCM";

    InvalidKmsEncryptionSchemeException() {
        super(MESSAGE);
    }

    public String code() {
        return CODE;
    }
}
