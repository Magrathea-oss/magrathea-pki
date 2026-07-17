package com.magrathea.trustengine.kms.encryption;

public enum AesOperationFailureCode {
    DECRYPTION_FAILED("DECRYPTION_FAILED"),
    ENCRYPTION_NONCE_ALLOCATION_FAILURE("ENCRYPTION_NONCE_ALLOCATION_FAILURE"),
    ENCRYPTION_NONCE_EXHAUSTED("ENCRYPTION_NONCE_EXHAUSTED"),
    ENCRYPTION_AUDIT_COMMIT_FAILURE("ENCRYPTION_AUDIT_COMMIT_FAILURE"),
    DECRYPTION_AUDIT_COMMIT_FAILURE("DECRYPTION_AUDIT_COMMIT_FAILURE");

    private final String wireToken;

    AesOperationFailureCode(String wireToken) {
        this.wireToken = wireToken;
    }

    public String wireToken() {
        return wireToken;
    }

    public static AesOperationFailureCode fromWireToken(String wireToken) {
        for (AesOperationFailureCode code : values()) {
            if (code.wireToken.equals(wireToken)) {
                return code;
            }
        }
        throw new InvalidAesOperationFailureCodeException();
    }
}
