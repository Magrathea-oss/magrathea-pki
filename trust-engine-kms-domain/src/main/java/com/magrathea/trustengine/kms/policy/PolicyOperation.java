package com.magrathea.trustengine.kms.policy;

public enum PolicyOperation {
    SIGN_CONTENT,
    SIGN_PREHASHED,
    ENCRYPT,
    DECRYPT;

    public String wireToken() {
        return name();
    }

    public static PolicyOperation fromWireToken(String wireToken) {
        for (PolicyOperation operation : values()) {
            if (operation.wireToken().equals(wireToken)) {
                return operation;
            }
        }
        throw new InvalidPolicyOperationException();
    }
}
