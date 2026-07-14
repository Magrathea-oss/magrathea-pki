package com.magrathea.trustengine.kms.signing;

public final class InvalidSigningRequestBindingException extends IllegalArgumentException {
    private static final String CODE = "INVALID_SIGNING_REQUEST_BINDING";
    private static final String MESSAGE =
            "SigningRequestBinding requires non-null components and a nonblank caller identity of at most 512 UTF-8 bytes";

    InvalidSigningRequestBindingException() {
        super(MESSAGE);
    }

    public String code() {
        return CODE;
    }
}
