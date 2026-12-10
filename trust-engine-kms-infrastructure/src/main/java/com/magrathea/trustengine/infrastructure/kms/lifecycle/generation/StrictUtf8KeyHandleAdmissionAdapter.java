package com.magrathea.trustengine.infrastructure.kms.lifecycle.generation;

import com.magrathea.trustengine.application.kms.key.KeyHandleAdmissionException;
import com.magrathea.trustengine.application.kms.key.KeyHandleAdmissionPort;
import com.magrathea.trustengine.kms.key.KeyHandle;

/** Enforces the canonical KeyHandle UTF-8 byte bound at the infrastructure admission edge. */
public final class StrictUtf8KeyHandleAdmissionAdapter implements KeyHandleAdmissionPort {
    private static final int MAX_TOKEN_BYTES = 255;

    @Override
    public KeyHandle admit(String token) {
        try {
            int length = KeyHandleCodec.strictUtf8Length(token);
            if (length < 1 || length > MAX_TOKEN_BYTES) {
                throw new IllegalArgumentException("KeyHandle byte length is outside its bound");
            }
            return new KeyHandle(token);
        } catch (IllegalArgumentException | NullPointerException invalidToken) {
            throw new KeyHandleAdmissionException();
        }
    }
}
