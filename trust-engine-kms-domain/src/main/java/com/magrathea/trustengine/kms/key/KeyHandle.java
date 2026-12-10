package com.magrathea.trustengine.kms.key;

import com.magrathea.trustengine.kms.text.UnicodeText;
import java.util.Objects;

public record KeyHandle(String token) {
    public KeyHandle {
        Objects.requireNonNull(token, "token must not be null");
        if (token.isEmpty()) {
            throw new InvalidKeyHandleException();
        }
        if (!UnicodeText.isWellFormed(token)) {
            throw new InvalidKeyHandleException();
        }
    }
}
